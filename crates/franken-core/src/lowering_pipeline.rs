#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::ast::{
    ArrowBody, AssignmentOperator, BinaryOperator, BindingPattern, ExportKind, Expression,
    FunctionParam, ImportClause, MethodDefinition, MethodKind, ObjectPatternProperty,
    ObjectPropertyKind, ParseGoal, SourceSpan, Statement, UnaryOperator, UpdateOperator,
    VariableDeclarationKind,
};
use crate::flow_lattice::{
    Clearance, DeclassificationObligation, FlowCheckResult as LatticeFlowCheckResult,
    Ir2FlowLattice, LabelClass,
};
use crate::hash_tiers::ContentHash;
use crate::ifc_artifacts::{Label, ProofMethod};
use crate::ir_contract::{
    AccessorKind, BindingId, BindingKind, CapabilityTag, EffectBoundary, FlowAnnotation,
    IR_SUPER_PROTOTYPE_PROPERTY, Ir0Module, Ir1Literal, Ir1Module, Ir1Op, Ir1PropertyKey,
    Ir2Module, Ir2Op, Ir3FunctionDesc, Ir3Instruction, Ir3Module, IrError, IrLevel,
    IrSchemaVersion, IteratorCloseReason, Reg, RegRange, ResolvedBinding, ScopeId, ScopeKind,
    ScopeNode, verify_ir1_accessor_definition_schema, verify_ir1_derived_constructor_schema,
    verify_ir1_generator_boundaries, verify_ir1_method_definition_schema,
    verify_ir1_property_write_schema, verify_ir1_source, verify_ir2_accessor_definition_schema,
    verify_ir2_derived_constructor_schema, verify_ir2_generator_boundaries,
    verify_ir2_method_definition_schema, verify_ir2_property_write_schema,
    verify_ir3_specialization, verify_schema_version,
};
use crate::js_string::JsString;
use crate::parser::{
    PARSER_DIAGNOSTIC_HASH_ALGORITHM, PARSER_DIAGNOSTIC_HASH_PREFIX,
    PARSER_DIAGNOSTIC_TAXONOMY_VERSION, ParseDiagnosticCategory, ParseDiagnosticSeverity,
    ParseErrorCode, SemanticError, SemanticErrorCode, SemanticValidationResult,
};
use crate::parser_gap_inventory::{
    ParserGapSiteId, ParserGapStage, UNSUPPORTED_SYNTAX_DIAGNOSTIC_SCHEMA_VERSION,
    UnsupportedSyntaxDiagnostic,
};

const COMPONENT: &str = "lowering_pipeline";
const IFC_RUNTIME_GUARD_CAPABILITY: &str = "ifc.check_flow";
const IFC_FLOW_PROOF_ERROR_CODE: &str = "FE-LOWER-IFC-0001";
const IFC_FLOW_PROOF_SCHEMA_VERSION: &str = "frankenengine.ir2_flow_proof_witness.v1";
const LEXICAL_CAPTURE_CELL_PREFIX: &str = "\0lexical-capture\0";
pub(crate) const CLASS_EXPRESSION_CONSTRUCTOR_SELF_CAPTURE_PREFIX: &str =
    "\0class-expression-constructor-self\0";
const CLASS_EXPRESSION_METHOD_SELF_CAPTURE_PREFIX: &str = "\0class-expression-method-self\0";
pub(crate) const FUNCTION_EXPRESSION_SELF_CAPTURE_PREFIX: &str = "\0function-expression-self\0";
const ARROW_LEXICAL_THIS_CAPTURE: &str = "\0arrow-lexical-this\0";
const ARROW_LEXICAL_NEW_TARGET_CAPTURE: &str = "\0arrow-lexical-new-target\0";
const ARROW_LEXICAL_SUPER_CAPTURE: &str = "\0arrow-lexical-super\0";
/// Lexical mode only: this marker never allocates a source binding or capture.
const STRICT_MODE_CONTEXT: &str = "\0strict-mode-context";
const GLOBAL_VALUE_NAMES: [&str; 3] = ["undefined", "NaN", "Infinity"];

fn has_use_strict_directive(statements: &[Statement]) -> bool {
    statements
        .iter()
        .map_while(|statement| match statement {
            Statement::Expression(statement) => statement.raw_directive.as_deref(),
            _ => None,
        })
        .any(|raw| raw == "use strict")
}

fn is_strict_context(binding_lookup: &BTreeMap<String, BindingId>) -> bool {
    binding_lookup.contains_key(STRICT_MODE_CONTEXT)
}

fn inherit_function_strictness(
    outer_lookup: &BTreeMap<String, BindingId>,
    body_lookup: &mut BTreeMap<String, BindingId>,
    statements: Option<&[Statement]>,
) {
    if is_strict_context(outer_lookup) || statements.is_some_and(has_use_strict_directive) {
        body_lookup.insert(STRICT_MODE_CONTEXT.to_string(), 0);
    }
}

fn restore_strictness_context(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    previous: Option<BindingId>,
) {
    if let Some(previous) = previous {
        binding_lookup.insert(STRICT_MODE_CONTEXT.to_string(), previous);
    } else {
        binding_lookup.remove(STRICT_MODE_CONTEXT);
    }
}

/// These are immutable global properties, not lexical tokens. Only fold a
/// reference after the current scope and its enclosing captures have been
/// resolved; an identically named parameter, lexical or `var` binding wins.
fn unshadowed_global_value(
    binding_lookup: &BTreeMap<String, BindingId>,
    name: &str,
) -> Option<Ir1Literal> {
    if binding_lookup.contains_key(name) {
        return None;
    }
    match name {
        "undefined" => Some(Ir1Literal::Undefined),
        "NaN" => Some(Ir1Literal::Float(f64::NAN.to_bits())),
        "Infinity" => Some(Ir1Literal::Float(f64::INFINITY.to_bits())),
        _ => None,
    }
}

fn emit_immutable_global_write_strict_check(
    ops: &mut Vec<Ir1Op>,
    binding_lookup: &BTreeMap<String, BindingId>,
    name: &str,
) {
    // ES2020 PutValue on a non-writable global data property (`undefined`,
    // `NaN`, `Infinity`): after RHS evaluation, sloppy mode ignores the write
    // and keeps the assigned/computed value; strict mode throws TypeError.
    if is_strict_context(binding_lookup) {
        ops.push(Ir1Op::Pop);
        emit_type_error_throw_message(
            ops,
            format!("Cannot assign to read only property '{name}' of object '#<Object>'"),
        );
    }
}

fn lexical_capture_cell_name(name: &str, binding_id: BindingId) -> String {
    format!("{LEXICAL_CAPTURE_CELL_PREFIX}{binding_id}\0{name}")
}

fn class_expression_constructor_self_capture_name(name: &str, origin_id: BindingId) -> String {
    format!("{CLASS_EXPRESSION_CONSTRUCTOR_SELF_CAPTURE_PREFIX}{origin_id}\0{name}")
}

fn class_expression_method_self_capture_name(name: &str, origin_id: BindingId) -> String {
    format!("{CLASS_EXPRESSION_METHOD_SELF_CAPTURE_PREFIX}{origin_id}\0{name}")
}

fn function_expression_self_capture_name(name: &str, origin_id: BindingId) -> String {
    format!("{FUNCTION_EXPRESSION_SELF_CAPTURE_PREFIX}{origin_id}\0{name}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweringContext {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
}

impl LoweringContext {
    pub fn new(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
    ) -> Self {
        Self {
            trace_id: trace_id.into(),
            decision_id: decision_id.into(),
            policy_id: policy_id.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweringEvent {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassWitness {
    pub pass_id: String,
    pub input_hash: String,
    pub output_hash: String,
    pub rollback_token: String,
    pub invariant_checks: Vec<InvariantCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsomorphismLedgerEntry {
    pub pass_id: String,
    pub input_hash: String,
    pub output_hash: String,
    pub input_op_count: u64,
    pub output_op_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweringPassResult<T> {
    pub module: T,
    pub witness: PassWitness,
    pub ledger_entry: IsomorphismLedgerEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweringPipelineOutput {
    pub ir1: Ir1Module,
    pub ir2: Ir2Module,
    pub ir3: Ir3Module,
    pub ir2_flow_proof_artifact: Ir2FlowProofArtifact,
    pub witnesses: Vec<PassWitness>,
    pub isomorphism_ledger: Vec<IsomorphismLedgerEntry>,
    pub events: Vec<LoweringEvent>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FlowInferenceMetrics {
    total_flow_ops: u64,
    static_proven_ops: u64,
    runtime_check_ops: u64,
}

impl FlowInferenceMetrics {
    fn include(&mut self, other: Self) {
        self.total_flow_ops = self.total_flow_ops.saturating_add(other.total_flow_ops);
        self.static_proven_ops = self
            .static_proven_ops
            .saturating_add(other.static_proven_ops);
        self.runtime_check_ops = self
            .runtime_check_ops
            .saturating_add(other.runtime_check_ops);
    }

    fn static_coverage_millionths(self) -> u64 {
        if self.total_flow_ops == 0 {
            return 0;
        }
        (self.static_proven_ops.saturating_mul(1_000_000)) / self.total_flow_ops
    }
}

/// One effect-classified operation nested inside a function body. `op_index`
/// remains the enclosing top-level IR2 operation index so existing authority
/// consumers can resolve it to the function declaration/expression site;
/// `body_path` supplies a deterministic internal identity for repeated nested
/// flows without changing the v1 artifact schema.
#[derive(Debug, Clone)]
struct NestedIr2AnalysisSite {
    op_index: usize,
    body_path: Vec<usize>,
    effect: EffectBoundary,
    required_capability: Option<CapabilityTag>,
    flow: Option<FlowAnnotation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ir2FlowProofArtifact {
    pub schema_version: String,
    pub artifact_id: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub module_id: String,
    pub proved_flows: Vec<FlowProofArtifactEntry>,
    pub denied_flows: Vec<DeniedFlowArtifactEntry>,
    pub required_declassifications: Vec<RequiredDeclassificationArtifactEntry>,
    pub runtime_checkpoints: Vec<RuntimeCheckpointArtifactEntry>,
}

impl Ir2FlowProofArtifact {
    fn finalize(mut self) -> Self {
        self.proved_flows.sort();
        self.denied_flows.sort();
        self.required_declassifications.sort();
        self.runtime_checkpoints.sort();
        self.artifact_id = compute_ir2_flow_artifact_id(&self);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FlowProofArtifactEntry {
    pub op_index: u64,
    /// Deterministic path within the enclosing function operation. Empty for
    /// top-level operations and legacy v1 artifacts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_path: Vec<u64>,
    pub source_label: Label,
    pub sink_clearance: Label,
    pub capability: Option<String>,
    pub proof_method: ProofMethod,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeniedFlowArtifactEntry {
    pub op_index: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_path: Vec<u64>,
    pub source_label: Label,
    pub sink_clearance: Label,
    pub capability: Option<String>,
    pub reason: String,
    pub error_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RequiredDeclassificationArtifactEntry {
    pub op_index: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_path: Vec<u64>,
    pub source_label: Label,
    pub sink_clearance: Label,
    pub capability: Option<String>,
    pub obligation_id: String,
    #[serde(default)]
    pub decision_contract_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declassification_route_ref: Option<String>,
    #[serde(default)]
    pub requires_operator_approval: bool,
    #[serde(default)]
    pub receipt_linkage_required: bool,
    #[serde(default)]
    pub replay_command_hint: String,
}

// Lowering can point operators at the shipped replay surface, but it does not
// know a concrete trace artifact path and there is no shipped `--obligation`
// selector on `frankenctl replay run`.
const REQUIRED_DECLASSIFICATION_REPLAY_COMMAND_HINT: &str =
    "frankenctl replay run --trace <trace.json> --mode strict";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuntimeCheckpointArtifactEntry {
    pub op_index: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_path: Vec<u64>,
    pub source_label: Label,
    pub sink_clearance: Label,
    pub capability: Option<String>,
    pub reason: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LoweringPipelineError {
    #[error("IR0 module has no statements")]
    EmptyIr0Body,
    #[error("IR contract validation failed ({code}) at {level}: {message}")]
    IrContractValidation {
        code: String,
        level: IrLevel,
        message: String,
    },
    #[error("deterministic invariant failed: {detail}")]
    InvariantViolation { detail: &'static str },
    #[error("flow lattice evaluation failed: {detail}")]
    FlowLatticeFailure { detail: String },
    #[error(
        "unauthorized flow detected at op {op_index}: {source_label:?} -> {sink_clearance:?} ({detail})"
    )]
    UnauthorizedFlow {
        op_index: usize,
        source_label: Label,
        sink_clearance: Label,
        detail: String,
    },
    #[error("static semantics violation: {0}")]
    SemanticViolation(SemanticError),
    #[error("unsupported syntax rejected by fail-closed contract: {0}")]
    UnsupportedSyntax(Box<UnsupportedSyntaxDiagnostic>),
    #[error("Value stack underflow during lowering")]
    #[allow(dead_code)]
    ValueStackUnderflow,
}

#[allow(dead_code)]
fn unsupported_syntax_error(
    site: ParserGapSiteId,
    span: Option<SourceSpan>,
) -> LoweringPipelineError {
    LoweringPipelineError::UnsupportedSyntax(Box::new(UnsupportedSyntaxDiagnostic::from_site(
        site, "ir0", span,
    )))
}

fn unsupported_frontier_expression_error(
    feature_family: &str,
    diagnostic_code: &str,
    site_id: &str,
    message_template: &str,
    span: Option<SourceSpan>,
) -> LoweringPipelineError {
    LoweringPipelineError::UnsupportedSyntax(Box::new(UnsupportedSyntaxDiagnostic {
        schema_version: UNSUPPORTED_SYNTAX_DIAGNOSTIC_SCHEMA_VERSION.to_string(),
        taxonomy_version: PARSER_DIAGNOSTIC_TAXONOMY_VERSION.to_string(),
        hash_algorithm: PARSER_DIAGNOSTIC_HASH_ALGORITHM.to_string(),
        hash_prefix: PARSER_DIAGNOSTIC_HASH_PREFIX.to_string(),
        parse_error_code: ParseErrorCode::UnsupportedSyntax,
        diagnostic_code: diagnostic_code.to_string(),
        category: ParseDiagnosticCategory::Syntax,
        severity: ParseDiagnosticSeverity::Error,
        message_template: message_template.to_string(),
        source_label: "ir0".to_string(),
        span,
        site_id: site_id.to_string(),
        stage: ParserGapStage::Ir0ToIr1,
        owner: COMPONENT.to_string(),
        feature_family: feature_family.to_string(),
        api_surface: "lower_ir0_to_ir1".to_string(),
    }))
}

fn raw_expression_lowering_error(span: Option<SourceSpan>) -> LoweringPipelineError {
    unsupported_frontier_expression_error(
        "raw_expression",
        "FE-LOWER-RAW-EXPRESSION-0001",
        "lowering.expression.raw",
        "unrecognized expression must be parsed before lowering",
        span,
    )
}

/// IR0 is public and deserializable. Inspect the entire tree before lowering
/// can discard unreachable syntax or defer a function body. A borrowed
/// worklist avoids cloning, serializing, or recursing on untrusted AST depth.
/// Exhaustive matches make new expression-bearing variants an explicit part
/// of this admission boundary.
fn raw_expression_statement_span(statements: &[Statement]) -> Option<SourceSpan> {
    enum Node<'a> {
        Statement(&'a Statement),
        Expression(&'a Expression),
        Pattern(&'a BindingPattern),
        Method(&'a MethodDefinition),
    }

    let mut pending = Vec::new();
    for statement in statements {
        pending.push(Node::Statement(statement));
        while let Some(node) = pending.pop() {
            match node {
                Node::Statement(statement_node) => match statement_node {
                    Statement::Import(_) | Statement::Break(_) | Statement::Continue(_) => {}
                    Statement::Export(export) => match &export.kind {
                        ExportKind::Default(expression) => {
                            pending.push(Node::Expression(expression));
                        }
                        ExportKind::NamedClause(_) => {}
                    },
                    Statement::VariableDeclaration(declaration) => {
                        for declarator in &declaration.declarations {
                            pending.push(Node::Pattern(&declarator.pattern));
                            pending.extend(declarator.initializer.iter().map(Node::Expression));
                        }
                    }
                    Statement::Expression(expression) => {
                        pending.push(Node::Expression(&expression.expression));
                    }
                    Statement::Block(block) => {
                        pending.extend(block.body.iter().map(Node::Statement));
                    }
                    Statement::If(conditional) => {
                        pending.push(Node::Expression(&conditional.condition));
                        pending.push(Node::Statement(&conditional.consequent));
                        pending.extend(conditional.alternate.as_deref().map(Node::Statement));
                    }
                    Statement::For(iteration) => {
                        pending.extend(iteration.init.as_deref().map(Node::Statement));
                        pending.extend(iteration.condition.iter().map(Node::Expression));
                        pending.extend(iteration.update.iter().map(Node::Expression));
                        pending.push(Node::Statement(&iteration.body));
                    }
                    Statement::ForIn(iteration) => {
                        pending.push(Node::Pattern(&iteration.binding));
                        pending.extend(iteration.pre_loop_initializer.iter().map(Node::Expression));
                        pending.push(Node::Expression(&iteration.object));
                        pending.push(Node::Statement(&iteration.body));
                    }
                    Statement::ForOf(iteration) => {
                        pending.push(Node::Pattern(&iteration.binding));
                        pending.push(Node::Expression(&iteration.iterable));
                        pending.push(Node::Statement(&iteration.body));
                    }
                    Statement::While(iteration) => {
                        pending.push(Node::Expression(&iteration.condition));
                        pending.push(Node::Statement(&iteration.body));
                    }
                    Statement::DoWhile(iteration) => {
                        pending.push(Node::Expression(&iteration.condition));
                        pending.push(Node::Statement(&iteration.body));
                    }
                    Statement::Labeled(labeled) => {
                        pending.push(Node::Statement(&labeled.body));
                    }
                    Statement::Return(completion) => {
                        pending.extend(completion.argument.iter().map(Node::Expression));
                    }
                    Statement::Throw(completion) => {
                        pending.push(Node::Expression(&completion.argument));
                    }
                    Statement::TryCatch(guarded) => {
                        pending.extend(guarded.block.body.iter().map(Node::Statement));
                        if let Some(handler) = &guarded.handler {
                            pending.extend(handler.body.body.iter().map(Node::Statement));
                        }
                        if let Some(finalizer) = &guarded.finalizer {
                            pending.extend(finalizer.body.iter().map(Node::Statement));
                        }
                    }
                    Statement::Switch(selection) => {
                        pending.push(Node::Expression(&selection.discriminant));
                        for case in &selection.cases {
                            pending.extend(case.test.iter().map(Node::Expression));
                            pending.extend(case.consequent.iter().map(Node::Statement));
                        }
                    }
                    Statement::FunctionDeclaration(function) => {
                        pending.extend(
                            function
                                .params
                                .iter()
                                .map(|param| Node::Pattern(&param.pattern)),
                        );
                        pending.extend(function.body.body.iter().map(Node::Statement));
                    }
                    Statement::ClassDeclaration(class) => {
                        pending.extend(class.super_class.as_deref().map(Node::Expression));
                        pending.extend(class.body.iter().map(Node::Method));
                    }
                },
                Node::Expression(expression) => match expression {
                    Expression::Raw(_) => return Some(statement.span().clone()),
                    Expression::Identifier(_)
                    | Expression::StringLiteral(_)
                    | Expression::NumericLiteral(_)
                    | Expression::FloatLiteral(_)
                    | Expression::BooleanLiteral(_)
                    | Expression::NullLiteral
                    | Expression::UndefinedLiteral
                    | Expression::This
                    | Expression::NewTarget
                    | Expression::RegExpLiteral { .. }
                    | Expression::Super => {}
                    Expression::Await(argument)
                    | Expression::SpreadElement(argument)
                    | Expression::Unary { argument, .. }
                    | Expression::Update { argument, .. } => {
                        pending.push(Node::Expression(argument));
                    }
                    Expression::Yield { argument, .. } => {
                        pending.extend(argument.as_deref().map(Node::Expression));
                    }
                    Expression::Binary { left, right, .. }
                    | Expression::Assignment { left, right, .. } => {
                        pending.push(Node::Expression(left));
                        pending.push(Node::Expression(right));
                    }
                    Expression::Conditional {
                        test,
                        consequent,
                        alternate,
                    } => {
                        pending.push(Node::Expression(test));
                        pending.push(Node::Expression(consequent));
                        pending.push(Node::Expression(alternate));
                    }
                    Expression::Call { callee, arguments }
                    | Expression::OptionalCall { callee, arguments }
                    | Expression::New { callee, arguments } => {
                        pending.push(Node::Expression(callee));
                        pending.extend(arguments.iter().map(Node::Expression));
                    }
                    Expression::Member {
                        object, property, ..
                    }
                    | Expression::OptionalMember {
                        object, property, ..
                    } => {
                        pending.push(Node::Expression(object));
                        pending.push(Node::Expression(property));
                    }
                    Expression::ArrayLiteral(elements) => {
                        pending.extend(elements.iter().flatten().map(Node::Expression));
                    }
                    Expression::ObjectLiteral(properties) => {
                        for property in properties {
                            pending.push(Node::Expression(&property.key));
                            pending.push(Node::Expression(&property.value));
                        }
                    }
                    Expression::ArrowFunction { params, body, .. } => {
                        pending.extend(params.iter().map(|param| Node::Pattern(&param.pattern)));
                        match body {
                            ArrowBody::Expression(expression) => {
                                pending.push(Node::Expression(expression));
                            }
                            ArrowBody::Block(block) => {
                                pending.extend(block.body.iter().map(Node::Statement));
                            }
                        }
                    }
                    Expression::Function { params, body, .. } => {
                        pending.extend(params.iter().map(|param| Node::Pattern(&param.pattern)));
                        pending.extend(body.body.iter().map(Node::Statement));
                    }
                    Expression::ClassExpression {
                        super_class, body, ..
                    } => {
                        pending.extend(super_class.as_deref().map(Node::Expression));
                        pending.extend(body.iter().map(Node::Method));
                    }
                    Expression::TemplateLiteral { expressions, .. } => {
                        pending.extend(expressions.iter().map(Node::Expression));
                    }
                },
                Node::Pattern(pattern) => match pattern {
                    BindingPattern::Identifier(_) => {}
                    BindingPattern::ObjectPattern(properties) => {
                        for property in properties {
                            pending.push(Node::Expression(&property.key));
                            pending.push(Node::Pattern(&property.value));
                        }
                    }
                    BindingPattern::ArrayPattern(elements) => {
                        pending.extend(elements.iter().flatten().map(Node::Pattern));
                    }
                    BindingPattern::Rest(pattern) => pending.push(Node::Pattern(pattern)),
                    BindingPattern::AssignmentPattern { left, right } => {
                        pending.push(Node::Pattern(left));
                        pending.push(Node::Expression(right));
                    }
                },
                Node::Method(method) => {
                    pending.push(Node::Expression(&method.key));
                    pending.extend(
                        method
                            .params
                            .iter()
                            .map(|param| Node::Pattern(&param.pattern)),
                    );
                    pending.extend(method.body.body.iter().map(Node::Statement));
                }
            }
        }
    }
    None
}

pub fn lower_ir0_to_ir3(
    ir0: &Ir0Module,
    context: &LoweringContext,
) -> Result<LoweringPipelineOutput, LoweringPipelineError> {
    let mut events = Vec::<LoweringEvent>::new();

    let (ir1_result, ir1_hash) = match lower_ir0_to_ir1_internal(ir0) {
        Ok(result) => {
            events.push(success_event(context, "ir0_to_ir1_lowered"));
            result
        }
        Err(error) => {
            events.push(failure_event(
                context,
                "ir0_to_ir1_lowered",
                "FE-LOWER-0001",
            ));
            return Err(error);
        }
    };

    let (ir2_result, ir2_hash, nested_sites) =
        match lower_ir1_to_ir2_internal(&ir1_result.module, Some(ir1_hash)) {
            Ok(result) => {
                events.push(success_event(context, "ir1_to_ir2_lowered"));
                result
            }
            Err(error) => {
                events.push(failure_event(
                    context,
                    "ir1_to_ir2_lowered",
                    "FE-LOWER-0002",
                ));
                return Err(error);
            }
        };

    let ir2_flow_proof_artifact = match build_ir2_flow_proof_artifact_with_nested_sites(
        &ir2_result.module,
        Some(&nested_sites),
        context,
    ) {
        Ok(artifact) => {
            events.push(success_event(context, "ir2_flow_check_completed"));
            artifact
        }
        Err(error) => {
            events.push(failure_event(
                context,
                "ir2_flow_check_completed",
                IFC_FLOW_PROOF_ERROR_CODE,
            ));
            return Err(error);
        }
    };

    let ir3_result = match lower_ir2_to_ir3_internal(&ir2_result.module, Some(ir2_hash)) {
        Ok(result) => {
            events.push(success_event(context, "ir2_to_ir3_lowered"));
            result
        }
        Err(error) => {
            events.push(failure_event(
                context,
                "ir2_to_ir3_lowered",
                "FE-LOWER-0003",
            ));
            return Err(error);
        }
    };

    Ok(LoweringPipelineOutput {
        ir1: ir1_result.module,
        ir2: ir2_result.module,
        ir3: ir3_result.module,
        ir2_flow_proof_artifact,
        witnesses: vec![ir1_result.witness, ir2_result.witness, ir3_result.witness],
        isomorphism_ledger: vec![
            ir1_result.ledger_entry,
            ir2_result.ledger_entry,
            ir3_result.ledger_entry,
        ],
        events,
    })
}

fn duplicate_export_errors(
    export: &crate::ast::ExportDeclaration,
    seen_exports: &mut BTreeSet<String>,
) -> Vec<SemanticError> {
    let names = match &export.kind {
        ExportKind::Default(_) => vec!["default".to_string()],
        ExportKind::NamedClause(clause) => {
            if let Some(name) = clause.canonical_head().strip_prefix("* as ") {
                vec![name.to_string()]
            } else {
                parse_named_export_clause_bindings(clause.canonical_head())
                    .into_iter()
                    .map(|(_, exported)| exported)
                    .collect()
            }
        }
    };
    let mut errors = Vec::new();
    for name in names {
        if !seen_exports.insert(name.clone()) {
            let (code, name) = if name == "default" {
                (SemanticErrorCode::DuplicateDefaultExport, None)
            } else {
                (SemanticErrorCode::DuplicateNamedExport, Some(name))
            };
            errors.push(SemanticError::new(code, name, Some(export.span.clone())));
        }
    }
    errors
}

/// Validate static semantics of an IR0 module without performing full lowering.
///
/// This catches early errors specified by ES2020:
/// - Duplicate `let`/`const` declarations in the same scope
/// - `var`/lexical binding conflicts
/// - `const` declarations without initializers
/// - Duplicate `import` bindings in module scope
///
/// Returns a `SemanticValidationResult` containing all detected errors.
pub fn validate_ir0_static_semantics(ir0: &Ir0Module) -> SemanticValidationResult {
    let mut result = SemanticValidationResult::new();

    let mut seen_bindings = BTreeMap::<String, BindingKind>::new();
    let mut seen_exports = BTreeSet::<String>::new();

    for statement in &ir0.tree.body {
        match statement {
            Statement::Import(import) => {
                for binding_name in import.clause.binding_names() {
                    if let Some(existing_kind) = seen_bindings.get(binding_name) {
                        let conflict = check_binding_conflict(*existing_kind, BindingKind::Import);
                        if let BindingConflict::Error(code) = conflict {
                            result.add_error(SemanticError::new(
                                code,
                                Some(binding_name.to_string()),
                                Some(import.span.clone()),
                            ));
                        }
                    }
                    seen_bindings.insert(binding_name.to_string(), BindingKind::Import);
                }
            }
            Statement::Export(export) => {
                for error in duplicate_export_errors(export, &mut seen_exports) {
                    result.add_error(error);
                }
            }
            Statement::VariableDeclaration(variable_declaration) => {
                let binding_kind = binding_kind_for_variable_declaration(variable_declaration.kind);

                for declarator in &variable_declaration.declarations {
                    // Check const without initializer.
                    if variable_declaration.kind == VariableDeclarationKind::Const
                        && declarator.initializer.is_none()
                    {
                        let primary_name = declarator
                            .pattern
                            .binding_names()
                            .first()
                            .map(|s| (*s).to_string());
                        result.add_error(SemanticError::new(
                            SemanticErrorCode::ConstWithoutInitializer,
                            primary_name,
                            Some(declarator.span.clone()),
                        ));
                    }

                    // Check binding conflicts for all bound names.
                    for bound_name in declarator.pattern.binding_names() {
                        if let Some(existing_kind) = seen_bindings.get(bound_name) {
                            let conflict = check_binding_conflict(*existing_kind, binding_kind);
                            if let BindingConflict::Error(code) = conflict {
                                result.add_error(SemanticError::new(
                                    code,
                                    Some(bound_name.to_string()),
                                    Some(declarator.span.clone()),
                                ));
                            }
                        }
                        seen_bindings.insert(bound_name.to_string(), binding_kind);
                    }
                }
            }
            Statement::Expression(_) => {
                // Expression statements have no early errors at this level.
            }
            Statement::Block(_)
            | Statement::If(_)
            | Statement::For(_)
            | Statement::ForIn(_)
            | Statement::ForOf(_)
            | Statement::Labeled(_)
            | Statement::While(_)
            | Statement::DoWhile(_)
            | Statement::Return(_)
            | Statement::Throw(_)
            | Statement::TryCatch(_)
            | Statement::Switch(_)
            | Statement::Break(_)
            | Statement::Continue(_)
            | Statement::FunctionDeclaration(_)
            | Statement::ClassDeclaration(_) => {
                // Control flow, function and class declarations: static
                // semantic analysis for these is handled recursively as needed.
            }
        }
    }

    result
}

// ---------------------------------------------------------------------------
// Node `path` builtin recognition (bd-tu0c3) — core mirror of the
// franken-engine lowering interception. `require('path')` bindings that are
// actually USED as a recognized pure-compute `path` builtin (a member call
// like `path.join(...)` / `path.posix.join(...)` / `path.win32.join(...)` or a
// property read like `path.sep`) are recorded as NUL-sentinel aliases; the
// recognized declaration is elided, member calls lower to `builtin:Path*`
// hostcalls and constant property reads lower to string literals. A
// bare/unused `const path = require('path')` keeps core's existing behavior
// (a `module:require` hostcall). Keep in lockstep with
// `franken-engine/src/lowering_pipeline.rs`.
// ---------------------------------------------------------------------------

/// bd-tu0c3: true when `specifier` names the Node path module — `path` or
/// `node:path`.
fn is_path_module_specifier(specifier: &str) -> bool {
    specifier == "path" || specifier == "node:path"
}

/// bd-tu0c3: sentinel key recording that `name` is bound to the path module
/// via `const <name> = require('path')` AND used as a recognized `path`
/// builtin. Stored in the lowering `binding_lookup`; the leading NUL cannot
/// occur in a JS identifier so the sentinel never collides with or shadows a
/// real binding.
fn path_module_alias_sentinel(name: &str) -> String {
    format!("\0pathmod\0{name}")
}

/// bd-tu0c3: true when `expr` is exactly `require('path')` /
/// `require('node:path')` with an unshadowed `require` — the initializer shape
/// that aliases the path module in `const path = require('path')`.
fn is_require_path_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call { callee, arguments } = expr else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if name == "require" && !binding_lookup.contains_key(name.as_str()))
    {
        return false;
    }
    matches!(
        arguments.as_slice(),
        [spec] if well_formed_string_literal(spec).is_some_and(is_path_module_specifier)
    )
}

/// Which Node `path` namespace a recognized receiver selects (bd-tu0c3). The
/// default `path` object on linux IS the posix implementation, so both the
/// bare module receiver and `.posix` map to [`PathModuleNamespace::Posix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathModuleNamespace {
    Posix,
    Win32,
}

/// bd-tu0c3: capability tag for a recognized `path` method in `namespace`.
/// Single source of truth shared by the usage-lookahead scan and the call-site
/// recognizer. The win32 surface is deliberately the small separator-sensitive
/// subset (join/normalize/basename/isAbsolute).
fn path_method_capability(namespace: PathModuleNamespace, method: &str) -> Option<&'static str> {
    match namespace {
        PathModuleNamespace::Posix => match method {
            "join" => Some("builtin:PathJoin"),
            "basename" => Some("builtin:PathBasename"),
            "dirname" => Some("builtin:PathDirname"),
            "extname" => Some("builtin:PathExtname"),
            "normalize" => Some("builtin:PathNormalize"),
            "resolve" => Some("builtin:PathResolve"),
            "relative" => Some("builtin:PathRelative"),
            "isAbsolute" => Some("builtin:PathIsAbsolute"),
            "parse" => Some("builtin:PathParse"),
            "format" => Some("builtin:PathFormat"),
            _ => None,
        },
        PathModuleNamespace::Win32 => match method {
            "join" => Some("builtin:PathWin32Join"),
            "normalize" => Some("builtin:PathWin32Normalize"),
            "basename" => Some("builtin:PathWin32Basename"),
            "isAbsolute" => Some("builtin:PathWin32IsAbsolute"),
            _ => None,
        },
    }
}

/// bd-tu0c3: the constant value of a recognized `path` namespace property read
/// (`sep` / `delimiter`), per Node.
fn path_namespace_property_constant(
    namespace: PathModuleNamespace,
    property: &str,
) -> Option<&'static str> {
    match (namespace, property) {
        (PathModuleNamespace::Posix, "sep") => Some("/"),
        (PathModuleNamespace::Posix, "delimiter") => Some(":"),
        (PathModuleNamespace::Win32, "sep") => Some("\\"),
        (PathModuleNamespace::Win32, "delimiter") => Some(";"),
        _ => None,
    }
}

/// bd-tu0c3: resolve a member-expression receiver to a path-module namespace,
/// parameterized over the module-object predicate so the pre-scan (candidate
/// alias names) and the lowering (recorded sentinels) share one shape:
///   * `<module>`         -> Posix (linux default `path` IS posix)
///   * `<module>.posix`   -> Posix
///   * `<module>.win32`   -> Win32
fn path_receiver_namespace_with<F: Fn(&Expression) -> bool>(
    object: &Expression,
    is_module_object: &F,
) -> Option<PathModuleNamespace> {
    if is_module_object(object) {
        return Some(PathModuleNamespace::Posix);
    }
    if let Expression::Member {
        object: inner,
        property,
        computed: false,
    } = object
        && is_module_object(inner)
        && let Some(ns) = well_formed_static_name(property)
    {
        return match ns {
            "posix" => Some(PathModuleNamespace::Posix),
            "win32" => Some(PathModuleNamespace::Win32),
            _ => None,
        };
    }
    None
}

/// bd-tu0c3: true when `expr` IS the path module object at lowering time — a
/// sentinel-recorded require-binding alias or the inline `require('path')`
/// call.
fn is_path_module_object(expr: &Expression, binding_lookup: &BTreeMap<String, BindingId>) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&path_module_alias_sentinel(alias))
        }
        Expression::Call { callee, arguments } => {
            matches!(callee.as_ref(), Expression::Identifier(name)
                if name == "require" && !binding_lookup.contains_key(name.as_str()))
                && matches!(
                    arguments.as_slice(),
                    [spec] if well_formed_string_literal(spec).is_some_and(is_path_module_specifier)
                )
        }
        _ => false,
    }
}

/// bd-tu0c3: recognize a `path` builtin member call and return its
/// `builtin:Path*` capability. Purely syntactic — there is no real path module
/// heap object.
fn path_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
    } = callee
    else {
        return None;
    };
    let namespace =
        path_receiver_namespace_with(object, &|expr| is_path_module_object(expr, binding_lookup))?;
    let method = well_formed_static_name(property)?;
    path_method_capability(namespace, method)
}

/// bd-tu0c3: recognize a `path` constant property READ (`path.sep`,
/// `path.posix.delimiter`, `path.win32.sep`, …) and return the string constant
/// it lowers to.
fn path_member_constant(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let namespace =
        path_receiver_namespace_with(object, &|expr| is_path_module_object(expr, binding_lookup))?;
    let prop = match computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    path_namespace_property_constant(namespace, prop)
}

/// bd-tu0c3: scan-time twin of [`path_builtin_call_capability`]'s receiver
/// check — during the pre-scan the sentinels are not recorded yet, so the
/// module-object predicate is membership in the candidate alias-name set.
fn is_path_alias_method_callee(callee: &Expression, alias_names: &BTreeSet<String>) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
    } = callee
    else {
        return false;
    };
    let Some(namespace) = path_receiver_namespace_with(
        object,
        &|expr| matches!(expr, Expression::Identifier(name) if alias_names.contains(name)),
    ) else {
        return false;
    };
    well_formed_static_name(property)
        .is_some_and(|method| path_method_capability(namespace, method).is_some())
}

/// bd-tu0c3: scan-time twin of [`path_member_constant`]: true when `expr` is a
/// recognized constant property read on one of the candidate alias names.
fn is_path_alias_property_read(expr: &Expression, alias_names: &BTreeSet<String>) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
    } = expr
    else {
        return false;
    };
    let Some(namespace) = path_receiver_namespace_with(
        object,
        &|inner| matches!(inner, Expression::Identifier(name) if alias_names.contains(name)),
    ) else {
        return false;
    };
    well_formed_static_name(property)
        .is_some_and(|property| path_namespace_property_constant(namespace, property).is_some())
}

/// bd-tu0c3: recursively scan `expr` for a call whose callee satisfies
/// `is_target`. Function/arrow/class bodies and object literals are opaque
/// (fail-closed): a usage buried inside one is conservatively NOT detected, so
/// the corresponding alias keeps its existing behavior.
fn expr_contains_matching_call<F: Fn(&Expression) -> bool>(
    expr: &Expression,
    is_target: &F,
) -> bool {
    match expr {
        Expression::Call { callee, arguments } | Expression::OptionalCall { callee, arguments } => {
            is_target(callee)
                || expr_contains_matching_call(callee, is_target)
                || arguments
                    .iter()
                    .any(|a| expr_contains_matching_call(a, is_target))
        }
        Expression::New { callee, arguments } => {
            expr_contains_matching_call(callee, is_target)
                || arguments
                    .iter()
                    .any(|a| expr_contains_matching_call(a, is_target))
        }
        Expression::Member {
            object, property, ..
        }
        | Expression::OptionalMember {
            object, property, ..
        } => {
            expr_contains_matching_call(object, is_target)
                || expr_contains_matching_call(property, is_target)
        }
        Expression::Binary { left, right, .. } | Expression::Assignment { left, right, .. } => {
            expr_contains_matching_call(left, is_target)
                || expr_contains_matching_call(right, is_target)
        }
        Expression::Unary { argument, .. }
        | Expression::Update { argument, .. }
        | Expression::Await(argument)
        | Expression::SpreadElement(argument) => expr_contains_matching_call(argument, is_target),
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            expr_contains_matching_call(test, is_target)
                || expr_contains_matching_call(consequent, is_target)
                || expr_contains_matching_call(alternate, is_target)
        }
        Expression::Yield {
            argument: Some(argument),
            ..
        } => expr_contains_matching_call(argument, is_target),
        Expression::ArrayLiteral(elements) => elements
            .iter()
            .flatten()
            .any(|e| expr_contains_matching_call(e, is_target)),
        Expression::TemplateLiteral { expressions, .. } => expressions
            .iter()
            .any(|e| expr_contains_matching_call(e, is_target)),
        _ => false,
    }
}

/// bd-tu0c3: recursively scan `expr` for a member READ satisfying `is_target`
/// — the property-read sibling of [`expr_contains_matching_call`], same
/// traversal, same fail-closed opacity.
fn expr_contains_matching_member<F: Fn(&Expression) -> bool>(
    expr: &Expression,
    is_target: &F,
) -> bool {
    match expr {
        Expression::Member {
            object, property, ..
        }
        | Expression::OptionalMember {
            object, property, ..
        } => {
            is_target(expr)
                || expr_contains_matching_member(object, is_target)
                || expr_contains_matching_member(property, is_target)
        }
        Expression::Call { callee, arguments } | Expression::OptionalCall { callee, arguments } => {
            expr_contains_matching_member(callee, is_target)
                || arguments
                    .iter()
                    .any(|a| expr_contains_matching_member(a, is_target))
        }
        Expression::New { callee, arguments } => {
            expr_contains_matching_member(callee, is_target)
                || arguments
                    .iter()
                    .any(|a| expr_contains_matching_member(a, is_target))
        }
        Expression::Binary { left, right, .. } | Expression::Assignment { left, right, .. } => {
            expr_contains_matching_member(left, is_target)
                || expr_contains_matching_member(right, is_target)
        }
        Expression::Unary { argument, .. }
        | Expression::Update { argument, .. }
        | Expression::Await(argument)
        | Expression::SpreadElement(argument) => expr_contains_matching_member(argument, is_target),
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            expr_contains_matching_member(test, is_target)
                || expr_contains_matching_member(consequent, is_target)
                || expr_contains_matching_member(alternate, is_target)
        }
        Expression::Yield {
            argument: Some(argument),
            ..
        } => expr_contains_matching_member(argument, is_target),
        Expression::ArrayLiteral(elements) => elements
            .iter()
            .flatten()
            .any(|e| expr_contains_matching_member(e, is_target)),
        Expression::TemplateLiteral { expressions, .. } => expressions
            .iter()
            .any(|e| expr_contains_matching_member(e, is_target)),
        _ => false,
    }
}

/// bd-tu0c3: true when `expr` contains a recognized path usage on one of
/// `alias_names` — either a recognized method CALL (`<alias>.join(...)`) or a
/// recognized constant property READ (`<alias>.sep`).
fn expr_contains_path_alias_usage(expr: &Expression, alias_names: &BTreeSet<String>) -> bool {
    expr_contains_matching_call(expr, &|callee| {
        is_path_alias_method_callee(callee, alias_names)
    }) || expr_contains_matching_member(expr, &|member| {
        is_path_alias_property_read(member, alias_names)
    })
}

/// bd-tu0c3: statement-level usage scan for the path alias gate. Recurses
/// through control-flow statements (blocks, if/else, loops, switch,
/// try/catch/finally, return/throw); function and class bodies remain opaque —
/// a usage only inside one is conservatively not detected (fail-closed).
fn path_statement_contains_usage<F: Fn(&Expression) -> bool>(stmt: &Statement, uses: &F) -> bool {
    match stmt {
        Statement::Expression(es) => uses(&es.expression),
        Statement::VariableDeclaration(vd) => vd
            .declarations
            .iter()
            .any(|d| d.initializer.as_ref().is_some_and(uses)),
        Statement::Block(block) => block
            .body
            .iter()
            .any(|inner| path_statement_contains_usage(inner, uses)),
        Statement::If(if_stmt) => {
            uses(&if_stmt.condition)
                || path_statement_contains_usage(&if_stmt.consequent, uses)
                || if_stmt
                    .alternate
                    .as_deref()
                    .is_some_and(|alt| path_statement_contains_usage(alt, uses))
        }
        Statement::For(for_stmt) => {
            for_stmt
                .init
                .as_deref()
                .is_some_and(|init| path_statement_contains_usage(init, uses))
                || for_stmt.condition.as_ref().is_some_and(uses)
                || for_stmt.update.as_ref().is_some_and(uses)
                || path_statement_contains_usage(&for_stmt.body, uses)
        }
        Statement::ForIn(for_in) => {
            for_in.pre_loop_initializer.as_ref().is_some_and(uses)
                || uses(&for_in.object)
                || path_statement_contains_usage(&for_in.body, uses)
        }
        Statement::ForOf(for_of) => {
            uses(&for_of.iterable) || path_statement_contains_usage(&for_of.body, uses)
        }
        Statement::Labeled(labeled) => path_statement_contains_usage(&labeled.body, uses),
        Statement::While(while_stmt) => {
            uses(&while_stmt.condition) || path_statement_contains_usage(&while_stmt.body, uses)
        }
        Statement::DoWhile(do_while) => {
            uses(&do_while.condition) || path_statement_contains_usage(&do_while.body, uses)
        }
        Statement::Return(ret) => ret.argument.as_ref().is_some_and(uses),
        Statement::Throw(throw_stmt) => uses(&throw_stmt.argument),
        Statement::TryCatch(try_stmt) => {
            try_stmt
                .block
                .body
                .iter()
                .any(|inner| path_statement_contains_usage(inner, uses))
                || try_stmt.handler.as_ref().is_some_and(|handler| {
                    handler
                        .body
                        .body
                        .iter()
                        .any(|inner| path_statement_contains_usage(inner, uses))
                })
                || try_stmt.finalizer.as_ref().is_some_and(|finalizer| {
                    finalizer
                        .body
                        .iter()
                        .any(|inner| path_statement_contains_usage(inner, uses))
                })
        }
        Statement::Switch(switch_stmt) => {
            uses(&switch_stmt.discriminant)
                || switch_stmt.cases.iter().any(|case| {
                    case.test.as_ref().is_some_and(uses)
                        || case
                            .consequent
                            .iter()
                            .any(|inner| path_statement_contains_usage(inner, uses))
                })
        }
        // Function/class declarations stay opaque (fail-closed); imports,
        // exports, break and continue carry no scannable expression.
        _ => false,
    }
}

/// bd-tu0c3: compute the set of identifier names that are BOTH bound via
/// `const/let/var <name> = require('path')` / `require('node:path')` at the
/// unit root AND used as a recognized `path` builtin (method call or constant
/// property read) somewhere reachable by the fail-closed statement scan.
fn confirmed_path_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                if let (BindingPattern::Identifier(name), Some(init)) = (&d.pattern, &d.initializer)
                    && is_require_path_module_initializer(init, binding_lookup)
                {
                    candidates.insert(name.clone());
                }
            }
        }
    }
    if candidates.is_empty() {
        return candidates;
    }

    let mut used = BTreeSet::new();
    for name in &candidates {
        let single: BTreeSet<String> = std::iter::once(name.clone()).collect();
        if body.iter().any(|stmt| {
            path_statement_contains_usage(stmt, &|e| expr_contains_path_alias_usage(e, &single))
        }) {
            used.insert(name.clone());
        }
    }
    used
}

// ---------------------------------------------------------------------------
// Node `querystring` + `os` builtin recognition (bd-qmy52) — core mirror of
// the franken-engine lowering interception. Two further pure-compute module
// families following the `path` template (bd-tu0c3): usage-confirmed
// `require('querystring')` / `require('os')` aliases are recorded as
// NUL-sentinels and elided; member calls lower to `builtin:Querystring*` /
// `builtin:Os*` hostcalls, `os.EOL`/`os.devNull` property reads lower to
// string literals, and `os.constants` lowers to a 0-arg `builtin:OsConstants`
// HostCall. Bare/unused aliases keep core's existing `module:require`
// behavior. Keep in lockstep with `franken-engine/src/lowering_pipeline.rs`.
// ---------------------------------------------------------------------------

/// bd-qmy52: true when `specifier` names the Node querystring module —
/// `querystring` or `node:querystring`.
fn is_querystring_module_specifier(specifier: &str) -> bool {
    specifier == "querystring" || specifier == "node:querystring"
}

/// bd-qmy52: sentinel key recording that `name` is bound to the querystring
/// module via `const <name> = require('querystring')` AND used as a
/// recognized querystring builtin. Mirror of [`path_module_alias_sentinel`].
fn querystring_module_alias_sentinel(name: &str) -> String {
    format!("\0qsmod\0{name}")
}

/// bd-qmy52: true when `expr` is exactly `require('querystring')` /
/// `require('node:querystring')` with an unshadowed `require`.
fn is_require_querystring_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call { callee, arguments } = expr else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if name == "require" && !binding_lookup.contains_key(name.as_str()))
    {
        return false;
    }
    matches!(
        arguments.as_slice(),
        [spec] if well_formed_string_literal(spec).is_some_and(is_querystring_module_specifier)
    )
}

/// bd-qmy52: capability tag for a recognized `querystring` method. Single
/// source of truth shared by the usage-lookahead scan and the call-site
/// recognizer. `decode`/`encode` are Node's documented aliases of
/// `parse`/`stringify`.
fn querystring_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "parse" | "decode" => Some("builtin:QuerystringParse"),
        "stringify" | "encode" => Some("builtin:QuerystringStringify"),
        "escape" => Some("builtin:QuerystringEscape"),
        "unescape" => Some("builtin:QuerystringUnescape"),
        _ => None,
    }
}

/// bd-qmy52: true when `expr` IS the querystring module object at lowering
/// time — a sentinel-recorded require-binding alias or the inline
/// `require('querystring')` call.
fn is_querystring_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&querystring_module_alias_sentinel(alias))
        }
        Expression::Call { callee, arguments } => {
            matches!(callee.as_ref(), Expression::Identifier(name)
                if name == "require" && !binding_lookup.contains_key(name.as_str()))
                && matches!(
                    arguments.as_slice(),
                    [spec] if well_formed_string_literal(spec)
                        .is_some_and(is_querystring_module_specifier)
                )
        }
        _ => false,
    }
}

/// bd-qmy52: recognize a `querystring` builtin member call and return its
/// `builtin:Querystring*` capability. Purely syntactic; no sub-namespaces.
fn querystring_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
    } = callee
    else {
        return None;
    };
    if !is_querystring_module_object(object, binding_lookup) {
        return None;
    }
    let method = well_formed_static_name(property)?;
    querystring_method_capability(method)
}

/// bd-qmy52: scan-time twin of [`querystring_builtin_call_capability`]'s
/// receiver check — during the pre-scan the sentinels are not recorded yet, so
/// the module-object predicate is membership in the candidate alias-name set.
fn is_querystring_alias_method_callee(callee: &Expression, alias_names: &BTreeSet<String>) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
    } = callee
    else {
        return false;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if alias_names.contains(name)) {
        return false;
    }
    well_formed_static_name(property)
        .is_some_and(|method| querystring_method_capability(method).is_some())
}

/// bd-qmy52: compute the set of identifier names that are BOTH bound via
/// `const/let/var <name> = require('querystring')` at the unit root AND used
/// as a recognized querystring builtin somewhere reachable by the fail-closed
/// statement scan. Mirror of [`confirmed_path_module_aliases`].
fn confirmed_querystring_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                if let (BindingPattern::Identifier(name), Some(init)) = (&d.pattern, &d.initializer)
                    && is_require_querystring_module_initializer(init, binding_lookup)
                {
                    candidates.insert(name.clone());
                }
            }
        }
    }
    if candidates.is_empty() {
        return candidates;
    }

    let mut used = BTreeSet::new();
    for name in &candidates {
        let single: BTreeSet<String> = std::iter::once(name.clone()).collect();
        if body.iter().any(|stmt| {
            path_statement_contains_usage(stmt, &|e| {
                expr_contains_matching_call(e, &|callee| {
                    is_querystring_alias_method_callee(callee, &single)
                })
            })
        }) {
            used.insert(name.clone());
        }
    }
    used
}

/// bd-qmy52: true when `specifier` names the Node os module — `os` or
/// `node:os`.
fn is_os_module_specifier(specifier: &str) -> bool {
    specifier == "os" || specifier == "node:os"
}

/// bd-qmy52: sentinel key recording that `name` is bound to the os module via
/// `const <name> = require('os')` AND used as a recognized os builtin. Mirror
/// of [`path_module_alias_sentinel`].
fn os_module_alias_sentinel(name: &str) -> String {
    format!("\0osmod\0{name}")
}

/// bd-qmy52: true when `expr` is exactly `require('os')` /
/// `require('node:os')` with an unshadowed `require`.
fn is_require_os_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call { callee, arguments } = expr else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if name == "require" && !binding_lookup.contains_key(name.as_str()))
    {
        return false;
    }
    matches!(
        arguments.as_slice(),
        [spec] if well_formed_string_literal(spec).is_some_and(is_os_module_specifier)
    )
}

/// bd-qmy52: capability tag for a recognized `os` method. Single source of
/// truth shared by the usage-lookahead scan and the call-site recognizer. All
/// pure-compute: the interpreter dispatch returns FIXED engine-contained
/// values (documented at the dispatch arms).
fn os_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "platform" => Some("builtin:OsPlatform"),
        "arch" => Some("builtin:OsArch"),
        "type" => Some("builtin:OsType"),
        "release" => Some("builtin:OsRelease"),
        "version" => Some("builtin:OsVersion"),
        "homedir" => Some("builtin:OsHomedir"),
        "tmpdir" => Some("builtin:OsTmpdir"),
        "hostname" => Some("builtin:OsHostname"),
        "uptime" => Some("builtin:OsUptime"),
        "totalmem" => Some("builtin:OsTotalmem"),
        "freemem" => Some("builtin:OsFreemem"),
        "loadavg" => Some("builtin:OsLoadavg"),
        "cpus" => Some("builtin:OsCpus"),
        "networkInterfaces" => Some("builtin:OsNetworkInterfaces"),
        "userInfo" => Some("builtin:OsUserInfo"),
        "endianness" => Some("builtin:OsEndianness"),
        "availableParallelism" => Some("builtin:OsAvailableParallelism"),
        "machine" => Some("builtin:OsMachine"),
        "getPriority" => Some("builtin:OsGetPriority"),
        "setPriority" => Some("builtin:OsSetPriority"),
        _ => None,
    }
}

/// bd-qmy52: what a recognized `os` property READ lowers to.
enum OsMemberReadLowering {
    /// Deterministic constant (`os.EOL`, `os.devNull`) — a string literal.
    StringConstant(&'static str),
    /// `os.constants` — a 0-arg `builtin:OsConstants` HostCall allocating the
    /// nested `{ signals, errno, priority }` object.
    ConstantsHostcall,
}

/// bd-qmy52: the lowering of a recognized `os` property name, per Node
/// (linux). Shared by the scan and the member arm so the confirmed-alias gate
/// can never diverge from what the lowering rewrites.
fn os_property_read_lowering(property: &str) -> Option<OsMemberReadLowering> {
    match property {
        "EOL" => Some(OsMemberReadLowering::StringConstant("\n")),
        "devNull" => Some(OsMemberReadLowering::StringConstant("/dev/null")),
        "constants" => Some(OsMemberReadLowering::ConstantsHostcall),
        _ => None,
    }
}

/// bd-qmy52: true when `expr` IS the os module object at lowering time — a
/// sentinel-recorded require-binding alias or the inline `require('os')` call.
fn is_os_module_object(expr: &Expression, binding_lookup: &BTreeMap<String, BindingId>) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&os_module_alias_sentinel(alias))
        }
        Expression::Call { callee, arguments } => {
            matches!(callee.as_ref(), Expression::Identifier(name)
                if name == "require" && !binding_lookup.contains_key(name.as_str()))
                && matches!(
                    arguments.as_slice(),
                    [spec] if well_formed_string_literal(spec).is_some_and(is_os_module_specifier)
                )
        }
        _ => false,
    }
}

/// bd-qmy52: recognize an `os` builtin member call and return its
/// `builtin:Os*` capability. Purely syntactic; no sub-namespaces.
fn os_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
    } = callee
    else {
        return None;
    };
    if !is_os_module_object(object, binding_lookup) {
        return None;
    }
    let method = well_formed_static_name(property)?;
    os_method_capability(method)
}

/// Recognize the standard static methods that have real core interpreter
/// dispatch arms. Core deliberately has no heap-backed global-object registry,
/// so an unshadowed `Object.keys(...)`-style call must become its canonical
/// `builtin:*` hostcall during lowering. Keep this list limited to executable
/// arms in `baseline_interpreter.rs`; the numeric stdlib bridge advertises a
/// wider aspirational surface that is not callable yet (bd-zql4d).
const STATIC_BUILTIN_GLOBALS: [&str; 8] = [
    "Object", "Array", "String", "Math", "JSON", "Symbol", "Reflect", "Promise",
];

/// Intrinsics that exist only through call-lowering seams. Bare unshadowed
/// reads are undefined, but a real outer lexical binding with the same name
/// must still propagate into a nested function and shadow the seam.
const DIRECT_CALL_INTRINSIC_GLOBALS: [&str; 6] = [
    "require",
    "console",
    "setTimeout",
    "setInterval",
    "clearTimeout",
    "clearInterval",
];

/// Return a UTF-8-exact static name without ever projecting a lone UTF-16
/// surrogate through U+FFFD. Identifiers are always well formed; quoted
/// names participate only while their exact JS string has a lossless `str`
/// view. Runtime string literal lowering does not use this helper.
fn well_formed_static_name(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::Identifier(name) => Some(name.as_str()),
        Expression::StringLiteral(name) => name.as_str(),
        _ => None,
    }
}

fn well_formed_string_literal(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::StringLiteral(value) => value.as_str(),
        _ => None,
    }
}

fn is_static_builtin_global(name: &str) -> bool {
    STATIC_BUILTIN_GLOBALS.contains(&name)
}

fn is_non_materialized_intrinsic_global(name: &str) -> bool {
    is_static_builtin_global(name) || DIRECT_CALL_INTRINSIC_GLOBALS.contains(&name)
}

/// Expose the timer operations with executable core implementations.
fn timer_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(name) = callee else {
        return None;
    };
    if binding_lookup.contains_key(name.as_str()) {
        return None;
    }
    match name.as_str() {
        "setTimeout" => Some("timer:setTimeout"),
        "setInterval" => Some("timer:setInterval"),
        "clearTimeout" => Some("timer:clearTimeout"),
        "clearInterval" => Some("timer:clearInterval"),
        _ => None,
    }
}

/// Materialize the supported first-class builtin global values. Most static
/// builtin globals exist only as call-lowering receivers, but `Symbol` is also
/// callable and therefore needs a real value when it is read unbound.
fn static_builtin_global_factory_capability(
    name: &str,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    if binding_lookup.contains_key(name) {
        return None;
    }
    match name {
        "Symbol" => Some("builtin:SymbolFunction"),
        _ => None,
    }
}

fn static_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
    } = callee
    else {
        return None;
    };
    let Expression::Identifier(global) = object.as_ref() else {
        return None;
    };
    if binding_lookup.contains_key(global.as_str()) {
        return None;
    }
    let property_name = match *computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    match (global.as_str(), property_name) {
        ("Object", "keys") => Some("builtin:ObjectKeys"),
        ("Object", "values") => Some("builtin:ObjectValues"),
        ("Object", "entries") => Some("builtin:ObjectEntries"),
        ("Object", "assign") => Some("builtin:ObjectAssign"),
        ("Object", "defineProperty") => Some("builtin:ObjectDefineProperty"),
        ("Object", "getOwnPropertyDescriptor") => Some("builtin:ObjectGetOwnPropertyDescriptor"),
        ("Reflect", "defineProperty") => Some("builtin:ReflectDefineProperty"),
        ("Object", "getOwnPropertyNames") => Some("builtin:ObjectGetOwnPropertyNames"),
        ("Object", "getOwnPropertySymbols") => Some("builtin:ObjectGetOwnPropertySymbols"),
        ("Array", "isArray") => Some("builtin:ArrayIsArray"),
        ("String", "fromCharCode") => Some("builtin:StringFromCharCode"),
        ("String", "fromCodePoint") => Some("builtin:StringFromCodePoint"),
        ("Math", "abs") => Some("builtin:MathAbs"),
        ("JSON", "parse") => Some("builtin:JsonParse"),
        ("JSON", "stringify") => Some("builtin:JsonStringify"),
        ("Symbol", "for") => Some("builtin:SymbolFor"),
        ("Symbol", "keyFor") => Some("builtin:SymbolKeyFor"),
        ("Reflect", "ownKeys") => Some("builtin:ReflectOwnKeys"),
        ("Promise", "resolve") => Some("promise:resolve"),
        ("Promise", "reject") => Some("promise:reject"),
        ("Promise", "all") => Some("promise:all"),
        ("Promise", "race") => Some("promise:race"),
        ("Promise", "allSettled") => Some("promise:allSettled"),
        ("Promise", "any") => Some("promise:any"),
        _ => None,
    }
}

/// Recognize the capture-only console methods implemented by the core
/// interpreter. Core has no heap-backed `console` global, so an unshadowed
/// static member call must lower directly to its existing hostcall. Quoted
/// computed names are accepted when their UTF-16 contents have an exact UTF-8
/// view; dynamic and unknown properties retain ordinary member-call behavior.
fn console_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
    } = callee
    else {
        return None;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if name == "console")
        || binding_lookup.contains_key("console")
    {
        return None;
    }
    let method = match *computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    match method {
        "log" => Some("console:log"),
        "error" => Some("console:error"),
        "warn" => Some("console:warn"),
        "info" => Some("console:info"),
        _ => None,
    }
}

/// Recognize supported first-class static builtin member reads.
///
/// Core has no materialized `Array` global object, so an unshadowed
/// `Array.isArray` value read needs a dedicated factory hostcall. Well-known
/// `Symbol.*` values likewise materialize through explicit zero-argument
/// builtin capabilities. Keep this allowlist separate from direct-call
/// interception because these entries produce first-class values.
fn static_builtin_member_factory_capability(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(global) = object else {
        return None;
    };
    if binding_lookup.contains_key(global.as_str()) {
        return None;
    }
    let property_name = match computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    match (global.as_str(), property_name) {
        ("Array", "isArray") => Some("builtin:ArrayIsArrayFunction"),
        ("Object", "defineProperty") => Some("builtin:ObjectDefinePropertyFunction"),
        ("Object", "getOwnPropertyDescriptor") => {
            Some("builtin:ObjectGetOwnPropertyDescriptorFunction")
        }
        ("Reflect", "defineProperty") => Some("builtin:ReflectDefinePropertyFunction"),
        ("Symbol", "iterator") => Some("builtin:SymbolIterator"),
        ("Symbol", "toPrimitive") => Some("builtin:SymbolToPrimitive"),
        ("Symbol", "hasInstance") => Some("builtin:SymbolHasInstance"),
        ("Symbol", "toStringTag") => Some("builtin:SymbolToStringTag"),
        ("Symbol", "species") => Some("builtin:SymbolSpecies"),
        ("Symbol", "isConcatSpreadable") => Some("builtin:SymbolIsConcatSpreadable"),
        ("Symbol", "unscopables") => Some("builtin:SymbolUnscopables"),
        ("Symbol", "asyncIterator") => Some("builtin:SymbolAsyncIterator"),
        ("Symbol", "match") => Some("builtin:SymbolMatch"),
        ("Symbol", "matchAll") => Some("builtin:SymbolMatchAll"),
        ("Symbol", "replace") => Some("builtin:SymbolReplace"),
        ("Symbol", "search") => Some("builtin:SymbolSearch"),
        ("Symbol", "split") => Some("builtin:SymbolSplit"),
        _ => None,
    }
}

/// bd-qmy52: recognize an `os` property READ (`os.EOL`, `os.devNull`,
/// `os.constants`) on a recognized os-module object and return its lowering.
/// Accepts the same static/quoted property shapes as [`path_member_constant`].
fn os_member_read_lowering(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<OsMemberReadLowering> {
    if !is_os_module_object(object, binding_lookup) {
        return None;
    }
    let prop = match computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    os_property_read_lowering(prop)
}

/// bd-qmy52: scan-time twin of [`os_builtin_call_capability`]'s receiver check.
fn is_os_alias_method_callee(callee: &Expression, alias_names: &BTreeSet<String>) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
    } = callee
    else {
        return false;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if alias_names.contains(name)) {
        return false;
    }
    well_formed_static_name(property).is_some_and(|method| os_method_capability(method).is_some())
}

/// bd-qmy52: scan-time twin of [`os_member_read_lowering`]: true when `expr`
/// is a recognized os property read (`<alias>.EOL`, `<alias>.constants`, …) on
/// one of the candidate alias names.
fn is_os_alias_property_read(expr: &Expression, alias_names: &BTreeSet<String>) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
    } = expr
    else {
        return false;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if alias_names.contains(name)) {
        return false;
    }
    well_formed_static_name(property)
        .is_some_and(|property| os_property_read_lowering(property).is_some())
}

/// bd-qmy52: true when `expr` contains a recognized os usage on one of
/// `alias_names` — either a recognized method CALL (`<alias>.platform()`) or a
/// recognized property READ (`<alias>.EOL`, `<alias>.constants`).
fn expr_contains_os_alias_usage(expr: &Expression, alias_names: &BTreeSet<String>) -> bool {
    expr_contains_matching_call(expr, &|callee| {
        is_os_alias_method_callee(callee, alias_names)
    }) || expr_contains_matching_member(expr, &|member| {
        is_os_alias_property_read(member, alias_names)
    })
}

/// bd-qmy52: compute the set of identifier names that are BOTH bound via
/// `const/let/var <name> = require('os')` at the unit root AND used as a
/// recognized os builtin (method call or property read) somewhere reachable by
/// the fail-closed statement scan. Mirror of
/// [`confirmed_path_module_aliases`].
fn confirmed_os_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                if let (BindingPattern::Identifier(name), Some(init)) = (&d.pattern, &d.initializer)
                    && is_require_os_module_initializer(init, binding_lookup)
                {
                    candidates.insert(name.clone());
                }
            }
        }
    }
    if candidates.is_empty() {
        return candidates;
    }

    let mut used = BTreeSet::new();
    for name in &candidates {
        let single: BTreeSet<String> = std::iter::once(name.clone()).collect();
        if body.iter().any(|stmt| {
            path_statement_contains_usage(stmt, &|e| expr_contains_os_alias_usage(e, &single))
        }) {
            used.insert(name.clone());
        }
    }
    used
}

pub fn lower_ir0_to_ir1(
    ir0: &Ir0Module,
) -> Result<LoweringPassResult<Ir1Module>, LoweringPipelineError> {
    lower_ir0_to_ir1_internal(ir0).map(|(result, _)| result)
}

fn lower_ir0_to_ir1_internal(
    ir0: &Ir0Module,
) -> Result<(LoweringPassResult<Ir1Module>, ContentHash), LoweringPipelineError> {
    verify_schema_version(&ir0.header).map_err(lowering_error_from_ir_error)?;
    if ir0.tree.body.is_empty() {
        return Err(LoweringPipelineError::EmptyIr0Body);
    }
    if let Some(span) = raw_expression_statement_span(&ir0.tree.body) {
        return Err(raw_expression_lowering_error(Some(span)));
    }
    let mut seen_exports = BTreeSet::new();
    for statement in &ir0.tree.body {
        if let Statement::Export(export) = statement
            && let Some(error) = duplicate_export_errors(export, &mut seen_exports)
                .into_iter()
                .next()
        {
            return Err(LoweringPipelineError::SemanticViolation(error));
        }
    }

    let ir0_hash = ir0.content_hash();
    let mut ir1 = Ir1Module::new(ir0_hash, ir0.header.source_label.clone());
    let mut binding_index = 0u32;
    let root_scope_id = ScopeId { depth: 0, index: 0 };
    let root_scope_kind = match ir0.tree.goal {
        ParseGoal::Script => ScopeKind::Global,
        ParseGoal::Module => ScopeKind::Module,
    };
    let mut bindings = Vec::<ResolvedBinding>::new();
    let mut binding_lookup = BTreeMap::<String, BindingId>::new();
    if ir0.tree.goal == ParseGoal::Module || has_use_strict_directive(&ir0.tree.body) {
        binding_lookup.insert(STRICT_MODE_CONTEXT.to_string(), 0);
    }
    let skip_script_immutable_var_globals = ir0.tree.goal == ParseGoal::Script;
    let mut declared_root_bindings = reserve_root_scope_bindings(
        &ir0.tree.body,
        &mut binding_lookup,
        &mut binding_index,
        skip_script_immutable_var_globals,
    );
    declared_root_bindings.extend(reserve_hoisted_var_bindings(
        &ir0.tree.body,
        &mut binding_lookup,
        &mut binding_index,
        skip_script_immutable_var_globals,
    ));
    // bd-tu0c3: record path-module binding aliases (`const path =
    // require('path')` that are actually used as a recognized pure-compute
    // `path` builtin) as NUL-sentinels in binding_lookup, so the binding form
    // lowers to `builtin:Path*` HostCalls and lowering-time string constants.
    // Usage-gated: a bare/unused `const path = require('path')` keeps core's
    // existing `module:require` behavior. The sentinel value is unused — its
    // presence is the signal; the NUL-prefixed key can never collide with a
    // real binding name and is never pushed into `bindings`.
    for alias in confirmed_path_module_aliases(&ir0.tree.body, &binding_lookup) {
        binding_lookup.insert(path_module_alias_sentinel(&alias), 0);
    }
    // bd-qmy52: same usage-gated sentinel recording for the two other
    // pure-compute module families — `require('querystring')` (member calls
    // lower to `builtin:Querystring*` HostCalls) and `require('os')` (member
    // calls lower to `builtin:Os*` HostCalls; `os.EOL`/`os.devNull` property
    // reads lower to string constants and `os.constants` to a 0-arg
    // `builtin:OsConstants` HostCall). A bare/unused alias keeps core's
    // existing `module:require` behavior.
    for alias in confirmed_querystring_module_aliases(&ir0.tree.body, &binding_lookup) {
        binding_lookup.insert(querystring_module_alias_sentinel(&alias), 0);
    }
    for alias in confirmed_os_module_aliases(&ir0.tree.body, &binding_lookup) {
        binding_lookup.insert(os_module_alias_sentinel(&alias), 0);
    }
    let mut synthetic_export_index = 0u32;
    let mut synthetic_import_index = 0u32;
    let mut label_counter = 0u32;

    // Root function declarations are instantiated before source evaluation.
    // Their captures use the already-reserved binding IDs, so later lexical
    // declarations retain TDZ cells while calls before the function's source
    // position see the callable. Do not recreate it at that later position:
    // a preceding assignment to the same binding must remain observable.
    for statement in &ir0.tree.body {
        if matches!(statement, Statement::FunctionDeclaration(_)) {
            lower_statement_to_ir1(
                statement,
                &mut ir1.ops,
                &mut bindings,
                &mut binding_lookup,
                &mut binding_index,
                root_scope_id,
                &mut label_counter,
            )?;
        }
    }

    for statement in &ir0.tree.body {
        match statement {
            Statement::FunctionDeclaration(_) => {}
            Statement::Import(import) => {
                let specifier = import.source.clone();
                let alloc_import_binding =
                    |name: &str,
                     bindings: &mut Vec<ResolvedBinding>,
                     binding_lookup: &mut BTreeMap<String, BindingId>,
                     binding_index: &mut u32|
                     -> Result<BindingId, LoweringPipelineError> {
                        alloc_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            name,
                            BindingKind::Import,
                        )
                        .map_err(LoweringPipelineError::SemanticViolation)
                    };

                let make_temp_binding =
                    |synthetic_import_index: &mut u32,
                     bindings: &mut Vec<ResolvedBinding>,
                     binding_lookup: &mut BTreeMap<String, BindingId>,
                     binding_index: &mut u32|
                     -> Result<BindingId, LoweringPipelineError> {
                        let temp_name =
                            make_internal_binding_name("import_namespace", *synthetic_import_index);
                        *synthetic_import_index = synthetic_import_index.saturating_add(1);
                        alloc_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            &temp_name,
                            BindingKind::Const,
                        )
                        .map_err(LoweringPipelineError::SemanticViolation)
                    };

                match &import.clause {
                    ImportClause::SideEffect => {
                        ir1.ops.push(Ir1Op::ImportModule { specifier });
                        ir1.ops.push(Ir1Op::Pop);
                    }
                    ImportClause::Namespace { local } => {
                        ir1.ops.push(Ir1Op::ImportModule { specifier });
                        let binding_id = alloc_import_binding(
                            local,
                            &mut bindings,
                            &mut binding_lookup,
                            &mut binding_index,
                        )?;
                        ir1.ops.push(Ir1Op::StoreBinding { binding_id });
                        ir1.ops.push(Ir1Op::Pop);
                    }
                    ImportClause::Default { local } => {
                        ir1.ops.push(Ir1Op::ImportModule { specifier });
                        ir1.ops.push(Ir1Op::GetProperty {
                            key: Ir1PropertyKey::Static("default".into()),
                        });
                        let binding_id = alloc_import_binding(
                            local,
                            &mut bindings,
                            &mut binding_lookup,
                            &mut binding_index,
                        )?;
                        ir1.ops.push(Ir1Op::StoreBinding { binding_id });
                        ir1.ops.push(Ir1Op::Pop);
                    }
                    ImportClause::Named { specifiers } => {
                        let temp_binding_id = make_temp_binding(
                            &mut synthetic_import_index,
                            &mut bindings,
                            &mut binding_lookup,
                            &mut binding_index,
                        )?;
                        ir1.ops.push(Ir1Op::ImportModule { specifier });
                        ir1.ops.push(Ir1Op::StoreBinding {
                            binding_id: temp_binding_id,
                        });
                        ir1.ops.push(Ir1Op::Pop);
                        for spec in specifiers {
                            ir1.ops.push(Ir1Op::LoadBinding {
                                binding_id: temp_binding_id,
                            });
                            ir1.ops.push(Ir1Op::GetProperty {
                                key: Ir1PropertyKey::Static(spec.import_name.clone().into()),
                            });
                            let binding_id = alloc_import_binding(
                                &spec.local_name,
                                &mut bindings,
                                &mut binding_lookup,
                                &mut binding_index,
                            )?;
                            ir1.ops.push(Ir1Op::StoreBinding { binding_id });
                            ir1.ops.push(Ir1Op::Pop);
                        }
                    }
                    ImportClause::DefaultAndNamed {
                        default,
                        specifiers,
                    } => {
                        let temp_binding_id = make_temp_binding(
                            &mut synthetic_import_index,
                            &mut bindings,
                            &mut binding_lookup,
                            &mut binding_index,
                        )?;
                        ir1.ops.push(Ir1Op::ImportModule { specifier });
                        ir1.ops.push(Ir1Op::StoreBinding {
                            binding_id: temp_binding_id,
                        });
                        ir1.ops.push(Ir1Op::Pop);

                        ir1.ops.push(Ir1Op::LoadBinding {
                            binding_id: temp_binding_id,
                        });
                        ir1.ops.push(Ir1Op::GetProperty {
                            key: Ir1PropertyKey::Static("default".into()),
                        });
                        let default_binding_id = alloc_import_binding(
                            default,
                            &mut bindings,
                            &mut binding_lookup,
                            &mut binding_index,
                        )?;
                        ir1.ops.push(Ir1Op::StoreBinding {
                            binding_id: default_binding_id,
                        });
                        ir1.ops.push(Ir1Op::Pop);

                        for spec in specifiers {
                            ir1.ops.push(Ir1Op::LoadBinding {
                                binding_id: temp_binding_id,
                            });
                            ir1.ops.push(Ir1Op::GetProperty {
                                key: Ir1PropertyKey::Static(spec.import_name.clone().into()),
                            });
                            let binding_id = alloc_import_binding(
                                &spec.local_name,
                                &mut bindings,
                                &mut binding_lookup,
                                &mut binding_index,
                            )?;
                            ir1.ops.push(Ir1Op::StoreBinding { binding_id });
                            ir1.ops.push(Ir1Op::Pop);
                        }
                    }
                    ImportClause::DefaultAndNamespace { default, namespace } => {
                        let temp_binding_id = make_temp_binding(
                            &mut synthetic_import_index,
                            &mut bindings,
                            &mut binding_lookup,
                            &mut binding_index,
                        )?;
                        ir1.ops.push(Ir1Op::ImportModule { specifier });
                        ir1.ops.push(Ir1Op::StoreBinding {
                            binding_id: temp_binding_id,
                        });
                        ir1.ops.push(Ir1Op::Pop);

                        ir1.ops.push(Ir1Op::LoadBinding {
                            binding_id: temp_binding_id,
                        });
                        ir1.ops.push(Ir1Op::GetProperty {
                            key: Ir1PropertyKey::Static("default".into()),
                        });
                        let default_binding_id = alloc_import_binding(
                            default,
                            &mut bindings,
                            &mut binding_lookup,
                            &mut binding_index,
                        )?;
                        ir1.ops.push(Ir1Op::StoreBinding {
                            binding_id: default_binding_id,
                        });
                        ir1.ops.push(Ir1Op::Pop);

                        ir1.ops.push(Ir1Op::LoadBinding {
                            binding_id: temp_binding_id,
                        });
                        let namespace_binding_id = alloc_import_binding(
                            namespace,
                            &mut bindings,
                            &mut binding_lookup,
                            &mut binding_index,
                        )?;
                        ir1.ops.push(Ir1Op::StoreBinding {
                            binding_id: namespace_binding_id,
                        });
                        ir1.ops.push(Ir1Op::Pop);
                    }
                }
            }
            Statement::Export(export) => match &export.kind {
                ExportKind::Default(expression) => {
                    lower_expression_to_ir1(
                        expression,
                        &mut ir1.ops,
                        &mut bindings,
                        &mut binding_lookup,
                        &mut binding_index,
                        root_scope_id,
                        &mut label_counter,
                    )?;
                    let binding_name =
                        make_internal_binding_name("default_export", synthetic_export_index);
                    synthetic_export_index = synthetic_export_index.saturating_add(1);
                    let binding_id = alloc_binding(
                        &mut bindings,
                        &mut binding_lookup,
                        &mut binding_index,
                        root_scope_id,
                        &binding_name,
                        BindingKind::Const,
                    )
                    .map_err(LoweringPipelineError::SemanticViolation)?;
                    ir1.ops.push(Ir1Op::StoreBinding { binding_id });
                    ir1.ops.push(Ir1Op::ExportBinding {
                        name: "default".to_string(),
                        binding_id,
                    });
                    ir1.ops.push(Ir1Op::Pop);
                }
                ExportKind::NamedClause(clause)
                    if clause.canonical_head().starts_with("* as ")
                        && clause.source().is_some() =>
                {
                    let exported_name = &clause.canonical_head()["* as ".len()..];
                    let binding_name =
                        make_internal_binding_name("reexport_namespace", synthetic_export_index);
                    synthetic_export_index = synthetic_export_index.saturating_add(1);
                    let binding_id = alloc_binding(
                        &mut bindings,
                        &mut binding_lookup,
                        &mut binding_index,
                        root_scope_id,
                        &binding_name,
                        BindingKind::Const,
                    )
                    .map_err(LoweringPipelineError::SemanticViolation)?;
                    ir1.ops.push(Ir1Op::ImportModule {
                        specifier: clause.source().cloned().expect("guarded above"),
                    });
                    ir1.ops.push(Ir1Op::StoreBinding { binding_id });
                    ir1.ops.push(Ir1Op::ExportBinding {
                        name: exported_name.to_string(),
                        binding_id,
                    });
                    ir1.ops.push(Ir1Op::Pop);
                }
                ExportKind::NamedClause(clause) => {
                    let specifiers = parse_named_export_clause_bindings(clause.canonical_head());
                    if let Some(source_specifier) = clause.source().cloned() {
                        if specifiers.is_empty() {
                            ir1.ops.push(Ir1Op::ImportModule {
                                specifier: source_specifier,
                            });
                            ir1.ops.push(Ir1Op::Pop);
                        } else {
                            let temp_binding_id = {
                                let temp_name = make_internal_binding_name(
                                    "reexport_namespace",
                                    synthetic_export_index,
                                );
                                synthetic_export_index = synthetic_export_index.saturating_add(1);
                                alloc_binding(
                                    &mut bindings,
                                    &mut binding_lookup,
                                    &mut binding_index,
                                    root_scope_id,
                                    &temp_name,
                                    BindingKind::Const,
                                )
                                .map_err(LoweringPipelineError::SemanticViolation)?
                            };
                            ir1.ops.push(Ir1Op::ImportModule {
                                specifier: source_specifier,
                            });
                            ir1.ops.push(Ir1Op::StoreBinding {
                                binding_id: temp_binding_id,
                            });
                            ir1.ops.push(Ir1Op::Pop);

                            for (import_name, exported_name) in specifiers {
                                ir1.ops.push(Ir1Op::LoadBinding {
                                    binding_id: temp_binding_id,
                                });
                                ir1.ops.push(Ir1Op::GetProperty {
                                    key: Ir1PropertyKey::Static(import_name.into()),
                                });
                                let export_binding_name = make_internal_binding_name(
                                    "reexport_binding",
                                    synthetic_export_index,
                                );
                                synthetic_export_index = synthetic_export_index.saturating_add(1);
                                let export_binding_id = alloc_binding(
                                    &mut bindings,
                                    &mut binding_lookup,
                                    &mut binding_index,
                                    root_scope_id,
                                    &export_binding_name,
                                    BindingKind::Const,
                                )
                                .map_err(LoweringPipelineError::SemanticViolation)?;
                                ir1.ops.push(Ir1Op::StoreBinding {
                                    binding_id: export_binding_id,
                                });
                                ir1.ops.push(Ir1Op::ExportBinding {
                                    name: exported_name,
                                    binding_id: export_binding_id,
                                });
                                ir1.ops.push(Ir1Op::Pop);
                            }
                        }
                    } else {
                        for (local_name, exported_name) in specifiers {
                            if !declared_root_bindings.contains(local_name.as_str()) {
                                return Err(LoweringPipelineError::SemanticViolation(
                                    SemanticError::new(
                                        SemanticErrorCode::UndeclaredExportBinding,
                                        Some(local_name.clone()),
                                        Some(export.span.clone()),
                                    ),
                                ));
                            }
                            let binding_id = binding_lookup
                                .get(local_name.as_str())
                                .copied()
                                .ok_or(LoweringPipelineError::InvariantViolation {
                                    detail: "reserved root binding missing from binding lookup",
                                })?;
                            ir1.ops.push(Ir1Op::LoadBinding { binding_id });
                            ir1.ops.push(Ir1Op::ExportBinding {
                                name: exported_name,
                                binding_id,
                            });
                            ir1.ops.push(Ir1Op::Pop);
                        }
                    }
                }
            },
            _ => {
                lower_statement_to_ir1(
                    statement,
                    &mut ir1.ops,
                    &mut bindings,
                    &mut binding_lookup,
                    &mut binding_index,
                    root_scope_id,
                    &mut label_counter,
                )?;
            }
        }
    }

    ir1.ops.push(Ir1Op::Return);
    ir1.scopes.push(ScopeNode {
        scope_id: root_scope_id,
        parent: None,
        kind: root_scope_kind,
        bindings,
    });

    verify_ir1_source(&ir1, &ir0_hash).map_err(lowering_error_from_ir_error)?;

    let binding_ids_are_unique = scope_binding_ids_are_unique(&ir1.scopes);
    let checks = vec![
        InvariantCheck {
            name: "source_hash_linkage".to_string(),
            passed: true,
            detail: "IR1 source_hash references IR0 hash".to_string(),
        },
        InvariantCheck {
            name: "scope_binding_ids_unique".to_string(),
            passed: binding_ids_are_unique,
            detail: "All scope binding IDs are unique".to_string(),
        },
    ];
    ensure_checks_pass(&checks, "duplicate binding IDs in IR1 scope graph")?;

    let ir1_hash = ir1.content_hash();
    Ok((
        LoweringPassResult {
            ledger_entry: IsomorphismLedgerEntry {
                pass_id: "ir0_to_ir1".to_string(),
                input_hash: hash_string(&ir0_hash),
                output_hash: hash_string(&ir1_hash),
                input_op_count: ir0.tree.body.len() as u64,
                output_op_count: ir1.ops.len() as u64,
            },
            witness: PassWitness {
                pass_id: "ir0_to_ir1".to_string(),
                input_hash: hash_string(&ir0_hash),
                output_hash: hash_string(&ir1_hash),
                rollback_token: hash_string(&ir0_hash),
                invariant_checks: checks,
            },
            module: ir1,
        },
        ir1_hash,
    ))
}

fn alloc_label(counter: &mut u32) -> u32 {
    let id = *counter;
    *counter = counter.checked_add(1).unwrap_or(u32::MAX);
    id
}

fn alloc_finally_forwarder(
    forwarders: &mut Vec<(u32, u32)>,
    target: Option<u32>,
    label_counter: &mut u32,
) -> Option<u32> {
    let target = target?;
    if let Some((via_label, _)) = forwarders
        .iter()
        .find(|(_, actual_target)| *actual_target == target)
    {
        return Some(*via_label);
    }

    let via_label = alloc_label(label_counter);
    forwarders.push((via_label, target));
    Some(via_label)
}

#[derive(Debug, Clone, Copy, Default)]
struct ControlFlowTargets {
    break_label: Option<u32>,
    continue_label: Option<u32>,
}

#[derive(Debug, Clone)]
struct LabelFrame {
    name: String,
    break_target: u32,
    continue_target: Option<u32>,
}

#[derive(Debug, Clone, Default)]
struct LabelContext {
    frames: Vec<LabelFrame>,
    pending: Vec<String>,
}

impl LabelContext {
    fn resolve(&self, name: &str) -> Option<&LabelFrame> {
        self.frames.iter().rev().find(|frame| frame.name == name)
    }

    fn contains(&self, name: &str) -> bool {
        self.frames.iter().any(|frame| frame.name == name)
            || self.pending.iter().any(|pending| pending == name)
    }

    fn with_pending(&self, label: String) -> Self {
        let mut child = self.clone();
        child.pending.push(label);
        child
    }

    fn enter_loop(&self, break_target: u32, continue_target: u32) -> Self {
        let mut child = self.clone();
        for name in &self.pending {
            child.frames.push(LabelFrame {
                name: name.clone(),
                break_target,
                continue_target: Some(continue_target),
            });
        }
        child.pending.clear();
        child
    }

    fn remap_abrupt_targets(
        &self,
        break_forwarders: &[(u32, u32)],
        continue_forwarders: &[(u32, u32)],
    ) -> Self {
        let mut child = self.clone();
        for frame in &mut child.frames {
            if let Some(via_label) = break_forwarders.iter().find_map(|(via_label, actual)| {
                (*actual == frame.break_target).then_some(*via_label)
            }) {
                frame.break_target = via_label;
            }
            if let Some(continue_target) = frame.continue_target
                && let Some(via_label) =
                    continue_forwarders.iter().find_map(|(via_label, actual)| {
                        (*actual == continue_target).then_some(*via_label)
                    })
            {
                frame.continue_target = Some(via_label);
            }
        }
        child
    }
}

fn make_internal_binding_name(purpose: &str, index: u32) -> String {
    format!("@@franken_internal_{purpose}_{index}")
}

fn reserve_binding_id(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    name: &str,
) -> BindingId {
    if let Some(existing_id) = binding_lookup.get(name) {
        return *existing_id;
    }

    let binding_id = *binding_index;
    *binding_index = binding_index.saturating_add(1);
    binding_lookup.insert(name.to_string(), binding_id);
    binding_id
}

fn reserve_root_scope_bindings(
    statements: &[Statement],
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    skip_script_immutable_var_globals: bool,
) -> BTreeSet<String> {
    let mut declared = BTreeSet::new();

    for statement in statements {
        match statement {
            Statement::Import(import) => {
                for binding_name in import.clause.binding_names() {
                    reserve_binding_id(binding_lookup, binding_index, binding_name);
                    declared.insert(binding_name.to_string());
                }
            }
            Statement::VariableDeclaration(variable_declaration) => {
                for declarator in &variable_declaration.declarations {
                    for binding_name in declarator.pattern.binding_names() {
                        if skip_script_immutable_var_globals
                            && variable_declaration.kind == VariableDeclarationKind::Var
                            && GLOBAL_VALUE_NAMES.contains(&binding_name)
                        {
                            continue;
                        }
                        reserve_binding_id(binding_lookup, binding_index, binding_name);
                        declared.insert(binding_name.to_string());
                    }
                }
            }
            Statement::FunctionDeclaration(function) => {
                if let Some(name) = &function.name {
                    reserve_binding_id(binding_lookup, binding_index, name);
                    declared.insert(name.clone());
                }
            }
            Statement::ClassDeclaration(cls) => {
                if let Some(name) = &cls.name {
                    reserve_binding_id(binding_lookup, binding_index, name);
                    declared.insert(name.clone());
                }
            }
            _ => {}
        }
    }

    declared
}

/// Reserve `var` bindings from nested control-flow statements in their
/// enclosing function/module scope. Unlike `let`/`const`, a nested `var Math`
/// shadows the entire function, including calls textually before the block;
/// missing this pre-scan could incorrectly redirect such a call to a builtin.
/// Function and class bodies are separate scopes and are intentionally not
/// traversed here.
fn reserve_hoisted_var_bindings(
    statements: &[Statement],
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    skip_script_immutable_var_globals: bool,
) -> BTreeSet<String> {
    fn visit(
        statement: &Statement,
        binding_lookup: &mut BTreeMap<String, BindingId>,
        binding_index: &mut BindingId,
        declared: &mut BTreeSet<String>,
        skip_script_immutable_var_globals: bool,
    ) {
        match statement {
            Statement::VariableDeclaration(declaration)
                if declaration.kind == VariableDeclarationKind::Var =>
            {
                for declarator in &declaration.declarations {
                    for name in declarator.pattern.binding_names() {
                        if skip_script_immutable_var_globals && GLOBAL_VALUE_NAMES.contains(&name) {
                            continue;
                        }
                        reserve_binding_id(binding_lookup, binding_index, name);
                        declared.insert(name.to_string());
                    }
                }
            }
            Statement::Block(block) => {
                for nested in &block.body {
                    visit(
                        nested,
                        binding_lookup,
                        binding_index,
                        declared,
                        skip_script_immutable_var_globals,
                    );
                }
            }
            Statement::If(if_statement) => {
                visit(
                    &if_statement.consequent,
                    binding_lookup,
                    binding_index,
                    declared,
                    skip_script_immutable_var_globals,
                );
                if let Some(alternate) = &if_statement.alternate {
                    visit(
                        alternate,
                        binding_lookup,
                        binding_index,
                        declared,
                        skip_script_immutable_var_globals,
                    );
                }
            }
            Statement::For(for_statement) => {
                if let Some(initializer) = &for_statement.init {
                    visit(
                        initializer,
                        binding_lookup,
                        binding_index,
                        declared,
                        skip_script_immutable_var_globals,
                    );
                }
                visit(
                    &for_statement.body,
                    binding_lookup,
                    binding_index,
                    declared,
                    skip_script_immutable_var_globals,
                );
            }
            Statement::ForIn(for_in) => {
                if for_in.binding_kind == Some(VariableDeclarationKind::Var) {
                    for name in for_in.binding.binding_names() {
                        if skip_script_immutable_var_globals && GLOBAL_VALUE_NAMES.contains(&name) {
                            continue;
                        }
                        reserve_binding_id(binding_lookup, binding_index, name);
                        declared.insert(name.to_string());
                    }
                }
                visit(
                    &for_in.body,
                    binding_lookup,
                    binding_index,
                    declared,
                    skip_script_immutable_var_globals,
                );
            }
            Statement::ForOf(for_of) => {
                if for_of.binding_kind == Some(VariableDeclarationKind::Var) {
                    for name in for_of.binding.binding_names() {
                        if skip_script_immutable_var_globals && GLOBAL_VALUE_NAMES.contains(&name) {
                            continue;
                        }
                        reserve_binding_id(binding_lookup, binding_index, name);
                        declared.insert(name.to_string());
                    }
                }
                visit(
                    &for_of.body,
                    binding_lookup,
                    binding_index,
                    declared,
                    skip_script_immutable_var_globals,
                );
            }
            Statement::While(while_statement) => visit(
                &while_statement.body,
                binding_lookup,
                binding_index,
                declared,
                skip_script_immutable_var_globals,
            ),
            Statement::DoWhile(do_while) => visit(
                &do_while.body,
                binding_lookup,
                binding_index,
                declared,
                skip_script_immutable_var_globals,
            ),
            Statement::TryCatch(try_catch) => {
                for nested in &try_catch.block.body {
                    visit(
                        nested,
                        binding_lookup,
                        binding_index,
                        declared,
                        skip_script_immutable_var_globals,
                    );
                }
                if let Some(handler) = &try_catch.handler {
                    for nested in &handler.body.body {
                        visit(
                            nested,
                            binding_lookup,
                            binding_index,
                            declared,
                            skip_script_immutable_var_globals,
                        );
                    }
                }
                if let Some(finalizer) = &try_catch.finalizer {
                    for nested in &finalizer.body {
                        visit(
                            nested,
                            binding_lookup,
                            binding_index,
                            declared,
                            skip_script_immutable_var_globals,
                        );
                    }
                }
            }
            Statement::Switch(switch_statement) => {
                for case in &switch_statement.cases {
                    for nested in &case.consequent {
                        visit(
                            nested,
                            binding_lookup,
                            binding_index,
                            declared,
                            skip_script_immutable_var_globals,
                        );
                    }
                }
            }
            Statement::Labeled(labeled) => {
                visit(
                    &labeled.body,
                    binding_lookup,
                    binding_index,
                    declared,
                    skip_script_immutable_var_globals,
                );
            }
            Statement::FunctionDeclaration(_) | Statement::ClassDeclaration(_) => {}
            _ => {}
        }
    }

    let mut declared = BTreeSet::new();
    for statement in statements {
        visit(
            statement,
            binding_lookup,
            binding_index,
            &mut declared,
            skip_script_immutable_var_globals,
        );
    }
    declared
}

/// Install the lexical declarations owned by a block before lowering any of
/// its statements.  A fresh binding ID is required even when an outer scope
/// already has the same name: otherwise a call before `let`/`const`/`class`
/// initialization can be mistaken for an unshadowed static builtin.
///
/// The returned map records the enclosing lookup entries so the caller can
/// restore them after the block while retaining any unrelated free-variable
/// discoveries made while lowering the block.
fn reserve_fresh_lexical_bindings(
    lexical_names: BTreeSet<String>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
) -> BTreeMap<String, Option<BindingId>> {
    let mut enclosing_bindings = BTreeMap::new();
    for name in lexical_names {
        enclosing_bindings.insert(name.clone(), binding_lookup.get(&name).copied());
        let binding_id = *binding_index;
        *binding_index = binding_index.saturating_add(1);
        binding_lookup.insert(name, binding_id);
    }
    enclosing_bindings
}

fn reserve_block_lexical_bindings(
    statements: &[Statement],
    additional_lexical_name: Option<&str>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
) -> BTreeMap<String, Option<BindingId>> {
    let mut lexical_names = BTreeSet::new();
    if let Some(name) = additional_lexical_name {
        lexical_names.insert(name.to_string());
    }
    for statement in statements {
        match statement {
            Statement::VariableDeclaration(declaration)
                if declaration.kind != VariableDeclarationKind::Var =>
            {
                for declarator in &declaration.declarations {
                    lexical_names.extend(
                        declarator
                            .pattern
                            .binding_names()
                            .into_iter()
                            .map(str::to_string),
                    );
                }
            }
            Statement::FunctionDeclaration(function) => {
                if let Some(name) = &function.name {
                    lexical_names.insert(name.clone());
                }
            }
            Statement::ClassDeclaration(cls) => {
                if let Some(name) = &cls.name {
                    lexical_names.insert(name.clone());
                }
            }
            _ => {}
        }
    }

    reserve_fresh_lexical_bindings(lexical_names, binding_lookup, binding_index)
}

fn restore_block_lexical_bindings(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    enclosing_bindings: BTreeMap<String, Option<BindingId>>,
) {
    for (name, enclosing_binding) in enclosing_bindings {
        if let Some(binding_id) = enclosing_binding {
            binding_lookup.insert(name, binding_id);
        } else {
            binding_lookup.remove(&name);
        }
    }
}

fn restore_class_expression_self_binding(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    self_name: Option<&str>,
    enclosing_binding: Option<BindingId>,
) {
    let Some(self_name) = self_name else {
        return;
    };
    if let Some(binding_id) = enclosing_binding {
        binding_lookup.insert(self_name.to_string(), binding_id);
    } else {
        binding_lookup.remove(self_name);
    }
}

fn emit_error_throw_message(ops: &mut Vec<Ir1Op>, capability: &str, message: String) {
    ops.push(Ir1Op::LoadLiteral {
        value: Ir1Literal::String(message.into()),
    });
    ops.push(Ir1Op::HostCall {
        capability: capability.to_string(),
        arg_count: 1,
    });
    ops.push(Ir1Op::Throw);
    ops.push(Ir1Op::LoadLiteral {
        value: Ir1Literal::Undefined,
    });
}

fn emit_reference_error_throw_message(ops: &mut Vec<Ir1Op>, message: String) {
    emit_error_throw_message(ops, "builtin:ReferenceError", message);
}

fn emit_type_error_throw_message(ops: &mut Vec<Ir1Op>, message: String) {
    emit_error_throw_message(ops, "builtin:TypeError", message);
}

fn emit_reference_error_throw(ops: &mut Vec<Ir1Op>, name: &str) {
    emit_reference_error_throw_message(ops, format!("{name} is not defined"));
}

fn emit_parameter_tdz_throw(ops: &mut Vec<Ir1Op>, name: &str) {
    emit_reference_error_throw_message(
        ops,
        format!("Cannot access '{name}' before initialization"),
    );
}

/// Rewrite only the operations emitted for a parameter default expression.
/// The surrounding default branch remains intact, so an access in a dead
/// branch does not throw. Function bodies are opaque here: their reads resolve
/// through the live, source-ordered parameter cells captured at runtime.
fn rewrite_parameter_tdz_accesses(ops: &mut Vec<Ir1Op>, start: usize, state: &ParameterTdzState) {
    let default_ops = ops.drain(start..).collect::<Vec<_>>();
    for op in default_ops {
        let referenced_binding = match &op {
            Ir1Op::LoadBinding { binding_id }
            | Ir1Op::StoreBinding { binding_id }
            | Ir1Op::AssignOp { binding_id, .. } => state.uninitialized.get(binding_id),
            _ => None,
        };
        let Some(name) = referenced_binding else {
            ops.push(op);
            continue;
        };

        if matches!(op, Ir1Op::StoreBinding { .. } | Ir1Op::AssignOp { .. }) {
            // StoreBinding and AssignOp consume an RHS and leave the assigned
            // value on the IR1 stack. Match that net stack effect before the
            // synthetic unreachable Undefined emitted by the throw helper.
            ops.push(Ir1Op::Pop);
        }
        emit_parameter_tdz_throw(ops, name);
    }
}

/// Class bodies use ordinary function lowering, but an unresolved bare name
/// must still throw instead of becoming a captured `undefined` placeholder.
/// Preserve the special `typeof missingName` behavior and any real enclosing
/// binding; named class expressions install their private self alias in the
/// outer lookup before this pass runs.
fn rewrite_unresolved_class_body_loads(
    body_ops: &mut Vec<Ir1Op>,
    body_lookup: &BTreeMap<String, BindingId>,
    pre_lower_names: &BTreeSet<String>,
    outer_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let locally_defined_ids: BTreeSet<BindingId> = body_ops
        .iter()
        .filter_map(|op| match op {
            Ir1Op::StoreBinding { binding_id } | Ir1Op::DeclareFunction { binding_id, .. } => {
                Some(*binding_id)
            }
            _ => None,
        })
        .collect();
    let unresolved_by_id: BTreeMap<BindingId, String> = body_lookup
        .iter()
        .filter(|(name, binding_id)| {
            !is_internal_lowering_binding(name)
                && !pre_lower_names.contains(name.as_str())
                && !outer_lookup.contains_key(name.as_str())
                && !locally_defined_ids.contains(binding_id)
        })
        .map(|(name, binding_id)| (*binding_id, name.clone()))
        .collect();
    if unresolved_by_id.is_empty() {
        return BTreeSet::new();
    }
    let unresolved_names = unresolved_by_id.values().cloned().collect();

    let mut rewritten = Vec::with_capacity(body_ops.len());
    for (index, op) in body_ops.iter().enumerate() {
        if let Ir1Op::LoadBinding { binding_id } = op
            && let Some(name) = unresolved_by_id.get(binding_id)
            && !matches!(
                body_ops.get(index.saturating_add(1)),
                Some(Ir1Op::UnaryOp {
                    operator: UnaryOperator::Typeof
                })
            )
        {
            emit_reference_error_throw(&mut rewritten, name);
            continue;
        }
        rewritten.push(op.clone());
    }
    *body_ops = rewritten;
    unresolved_names
}

/// Give a named function/class-expression self capture a runtime-private name
/// while retaining its exact body and outer binding IDs. Constructor and
/// method markers are deliberately distinct: only cyclic constructor/function
/// markers are initialized to the new closure at runtime, while methods capture
/// the already-created class value.
fn rewrite_private_self_capture(
    private_outer_binding: BindingId,
    runtime_name: String,
    free_vars: &mut [String],
    free_var_outer_ids: &[BindingId],
) {
    for (free_var, outer_id) in free_vars.iter_mut().zip(free_var_outer_ids) {
        if *outer_id == private_outer_binding {
            free_var.clone_from(&runtime_name);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_lexical_statement_sequence(
    statements: &[Statement],
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    label_counter: &mut u32,
    control_flow: ControlFlowTargets,
    label_ctx: &LabelContext,
) -> Result<(), LoweringPipelineError> {
    let enclosing_bindings =
        reserve_block_lexical_bindings(statements, None, binding_lookup, binding_index);
    let result = statements.iter().try_for_each(|statement| {
        lower_statement_to_ir1_with_flow(
            statement,
            ops,
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            label_counter,
            control_flow,
            label_ctx,
        )
    });
    restore_block_lexical_bindings(binding_lookup, enclosing_bindings);
    result
}

fn seed_function_outer_static_bindings(
    outer_lookup: &BTreeMap<String, BindingId>,
    body_lookup: &mut BTreeMap<String, BindingId>,
    body_binding_index: &mut BindingId,
) {
    for global in STATIC_BUILTIN_GLOBALS
        .iter()
        .chain(DIRECT_CALL_INTRINSIC_GLOBALS.iter())
        .chain(GLOBAL_VALUE_NAMES.iter())
        .copied()
    {
        if !body_lookup.contains_key(global) && outer_lookup.contains_key(global) {
            reserve_binding_id(body_lookup, body_binding_index, global);
        }
    }
}

/// Pre-reserve declarations in a function-like body. `declared_names` is
/// captured immediately after formal bindings are allocated, so a declaration
/// in the body can shadow a same-named capture used by a default expression
/// without changing the parameter environment's binding identity.
fn prepare_function_body_bindings(
    statements: Option<&[Statement]>,
    mut declared_names: BTreeSet<String>,
    body_lookup: &mut BTreeMap<String, BindingId>,
    body_binding_index: &mut BindingId,
) -> BTreeSet<String> {
    if let Some(statements) = statements {
        declared_names.extend(reserve_root_scope_bindings(
            statements,
            body_lookup,
            body_binding_index,
            false,
        ));
        declared_names.extend(reserve_hoisted_var_bindings(
            statements,
            body_lookup,
            body_binding_index,
            false,
        ));
    }
    declared_names
}

fn merge_unshadowed_parameter_prologue_captures(
    captures: &[(String, BindingId)],
    body_lookup: &mut BTreeMap<String, BindingId>,
) {
    for (name, binding_id) in captures {
        body_lookup.entry(name.clone()).or_insert(*binding_id);
    }
}

/// Validate the rest-parameter syntax represented by the positional ABI.
/// Every preceding formal occupies one slot, including default and
/// destructuring patterns, so `rest_param_index` remains the source position.
fn validate_rest_parameter_abi(
    params: &[FunctionParam],
) -> Result<Option<u32>, LoweringPipelineError> {
    let rest_params = params
        .iter()
        .enumerate()
        .filter(|(_, param)| matches!(&param.pattern, BindingPattern::Rest(_)))
        .collect::<Vec<_>>();
    let Some((rest_index, rest_param)) = rest_params.first().copied() else {
        return Ok(None);
    };

    let rest_binds_identifier = matches!(
        &rest_param.pattern,
        BindingPattern::Rest(inner) if inner.as_identifier().is_some()
    );
    if rest_params.len() != 1 || rest_index + 1 != params.len() || !rest_binds_identifier {
        return Err(unsupported_frontier_expression_error(
            "function_parameter_patterns_with_rest",
            "FE-LOWER-UNSUPPORTED-REST-PARAM-ABI-0001",
            "core.function_rest_parameter_abi",
            "rest parameters require one final identifier rest binding",
            Some(rest_param.span.clone()),
        ));
    }

    Ok(Some(rest_index as u32))
}

/// Allocate one runtime slot per formal and every identifier introduced by a
/// pattern. Non-identifier formals use an unforgeable synthetic source slot;
/// their entry prologue copies/defaults/destructures that slot into user
/// bindings before the body executes (bd-ur3tk.10).
#[derive(Default)]
struct FunctionParameterPlan<'a> {
    param_names: Vec<String>,
    parameter_steps: Vec<(usize, String, &'a BindingPattern)>,
    parameter_bindings: Vec<(usize, BindingId, String)>,
    rest_param_index: Option<u32>,
}

/// Parameter bindings that are not yet initialized at a particular point in
/// the source-ordered parameter prologue. Argument carrier registers are
/// populated before the prologue runs, so this explicit lowering state keeps
/// those raw values from making self/later parameter references observable.
#[derive(Clone, Default)]
struct ParameterTdzState {
    uninitialized: BTreeMap<BindingId, String>,
}

impl ParameterTdzState {
    fn at_formal(parameter_bindings: &[(usize, BindingId, String)], formal_index: usize) -> Self {
        Self {
            uninitialized: parameter_bindings
                .iter()
                .filter(|(index, _, _)| *index >= formal_index)
                .map(|(_, binding_id, name)| (*binding_id, name.clone()))
                .collect(),
        }
    }

    fn mark_binding_initialized(
        &mut self,
        name: &str,
        binding_lookup: &BTreeMap<String, BindingId>,
    ) {
        if let Some(binding_id) = binding_lookup.get(name) {
            self.uninitialized.remove(binding_id);
        }
    }

    fn mark_pattern_initialized(
        &mut self,
        pattern: &BindingPattern,
        binding_lookup: &BTreeMap<String, BindingId>,
    ) {
        for name in pattern.binding_names() {
            self.mark_binding_initialized(name, binding_lookup);
        }
    }
}

fn parameter_prologue_referenced_binding_ids(ops: &[Ir1Op]) -> BTreeSet<BindingId> {
    let mut referenced = BTreeSet::new();
    for op in ops {
        match op {
            Ir1Op::LoadBinding { binding_id }
            | Ir1Op::StoreBinding { binding_id }
            | Ir1Op::AssignOp { binding_id, .. }
            | Ir1Op::ExportBinding { binding_id, .. } => {
                referenced.insert(*binding_id);
            }
            Ir1Op::DeclareFunction {
                body_ops,
                free_var_ids,
                free_var_outer_ids,
                ..
            }
            | Ir1Op::CreateFunction {
                body_ops,
                free_var_ids,
                free_var_outer_ids,
                ..
            } => {
                let child_references = parameter_prologue_referenced_binding_ids(body_ops);
                referenced.extend(free_var_ids.iter().zip(free_var_outer_ids).filter_map(
                    |(body_id, outer_id)| child_references.contains(body_id).then_some(*outer_id),
                ));
            }
            _ => {}
        }
    }
    referenced
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ArrowLexicalContextUsage {
    this_value: bool,
    new_target: bool,
    super_value: bool,
}

impl ArrowLexicalContextUsage {
    fn include(&mut self, other: Self) {
        self.this_value |= other.this_value;
        self.new_target |= other.new_target;
        self.super_value |= other.super_value;
    }

    fn is_empty(self) -> bool {
        !self.this_value && !self.new_target && !self.super_value
    }
}

fn arrow_lexical_context_usage(ops: &[Ir1Op]) -> ArrowLexicalContextUsage {
    let mut usage = ArrowLexicalContextUsage::default();
    for op in ops {
        match op {
            Ir1Op::LoadThis => usage.this_value = true,
            Ir1Op::LoadNewTarget => usage.new_target = true,
            Ir1Op::LoadSuper => usage.super_value = true,
            Ir1Op::CreateFunction {
                body_ops,
                is_arrow: true,
                ..
            } => usage.include(arrow_lexical_context_usage(body_ops)),
            _ => {}
        }
    }
    usage
}

fn allocate_function_parameter_bindings<'a>(
    params: &'a [FunctionParam],
    body_bindings: &mut Vec<ResolvedBinding>,
    body_lookup: &mut BTreeMap<String, BindingId>,
    body_binding_index: &mut BindingId,
    body_scope: ScopeId,
) -> Result<FunctionParameterPlan<'a>, LoweringPipelineError> {
    let rest_param_index = validate_rest_parameter_abi(params)?;
    let mut param_names = Vec::with_capacity(params.len());
    let mut parameter_steps = Vec::with_capacity(params.len());

    // Keep raw argument registers behind private carrier bindings. Source
    // parameter bindings are allocated separately below and initialized in
    // formal order by the prologue. This prevents a later raw argument in rN
    // from becoming visible before its BindingInitialization step.
    for (index, param) in params.iter().enumerate() {
        let abi_name = if let BindingPattern::Rest(inner) = &param.pattern
            && let Some(name) = inner.as_identifier()
        {
            name.to_string()
        } else if let Some(name) = param.name() {
            name.to_string()
        } else {
            format!("@@franken_internal_param_{index}")
        };
        param_names.push(abi_name);

        let carrier_name = format!("@@franken_internal_param_{index}");
        let _ = alloc_binding(
            body_bindings,
            body_lookup,
            body_binding_index,
            body_scope,
            &carrier_name,
            BindingKind::Parameter,
        )
        .map_err(LoweringPipelineError::SemanticViolation)?;
        parameter_steps.push((index, carrier_name, &param.pattern));
    }

    for param in params {
        for bound_name in param.pattern.binding_names() {
            let _ = alloc_binding(
                body_bindings,
                body_lookup,
                body_binding_index,
                body_scope,
                bound_name,
                BindingKind::Parameter,
            )
            .map_err(LoweringPipelineError::SemanticViolation)?;
        }
    }
    let mut parameter_bindings = Vec::new();
    for (formal_index, param) in params.iter().enumerate() {
        for name in param.pattern.binding_names() {
            let binding_id =
                *body_lookup
                    .get(name)
                    .ok_or(LoweringPipelineError::InvariantViolation {
                        detail: "user parameter binding must be allocated before its TDZ plan",
                    })?;
            parameter_bindings.push((formal_index, binding_id, name.to_string()));
        }
    }
    Ok(FunctionParameterPlan {
        param_names,
        parameter_steps,
        parameter_bindings,
        rest_param_index,
    })
}

#[allow(clippy::too_many_arguments)]
fn lower_function_parameter_prologue(
    parameter_steps: &[(usize, String, &BindingPattern)],
    parameter_bindings: &[(usize, BindingId, String)],
    outer_lookup: &BTreeMap<String, BindingId>,
    body_ops: &mut Vec<Ir1Op>,
    body_bindings: &mut Vec<ResolvedBinding>,
    parameter_lookup: &BTreeMap<String, BindingId>,
    body_binding_index: &mut BindingId,
    body_scope: ScopeId,
    body_label_counter: &mut u32,
) -> Result<Vec<(String, BindingId)>, LoweringPipelineError> {
    if parameter_steps.is_empty() {
        return Ok(Vec::new());
    }
    let parameter_binding_names = parameter_lookup.keys().cloned().collect::<BTreeSet<_>>();
    let mut prologue_lookup = parameter_lookup.clone();
    seed_function_outer_static_bindings(outer_lookup, &mut prologue_lookup, body_binding_index);
    let prologue_start = body_ops.len();
    for (formal_index, carrier_name, pattern) in parameter_steps {
        let source_binding_id = *prologue_lookup.get(carrier_name).ok_or(
            LoweringPipelineError::InvariantViolation {
                detail: "parameter carrier binding must be allocated before its prologue",
            },
        )?;
        let mut parameter_tdz = ParameterTdzState::at_formal(parameter_bindings, *formal_index);
        let direct_name = match pattern {
            BindingPattern::Identifier(name) => Some(name.as_str()),
            BindingPattern::Rest(inner) => inner.as_identifier(),
            _ => None,
        };
        if let Some(name) = direct_name {
            let target_binding_id =
                *prologue_lookup
                    .get(name)
                    .ok_or(LoweringPipelineError::InvariantViolation {
                        detail: "direct parameter binding must be allocated before its prologue",
                    })?;
            body_ops.push(Ir1Op::LoadBinding {
                binding_id: source_binding_id,
            });
            emit_destructuring_target_write(
                body_ops,
                target_binding_id,
                DestructuringWriteMode::Initialize,
            );
            body_ops.push(Ir1Op::Pop);
            parameter_tdz.mark_binding_initialized(name, &prologue_lookup);
        } else {
            lower_destructuring_to_ir1_with_parameter_tdz(
                pattern,
                source_binding_id,
                body_ops,
                body_bindings,
                &mut prologue_lookup,
                body_binding_index,
                body_scope,
                body_label_counter,
                DestructuringWriteMode::Initialize,
                Some(&mut parameter_tdz),
            )?;
        }
    }
    let referenced_binding_ids =
        parameter_prologue_referenced_binding_ids(&body_ops[prologue_start..]);
    Ok(prologue_lookup
        .into_iter()
        .filter(|(name, _)| {
            !parameter_binding_names.contains(name) && !is_internal_lowering_binding(name)
        })
        .filter(|(_, binding_id)| referenced_binding_ids.contains(binding_id))
        .collect())
}

fn parse_named_export_clause_bindings(clause: &str) -> Vec<(String, String)> {
    let trimmed = clause.trim();
    if let Some(inner) = trimmed
        .strip_prefix('{')
        .and_then(|body| body.strip_suffix('}'))
    {
        let inner = inner.trim();
        if inner.is_empty() {
            return Vec::new();
        }

        return inner
            .split(',')
            .filter_map(|specifier| {
                let specifier = specifier.trim();
                if specifier.is_empty() {
                    return None;
                }
                let parts: Vec<&str> = specifier.split_whitespace().collect();
                let (local_name, exported_name) = match parts.as_slice() {
                    [name] => (*name, *name),
                    [local, "as", exported] => (*local, *exported),
                    _ => (specifier, specifier),
                };
                Some((local_name.to_string(), exported_name.to_string()))
            })
            .collect();
    }

    if trimmed.is_empty() {
        Vec::new()
    } else {
        vec![(trimmed.to_string(), trimmed.to_string())]
    }
}

fn alloc_pattern_primary_binding(
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    pattern: &BindingPattern,
    binding_kind: BindingKind,
) -> Result<BindingId, SemanticError> {
    let names = pattern.binding_names();
    let mut first_user_binding = None;

    for name in names {
        let binding_id = alloc_binding(
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            name,
            binding_kind,
        )?;
        if first_user_binding.is_none() {
            first_user_binding = Some(binding_id);
        }
    }

    if matches!(pattern, BindingPattern::Identifier(_)) {
        return Ok(first_user_binding.unwrap_or(0));
    }

    let source_name = make_internal_binding_name("destructure_source", *binding_index);
    alloc_binding(
        bindings,
        binding_lookup,
        binding_index,
        scope_id,
        &source_name,
        BindingKind::Let,
    )
}

/// Resolve the identifiers in a `for-in`/`for-of` assignment target.
///
/// A loop head without `let`/`const`/`var` is an assignment, not a lexical
/// declaration.  Existing bindings must therefore be reused instead of
/// passing through declaration-conflict checks or installing a temporary
/// loop scope.  For consistency with ordinary assignment lowering, an
/// unresolved target gets a root-scope placeholder binding.
fn resolve_assignment_pattern_primary_binding(
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    pattern: &BindingPattern,
) -> Result<BindingId, SemanticError> {
    let mut first_target = None;

    for name in pattern.binding_names() {
        let binding_id = if let Some(existing) = binding_lookup.get(name) {
            *existing
        } else {
            alloc_binding(
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                name,
                BindingKind::Let,
            )?
        };
        first_target.get_or_insert(binding_id);
    }

    Ok(first_target.unwrap_or(0))
}

fn object_pattern_static_key(
    prop: &ObjectPatternProperty,
    fallback_name: Option<&str>,
) -> Result<JsString, LoweringPipelineError> {
    Ok(canonical_static_object_property_key(&prop.key)
        .unwrap_or_else(|_| JsString::from(fallback_name.unwrap_or_default())))
}

#[derive(Clone)]
enum DestructuringPropertyKey {
    Static(JsString),
    Dynamic(BindingId),
}

fn emit_destructuring_property_key(key: &DestructuringPropertyKey, ops: &mut Vec<Ir1Op>) {
    match key {
        DestructuringPropertyKey::Static(key) => ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::String(key.clone()),
        }),
        DestructuringPropertyKey::Dynamic(binding_id) => ops.push(Ir1Op::LoadBinding {
            binding_id: *binding_id,
        }),
    }
}

fn emit_object_binding_coercibility_check(
    source_bid: BindingId,
    ops: &mut Vec<Ir1Op>,
    label_counter: &mut u32,
) {
    let error_label = alloc_label(label_counter);
    let continue_label = alloc_label(label_counter);

    ops.push(Ir1Op::LoadBinding {
        binding_id: source_bid,
    });
    ops.push(Ir1Op::JumpIfNullish {
        label_id: error_label,
    });
    ops.push(Ir1Op::Jump {
        label_id: continue_label,
    });
    ops.push(Ir1Op::Label { id: error_label });
    emit_type_error_throw_message(ops, "Cannot destructure null or undefined".to_string());
    // The synthetic undefined after Throw keeps generic expression lowering
    // structurally total. Discard it here so both control-flow arms have the
    // same compile-time value-stack shape; it is unreachable at runtime.
    ops.push(Ir1Op::Pop);
    ops.push(Ir1Op::Label { id: continue_label });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DestructuringWriteMode {
    Initialize,
    Assign,
}

fn emit_destructuring_target_write(
    ops: &mut Vec<Ir1Op>,
    binding_id: BindingId,
    mode: DestructuringWriteMode,
) {
    match mode {
        DestructuringWriteMode::Initialize => {
            ops.push(Ir1Op::StoreBinding { binding_id });
        }
        DestructuringWriteMode::Assign => {
            ops.push(Ir1Op::AssignOp {
                binding_id,
                operator: AssignmentOperator::Assign,
            });
        }
    }
}

/// One array pattern owns one iterator record and one close obligation.
/// Suspend that obligation while IteratorStep/IteratorValue run: their abrupt
/// completions mark the record done, whereas default and target failures close
/// the still-open iterator. All state is in bindings so await/yield can suspend.
struct DestructuringIteratorScope {
    iterator_bid: BindingId,
    done_bid: BindingId,
    value_bid: BindingId,
    throw_label: u32,
    return_label: u32,
    end_label: u32,
}

impl DestructuringIteratorScope {
    fn begin(
        source_bid: BindingId,
        ops: &mut Vec<Ir1Op>,
        bindings: &mut Vec<ResolvedBinding>,
        binding_lookup: &mut BTreeMap<String, BindingId>,
        binding_index: &mut BindingId,
        scope_id: ScopeId,
        label_counter: &mut u32,
    ) -> Result<Self, LoweringPipelineError> {
        let iterator_bid = alloc_internal_binding(
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            "destructure_iterator",
        )?;
        let done_bid = alloc_internal_binding(
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            "destructure_iterator_done",
        )?;
        let value_bid = alloc_internal_binding(
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            "destructure_iterator_value",
        )?;
        let scope = Self {
            iterator_bid,
            done_bid,
            value_bid,
            throw_label: alloc_label(label_counter),
            return_label: alloc_label(label_counter),
            end_label: alloc_label(label_counter),
        };
        // Acquisition is outside this pattern's protected region. An enclosing
        // pattern still owns its independent close obligation if acquisition fails.
        ops.extend([
            Ir1Op::LoadBinding {
                binding_id: source_bid,
            },
            Ir1Op::HostCall {
                capability: "builtin:DestructureIteratorInit".to_string(),
                arg_count: 1,
            },
            Ir1Op::StoreBinding {
                binding_id: iterator_bid,
            },
            Ir1Op::Pop,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Boolean(false),
            },
            Ir1Op::StoreBinding {
                binding_id: done_bid,
            },
            Ir1Op::Pop,
            Ir1Op::BeginTry {
                catch_label: scope.throw_label,
                finally_label: Some(scope.return_label),
            },
        ]);
        Ok(scope)
    }

    /// Leave the next value (or undefined for an elision/exhaustion) on the
    /// operand stack without re-entering an exhausted iterator.
    fn step(&self, ops: &mut Vec<Ir1Op>, label_counter: &mut u32, read_value: bool) {
        let exhausted_label = alloc_label(label_counter);
        let value_label = alloc_label(label_counter);
        ops.extend([
            Ir1Op::LoadBinding {
                binding_id: self.done_bid,
            },
            Ir1Op::JumpIfTruthy {
                label_id: exhausted_label,
            },
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Boolean(true),
            },
            Ir1Op::StoreBinding {
                binding_id: self.done_bid,
            },
            Ir1Op::Pop,
            Ir1Op::LoadBinding {
                binding_id: self.iterator_bid,
            },
            Ir1Op::HostCall {
                capability: if read_value {
                    "builtin:DestructureIteratorNext"
                } else {
                    "builtin:DestructureIteratorElide"
                }
                .to_string(),
                arg_count: 1,
            },
            Ir1Op::StoreBinding {
                binding_id: self.value_bid,
            },
            Ir1Op::Pop,
            Ir1Op::LoadBinding {
                binding_id: self.iterator_bid,
            },
            Ir1Op::LoadBinding {
                binding_id: self.value_bid,
            },
            Ir1Op::HostCall {
                capability: "builtin:DestructureIteratorDone".to_string(),
                arg_count: 2,
            },
            Ir1Op::StoreBinding {
                binding_id: self.done_bid,
            },
            Ir1Op::Pop,
            Ir1Op::Jump {
                label_id: value_label,
            },
            Ir1Op::Label {
                id: exhausted_label,
            },
            Ir1Op::LoadBinding {
                binding_id: self.done_bid,
            },
            // The exhausted record's done provenance controls later defaults.
            Ir1Op::UnaryOp {
                operator: UnaryOperator::Void,
            },
            Ir1Op::StoreBinding {
                binding_id: self.value_bid,
            },
            Ir1Op::Pop,
            Ir1Op::Label { id: value_label },
            Ir1Op::LoadBinding {
                binding_id: self.value_bid,
            },
        ]);
    }

    /// Rest uses the ordinary budgeted ArrayPush path, then retains the final
    /// done label even when no values were produced.
    fn rest(
        &self,
        ops: &mut Vec<Ir1Op>,
        bindings: &mut Vec<ResolvedBinding>,
        binding_lookup: &mut BTreeMap<String, BindingId>,
        binding_index: &mut BindingId,
        scope_id: ScopeId,
        label_counter: &mut u32,
    ) -> Result<(), LoweringPipelineError> {
        let rest_bid = alloc_internal_binding(
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            "destructure_iterator_rest",
        )?;
        let loop_label = alloc_label(label_counter);
        let done_label = alloc_label(label_counter);
        ops.extend([
            Ir1Op::NewArray { count: 0 },
            Ir1Op::StoreBinding {
                binding_id: rest_bid,
            },
            Ir1Op::Pop,
            Ir1Op::Label { id: loop_label },
        ]);
        self.step(ops, label_counter, true);
        ops.extend([
            Ir1Op::Pop,
            Ir1Op::LoadBinding {
                binding_id: self.done_bid,
            },
            Ir1Op::JumpIfTruthy {
                label_id: done_label,
            },
            Ir1Op::LoadBinding {
                binding_id: rest_bid,
            },
            Ir1Op::LoadBinding {
                binding_id: self.value_bid,
            },
            Ir1Op::ArrayPush,
            Ir1Op::Pop,
            Ir1Op::Jump {
                label_id: loop_label,
            },
            Ir1Op::Label { id: done_label },
            Ir1Op::LoadBinding {
                binding_id: rest_bid,
            },
            Ir1Op::LoadBinding {
                binding_id: self.done_bid,
            },
            Ir1Op::HostCall {
                capability: "builtin:DestructureValue".to_string(),
                arg_count: 2,
            },
        ]);
        Ok(())
    }

    fn finish(self, ops: &mut Vec<Ir1Op>, label_counter: &mut u32) {
        ops.extend([
            Ir1Op::EndTry,
            Ir1Op::LoadBinding {
                binding_id: self.done_bid,
            },
            Ir1Op::JumpIfTruthy {
                label_id: self.end_label,
            },
            Ir1Op::LoadBinding {
                binding_id: self.iterator_bid,
            },
            Ir1Op::IteratorClose {
                reason: IteratorCloseReason::Break,
            },
            Ir1Op::Jump {
                label_id: self.end_label,
            },
        ]);
        for (entry, reason) in [
            (self.return_label, IteratorCloseReason::Return),
            (self.throw_label, IteratorCloseReason::Throw),
        ] {
            let resume_label = alloc_label(label_counter);
            ops.extend([
                Ir1Op::Label { id: entry },
                // Claim the selected completion before branching, so nested
                // finally blocks cannot consume an outer pattern's exception.
                Ir1Op::EnterFinally,
                Ir1Op::LoadBinding {
                    binding_id: self.done_bid,
                },
                Ir1Op::JumpIfTruthy {
                    label_id: resume_label,
                },
                Ir1Op::LoadBinding {
                    binding_id: self.iterator_bid,
                },
                Ir1Op::IteratorClose { reason },
                Ir1Op::Label { id: resume_label },
                Ir1Op::EndFinally,
            ]);
        }
        ops.push(Ir1Op::Label { id: self.end_label });
    }
}

/// Emit IR1 ops to destructure a value (already stored in `source_bid`) into
/// the individual bindings declared by `pattern`. Array patterns consume the
/// iterator protocol lazily and close any remaining iterator on completion.
#[allow(clippy::only_used_in_recursion)]
#[allow(clippy::too_many_arguments)]
fn lower_destructuring_to_ir1(
    pattern: &BindingPattern,
    source_bid: BindingId,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    label_counter: &mut u32,
) -> Result<(), LoweringPipelineError> {
    lower_destructuring_to_ir1_with_parameter_tdz(
        pattern,
        source_bid,
        ops,
        bindings,
        binding_lookup,
        binding_index,
        scope_id,
        label_counter,
        DestructuringWriteMode::Initialize,
        None,
    )
}

#[allow(clippy::only_used_in_recursion)]
#[allow(clippy::too_many_arguments)]
fn lower_destructuring_assignment_to_ir1(
    pattern: &BindingPattern,
    source_bid: BindingId,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    label_counter: &mut u32,
) -> Result<(), LoweringPipelineError> {
    lower_destructuring_to_ir1_with_parameter_tdz(
        pattern,
        source_bid,
        ops,
        bindings,
        binding_lookup,
        binding_index,
        scope_id,
        label_counter,
        DestructuringWriteMode::Assign,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn lower_destructuring_to_ir1_with_parameter_tdz(
    pattern: &BindingPattern,
    source_bid: BindingId,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    label_counter: &mut u32,
    write_mode: DestructuringWriteMode,
    mut parameter_tdz: Option<&mut ParameterTdzState>,
) -> Result<(), LoweringPipelineError> {
    match pattern {
        BindingPattern::Identifier(_) => {
            // Simple binding — already handled by StoreBinding above.
        }
        BindingPattern::ObjectPattern(props) => {
            emit_object_binding_coercibility_check(source_bid, ops, label_counter);
            let mut rest_excluded_keys = Vec::<DestructuringPropertyKey>::new();
            for prop in props {
                if let BindingPattern::Rest(inner) = &prop.value {
                    let (rest_bid, target_name) = match inner.as_ref() {
                        BindingPattern::Identifier(name) => {
                            let Some(binding_id) = binding_lookup.get(name) else {
                                continue;
                            };
                            (*binding_id, Some(name.as_str()))
                        }
                        _ => (
                            alloc_internal_binding(
                                bindings,
                                binding_lookup,
                                binding_index,
                                scope_id,
                                "destructure_rest",
                            )?,
                            None,
                        ),
                    };

                    // Object rest filters every consumed key before reading
                    // the remaining own properties. Keeping the
                    // exclusions on the operand stack lets the dedicated copy
                    // operation avoid observing excluded accessors.
                    ops.push(Ir1Op::NewObject { count: 0 });
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: source_bid,
                    });
                    for key in &rest_excluded_keys {
                        emit_destructuring_property_key(key, ops);
                    }
                    let excluded_count = u32::try_from(rest_excluded_keys.len()).map_err(|_| {
                        LoweringPipelineError::InvariantViolation {
                            detail: "Object-rest exclusion count exceeds u32 capacity",
                        }
                    })?;
                    ops.push(Ir1Op::CopyDataProperties { excluded_count });
                    if target_name.is_some() {
                        emit_destructuring_target_write(ops, rest_bid, write_mode);
                    } else {
                        ops.push(Ir1Op::StoreBinding {
                            binding_id: rest_bid,
                        });
                    }
                    ops.push(Ir1Op::Pop);

                    if let Some(target_name) = target_name {
                        if let Some(state) = parameter_tdz.as_deref_mut() {
                            state.mark_binding_initialized(target_name, binding_lookup);
                        }
                    } else {
                        lower_destructuring_to_ir1_with_parameter_tdz(
                            inner,
                            rest_bid,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                            write_mode,
                            parameter_tdz.as_deref_mut(),
                        )?;
                    }

                    continue;
                }

                let target_names = prop.value.binding_names();
                let property_key = if prop.computed {
                    let key_expression_start = ops.len();
                    lower_expression_to_ir1(
                        &prop.key,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                    )?;
                    if let Some(state) = parameter_tdz.as_deref() {
                        rewrite_parameter_tdz_accesses(ops, key_expression_start, state);
                    }
                    let key_binding = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        "destructure_key",
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: key_binding,
                    });
                    ops.push(Ir1Op::Pop);
                    DestructuringPropertyKey::Dynamic(key_binding)
                } else {
                    DestructuringPropertyKey::Static(object_pattern_static_key(
                        prop,
                        target_names.first().copied(),
                    )?)
                };
                rest_excluded_keys.push(property_key.clone());

                // Load the source object, get the property, store to target binding.
                ops.push(Ir1Op::LoadBinding {
                    binding_id: source_bid,
                });
                if matches!(&property_key, DestructuringPropertyKey::Dynamic(_)) {
                    emit_destructuring_property_key(&property_key, ops);
                }
                ops.push(Ir1Op::GetProperty {
                    key: match &property_key {
                        DestructuringPropertyKey::Static(key) => {
                            Ir1PropertyKey::Static(key.clone())
                        }
                        DestructuringPropertyKey::Dynamic(_) => Ir1PropertyKey::Dynamic,
                    },
                });

                match &prop.value {
                    BindingPattern::Identifier(target_name) => {
                        let target_bid = *binding_lookup.get(target_name).ok_or(
                            LoweringPipelineError::InvariantViolation {
                                detail: "Object-pattern target binding must be allocated before lowering",
                            },
                        )?;
                        emit_destructuring_target_write(ops, target_bid, write_mode);
                        ops.push(Ir1Op::Pop);
                        if let Some(state) = parameter_tdz.as_deref_mut() {
                            state.mark_binding_initialized(target_name, binding_lookup);
                        }
                    }
                    _ => {
                        let temp_binding = alloc_internal_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            "destructure_prop",
                        )?;
                        ops.push(Ir1Op::StoreBinding {
                            binding_id: temp_binding,
                        });
                        ops.push(Ir1Op::Pop);
                        lower_destructuring_to_ir1_with_parameter_tdz(
                            &prop.value,
                            temp_binding,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                            write_mode,
                            parameter_tdz.as_deref_mut(),
                        )?;
                    }
                }

                // Nested destructuring uses temp bindings to avoid
                // source-overwrite bugs.
            }
        }
        BindingPattern::ArrayPattern(elements) => {
            let iterator = DestructuringIteratorScope::begin(
                source_bid,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            for element in elements {
                let Some(element) = element else {
                    iterator.step(ops, label_counter, false);
                    ops.push(Ir1Op::Pop);
                    continue;
                };
                let (target, rest) = match element {
                    BindingPattern::Rest(inner) => (inner.as_ref(), true),
                    _ => (element, false),
                };
                if rest {
                    iterator.rest(
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                    )?;
                } else {
                    iterator.step(ops, label_counter, true);
                }
                if let BindingPattern::Identifier(name) = target {
                    let target_bid = *binding_lookup.get(name).ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "Array-pattern target binding must be allocated before lowering",
                        },
                    )?;
                    emit_destructuring_target_write(ops, target_bid, write_mode);
                    ops.push(Ir1Op::Pop);
                    if let Some(state) = parameter_tdz.as_deref_mut() {
                        state.mark_binding_initialized(name, binding_lookup);
                    }
                } else {
                    // Empty nested patterns still acquire/close their iterator
                    // or require object coercibility, even without any names.
                    let value_bid = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        "destructure_element",
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: value_bid,
                    });
                    ops.push(Ir1Op::Pop);
                    lower_destructuring_to_ir1_with_parameter_tdz(
                        target,
                        value_bid,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                        write_mode,
                        parameter_tdz.as_deref_mut(),
                    )?;
                }
            }
            iterator.finish(ops, label_counter);
        }
        BindingPattern::AssignmentPattern { left, right } => {
            // The outer assignment pattern with default value. The value has
            // already been stored to source_bid. Only `undefined` triggers
            // the default (not null).
            let default_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);

            ops.push(Ir1Op::LoadBinding {
                binding_id: source_bid,
            });
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined,
            });
            ops.push(Ir1Op::BinaryOp {
                operator: BinaryOperator::StrictEqual,
            });
            ops.push(Ir1Op::JumpIfTruthy {
                label_id: default_label,
            });

            // The supplied and default arms are alternatives. Lower each
            // BindingInitialization with the same pre-branch TDZ state, then
            // merge by marking the whole left-hand pattern initialized.
            let parameter_tdz_before_branch = parameter_tdz.as_deref().cloned();
            match left.as_ref() {
                BindingPattern::Identifier(name) => {
                    if let Some(&target_bid) = binding_lookup.get(name.as_str()) {
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: source_bid,
                        });
                        emit_destructuring_target_write(ops, target_bid, write_mode);
                        ops.push(Ir1Op::Pop);
                    }
                }
                _ => {
                    let mut branch_tdz = parameter_tdz_before_branch.clone();
                    lower_destructuring_to_ir1_with_parameter_tdz(
                        left,
                        source_bid,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                        write_mode,
                        branch_tdz.as_mut(),
                    )?;
                }
            }
            ops.push(Ir1Op::Jump {
                label_id: end_label,
            });

            ops.push(Ir1Op::Label { id: default_label });
            let default_expression_start = ops.len();
            lower_expression_to_ir1(
                right,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            if let Some(state) = parameter_tdz_before_branch.as_ref() {
                rewrite_parameter_tdz_accesses(ops, default_expression_start, state);
            }
            // Selecting the initializer depends on the supplied undefined
            // value (including iterator exhaustion), even for a public literal.
            ops.push(Ir1Op::LoadBinding {
                binding_id: source_bid,
            });
            ops.push(Ir1Op::HostCall {
                capability: "builtin:DestructureValue".to_string(),
                arg_count: 2,
            });
            ops.push(Ir1Op::StoreBinding {
                binding_id: source_bid,
            });
            ops.push(Ir1Op::Pop);
            match left.as_ref() {
                BindingPattern::Identifier(name) => {
                    if let Some(&target_bid) = binding_lookup.get(name.as_str()) {
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: source_bid,
                        });
                        emit_destructuring_target_write(ops, target_bid, write_mode);
                        ops.push(Ir1Op::Pop);
                    }
                }
                _ => {
                    let mut branch_tdz = parameter_tdz_before_branch;
                    lower_destructuring_to_ir1_with_parameter_tdz(
                        left,
                        source_bid,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                        write_mode,
                        branch_tdz.as_mut(),
                    )?;
                }
            }

            ops.push(Ir1Op::Label { id: end_label });
            if let Some(state) = parameter_tdz.as_deref_mut() {
                state.mark_pattern_initialized(left, binding_lookup);
            }
        }
        BindingPattern::Rest(inner) => {
            // Rest at top level (unusual but valid). Recurse into inner.
            lower_destructuring_to_ir1_with_parameter_tdz(
                inner,
                source_bid,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
                write_mode,
                parameter_tdz,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn lower_statement_to_ir1(
    statement: &Statement,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    label_counter: &mut u32,
) -> Result<(), LoweringPipelineError> {
    lower_statement_to_ir1_with_flow(
        statement,
        ops,
        bindings,
        binding_lookup,
        binding_index,
        scope_id,
        label_counter,
        ControlFlowTargets::default(),
        &LabelContext::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn lower_statement_to_ir1_with_flow(
    statement: &Statement,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    label_counter: &mut u32,
    control_flow: ControlFlowTargets,
    label_ctx: &LabelContext,
) -> Result<(), LoweringPipelineError> {
    match statement {
        Statement::Expression(stmt) => {
            lower_expression_to_ir1(
                &stmt.expression,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::Pop);
        }
        Statement::VariableDeclaration(vd) => {
            let binding_kind = binding_kind_for_variable_declaration(vd.kind);
            if vd.kind == VariableDeclarationKind::Const {
                for d in &vd.declarations {
                    if d.initializer.is_none() {
                        let primary_name =
                            d.pattern.binding_names().first().map(|s| (*s).to_string());
                        return Err(LoweringPipelineError::SemanticViolation(
                            SemanticError::new(
                                SemanticErrorCode::ConstWithoutInitializer,
                                primary_name,
                                Some(d.span.clone()),
                            ),
                        ));
                    }
                }
            }
            for d in &vd.declarations {
                if vd.kind == VariableDeclarationKind::Var
                    && let BindingPattern::Identifier(name) = &d.pattern
                    && unshadowed_global_value(binding_lookup, name).is_some()
                {
                    // Script-level `var undefined/NaN/Infinity` binds to the
                    // non-writable global property (ES2020 §15.1.8) rather than
                    // creating a shadowing local: a bare declaration is a no-op,
                    // while an initializer evaluates RHS and either ignores the
                    // write (sloppy) or throws TypeError (strict).
                    if let Some(init) = &d.initializer {
                        lower_expression_to_ir1(
                            init,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                        )?;
                        emit_immutable_global_write_strict_check(ops, binding_lookup, name);
                        ops.push(Ir1Op::Pop);
                    }
                    continue;
                }

                // Allocate all bindings referenced by the pattern first.
                let primary_bid = alloc_pattern_primary_binding(
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    &d.pattern,
                    binding_kind,
                )
                .map_err(LoweringPipelineError::SemanticViolation)?;

                // Lower the initializer expression (pushes value onto stack).
                if let Some(init) = &d.initializer {
                    // bd-tu0c3: when `<id> = require('path')` aliases the path
                    // module AND the alias was confirmed at pre-scan (used as a
                    // recognized `path.*` builtin; the NUL-sentinel is
                    // present), bind `id` to `undefined` and SKIP lowering the
                    // inner `require('path')` — which would otherwise emit a
                    // `module:require` hostcall that faults at runtime. The
                    // pure-compute operations are recognized at the member
                    // call/read sites. A bare/unused `const path =
                    // require('path')` is not recorded, so it keeps the
                    // existing behavior. Mirror of the franken-engine elision.
                    // bd-qmy52 joins the querystring and os require-bindings
                    // to the same elision (confirmed aliases only; unused
                    // aliases keep the `module:require` behavior).
                    if let BindingPattern::Identifier(alias) = &d.pattern
                        && ((is_require_path_module_initializer(init, binding_lookup)
                            && binding_lookup.contains_key(&path_module_alias_sentinel(alias)))
                            || (is_require_querystring_module_initializer(init, binding_lookup)
                                && binding_lookup
                                    .contains_key(&querystring_module_alias_sentinel(alias)))
                            || (is_require_os_module_initializer(init, binding_lookup)
                                && binding_lookup.contains_key(&os_module_alias_sentinel(alias))))
                    {
                        ops.push(Ir1Op::LoadLiteral {
                            value: Ir1Literal::Undefined,
                        });
                    } else {
                        lower_expression_to_ir1(
                            init,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                        )?;
                    }
                } else {
                    ops.push(Ir1Op::LoadLiteral {
                        value: Ir1Literal::Undefined,
                    });
                }

                // `alloc_pattern_primary_binding` returns the user binding for simple
                // identifiers and a dedicated source binding for destructuring.
                let source_binding_id = primary_bid;

                // Store the initializer value to the source binding.
                ops.push(Ir1Op::StoreBinding {
                    binding_id: source_binding_id,
                });
                ops.push(Ir1Op::Pop);

                // If the pattern is a simple Identifier, we're done.
                // For destructuring patterns, emit property-extraction ops.
                if !matches!(d.pattern, BindingPattern::Identifier(_)) {
                    lower_destructuring_to_ir1(
                        &d.pattern,
                        source_binding_id,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                    )?;
                }
            }
        }
        Statement::Block(block) => {
            let enclosing_bindings =
                reserve_block_lexical_bindings(&block.body, None, binding_lookup, binding_index);
            let result = block.body.iter().try_for_each(|inner| {
                lower_statement_to_ir1_with_flow(
                    inner,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                    control_flow,
                    label_ctx,
                )
            });
            restore_block_lexical_bindings(binding_lookup, enclosing_bindings);
            result?;
        }
        Statement::If(if_stmt) => {
            lower_expression_to_ir1(
                &if_stmt.condition,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            let else_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);
            ops.push(Ir1Op::JumpIfFalsy {
                label_id: else_label,
            });
            ops.push(Ir1Op::Pop);
            lower_statement_to_ir1_with_flow(
                &if_stmt.consequent,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
                control_flow,
                label_ctx,
            )?;
            ops.push(Ir1Op::Jump {
                label_id: end_label,
            });
            ops.push(Ir1Op::Label { id: else_label });
            if let Some(alt) = &if_stmt.alternate {
                lower_statement_to_ir1_with_flow(
                    alt,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                    control_flow,
                    label_ctx,
                )?;
            }
            ops.push(Ir1Op::Label { id: end_label });
        }
        Statement::For(for_stmt) => {
            let for_enclosing_bindings =
                for_stmt.init.as_deref().map_or_else(BTreeMap::new, |init| {
                    reserve_block_lexical_bindings(
                        std::slice::from_ref(init),
                        None,
                        binding_lookup,
                        binding_index,
                    )
                });
            if let Some(init) = &for_stmt.init {
                lower_statement_to_ir1_with_flow(
                    init,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                    control_flow,
                    label_ctx,
                )?;
            }
            let loop_label = alloc_label(label_counter);
            let continue_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);
            ops.push(Ir1Op::Label { id: loop_label });
            if let Some(test) = &for_stmt.condition {
                lower_expression_to_ir1(
                    test,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                )?;
                ops.push(Ir1Op::JumpIfFalsy {
                    label_id: end_label,
                });
                ops.push(Ir1Op::Pop);
            }
            lower_statement_to_ir1_with_flow(
                &for_stmt.body,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
                ControlFlowTargets {
                    break_label: Some(end_label),
                    continue_label: Some(continue_label),
                },
                &label_ctx.enter_loop(end_label, continue_label),
            )?;
            ops.push(Ir1Op::Label { id: continue_label });
            if let Some(update) = &for_stmt.update {
                lower_expression_to_ir1(
                    update,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                )?;
                ops.push(Ir1Op::Pop);
            }
            ops.push(Ir1Op::Jump {
                label_id: loop_label,
            });
            ops.push(Ir1Op::Label { id: end_label });
            restore_block_lexical_bindings(binding_lookup, for_enclosing_bindings);
        }
        Statement::ForIn(for_in_stmt) => {
            // Lowering: for (var k = init in obj) { body }
            //   1. For the Annex-B form only, evaluate init and store k once
            //   2. Evaluate object expression → push on stack
            //   3. ForInInit → pop object, push enumerator
            //   4. loop_label:
            //   5. ForInNext { done_label: end } → push next key (or jump)
            //   6. StoreBinding(k) → bind key to loop variable
            //   7. Pop
            //   8. body
            //   9. Jump → loop_label
            //  10. end_label:
            let for_in_enclosing_bindings = if matches!(
                for_in_stmt.binding_kind,
                Some(VariableDeclarationKind::Let | VariableDeclarationKind::Const)
            ) {
                reserve_fresh_lexical_bindings(
                    for_in_stmt
                        .binding
                        .binding_names()
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    binding_lookup,
                    binding_index,
                )
            } else {
                BTreeMap::new()
            };

            let immutable_global_target = if matches!(
                for_in_stmt.binding_kind,
                None | Some(VariableDeclarationKind::Var)
            ) {
                match &for_in_stmt.binding {
                    BindingPattern::Identifier(name)
                        if unshadowed_global_value(binding_lookup, name).is_some() =>
                    {
                        Some(name.as_str())
                    }
                    _ => None,
                }
            } else {
                None
            };

            let pre_loop_binding_id = if let Some(initializer) = &for_in_stmt.pre_loop_initializer {
                if for_in_stmt.binding_kind != Some(VariableDeclarationKind::Var)
                    || !matches!(&for_in_stmt.binding, BindingPattern::Identifier(_))
                {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "for-in pre-loop initializer requires a var identifier binding",
                    });
                }
                if let Some(global_name) = immutable_global_target {
                    lower_expression_to_ir1(
                        initializer,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                    )?;
                    emit_immutable_global_write_strict_check(ops, binding_lookup, global_name);
                    ops.push(Ir1Op::Pop);
                    None
                } else {
                    // Annex B resolves the hoisted `var` binding before evaluating
                    // the initializer, then performs PutValue before touching the
                    // RHS. The later key assignment reuses this exact binding ID.
                    let binding_id = alloc_pattern_primary_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        &for_in_stmt.binding,
                        BindingKind::Var,
                    )
                    .map_err(LoweringPipelineError::SemanticViolation)?;
                    lower_expression_to_ir1(
                        initializer,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::StoreBinding { binding_id });
                    ops.push(Ir1Op::Pop);
                    Some(binding_id)
                }
            } else {
                None
            };

            // A lexical loop-head binding is already in its TDZ while the
            // right-hand side is evaluated. Reserving it first also prevents
            // a same-name static builtin (for example `Math`) from being
            // intercepted through an outer/global spelling. `var` and bare
            // assignment targets intentionally keep their enclosing binding.
            lower_expression_to_ir1(
                &for_in_stmt.object,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::ForInInit);

            let loop_label = alloc_label(label_counter);
            let continue_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);

            ops.push(Ir1Op::Label { id: loop_label });
            ops.push(Ir1Op::ForInNext {
                done_label: end_label,
            });

            if let Some(global_name) = immutable_global_target {
                emit_immutable_global_write_strict_check(ops, binding_lookup, global_name);
                ops.push(Ir1Op::Pop);
            } else {
                // Bind the yielded key to the loop variable.
                let bid = if let Some(binding_id) = pre_loop_binding_id {
                    binding_id
                } else {
                    match for_in_stmt.binding_kind {
                        None => resolve_assignment_pattern_primary_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            &for_in_stmt.binding,
                        ),
                        Some(kind) => alloc_pattern_primary_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            &for_in_stmt.binding,
                            binding_kind_for_variable_declaration(kind),
                        ),
                    }
                    .map_err(LoweringPipelineError::SemanticViolation)?
                };
                // For simple identifier patterns, store to the primary binding.
                // For destructuring patterns, use a dedicated internal source binding.
                let source_binding_id =
                    if matches!(for_in_stmt.binding, BindingPattern::Identifier(_)) {
                        bid
                    } else {
                        // Allocate a dedicated internal binding to avoid source-overwrite bugs
                        let source_name =
                            make_internal_binding_name("for_in_source", *binding_index);
                        alloc_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            &source_name,
                            BindingKind::Let,
                        )
                        .map_err(LoweringPipelineError::SemanticViolation)?
                    };

                if for_in_stmt.binding_kind.is_none()
                    && matches!(for_in_stmt.binding, BindingPattern::Identifier(_))
                {
                    ops.push(Ir1Op::AssignOp {
                        binding_id: source_binding_id,
                        operator: AssignmentOperator::Assign,
                    });
                } else {
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: source_binding_id,
                    });
                }
                ops.push(Ir1Op::Pop);
                if !matches!(for_in_stmt.binding, BindingPattern::Identifier(_)) {
                    if for_in_stmt.binding_kind.is_none() {
                        lower_destructuring_assignment_to_ir1(
                            &for_in_stmt.binding,
                            source_binding_id,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                        )?;
                    } else {
                        lower_destructuring_to_ir1(
                            &for_in_stmt.binding,
                            source_binding_id,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                        )?;
                    }
                }
            }

            lower_statement_to_ir1_with_flow(
                &for_in_stmt.body,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
                ControlFlowTargets {
                    break_label: Some(end_label),
                    continue_label: Some(continue_label),
                },
                &label_ctx.enter_loop(end_label, continue_label),
            )?;
            ops.push(Ir1Op::Label { id: continue_label });
            ops.push(Ir1Op::Jump {
                label_id: loop_label,
            });
            ops.push(Ir1Op::Label { id: end_label });
            restore_block_lexical_bindings(binding_lookup, for_in_enclosing_bindings);
        }
        Statement::ForOf(for_of_stmt) => {
            // Lowering: for (let v of iterable) { body }
            //   1. Evaluate iterable → push on stack
            //   2. ForOfInit → pop iterable, call @@iterator, push iterator
            //   3. loop_label:
            //   4. ForOfNext { done_label: end } → push next value (or jump)
            //   5. StoreBinding(v) → bind value to loop variable
            //   6. Pop
            //   7. body (break path calls IteratorClose)
            //   8. Jump → loop_label
            //   9. end_label:
            let for_of_enclosing_bindings = if matches!(
                for_of_stmt.binding_kind,
                Some(VariableDeclarationKind::Let | VariableDeclarationKind::Const)
            ) {
                reserve_fresh_lexical_bindings(
                    for_of_stmt
                        .binding
                        .binding_names()
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    binding_lookup,
                    binding_index,
                )
            } else {
                BTreeMap::new()
            };

            // See the for-in twin above: lexical loop heads shadow during
            // RHS evaluation, while `var` and assignment targets do not.
            lower_expression_to_ir1(
                &for_of_stmt.iterable,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::ForOfInit);
            let iterator_binding_id = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                "for_of_iterator",
            )?;
            ops.push(Ir1Op::StoreBinding {
                binding_id: iterator_binding_id,
            });

            let loop_label = alloc_label(label_counter);
            let continue_label = alloc_label(label_counter);
            let close_label = alloc_label(label_counter);
            let throw_close_label = alloc_label(label_counter);
            let return_close_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);

            ops.push(Ir1Op::Label { id: loop_label });
            ops.push(Ir1Op::ForOfNext {
                done_label: end_label,
            });
            // IteratorStep/IteratorValue failures do not close the iterator.
            // Protect only the loop-head assignment once a value exists.
            // A default can suspend; an injected Return still has Return
            // precedence when closing the enclosing loop's iterator.
            ops.push(Ir1Op::BeginTry {
                catch_label: throw_close_label,
                finally_label: Some(return_close_label),
            });

            let immutable_global_target = if matches!(
                for_of_stmt.binding_kind,
                None | Some(VariableDeclarationKind::Var)
            ) {
                match &for_of_stmt.binding {
                    BindingPattern::Identifier(name)
                        if unshadowed_global_value(binding_lookup, name).is_some() =>
                    {
                        Some(name.as_str())
                    }
                    _ => None,
                }
            } else {
                None
            };

            if let Some(global_name) = immutable_global_target {
                emit_immutable_global_write_strict_check(ops, binding_lookup, global_name);
                ops.push(Ir1Op::Pop);
            } else {
                // Bind the yielded value to the loop variable.
                let bid = match for_of_stmt.binding_kind {
                    None => resolve_assignment_pattern_primary_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        &for_of_stmt.binding,
                    ),
                    Some(kind) => alloc_pattern_primary_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        &for_of_stmt.binding,
                        binding_kind_for_variable_declaration(kind),
                    ),
                };
                let bid = bid.map_err(LoweringPipelineError::SemanticViolation)?;
                // For simple identifier patterns, store to the primary binding.
                // For destructuring patterns, use a dedicated internal source binding.
                let source_binding_id =
                    if matches!(for_of_stmt.binding, BindingPattern::Identifier(_)) {
                        bid
                    } else {
                        // Allocate a dedicated internal binding to avoid source-overwrite bugs
                        let source_name =
                            make_internal_binding_name("for_of_source", *binding_index);
                        alloc_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            &source_name,
                            BindingKind::Let,
                        )
                        .map_err(LoweringPipelineError::SemanticViolation)?
                    };

                if for_of_stmt.binding_kind.is_none()
                    && matches!(for_of_stmt.binding, BindingPattern::Identifier(_))
                {
                    ops.push(Ir1Op::AssignOp {
                        binding_id: source_binding_id,
                        operator: AssignmentOperator::Assign,
                    });
                } else {
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: source_binding_id,
                    });
                }
                ops.push(Ir1Op::Pop);
                if !matches!(for_of_stmt.binding, BindingPattern::Identifier(_)) {
                    if for_of_stmt.binding_kind.is_none() {
                        lower_destructuring_assignment_to_ir1(
                            &for_of_stmt.binding,
                            source_binding_id,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                        )?;
                    } else {
                        lower_destructuring_to_ir1(
                            &for_of_stmt.binding,
                            source_binding_id,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                        )?;
                    }
                }
            }

            ops.push(Ir1Op::EndTry);

            let mut outer_break_close_forwarders = Vec::new();
            let mut outer_continue_close_forwarders = Vec::new();
            for frame in &label_ctx.frames {
                alloc_finally_forwarder(
                    &mut outer_break_close_forwarders,
                    Some(frame.break_target),
                    label_counter,
                );
                alloc_finally_forwarder(
                    &mut outer_continue_close_forwarders,
                    frame.continue_target,
                    label_counter,
                );
            }
            let body_label_ctx = label_ctx
                .remap_abrupt_targets(
                    &outer_break_close_forwarders,
                    &outer_continue_close_forwarders,
                )
                .enter_loop(close_label, continue_label);
            ops.push(Ir1Op::BeginTry {
                catch_label: throw_close_label,
                finally_label: Some(return_close_label),
            });

            lower_statement_to_ir1_with_flow(
                &for_of_stmt.body,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
                ControlFlowTargets {
                    break_label: Some(close_label),
                    continue_label: Some(continue_label),
                },
                &body_label_ctx,
            )?;
            ops.push(Ir1Op::EndTry);
            ops.push(Ir1Op::Jump {
                label_id: loop_label,
            });

            // Continuing this loop leaves the synthetic body frame but does
            // not cross an iterator boundary.
            ops.push(Ir1Op::Label { id: continue_label });
            ops.push(Ir1Op::EndTry);
            ops.push(Ir1Op::Jump {
                label_id: loop_label,
            });

            ops.push(Ir1Op::Label { id: close_label });
            ops.push(Ir1Op::EndTry);
            ops.push(Ir1Op::LoadBinding {
                binding_id: iterator_binding_id,
            });
            ops.push(Ir1Op::IteratorClose {
                reason: IteratorCloseReason::Break,
            });
            ops.push(Ir1Op::Jump {
                label_id: end_label,
            });

            for (via_label, actual_target) in outer_break_close_forwarders {
                ops.push(Ir1Op::Label { id: via_label });
                ops.push(Ir1Op::EndTry);
                ops.push(Ir1Op::LoadBinding {
                    binding_id: iterator_binding_id,
                });
                ops.push(Ir1Op::IteratorClose {
                    reason: IteratorCloseReason::Break,
                });
                ops.push(Ir1Op::Jump {
                    label_id: actual_target,
                });
            }
            for (via_label, actual_target) in outer_continue_close_forwarders {
                ops.push(Ir1Op::Label { id: via_label });
                ops.push(Ir1Op::EndTry);
                ops.push(Ir1Op::LoadBinding {
                    binding_id: iterator_binding_id,
                });
                ops.push(Ir1Op::IteratorClose {
                    reason: IteratorCloseReason::Continue,
                });
                ops.push(Ir1Op::Jump {
                    label_id: actual_target,
                });
            }

            ops.push(Ir1Op::Label {
                id: return_close_label,
            });
            ops.push(Ir1Op::EnterFinally);
            ops.push(Ir1Op::LoadBinding {
                binding_id: iterator_binding_id,
            });
            ops.push(Ir1Op::IteratorClose {
                reason: IteratorCloseReason::Return,
            });
            ops.push(Ir1Op::EndFinally);

            ops.push(Ir1Op::Label {
                id: throw_close_label,
            });
            ops.push(Ir1Op::EnterFinally);
            ops.push(Ir1Op::LoadBinding {
                binding_id: iterator_binding_id,
            });
            ops.push(Ir1Op::IteratorClose {
                reason: IteratorCloseReason::Throw,
            });
            ops.push(Ir1Op::EndFinally);
            ops.push(Ir1Op::Label { id: end_label });
            restore_block_lexical_bindings(binding_lookup, for_of_enclosing_bindings);
        }
        Statement::While(while_stmt) => {
            let loop_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);
            ops.push(Ir1Op::Label { id: loop_label });
            lower_expression_to_ir1(
                &while_stmt.condition,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::JumpIfFalsy {
                label_id: end_label,
            });
            ops.push(Ir1Op::Pop);
            lower_statement_to_ir1_with_flow(
                &while_stmt.body,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
                ControlFlowTargets {
                    break_label: Some(end_label),
                    continue_label: Some(loop_label),
                },
                &label_ctx.enter_loop(end_label, loop_label),
            )?;
            ops.push(Ir1Op::Jump {
                label_id: loop_label,
            });
            ops.push(Ir1Op::Label { id: end_label });
        }
        Statement::DoWhile(do_while) => {
            let loop_label = alloc_label(label_counter);
            let continue_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);
            ops.push(Ir1Op::Label { id: loop_label });
            lower_statement_to_ir1_with_flow(
                &do_while.body,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
                ControlFlowTargets {
                    break_label: Some(end_label),
                    continue_label: Some(continue_label),
                },
                &label_ctx.enter_loop(end_label, continue_label),
            )?;
            ops.push(Ir1Op::Label { id: continue_label });
            lower_expression_to_ir1(
                &do_while.condition,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::JumpIfFalsy {
                label_id: end_label,
            });
            ops.push(Ir1Op::Pop);
            ops.push(Ir1Op::Jump {
                label_id: loop_label,
            });
            ops.push(Ir1Op::Label { id: end_label });
        }
        Statement::Return(ret) => {
            if let Some(arg) = &ret.argument {
                lower_expression_to_ir1(
                    arg,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                )?;
                // An async generator awaits an explicit return expression
                // before creating its return completion, including before
                // running a surrounding finally block.
                if is_async_function_body(ops)
                    && ops.iter().any(|op| matches!(op, Ir1Op::GeneratorBodyStart))
                {
                    ops.push(Ir1Op::Await);
                }
            } else {
                ops.push(Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined,
                });
            }
            // Keep explicit returns aligned with the module-level `Return`
            // lowering path, which reads register 0 after control flow.
            ops.push(Ir1Op::Pop);
            ops.push(Ir1Op::Return);
        }
        Statement::Throw(throw_stmt) => {
            lower_expression_to_ir1(
                &throw_stmt.argument,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::Throw);
        }
        Statement::TryCatch(tc) => {
            let has_handler = tc.handler.is_some();
            let has_finalizer = tc.finalizer.is_some();
            let end_label = alloc_label(label_counter);
            let finally_label = if has_finalizer {
                Some(alloc_label(label_counter))
            } else {
                None
            };
            // Abrupt exits from a try body must pop its handler frame even
            // when there is no finalizer. Otherwise a later throw/return can
            // re-enter the stale handler after control has left the try.
            let try_needs_abrupt_forwarders = has_handler || has_finalizer;
            let mut try_break_forwarders = Vec::new();
            let mut try_continue_forwarders = Vec::new();
            let mut catch_break_forwarders = Vec::new();
            let mut catch_continue_forwarders = Vec::new();
            let try_break_forwarder = if try_needs_abrupt_forwarders {
                alloc_finally_forwarder(
                    &mut try_break_forwarders,
                    control_flow.break_label,
                    label_counter,
                )
            } else {
                None
            };
            let try_continue_forwarder = if try_needs_abrupt_forwarders {
                alloc_finally_forwarder(
                    &mut try_continue_forwarders,
                    control_flow.continue_label,
                    label_counter,
                )
            } else {
                None
            };
            if try_needs_abrupt_forwarders {
                for frame in &label_ctx.frames {
                    alloc_finally_forwarder(
                        &mut try_break_forwarders,
                        Some(frame.break_target),
                        label_counter,
                    );
                    alloc_finally_forwarder(
                        &mut try_continue_forwarders,
                        frame.continue_target,
                        label_counter,
                    );
                }
            }
            let try_control_flow = ControlFlowTargets {
                break_label: try_break_forwarder.or(control_flow.break_label),
                continue_label: try_continue_forwarder.or(control_flow.continue_label),
            };
            let try_label_ctx = if try_needs_abrupt_forwarders {
                label_ctx.remap_abrupt_targets(&try_break_forwarders, &try_continue_forwarders)
            } else {
                label_ctx.clone()
            };
            // A catch body has no live frame unless it is guarded by the
            // nested try/finally used to route rethrows through `finally`.
            // Give that guard its own forwarders so each exit pops exactly
            // the frame that is active on its path.
            let catch_break_forwarder = if has_handler && has_finalizer {
                alloc_finally_forwarder(
                    &mut catch_break_forwarders,
                    control_flow.break_label,
                    label_counter,
                )
            } else {
                None
            };
            let catch_continue_forwarder = if has_handler && has_finalizer {
                alloc_finally_forwarder(
                    &mut catch_continue_forwarders,
                    control_flow.continue_label,
                    label_counter,
                )
            } else {
                None
            };
            if has_handler && has_finalizer {
                for frame in &label_ctx.frames {
                    alloc_finally_forwarder(
                        &mut catch_break_forwarders,
                        Some(frame.break_target),
                        label_counter,
                    );
                    alloc_finally_forwarder(
                        &mut catch_continue_forwarders,
                        frame.continue_target,
                        label_counter,
                    );
                }
            }
            let catch_control_flow = ControlFlowTargets {
                break_label: catch_break_forwarder.or(control_flow.break_label),
                continue_label: catch_continue_forwarder.or(control_flow.continue_label),
            };
            let catch_label_ctx = if has_handler && has_finalizer {
                label_ctx.remap_abrupt_targets(&catch_break_forwarders, &catch_continue_forwarders)
            } else {
                label_ctx.clone()
            };
            // When there is a catch handler, allocate a distinct catch label.
            // When there is only a finally (no catch), route exceptions
            // directly to the finally label so `EnterCatch` is NOT emitted
            // and the pending exception is preserved for `EndFinally`.
            let catch_label = if tc.handler.is_some() {
                alloc_label(label_counter)
            } else {
                finally_label.unwrap_or_else(|| alloc_label(label_counter))
            };
            ops.push(Ir1Op::BeginTry {
                catch_label,
                finally_label,
            });
            let try_enclosing_bindings =
                reserve_block_lexical_bindings(&tc.block.body, None, binding_lookup, binding_index);
            let try_result = tc.block.body.iter().try_for_each(|inner| {
                lower_statement_to_ir1_with_flow(
                    inner,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                    try_control_flow,
                    &try_label_ctx,
                )
            });
            restore_block_lexical_bindings(binding_lookup, try_enclosing_bindings);
            try_result?;
            let has_try_abrupt_forwarders =
                !try_break_forwarders.is_empty() || !try_continue_forwarders.is_empty();
            let normal_try_complete_label =
                has_try_abrupt_forwarders.then(|| alloc_label(label_counter));
            if let Some(normal_try_complete_label) = normal_try_complete_label {
                ops.push(Ir1Op::Jump {
                    label_id: normal_try_complete_label,
                });
                for (via_break_label, actual_break_label) in try_break_forwarders {
                    ops.push(Ir1Op::Label {
                        id: via_break_label,
                    });
                    ops.push(Ir1Op::EndTry);
                    if let Some(finalizer) = &tc.finalizer {
                        lower_lexical_statement_sequence(
                            &finalizer.body,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                            control_flow,
                            label_ctx,
                        )?;
                    }
                    ops.push(Ir1Op::Jump {
                        label_id: actual_break_label,
                    });
                }
                for (via_continue_label, actual_continue_label) in try_continue_forwarders {
                    ops.push(Ir1Op::Label {
                        id: via_continue_label,
                    });
                    ops.push(Ir1Op::EndTry);
                    if let Some(finalizer) = &tc.finalizer {
                        lower_lexical_statement_sequence(
                            &finalizer.body,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            scope_id,
                            label_counter,
                            control_flow,
                            label_ctx,
                        )?;
                    }
                    ops.push(Ir1Op::Jump {
                        label_id: actual_continue_label,
                    });
                }
                ops.push(Ir1Op::Label {
                    id: normal_try_complete_label,
                });
            }
            ops.push(Ir1Op::EndTry);
            // Normal completion: jump past catch to finally (or end).
            let after_try_target = finally_label.unwrap_or(end_label);
            ops.push(Ir1Op::Jump {
                label_id: after_try_target,
            });
            // Emit catch handler section only when there is a real handler.
            // When catch_label == finally_label (try/finally with no catch),
            // exceptions route directly to the finally block and we must NOT
            // emit EnterCatch which would consume the pending exception.
            if tc.handler.is_some() {
                ops.push(Ir1Op::Label { id: catch_label });
                let catch_requires_finally_guard = finally_label.is_some();
                if let Some(finally_guard_label) = finally_label {
                    // A throw inside `catch` must still execute the enclosing
                    // `finally` block before propagating outward. Guard the
                    // catch body with a nested try/finally-without-catch so
                    // rethrows route directly to the finalizer label.
                    ops.push(Ir1Op::BeginTry {
                        catch_label: finally_guard_label,
                        finally_label: Some(finally_guard_label),
                    });
                }
                if let Some(handler) = &tc.handler {
                    let catch_enclosing_bindings = reserve_block_lexical_bindings(
                        &handler.body.body,
                        handler.parameter.as_deref(),
                        binding_lookup,
                        binding_index,
                    );
                    let catch_result = (|| -> Result<(), LoweringPipelineError> {
                        if let Some(param) = &handler.parameter {
                            let bid = alloc_binding(
                                bindings,
                                binding_lookup,
                                binding_index,
                                scope_id,
                                param,
                                BindingKind::Let,
                            )
                            .map_err(LoweringPipelineError::SemanticViolation)?;
                            ops.push(Ir1Op::StoreBinding { binding_id: bid });
                            ops.push(Ir1Op::Pop);
                        } else {
                            // The exception is pushed onto the stack by EnterCatch.
                            // We must pop it so the stack remains balanced.
                            ops.push(Ir1Op::Pop);
                        }
                        for inner in &handler.body.body {
                            lower_statement_to_ir1_with_flow(
                                inner,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                scope_id,
                                label_counter,
                                catch_control_flow,
                                &catch_label_ctx,
                            )?;
                        }
                        Ok(())
                    })();
                    restore_block_lexical_bindings(binding_lookup, catch_enclosing_bindings);
                    catch_result?;
                }
                if catch_requires_finally_guard {
                    let has_catch_abrupt_forwarders =
                        !catch_break_forwarders.is_empty() || !catch_continue_forwarders.is_empty();
                    let normal_catch_complete_label =
                        has_catch_abrupt_forwarders.then(|| alloc_label(label_counter));
                    if let Some(normal_catch_complete_label) = normal_catch_complete_label {
                        ops.push(Ir1Op::Jump {
                            label_id: normal_catch_complete_label,
                        });
                        for (via_break_label, actual_break_label) in catch_break_forwarders {
                            ops.push(Ir1Op::Label {
                                id: via_break_label,
                            });
                            ops.push(Ir1Op::EndTry);
                            if let Some(finalizer) = &tc.finalizer {
                                lower_lexical_statement_sequence(
                                    &finalizer.body,
                                    ops,
                                    bindings,
                                    binding_lookup,
                                    binding_index,
                                    scope_id,
                                    label_counter,
                                    control_flow,
                                    label_ctx,
                                )?;
                            }
                            ops.push(Ir1Op::Jump {
                                label_id: actual_break_label,
                            });
                        }
                        for (via_continue_label, actual_continue_label) in catch_continue_forwarders
                        {
                            ops.push(Ir1Op::Label {
                                id: via_continue_label,
                            });
                            ops.push(Ir1Op::EndTry);
                            if let Some(finalizer) = &tc.finalizer {
                                lower_lexical_statement_sequence(
                                    &finalizer.body,
                                    ops,
                                    bindings,
                                    binding_lookup,
                                    binding_index,
                                    scope_id,
                                    label_counter,
                                    control_flow,
                                    label_ctx,
                                )?;
                            }
                            ops.push(Ir1Op::Jump {
                                label_id: actual_continue_label,
                            });
                        }
                        ops.push(Ir1Op::Label {
                            id: normal_catch_complete_label,
                        });
                    }
                    ops.push(Ir1Op::EndTry);
                    // After catch: enter the same finally block used by the
                    // surrounding try. The nested guard ensures abrupt exits
                    // from the catch body also land there.
                    ops.push(Ir1Op::Jump {
                        label_id: after_try_target,
                    });
                }
            }
            // The forwarder copies above run after EndTry and therefore have
            // no in-flight completion. The canonical finalizer below is
            // different: break/continue issued after EnterFinally must discard
            // the completion that caused entry before leaving the block.
            if let Some(finalizer) = &tc.finalizer {
                let fl = finally_label.ok_or(LoweringPipelineError::InvariantViolation {
                    detail: "Finalizer missing lowering label",
                })?;
                let mut finalizer_break_forwarders = Vec::new();
                let mut finalizer_continue_forwarders = Vec::new();
                let finalizer_break_forwarder = alloc_finally_forwarder(
                    &mut finalizer_break_forwarders,
                    control_flow.break_label,
                    label_counter,
                );
                let finalizer_continue_forwarder = alloc_finally_forwarder(
                    &mut finalizer_continue_forwarders,
                    control_flow.continue_label,
                    label_counter,
                );
                for frame in &label_ctx.frames {
                    alloc_finally_forwarder(
                        &mut finalizer_break_forwarders,
                        Some(frame.break_target),
                        label_counter,
                    );
                    alloc_finally_forwarder(
                        &mut finalizer_continue_forwarders,
                        frame.continue_target,
                        label_counter,
                    );
                }
                let finalizer_control_flow = ControlFlowTargets {
                    break_label: finalizer_break_forwarder.or(control_flow.break_label),
                    continue_label: finalizer_continue_forwarder.or(control_flow.continue_label),
                };
                let finalizer_label_ctx = label_ctx.remap_abrupt_targets(
                    &finalizer_break_forwarders,
                    &finalizer_continue_forwarders,
                );
                ops.push(Ir1Op::Label { id: fl });
                ops.push(Ir1Op::EnterFinally);
                lower_lexical_statement_sequence(
                    &finalizer.body,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                    finalizer_control_flow,
                    &finalizer_label_ctx,
                )?;
                let has_finalizer_abrupt_forwarders = !finalizer_break_forwarders.is_empty()
                    || !finalizer_continue_forwarders.is_empty();
                let normal_finally_complete_label =
                    has_finalizer_abrupt_forwarders.then(|| alloc_label(label_counter));
                if let Some(normal_finally_complete_label) = normal_finally_complete_label {
                    ops.push(Ir1Op::Jump {
                        label_id: normal_finally_complete_label,
                    });
                    for (via_break_label, actual_break_label) in finalizer_break_forwarders {
                        ops.push(Ir1Op::Label {
                            id: via_break_label,
                        });
                        ops.push(Ir1Op::DiscardAbruptCompletion);
                        ops.push(Ir1Op::Jump {
                            label_id: actual_break_label,
                        });
                    }
                    for (via_continue_label, actual_continue_label) in finalizer_continue_forwarders
                    {
                        ops.push(Ir1Op::Label {
                            id: via_continue_label,
                        });
                        ops.push(Ir1Op::DiscardAbruptCompletion);
                        ops.push(Ir1Op::Jump {
                            label_id: actual_continue_label,
                        });
                    }
                    ops.push(Ir1Op::Label {
                        id: normal_finally_complete_label,
                    });
                }
                ops.push(Ir1Op::EndFinally);
                ops.push(Ir1Op::Jump {
                    label_id: end_label,
                });
            }
            ops.push(Ir1Op::Label { id: end_label });
        }
        Statement::Switch(switch_stmt) => {
            lower_switch_to_ir1(
                switch_stmt,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
                control_flow,
                label_ctx,
            )?;
        }
        Statement::Break(brk) => {
            let label_id = if let Some(label) = &brk.label {
                match label_ctx.resolve(label) {
                    Some(frame) => frame.break_target,
                    None => {
                        return Err(LoweringPipelineError::SemanticViolation(
                            SemanticError::new(
                                SemanticErrorCode::UndefinedLabel,
                                Some(label.clone()),
                                Some(brk.span.clone()),
                            ),
                        ));
                    }
                }
            } else {
                control_flow.break_label.ok_or_else(|| {
                    LoweringPipelineError::SemanticViolation(SemanticError::new(
                        SemanticErrorCode::IllegalBreak,
                        None,
                        Some(brk.span.clone()),
                    ))
                })?
            };
            ops.push(Ir1Op::Jump { label_id });
        }
        Statement::Continue(cont) => {
            let label_id = if let Some(label) = &cont.label {
                match label_ctx.resolve(label) {
                    Some(frame) => frame.continue_target.ok_or_else(|| {
                        LoweringPipelineError::SemanticViolation(SemanticError::new(
                            SemanticErrorCode::IllegalContinue,
                            Some(label.clone()),
                            Some(cont.span.clone()),
                        ))
                    })?,
                    None => {
                        return Err(LoweringPipelineError::SemanticViolation(
                            SemanticError::new(
                                SemanticErrorCode::UndefinedLabel,
                                Some(label.clone()),
                                Some(cont.span.clone()),
                            ),
                        ));
                    }
                }
            } else {
                control_flow.continue_label.ok_or_else(|| {
                    LoweringPipelineError::SemanticViolation(SemanticError::new(
                        SemanticErrorCode::IllegalContinue,
                        None,
                        Some(cont.span.clone()),
                    ))
                })?
            };
            ops.push(Ir1Op::Jump { label_id });
        }
        Statement::Labeled(labeled) => {
            if label_ctx.contains(&labeled.label) {
                return Err(LoweringPipelineError::SemanticViolation(
                    SemanticError::new(
                        SemanticErrorCode::DuplicateLabel,
                        Some(labeled.label.clone()),
                        Some(labeled.span.clone()),
                    ),
                ));
            }
            let body = labeled.body.as_ref();
            let defers_to_loop = matches!(
                body,
                Statement::For(_)
                    | Statement::While(_)
                    | Statement::DoWhile(_)
                    | Statement::ForIn(_)
                    | Statement::ForOf(_)
                    | Statement::Labeled(_)
            );
            if defers_to_loop {
                let child = label_ctx.with_pending(labeled.label.clone());
                lower_statement_to_ir1_with_flow(
                    body,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                    control_flow,
                    &child,
                )?;
            } else {
                let after_label = alloc_label(label_counter);
                let mut child = label_ctx.clone();
                let mut names = std::mem::take(&mut child.pending);
                names.push(labeled.label.clone());
                for name in names {
                    child.frames.push(LabelFrame {
                        name,
                        break_target: after_label,
                        continue_target: None,
                    });
                }
                lower_statement_to_ir1_with_flow(
                    body,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                    control_flow,
                    &child,
                )?;
                ops.push(Ir1Op::Label { id: after_label });
            }
        }
        Statement::FunctionDeclaration(func) => {
            let name = func.name.clone().unwrap_or_else(|| "anonymous".to_string());
            let bid = alloc_binding(
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                &name,
                BindingKind::Var,
            )
            .map_err(LoweringPipelineError::SemanticViolation)?;

            // Lower function body with its own fresh scope.
            let mut body_ops = if func.is_async {
                vec![Ir1Op::AsyncFunctionStart]
            } else {
                Vec::new()
            };
            let mut body_bindings = Vec::new();
            let mut body_lookup = BTreeMap::new();
            inherit_function_strictness(binding_lookup, &mut body_lookup, Some(&func.body.body));
            let mut body_binding_index: BindingId = 0;
            let body_scope = ScopeId { depth: 0, index: 0 };
            let mut body_label_counter: u32 = 0;
            let FunctionParameterPlan {
                param_names,
                parameter_steps,
                parameter_bindings,
                rest_param_index,
            } = allocate_function_parameter_bindings(
                &func.params,
                &mut body_bindings,
                &mut body_lookup,
                &mut body_binding_index,
                body_scope,
            )?;
            let parameter_binding_names = body_lookup.keys().cloned().collect();
            let parameter_prologue_captures = lower_function_parameter_prologue(
                &parameter_steps,
                &parameter_bindings,
                binding_lookup,
                &mut body_ops,
                &mut body_bindings,
                &body_lookup,
                &mut body_binding_index,
                body_scope,
                &mut body_label_counter,
            )?;
            if func.is_generator {
                body_ops.push(Ir1Op::GeneratorBodyStart);
            }
            let pre_lower_names = prepare_function_body_bindings(
                Some(&func.body.body),
                parameter_binding_names,
                &mut body_lookup,
                &mut body_binding_index,
            );
            merge_unshadowed_parameter_prologue_captures(
                &parameter_prologue_captures,
                &mut body_lookup,
            );
            seed_function_outer_static_bindings(
                binding_lookup,
                &mut body_lookup,
                &mut body_binding_index,
            );
            for stmt in &func.body.body {
                lower_statement_to_ir1(
                    stmt,
                    &mut body_ops,
                    &mut body_bindings,
                    &mut body_lookup,
                    &mut body_binding_index,
                    body_scope,
                    &mut body_label_counter,
                )?;
            }
            // Ensure body ends with a return.
            if !matches!(body_ops.last(), Some(Ir1Op::Return)) {
                body_ops.push(Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined,
                });
                body_ops.push(Ir1Op::Return);
            }

            // Identify free variables: bindings created as forward
            // references that exist in the OUTER scope's lookup. Capture the
            // body binding-id alongside the name so the deferred IR3 pass can
            // resolve them exactly (bd-snlhk; mirrors the engine fix).
            let (mut free_vars, mut free_var_ids, mut free_var_outer_ids) = collect_free_vars(
                &body_lookup,
                &pre_lower_names,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
            );
            append_shadowed_parameter_prologue_captures(
                &parameter_prologue_captures,
                &mut free_vars,
                &mut free_var_ids,
                &mut free_var_outer_ids,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
            );
            let local_lexical_bindings =
                collect_function_local_lexical_bindings(&body_bindings, &free_var_ids, &body_ops);

            ops.push(Ir1Op::DeclareFunction {
                name,
                binding_id: bid,
                param_names,
                body_ops,
                free_vars,
                free_var_ids,
                free_var_outer_ids,
                local_lexical_bindings,
                is_generator: func.is_generator,
                rest_param_index,
            });
            ops.push(Ir1Op::Pop);
        }
        Statement::ClassDeclaration(cls) => {
            // ClassDefinitionEvaluation is strict, including heritage and keys.
            let previous_strictness = binding_lookup.insert(STRICT_MODE_CONTEXT.to_string(), 0);
            let class_name = cls.name.clone().unwrap_or_else(|| "anonymous".to_string());
            // The class binding is the live self cell for constructor and
            // method parameter defaults. Allocate it before lowering those
            // prologues so self references resolve to this exact outer cell.
            let bid = alloc_binding(
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                &class_name,
                BindingKind::Let,
            )
            .map_err(LoweringPipelineError::SemanticViolation)?;
            // Find the constructor method, if any.
            let constructor = cls.body.iter().find(|m| m.kind == MethodKind::Constructor);
            // Lower constructor as a function declaration.
            let mut body_ops = Vec::new();
            let mut body_bindings = Vec::new();
            let mut body_lookup = BTreeMap::new();
            inherit_function_strictness(binding_lookup, &mut body_lookup, None);
            let mut body_binding_index: BindingId = 0;
            let body_scope = ScopeId { depth: 0, index: 0 };
            let mut body_label_counter: u32 = 0;
            let FunctionParameterPlan {
                param_names,
                parameter_steps,
                parameter_bindings,
                rest_param_index,
            } = if let Some(ctor) = constructor {
                allocate_function_parameter_bindings(
                    &ctor.params,
                    &mut body_bindings,
                    &mut body_lookup,
                    &mut body_binding_index,
                    body_scope,
                )?
            } else {
                FunctionParameterPlan::default()
            };
            let parameter_binding_names = body_lookup.keys().cloned().collect();
            let parameter_prologue_captures = lower_function_parameter_prologue(
                &parameter_steps,
                &parameter_bindings,
                binding_lookup,
                &mut body_ops,
                &mut body_bindings,
                &body_lookup,
                &mut body_binding_index,
                body_scope,
                &mut body_label_counter,
            )?;
            let ctor_pre_lower_names = if let Some(ctor) = constructor {
                let pre_lower_names = prepare_function_body_bindings(
                    Some(&ctor.body.body),
                    parameter_binding_names,
                    &mut body_lookup,
                    &mut body_binding_index,
                );
                merge_unshadowed_parameter_prologue_captures(
                    &parameter_prologue_captures,
                    &mut body_lookup,
                );
                seed_function_outer_static_bindings(
                    binding_lookup,
                    &mut body_lookup,
                    &mut body_binding_index,
                );
                for stmt in &ctor.body.body {
                    lower_statement_to_ir1(
                        stmt,
                        &mut body_ops,
                        &mut body_bindings,
                        &mut body_lookup,
                        &mut body_binding_index,
                        body_scope,
                        &mut body_label_counter,
                    )?;
                }
                pre_lower_names
            } else {
                body_lookup.keys().cloned().collect()
            };
            if !matches!(body_ops.last(), Some(Ir1Op::Return)) {
                body_ops.push(Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined,
                });
                body_ops.push(Ir1Op::Return);
            }
            let (mut ctor_free_vars, mut ctor_free_var_ids, mut ctor_free_var_outer_ids) =
                collect_free_vars(
                    &body_lookup,
                    &ctor_pre_lower_names,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                );
            append_shadowed_parameter_prologue_captures(
                &parameter_prologue_captures,
                &mut ctor_free_vars,
                &mut ctor_free_var_ids,
                &mut ctor_free_var_outer_ids,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
            );
            let ctor_local_lexical_bindings = collect_function_local_lexical_bindings(
                &body_bindings,
                &ctor_free_var_ids,
                &body_ops,
            );
            ops.push(Ir1Op::DeclareFunction {
                name: class_name,
                binding_id: bid,
                param_names,
                body_ops,
                free_vars: ctor_free_vars,
                free_var_ids: ctor_free_var_ids,
                free_var_outer_ids: ctor_free_var_outer_ids,
                local_lexical_bindings: ctor_local_lexical_bindings,
                is_generator: false,
                rest_param_index,
            });

            // Set up inheritance if this class extends another
            if let Some(super_class) = &cls.super_class {
                let super_binding = alloc_internal_binding(
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    "class_super",
                )?;
                lower_expression_to_ir1(
                    super_class,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                )?;
                ops.push(Ir1Op::StoreBinding {
                    binding_id: super_binding,
                });
                ops.push(Ir1Op::Pop);

                // Record parent constructor for constructor-frame `super()`.
                ops.push(Ir1Op::LoadBinding { binding_id: bid });
                ops.push(Ir1Op::LoadBinding {
                    binding_id: super_binding,
                });
                ops.push(Ir1Op::RegisterDerivedConstructor {
                    default_constructor: constructor.is_none(),
                });

                // Load child constructor (our class)
                ops.push(Ir1Op::LoadBinding { binding_id: bid });
                ops.push(Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static("prototype".into()),
                });

                // Load parent constructor
                ops.push(Ir1Op::LoadBinding {
                    binding_id: super_binding,
                });
                ops.push(Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static("prototype".into()),
                });

                // Set Child.prototype.__proto__ = Parent.prototype
                ops.push(Ir1Op::SetProperty {
                    key: Ir1PropertyKey::Static("__proto__".into()),
                });
                ops.push(Ir1Op::Pop);
            }

            // Attach non-constructor methods to the constructor's prototype.
            // Static methods go on the constructor itself.
            for method in cls
                .body
                .iter()
                .filter(|m| m.kind != MethodKind::Constructor)
            {
                let method_property_key = canonical_static_object_property_key(&method.key)
                    .unwrap_or_else(|_| JsString::from("anonymous_method"));
                // Function names remain a display/debug carrier. Property
                // identity is kept separately in exact UTF-16 below.
                let method_name = property_key_function_display_name(&method_property_key);

                // Lower method body with its own scope.
                let mut m_body_ops = if method.kind.is_async() {
                    vec![Ir1Op::AsyncFunctionStart]
                } else {
                    Vec::new()
                };
                let mut m_bindings = Vec::new();
                let mut m_lookup = BTreeMap::new();
                inherit_function_strictness(binding_lookup, &mut m_lookup, None);
                let mut m_binding_index: BindingId = 0;
                let m_scope = ScopeId { depth: 0, index: 0 };
                let mut m_label_counter: u32 = 0;
                let FunctionParameterPlan {
                    param_names: m_param_names,
                    parameter_steps: m_parameter_steps,
                    parameter_bindings: m_parameter_bindings,
                    rest_param_index: m_rest_param_index,
                } = allocate_function_parameter_bindings(
                    &method.params,
                    &mut m_bindings,
                    &mut m_lookup,
                    &mut m_binding_index,
                    m_scope,
                )?;
                if m_rest_param_index.is_some()
                    && matches!(method.kind, MethodKind::Get | MethodKind::Set)
                {
                    return Err(unsupported_frontier_expression_error(
                        "accessor_rest_parameters",
                        "FE-LOWER-UNSUPPORTED-ACCESSOR-REST-0001",
                        "core.accessor_rest_parameter_runtime",
                        "getter and setter functions cannot declare rest parameters",
                        Some(method.span.clone()),
                    ));
                }
                let parameter_binding_names = m_lookup.keys().cloned().collect();
                let parameter_prologue_captures = lower_function_parameter_prologue(
                    &m_parameter_steps,
                    &m_parameter_bindings,
                    binding_lookup,
                    &mut m_body_ops,
                    &mut m_bindings,
                    &m_lookup,
                    &mut m_binding_index,
                    m_scope,
                    &mut m_label_counter,
                )?;
                if method.kind.is_generator() {
                    m_body_ops.push(Ir1Op::GeneratorBodyStart);
                }
                let method_pre_lower_names = prepare_function_body_bindings(
                    Some(&method.body.body),
                    parameter_binding_names,
                    &mut m_lookup,
                    &mut m_binding_index,
                );
                merge_unshadowed_parameter_prologue_captures(
                    &parameter_prologue_captures,
                    &mut m_lookup,
                );
                seed_function_outer_static_bindings(
                    binding_lookup,
                    &mut m_lookup,
                    &mut m_binding_index,
                );
                for stmt in &method.body.body {
                    lower_statement_to_ir1(
                        stmt,
                        &mut m_body_ops,
                        &mut m_bindings,
                        &mut m_lookup,
                        &mut m_binding_index,
                        m_scope,
                        &mut m_label_counter,
                    )?;
                }
                if !matches!(m_body_ops.last(), Some(Ir1Op::Return)) {
                    m_body_ops.push(Ir1Op::LoadLiteral {
                        value: Ir1Literal::Undefined,
                    });
                    m_body_ops.push(Ir1Op::Return);
                }
                let (mut method_free_vars, mut method_free_var_ids, mut method_free_var_outer_ids) =
                    collect_free_vars(
                        &m_lookup,
                        &method_pre_lower_names,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                    );
                append_shadowed_parameter_prologue_captures(
                    &parameter_prologue_captures,
                    &mut method_free_vars,
                    &mut method_free_var_ids,
                    &mut method_free_var_outer_ids,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                );
                let method_local_lexical_bindings = collect_function_local_lexical_bindings(
                    &m_bindings,
                    &method_free_var_ids,
                    &m_body_ops,
                );
                let method_super_binding = if cls.super_class.is_some() {
                    Some(alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        "class_method_super",
                    )?)
                } else {
                    None
                };

                // Push target object: prototype for instance methods,
                // constructor for static methods.
                ops.push(Ir1Op::LoadBinding { binding_id: bid });
                if !method.is_static {
                    ops.push(Ir1Op::GetProperty {
                        key: Ir1PropertyKey::Static("prototype".into()),
                    });
                }
                if method.computed {
                    lower_expression_to_ir1(
                        &method.key,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                    )?;
                }

                // Push the method function value.
                ops.push(Ir1Op::CreateFunction {
                    name: (!method.computed).then_some(method_name.clone()),
                    param_names: m_param_names,
                    body_ops: m_body_ops,
                    free_vars: method_free_vars,
                    free_var_ids: method_free_var_ids,
                    free_var_outer_ids: method_free_var_outer_ids,
                    local_lexical_bindings: method_local_lexical_bindings,
                    is_generator: method.kind.is_generator(),
                    is_arrow: false,
                    rest_param_index: m_rest_param_index,
                });
                if let Some(method_binding) = method_super_binding {
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: method_binding,
                    });
                }

                ops.push(Ir1Op::DefineOwnProperty {
                    key: if method.computed {
                        Ir1PropertyKey::Dynamic
                    } else {
                        Ir1PropertyKey::Static(method_property_key)
                    },
                    enumerable: false,
                    infer_name: method.computed
                        && !matches!(method.kind, MethodKind::Get | MethodKind::Set),
                    accessor_kind: match method.kind {
                        MethodKind::Get => Some(AccessorKind::Get),
                        MethodKind::Set => Some(AccessorKind::Set),
                        _ => None,
                    },
                });
                if let (Some(super_class), Some(method_binding)) =
                    (&cls.super_class, method_super_binding)
                {
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: method_binding,
                    });
                    lower_expression_to_ir1(
                        super_class,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        scope_id,
                        label_counter,
                    )?;
                    if !method.is_static {
                        ops.push(Ir1Op::GetProperty {
                            key: Ir1PropertyKey::Static("prototype".into()),
                        });
                    }
                    ops.push(Ir1Op::SetProperty {
                        key: Ir1PropertyKey::Static(IR_SUPER_PROTOTYPE_PROPERTY.into()),
                    });
                }
                // Do not emit Pop here: module-level Pop updates the script
                // completion register and can clobber the class binding when
                // the constructor lives in register 0.
            }
            restore_strictness_context(binding_lookup, previous_strictness);
        }
        Statement::Import(_) | Statement::Export(_) => {
            // Handled at top level only.
            ops.push(Ir1Op::Nop);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn lower_switch_to_ir1(
    switch_stmt: &crate::ast::SwitchStatement,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    label_counter: &mut u32,
    control_flow: ControlFlowTargets,
    label_ctx: &LabelContext,
) -> Result<(), LoweringPipelineError> {
    lower_expression_to_ir1(
        &switch_stmt.discriminant,
        ops,
        bindings,
        binding_lookup,
        binding_index,
        scope_id,
        label_counter,
    )?;
    let discriminant_binding_name =
        make_internal_binding_name("switch_discriminant", *binding_index);
    let discriminant_binding = alloc_binding(
        bindings,
        binding_lookup,
        binding_index,
        scope_id,
        &discriminant_binding_name,
        BindingKind::Let,
    )
    .map_err(LoweringPipelineError::SemanticViolation)?;
    ops.push(Ir1Op::StoreBinding {
        binding_id: discriminant_binding,
    });

    let switch_body = switch_stmt
        .cases
        .iter()
        .flat_map(|case| case.consequent.iter().cloned())
        .collect::<Vec<_>>();
    let switch_enclosing_bindings =
        reserve_block_lexical_bindings(&switch_body, None, binding_lookup, binding_index);
    let switch_result = (|| -> Result<(), LoweringPipelineError> {
        let end_label = alloc_label(label_counter);
        let case_labels: Vec<u32> = (0..switch_stmt.cases.len())
            .map(|_| alloc_label(label_counter))
            .collect();
        let mut default_label = None;

        for (case, case_label) in switch_stmt.cases.iter().zip(case_labels.iter().copied()) {
            if let Some(test) = &case.test {
                ops.push(Ir1Op::LoadBinding {
                    binding_id: discriminant_binding,
                });
                lower_expression_to_ir1(
                    test,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                )?;
                ops.push(Ir1Op::BinaryOp {
                    operator: BinaryOperator::StrictEqual,
                });
                let next_case_label = alloc_label(label_counter);
                ops.push(Ir1Op::JumpIfFalsy {
                    label_id: next_case_label,
                });
                ops.push(Ir1Op::Pop);
                ops.push(Ir1Op::Jump {
                    label_id: case_label,
                });
                ops.push(Ir1Op::Label {
                    id: next_case_label,
                });
            } else {
                default_label = Some(case_label);
            }
        }

        ops.push(Ir1Op::Jump {
            label_id: default_label.unwrap_or(end_label),
        });

        let switch_flow = ControlFlowTargets {
            break_label: Some(end_label),
            continue_label: control_flow.continue_label,
        };
        for (case, case_label) in switch_stmt.cases.iter().zip(case_labels.iter().copied()) {
            ops.push(Ir1Op::Label { id: case_label });
            for body_stmt in &case.consequent {
                lower_statement_to_ir1_with_flow(
                    body_stmt,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    scope_id,
                    label_counter,
                    switch_flow,
                    label_ctx,
                )?;
            }
        }

        ops.push(Ir1Op::Label { id: end_label });
        Ok(())
    })();
    restore_block_lexical_bindings(binding_lookup, switch_enclosing_bindings);
    switch_result
}

/// Synthetic names never denote source-level bindings and therefore must not
/// be promoted through enclosing closure scopes.
fn is_internal_lowering_binding(name: &str) -> bool {
    name.starts_with("<internal:")
        || name.starts_with("@@franken_internal_")
        || name.starts_with('\0')
}

/// Collect free variables of a function body: names present in the body's
/// binding lookup that were NOT declared by the body itself (params /
/// pre-lowered names). If a name is not yet present in the immediate outer
/// lookup, reserve an exact forward binding there before recording the child
/// capture. As recursive lowering unwinds, the intermediate function's own
/// collection promotes that same binding one scope farther outward. This is
/// what lets `outer -> middle -> inner -> x` capture `x` even when `middle`
/// never references it directly (bd-x0ld5).
///
/// Returns names paired index-wise with both their body-scope and immediate
/// outer-scope binding ids, so downstream passes never reconstruct capture
/// identity heuristically (bd-snlhk; mirrors the engine's bd-g0aok fix).
fn collect_free_vars(
    body_lookup: &BTreeMap<String, BindingId>,
    pre_lower_names: &BTreeSet<String>,
    outer_bindings: &mut Vec<ResolvedBinding>,
    outer_lookup: &mut BTreeMap<String, BindingId>,
    outer_binding_index: &mut BindingId,
    outer_scope: ScopeId,
) -> (Vec<String>, Vec<BindingId>, Vec<BindingId>) {
    let mut names = Vec::new();
    let mut body_ids = Vec::new();
    let mut outer_ids = Vec::new();
    for (name, id) in body_lookup.iter() {
        if pre_lower_names.contains(name.as_str()) || is_internal_lowering_binding(name) {
            continue;
        }
        let outer_id = if let Some(outer_id) = outer_lookup.get(name.as_str()) {
            *outer_id
        } else {
            let outer_id = *outer_binding_index;
            *outer_binding_index = outer_binding_index.saturating_add(1);
            outer_bindings.push(ResolvedBinding {
                name: name.clone(),
                binding_id: outer_id,
                scope: outer_scope,
                kind: BindingKind::Let,
            });
            outer_lookup.insert(name.clone(), outer_id);
            outer_id
        };
        names.push(name.clone());
        body_ids.push(*id);
        outer_ids.push(outer_id);
    }
    (names, body_ids, outer_ids)
}

/// Preserve exact source-local lexical identity and kind only where an
/// immediate child captures that binding and deferred IR3 lowering will need
/// to materialize a runtime cell after detaching this function's scope tree.
///
/// Free variables retain their own exact-ID metadata and must not be
/// redeclared as locals. Synthetic lowering temporaries remain register-backed
/// and deliberately keep the historical mutable posture.
#[allow(clippy::box_collection)] // Thin optional carrier bounds recursive Ir1Op stack size.
fn collect_function_local_lexical_bindings(
    bindings: &[ResolvedBinding],
    free_var_ids: &[BindingId],
    body_ops: &[Ir1Op],
) -> Option<Box<Vec<ResolvedBinding>>> {
    let free_var_ids = free_var_ids.iter().copied().collect::<BTreeSet<_>>();
    let child_captured_ids = body_ops
        .iter()
        .filter_map(|op| match op {
            Ir1Op::DeclareFunction {
                free_var_outer_ids, ..
            }
            | Ir1Op::CreateFunction {
                free_var_outer_ids, ..
            } => Some(free_var_outer_ids.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>();
    let local_lexical_bindings = bindings
        .iter()
        .filter(|binding| {
            matches!(
                binding.kind,
                BindingKind::Let | BindingKind::Const | BindingKind::Parameter
            ) && !is_internal_lowering_binding(&binding.name)
                && !free_var_ids.contains(&binding.binding_id)
                && child_captured_ids.contains(&binding.binding_id)
        })
        .cloned()
        .collect::<Vec<_>>();
    (!local_lexical_bindings.is_empty()).then(|| Box::new(local_lexical_bindings))
}

/// Parameter defaults execute in a distinct environment. Most of their
/// captures are also visible to the body and are collected normally; a body
/// declaration with the same name deliberately hides one from `body_lookup`.
/// Preserve those shadowed capture binding IDs explicitly so the prologue's
/// `LoadBinding` still resolves to the outer environment.
#[allow(clippy::too_many_arguments)]
fn append_shadowed_parameter_prologue_captures(
    captures: &[(String, BindingId)],
    names: &mut Vec<String>,
    body_ids: &mut Vec<BindingId>,
    outer_ids: &mut Vec<BindingId>,
    outer_bindings: &mut Vec<ResolvedBinding>,
    outer_lookup: &mut BTreeMap<String, BindingId>,
    outer_binding_index: &mut BindingId,
    outer_scope: ScopeId,
) {
    for (name, body_id) in captures {
        if body_ids.contains(body_id) {
            continue;
        }
        let outer_id = if let Some(outer_id) = outer_lookup.get(name) {
            *outer_id
        } else {
            let outer_id = *outer_binding_index;
            *outer_binding_index = outer_binding_index.saturating_add(1);
            outer_bindings.push(ResolvedBinding {
                name: name.clone(),
                binding_id: outer_id,
                scope: outer_scope,
                kind: BindingKind::Let,
            });
            outer_lookup.insert(name.clone(), outer_id);
            outer_id
        };
        names.push(name.clone());
        body_ids.push(*body_id);
        outer_ids.push(outer_id);
    }
}

fn binding_kind_for_variable_declaration(kind: VariableDeclarationKind) -> BindingKind {
    match kind {
        VariableDeclarationKind::Var => BindingKind::Var,
        VariableDeclarationKind::Let => BindingKind::Let,
        VariableDeclarationKind::Const => BindingKind::Const,
    }
}

/// Encode the IR1 binding classification for the runtime `DeclareBinding`
/// instruction. Keep this in lockstep with the interpreter's binding-kind ABI.
fn runtime_binding_kind_code(kind: BindingKind) -> u8 {
    match kind {
        BindingKind::Var => 0,
        BindingKind::Let => 1,
        BindingKind::Const | BindingKind::Import => 2,
        BindingKind::Parameter => 3,
        BindingKind::FunctionDecl => 4,
    }
}

fn is_cyclic_private_self_capture(name: &str) -> bool {
    name.starts_with(CLASS_EXPRESSION_CONSTRUCTOR_SELF_CAPTURE_PREFIX)
        || name.starts_with(FUNCTION_EXPRESSION_SELF_CAPTURE_PREFIX)
}

fn is_private_self_capture(name: &str) -> bool {
    is_cyclic_private_self_capture(name)
        || name.starts_with(CLASS_EXPRESSION_METHOD_SELF_CAPTURE_PREFIX)
}

/// Materialize an exact capture alias without weakening private function/class
/// names into mutable `var` cells. Constructor and named-function-expression
/// aliases are left uninitialized for cyclic publication by the interpreter;
/// method aliases receive the already-created class value exactly once.
fn emit_temporary_capture_alias(
    ir3: &mut Ir3Module,
    name: &str,
    source: Option<Reg>,
) -> Result<(), LoweringPipelineError> {
    let name_pool_index = push_constant(&mut ir3.constant_pool, name);
    let private_self = is_private_self_capture(name);
    ir3.instructions.push(Ir3Instruction::DeclareBinding {
        name_pool_index,
        kind: if private_self {
            runtime_binding_kind_code(BindingKind::Const)
        } else {
            runtime_binding_kind_code(BindingKind::Var)
        },
    });

    if is_cyclic_private_self_capture(name) {
        return Ok(());
    }
    let Some(source) = source else {
        if private_self {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "class-expression method self capture requires its initialized class value",
            });
        }
        return Ok(());
    };
    if private_self {
        ir3.instructions.push(Ir3Instruction::InitBinding {
            src: source,
            name_pool_index,
        });
    } else {
        ir3.instructions.push(Ir3Instruction::StoreScoped {
            src: source,
            name_pool_index,
        });
    }
    Ok(())
}

fn binding_requires_runtime_initialization(kind: BindingKind) -> bool {
    matches!(
        kind,
        BindingKind::Let | BindingKind::Const | BindingKind::Import
    )
}

fn nested_function_body(op: &Ir1Op) -> Option<&[Ir1Op]> {
    match op {
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            Some(body_ops)
        }
        _ => None,
    }
}

fn is_async_function_body(body_ops: &[Ir1Op]) -> bool {
    matches!(body_ops.first(), Some(Ir1Op::AsyncFunctionStart))
}

/// Classify every operation nested in a function body while keeping its
/// enclosing top-level IR2 index. Flow inference is reset for each function
/// frame so labels cannot leak between unrelated bodies. Runs zero-copy over
/// `&Ir1Op` without cloning nested function bodies.
fn collect_nested_ir2_analysis<'a>(
    top_level_ops: impl Iterator<Item = &'a Ir1Op>,
) -> (Vec<NestedIr2AnalysisSite>, FlowInferenceMetrics) {
    fn visit_body(
        body_ops: &[Ir1Op],
        top_level_index: usize,
        path_prefix: &mut Vec<usize>,
        sites: &mut Vec<NestedIr2AnalysisSite>,
        metrics: &mut FlowInferenceMetrics,
    ) {
        let mut state = FlowInferenceState::new();
        for (body_index, inner) in body_ops.iter().enumerate() {
            let (effect, required_capability, mut flow) = classify_ir1_op(inner);
            state.step(inner, &effect, required_capability.as_ref(), &mut flow);
            let nested_body = nested_function_body(inner);
            let needs_site = required_capability.is_some()
                || flow.is_some()
                || matches!(effect, EffectBoundary::HostcallEffect);
            if needs_site || nested_body.is_some() {
                path_prefix.push(body_index);
                if needs_site {
                    sites.push(NestedIr2AnalysisSite {
                        op_index: top_level_index,
                        body_path: path_prefix.clone(),
                        effect,
                        required_capability,
                        flow,
                    });
                }
                if let Some(nested_body) = nested_body {
                    visit_body(nested_body, top_level_index, path_prefix, sites, metrics);
                }
                path_prefix.pop();
            }
        }
        metrics.include(state.metrics);
    }

    let mut sites = Vec::new();
    let mut metrics = FlowInferenceMetrics::default();
    let mut path_prefix = Vec::new();
    for (top_level_index, op) in top_level_ops.enumerate() {
        if let Some(body_ops) = nested_function_body(op) {
            visit_body(
                body_ops,
                top_level_index,
                &mut path_prefix,
                &mut sites,
                &mut metrics,
            );
        }
    }
    (sites, metrics)
}

pub fn lower_ir1_to_ir2(
    ir1: &Ir1Module,
) -> Result<LoweringPassResult<Ir2Module>, LoweringPipelineError> {
    lower_ir1_to_ir2_internal(ir1, None).map(|(result, _, _)| result)
}

fn lower_ir1_to_ir2_internal(
    ir1: &Ir1Module,
    precomputed_ir1_hash: Option<ContentHash>,
) -> Result<
    (
        LoweringPassResult<Ir2Module>,
        ContentHash,
        Vec<NestedIr2AnalysisSite>,
    ),
    LoweringPipelineError,
> {
    verify_schema_version(&ir1.header).map_err(lowering_error_from_ir_error)?;
    verify_ir1_derived_constructor_schema(ir1).map_err(lowering_error_from_ir_error)?;
    verify_ir1_method_definition_schema(ir1).map_err(lowering_error_from_ir_error)?;
    verify_ir1_accessor_definition_schema(ir1).map_err(lowering_error_from_ir_error)?;
    verify_ir1_property_write_schema(ir1).map_err(lowering_error_from_ir_error)?;
    verify_ir1_generator_boundaries(ir1).map_err(lowering_error_from_ir_error)?;
    let ir1_hash = match precomputed_ir1_hash {
        Some(hash) => {
            debug_assert_eq!(
                hash,
                ir1.content_hash(),
                "precomputed IR1 content hash must match ir1.content_hash()"
            );
            hash
        }
        None => ir1.content_hash(),
    };
    let mut ir2 = Ir2Module::new(ir1_hash, ir1.header.source_label.clone());
    ir2.header.schema_version = ir1.header.schema_version;
    ir2.scopes = ir1.scopes.clone();

    let mut required_capabilities = BTreeSet::<String>::new();
    for op in &ir1.ops {
        let (effect, required_capability, flow) = classify_ir1_op(op);
        if let Some(capability) = &required_capability {
            required_capabilities.insert(capability.0.clone());
        }
        ir2.ops.push(Ir2Op {
            inner: op.clone(),
            effect,
            required_capability,
            flow,
        });
    }
    let (nested_sites, nested_flow_metrics) = collect_nested_ir2_analysis(ir1.ops.iter());
    for site in &nested_sites {
        if let Some(capability) = &site.required_capability {
            required_capabilities.insert(capability.0.clone());
        }
    }
    ir2.required_capabilities = required_capabilities
        .into_iter()
        .map(CapabilityTag)
        .collect();
    let mut flow_metrics = infer_ir2_flow_annotations(&mut ir2);
    flow_metrics.include(nested_flow_metrics);

    let source_hash_matches = ir2.header.source_hash.as_ref() == Some(&ir1_hash);
    let hostcall_effects_have_capability = ir2
        .ops
        .iter()
        .filter(|op| matches!(op.effect, EffectBoundary::HostcallEffect))
        .all(|op| op.required_capability.is_some())
        && nested_sites
            .iter()
            .filter(|site| matches!(site.effect, EffectBoundary::HostcallEffect))
            .all(|site| site.required_capability.is_some());
    let flow_metrics_consistent = flow_metrics.static_proven_ops + flow_metrics.runtime_check_ops
        == flow_metrics.total_flow_ops;
    let static_coverage_millionths = flow_metrics.static_coverage_millionths();
    let checks = vec![
        InvariantCheck {
            name: "source_hash_linkage".to_string(),
            passed: source_hash_matches,
            detail: "IR2 source_hash references IR1 hash".to_string(),
        },
        InvariantCheck {
            name: "hostcall_capability_required".to_string(),
            passed: hostcall_effects_have_capability,
            detail: "Hostcall effects always carry capability tags".to_string(),
        },
        InvariantCheck {
            name: "ir2_flow_metrics_consistent".to_string(),
            passed: flow_metrics_consistent,
            detail: format!(
                "flow_ops={} static_proven={} runtime_checks={}",
                flow_metrics.total_flow_ops,
                flow_metrics.static_proven_ops,
                flow_metrics.runtime_check_ops
            ),
        },
        InvariantCheck {
            name: "ir2_static_flow_coverage_ratio".to_string(),
            passed: true,
            detail: format!(
                "static_coverage_millionths={} static_proven={} total_flow_ops={}",
                static_coverage_millionths,
                flow_metrics.static_proven_ops,
                flow_metrics.total_flow_ops
            ),
        },
    ];
    ensure_checks_pass(&checks, "IR2 invariants failed")?;

    let ir2_hash = ir2.content_hash();
    Ok((
        LoweringPassResult {
            ledger_entry: IsomorphismLedgerEntry {
                pass_id: "ir1_to_ir2".to_string(),
                input_hash: hash_string(&ir1_hash),
                output_hash: hash_string(&ir2_hash),
                input_op_count: ir1.ops.len() as u64,
                output_op_count: ir2.ops.len() as u64,
            },
            witness: PassWitness {
                pass_id: "ir1_to_ir2".to_string(),
                input_hash: hash_string(&ir1_hash),
                output_hash: hash_string(&ir2_hash),
                rollback_token: hash_string(&ir1_hash),
                invariant_checks: checks,
            },
            module: ir2,
        },
        ir2_hash,
        nested_sites,
    ))
}

// ── Operator → IR3 instruction helpers (shared by main + function-body lowering) ──

fn lower_binary_op_to_ir3(
    operator: BinaryOperator,
    dst: Reg,
    lhs: Reg,
    rhs: Reg,
) -> Ir3Instruction {
    match operator {
        BinaryOperator::Add => Ir3Instruction::Add { dst, lhs, rhs },
        BinaryOperator::Subtract => Ir3Instruction::Sub { dst, lhs, rhs },
        BinaryOperator::Multiply => Ir3Instruction::Mul { dst, lhs, rhs },
        BinaryOperator::Divide => Ir3Instruction::Div { dst, lhs, rhs },
        BinaryOperator::Remainder => Ir3Instruction::Mod { dst, lhs, rhs },
        BinaryOperator::Exponentiate => Ir3Instruction::Exp { dst, lhs, rhs },
        BinaryOperator::LessThan => Ir3Instruction::Lt { dst, lhs, rhs },
        BinaryOperator::LessThanOrEqual => Ir3Instruction::Lte { dst, lhs, rhs },
        BinaryOperator::GreaterThan => Ir3Instruction::Gt { dst, lhs, rhs },
        BinaryOperator::GreaterThanOrEqual => Ir3Instruction::Gte { dst, lhs, rhs },
        BinaryOperator::Equal => Ir3Instruction::Eq { dst, lhs, rhs },
        BinaryOperator::StrictEqual => Ir3Instruction::StrictEq { dst, lhs, rhs },
        BinaryOperator::NotEqual => Ir3Instruction::NotEq { dst, lhs, rhs },
        BinaryOperator::StrictNotEqual => Ir3Instruction::StrictNotEq { dst, lhs, rhs },
        BinaryOperator::BitwiseAnd => Ir3Instruction::BitAnd { dst, lhs, rhs },
        BinaryOperator::BitwiseOr => Ir3Instruction::BitOr { dst, lhs, rhs },
        BinaryOperator::BitwiseXor => Ir3Instruction::BitXor { dst, lhs, rhs },
        BinaryOperator::LeftShift => Ir3Instruction::Shl { dst, lhs, rhs },
        BinaryOperator::RightShift => Ir3Instruction::Shr { dst, lhs, rhs },
        BinaryOperator::UnsignedRightShift => Ir3Instruction::Ushr { dst, lhs, rhs },
        BinaryOperator::Instanceof => Ir3Instruction::InstanceOf { dst, lhs, rhs },
        BinaryOperator::In => Ir3Instruction::InOp { dst, lhs, rhs },
        // Logical operators should be lowered to short-circuit form before
        // reaching this helper.  Fall back to a no-op move for safety.
        BinaryOperator::LogicalAnd
        | BinaryOperator::LogicalOr
        | BinaryOperator::NullishCoalescing => Ir3Instruction::Move { dst, src: lhs },
    }
}

fn lower_unary_op_to_ir3(operator: UnaryOperator, dst: Reg, src: Reg) -> Ir3Instruction {
    match operator {
        UnaryOperator::Negate => Ir3Instruction::UnaryNeg { dst, src },
        UnaryOperator::BitwiseNot => Ir3Instruction::BitNot { dst, src },
        UnaryOperator::LogicalNot => Ir3Instruction::LogicalNot { dst, src },
        UnaryOperator::Typeof => Ir3Instruction::TypeOf { dst, src },
        UnaryOperator::Void => Ir3Instruction::Void { dst, src },
        UnaryOperator::UnaryPlus => Ir3Instruction::UnaryPlus { dst, src },
        // delete is lowered through DeleteProperty before reaching here.
        UnaryOperator::Delete => Ir3Instruction::LoadBool { dst, value: true },
    }
}

fn lower_property_set_to_ir3(
    op: &Ir1Op,
    obj: Reg,
    key: Reg,
    val: Reg,
    receiver: Option<Reg>,
) -> Ir3Instruction {
    match op {
        Ir1Op::SetPropertyStrict { .. } => Ir3Instruction::SetPropertyStrict { obj, key, val },
        Ir1Op::SetPropertyWithReceiverStrict { .. } => {
            Ir3Instruction::SetPropertyWithReceiverStrict {
                obj,
                key,
                receiver: receiver.expect("receiver-aware property operation"),
                val,
            }
        }
        Ir1Op::SetPropertyWithReceiver { .. } => Ir3Instruction::SetPropertyWithReceiver {
            obj,
            key,
            receiver: receiver.expect("receiver-aware property operation"),
            val,
        },
        Ir1Op::DefineOwnProperty {
            enumerable,
            infer_name,
            accessor_kind,
            ..
        } => Ir3Instruction::DefineOwnProperty {
            obj,
            key,
            val,
            enumerable: *enumerable,
            infer_name: *infer_name,
            accessor_kind: *accessor_kind,
        },
        _ => Ir3Instruction::SetProperty { obj, key, val },
    }
}

fn lower_assign_op_to_ir3(
    operator: AssignmentOperator,
    dst: Reg,
    lhs: Reg,
    rhs: Reg,
) -> Ir3Instruction {
    match operator {
        AssignmentOperator::Assign => Ir3Instruction::Move { dst, src: rhs },
        AssignmentOperator::AddAssign => Ir3Instruction::Add { dst, lhs, rhs },
        AssignmentOperator::SubtractAssign => Ir3Instruction::Sub { dst, lhs, rhs },
        AssignmentOperator::MultiplyAssign => Ir3Instruction::Mul { dst, lhs, rhs },
        AssignmentOperator::DivideAssign => Ir3Instruction::Div { dst, lhs, rhs },
        AssignmentOperator::RemainderAssign => Ir3Instruction::Mod { dst, lhs, rhs },
        AssignmentOperator::ExponentiateAssign => Ir3Instruction::Exp { dst, lhs, rhs },
        AssignmentOperator::BitwiseAndAssign => Ir3Instruction::BitAnd { dst, lhs, rhs },
        AssignmentOperator::BitwiseOrAssign => Ir3Instruction::BitOr { dst, lhs, rhs },
        AssignmentOperator::BitwiseXorAssign => Ir3Instruction::BitXor { dst, lhs, rhs },
        AssignmentOperator::LeftShiftAssign => Ir3Instruction::Shl { dst, lhs, rhs },
        AssignmentOperator::RightShiftAssign => Ir3Instruction::Shr { dst, lhs, rhs },
        AssignmentOperator::UnsignedRightShiftAssign => Ir3Instruction::Ushr { dst, lhs, rhs },
        AssignmentOperator::LogicalAndAssign => Ir3Instruction::Move { dst, src: rhs },
        AssignmentOperator::LogicalOrAssign => Ir3Instruction::Move { dst, src: rhs },
        AssignmentOperator::NullishCoalescingAssign => Ir3Instruction::Move { dst, src: rhs },
    }
}

/// The binary operation a *non-logical* compound assignment applies to the
/// current value and the right-hand side (`a += b` -> `a = a + b`). Returns
/// `None` for a plain `Assign` (no combine) and for the short-circuiting logical
/// compound operators (`&&=`, `||=`, `??=`), which must be lowered through their
/// dedicated jump form before reaching a load-op-store site. This is the member-
/// target analogue of `lower_assign_op_to_ir3`'s per-operator dispatch, used to
/// combine a property's loaded current value with the RHS (bd-rmxao).
fn compound_assignment_binary_operator(operator: AssignmentOperator) -> Option<BinaryOperator> {
    match operator {
        AssignmentOperator::AddAssign => Some(BinaryOperator::Add),
        AssignmentOperator::SubtractAssign => Some(BinaryOperator::Subtract),
        AssignmentOperator::MultiplyAssign => Some(BinaryOperator::Multiply),
        AssignmentOperator::DivideAssign => Some(BinaryOperator::Divide),
        AssignmentOperator::RemainderAssign => Some(BinaryOperator::Remainder),
        AssignmentOperator::ExponentiateAssign => Some(BinaryOperator::Exponentiate),
        AssignmentOperator::LeftShiftAssign => Some(BinaryOperator::LeftShift),
        AssignmentOperator::RightShiftAssign => Some(BinaryOperator::RightShift),
        AssignmentOperator::UnsignedRightShiftAssign => Some(BinaryOperator::UnsignedRightShift),
        AssignmentOperator::BitwiseAndAssign => Some(BinaryOperator::BitwiseAnd),
        AssignmentOperator::BitwiseOrAssign => Some(BinaryOperator::BitwiseOr),
        AssignmentOperator::BitwiseXorAssign => Some(BinaryOperator::BitwiseXor),
        AssignmentOperator::Assign
        | AssignmentOperator::LogicalAndAssign
        | AssignmentOperator::LogicalOrAssign
        | AssignmentOperator::NullishCoalescingAssign => None,
    }
}

fn emit_exact_nested_capture_scope(
    ir3: &mut Ir3Module,
    function_binding_registers: &mut BTreeMap<BindingId, Reg>,
    function_capture_names: &BTreeMap<BindingId, String>,
    register_cursor: &mut Reg,
    registers: &mut StatementRegisters,
    names: &[String],
    (body_ids, outer_ids): (&[BindingId], &[BindingId]),
) -> Result<bool, LoweringPipelineError> {
    if names.len() != body_ids.len() || names.len() != outer_ids.len() {
        return Err(LoweringPipelineError::InvariantViolation {
            detail: "Nested function capture metadata lengths differ",
        });
    }
    if names.is_empty() {
        return Ok(false);
    }

    // Existing free-variable and child-capture names already identify live
    // scope cells. Reuse those cells directly when the nested spelling agrees;
    // materialize a temporary alias only when no matching runtime name exists.
    let mut sources = Vec::with_capacity(names.len());
    for (name, outer_id) in names.iter().zip(outer_ids.iter()) {
        let existing_runtime_name = function_capture_names.get(outer_id);
        if existing_runtime_name == Some(name) {
            continue;
        }
        let source = if is_cyclic_private_self_capture(name) {
            None
        } else if let Some(parent_runtime_name) = existing_runtime_name {
            let dst = alloc_register(register_cursor);
            let name_pool_index = push_constant(&mut ir3.constant_pool, parent_runtime_name);
            ir3.instructions.push(Ir3Instruction::LoadScoped {
                dst,
                name_pool_index,
            });
            Some(dst)
        } else {
            Some(
                *function_binding_registers
                    .entry(*outer_id)
                    .or_insert_with(|| registers.pin(*outer_id, register_cursor)),
            )
        };
        sources.push((name, source));
    }

    if sources.is_empty() {
        return Ok(false);
    }

    ir3.instructions.push(Ir3Instruction::PushScope);
    for (name, source) in sources {
        emit_temporary_capture_alias(ir3, name, source)?;
    }
    Ok(true)
}

/// Capture an arrow's defining call context in private scope cells. Nested
/// arrows copy the enclosing arrow's cells; arrows created by ordinary
/// functions read the live call frame exactly once at definition time.
fn emit_arrow_lexical_capture_scope(
    ir3: &mut Ir3Module,
    register_cursor: &mut Reg,
    usage: ArrowLexicalContextUsage,
    inherit_from_enclosing_arrow: bool,
) -> bool {
    if usage.is_empty() {
        return false;
    }

    ir3.instructions.push(Ir3Instruction::PushScope);
    for (used, name, direct_instruction) in [
        (usage.this_value, ARROW_LEXICAL_THIS_CAPTURE, 0_u8),
        (usage.new_target, ARROW_LEXICAL_NEW_TARGET_CAPTURE, 1_u8),
        (usage.super_value, ARROW_LEXICAL_SUPER_CAPTURE, 2_u8),
    ] {
        if !used {
            continue;
        }
        let src = alloc_register(register_cursor);
        let name_pool_index = push_constant(&mut ir3.constant_pool, name);
        if inherit_from_enclosing_arrow {
            ir3.instructions.push(Ir3Instruction::LoadScoped {
                dst: src,
                name_pool_index,
            });
        } else {
            match direct_instruction {
                0 => ir3.instructions.push(Ir3Instruction::LoadThis { dst: src }),
                1 => ir3
                    .instructions
                    .push(Ir3Instruction::LoadNewTarget { dst: src }),
                _ => ir3
                    .instructions
                    .push(Ir3Instruction::LoadSuper { dst: src }),
            }
        }
        ir3.instructions.push(Ir3Instruction::DeclareBinding {
            name_pool_index,
            kind: 0,
        });
        ir3.instructions.push(Ir3Instruction::StoreScoped {
            src,
            name_pool_index,
        });
    }
    true
}

fn validate_deferred_rest_parameter_abi(
    param_count: usize,
    rest_param_index: Option<u32>,
) -> Result<(), LoweringPipelineError> {
    let Some(rest_index) = rest_param_index else {
        return Ok(());
    };
    let arity =
        u32::try_from(param_count).map_err(|_| LoweringPipelineError::InvariantViolation {
            detail: "Function parameter count exceeds the IR3 positional ABI",
        })?;
    if rest_index.checked_add(1) != Some(arity) {
        return Err(LoweringPipelineError::InvariantViolation {
            detail: "Function rest metadata must identify the final positional parameter",
        });
    }
    Ok(())
}

pub fn lower_ir2_to_ir3(
    ir2: &Ir2Module,
) -> Result<LoweringPassResult<Ir3Module>, LoweringPipelineError> {
    lower_ir2_to_ir3_internal(ir2, None)
}

fn lower_ir2_to_ir3_internal(
    ir2: &Ir2Module,
    precomputed_ir2_hash: Option<ContentHash>,
) -> Result<LoweringPassResult<Ir3Module>, LoweringPipelineError> {
    verify_schema_version(&ir2.header).map_err(lowering_error_from_ir_error)?;
    verify_ir2_derived_constructor_schema(ir2).map_err(lowering_error_from_ir_error)?;
    verify_ir2_method_definition_schema(ir2).map_err(lowering_error_from_ir_error)?;
    verify_ir2_accessor_definition_schema(ir2).map_err(lowering_error_from_ir_error)?;
    verify_ir2_property_write_schema(ir2).map_err(lowering_error_from_ir_error)?;
    verify_ir2_generator_boundaries(ir2).map_err(lowering_error_from_ir_error)?;
    enum PendingJump {
        Unconditional {
            instruction_index: usize,
            label_id: u32,
        },
        Conditional {
            instruction_index: usize,
            label_id: u32,
        },
        JumpIfFalsy {
            truthy_skip_index: usize,
            falsy_jump_index: usize,
            label_id: u32,
        },
        IteratorDoneTarget {
            instruction_index: usize,
            label_id: u32,
        },
        TryCatch {
            instruction_index: usize,
            catch_label_id: u32,
            finally_label_id: Option<u32>,
        },
    }

    let ir2_hash = match precomputed_ir2_hash {
        Some(hash) => {
            debug_assert_eq!(
                hash,
                ir2.content_hash(),
                "precomputed IR2 content hash must match ir2.content_hash()"
            );
            hash
        }
        None => ir2.content_hash(),
    };
    let mut ir3 = Ir3Module::new(ir2_hash, ir2.header.source_label.clone());
    ir3.header.schema_version = ir2.header.schema_version;
    // Register 0 is the module's reserved completion-value slot: the baseline
    // interpreter returns `read_reg(0)` when execution falls off the end of the
    // instruction stream (Halt), and module-level `Return` lowers to
    // `Return { value: 0 }`. The expression-statement `Pop` handler keeps r0
    // fresh by emitting `Move { dst: 0, src: <value> }`. Binding/temporary
    // allocation must therefore start at register 1 — if it started at 0 the
    // first-declared binding (e.g. a top-level `function` closure) would be
    // pinned to r0 and then silently clobbered by every later expression-
    // statement Pop, breaking any call that reads that binding inside a loop
    // (bd-fqlfw.2.11.1: "expected function, got boolean").
    let mut register_cursor: Reg = 1;
    let mut binding_registers = BTreeMap::<BindingId, Reg>::new();
    // IR2 is the authoritative capability declaration boundary. Rebuilding
    // this set from only IR3 HostCall instructions silently dropped declared
    // non-HostCall effects such as `ImportModule` (`module.import`). Preserve
    // the complete IR2 set, then union in any guards/capabilities synthesized
    // while lowering deferred bodies.
    let mut required_capabilities = ir2
        .required_capabilities
        .iter()
        .map(|capability| capability.0.clone())
        .collect::<BTreeSet<_>>();
    let mut value_stack: Vec<Reg> = Vec::new();
    let mut label_targets = BTreeMap::<u32, u32>::new();
    let mut iterator_cleanup_labels = BTreeMap::<u32, Reg>::new();
    let mut pending_jumps = Vec::<PendingJump>::new();
    let mut catch_entry_labels = BTreeSet::<u32>::new();
    let explicit_finally_entry_labels = ir2
        .ops
        .windows(2)
        .filter_map(|pair| match (&pair[0].inner, &pair[1].inner) {
            (Ir1Op::Label { id }, Ir1Op::EnterFinally) => Some(*id),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    // Deferred function bodies retain their own binding-id namespace and exact
    // local lexical metadata. A named carrier keeps nested enqueue sites from
    // silently swapping fields as this contract evolves.
    // After the main code + Halt, each body is lowered into the instruction
    // stream and registered in function_table.  Index 0 is reserved for main.
    struct DeferredFunction<'a> {
        // Every carrier below borrows from immutable IR2 except `free_vars`
        // (resolved runtime capture names), avoiding quadratic O(depth * size)
        // clones of nested function bodies when deferring IR3 emission
        // (bd-qzf31).
        body_ops: &'a [Ir1Op],
        param_names: &'a [String],
        name: Option<&'a str>,
        free_vars: Vec<String>,
        free_var_ids: &'a [BindingId],
        local_lexical_bindings: &'a [ResolvedBinding],
        is_generator: bool,
        is_arrow: bool,
        arrow_lexical_context: ArrowLexicalContextUsage,
        rest_param_index: Option<u32>,
    }
    let mut deferred_functions = Vec::<DeferredFunction<'_>>::new();

    // Build name→BindingId lookup from the module's scope tree so the
    // IR3 lowering can resolve free-variable names to register indices.
    let mut name_to_binding_id = BTreeMap::<String, BindingId>::new();
    let mut binding_id_to_name = BTreeMap::<BindingId, String>::new();
    let mut binding_id_to_kind = BTreeMap::<BindingId, BindingKind>::new();
    for scope in &ir2.scopes {
        for binding in &scope.bindings {
            name_to_binding_id
                .entry(binding.name.clone())
                .or_insert(binding.binding_id);
            binding_id_to_name
                .entry(binding.binding_id)
                .or_insert(binding.name.clone());
            binding_id_to_kind
                .entry(binding.binding_id)
                .or_insert(binding.kind);
        }
    }
    let top_level_declared_binding_ids = ir2
        .ops
        .iter()
        .filter_map(|op| match &op.inner {
            Ir1Op::StoreBinding { binding_id } | Ir1Op::DeclareFunction { binding_id, .. } => {
                Some(*binding_id)
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let is_commonjs = Path::new(&ir2.header.source_label)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("cjs"))
        .unwrap_or(false);
    if is_commonjs {
        // CommonJS exposes `require` and `module.require` as first-class
        // callable values rather than HostCall IR instructions. Declare that
        // executable surface explicitly so policy cannot mistake the absence
        // of a HostCall for the absence of module-load authority.
        required_capabilities.insert("module_load".to_string());
    }
    let mut scoped_binding_ids = BTreeSet::<BindingId>::new();
    if is_commonjs {
        if let Some(binding_id) = name_to_binding_id.get("require") {
            scoped_binding_ids.insert(*binding_id);
        }
        if let Some(binding_id) = name_to_binding_id.get("module") {
            scoped_binding_ids.insert(*binding_id);
        }
        if let Some(binding_id) = name_to_binding_id.get("exports") {
            scoped_binding_ids.insert(*binding_id);
        }
        if let Some(binding_id) = name_to_binding_id.get("__filename") {
            scoped_binding_ids.insert(*binding_id);
        }
        if let Some(binding_id) = name_to_binding_id.get("__dirname") {
            scoped_binding_ids.insert(*binding_id);
        }
    }
    let injected_scope_binding_ids = scoped_binding_ids.clone();

    // Bindings captured from module code must live in one persistent scope
    // cell. Capture metadata carries the exact outer id, so same-spelled
    // bindings from different lexical scopes remain distinct.
    let shared_top_level_capture_names_by_id: BTreeMap<BindingId, String> = ir2
        .ops
        .iter()
        .flat_map(|op| match &op.inner {
            Ir1Op::CreateFunction {
                free_vars,
                free_var_outer_ids,
                ..
            }
            | Ir1Op::DeclareFunction {
                free_vars,
                free_var_outer_ids,
                ..
            } => free_vars
                .iter()
                .cloned()
                .zip(free_var_outer_ids.iter().copied())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .filter_map(|(name, binding_id)| {
            (!injected_scope_binding_ids.contains(&binding_id)
                && binding_id_to_name.get(&binding_id) == Some(&name))
            .then(|| (binding_id, lexical_capture_cell_name(&name, binding_id)))
        })
        .collect();
    scoped_binding_ids.extend(shared_top_level_capture_names_by_id.keys().copied());
    let main_capture_scope_pushed = !shared_top_level_capture_names_by_id.is_empty();
    if main_capture_scope_pushed {
        ir3.instructions.push(Ir3Instruction::PushScope);
        for (binding_id, name) in &shared_top_level_capture_names_by_id {
            let pool_idx = push_constant(&mut ir3.constant_pool, name);
            ir3.instructions.push(Ir3Instruction::DeclareBinding {
                name_pool_index: pool_idx,
                kind: if top_level_declared_binding_ids.contains(binding_id) {
                    binding_id_to_kind
                        .get(binding_id)
                        .copied()
                        .map(runtime_binding_kind_code)
                        .unwrap_or(0)
                } else {
                    0
                },
            });
        }
    }

    let mut registers = StatementRegisters::plan(
        &mut register_cursor,
        ir2.ops
            .iter()
            .filter(|op| op.effect != EffectBoundary::HostcallEffect)
            .map(|op| &op.inner),
        |id| !scoped_binding_ids.contains(id),
    );
    for op in &ir2.ops {
        if matches!(op.effect, EffectBoundary::HostcallEffect) {
            let capability = op
                .required_capability
                .clone()
                .unwrap_or_else(|| CapabilityTag("hostcall.invoke".to_string()));

            // Reconstruct logic for HostCall intercept.
            // Calls pop the callee + args; hostcalls pop only the args.
            let (start_reg, arg_count) = match &op.inner {
                Ir1Op::Call { arg_count } => {
                    let count = *arg_count;
                    let mut args = Vec::new();
                    for _ in 0..count {
                        args.push(value_stack.pop().unwrap_or(0));
                    }
                    args.reverse();
                    let _callee = value_stack.pop().unwrap_or(0); // Pop callee, not used for HostCall cap
                    let start = register_cursor;
                    for arg_reg in args {
                        let dst = alloc_register(&mut register_cursor);
                        ir3.instructions
                            .push(Ir3Instruction::Move { dst, src: arg_reg });
                    }
                    (start, count)
                }
                Ir1Op::HostCall { arg_count, .. } => {
                    let count = *arg_count;
                    let mut args = Vec::new();
                    for _ in 0..count {
                        args.push(value_stack.pop().unwrap_or(0));
                    }
                    args.reverse();
                    let start = register_cursor;
                    for arg_reg in args {
                        let dst = alloc_register(&mut register_cursor);
                        ir3.instructions
                            .push(Ir3Instruction::Move { dst, src: arg_reg });
                    }
                    (start, count)
                }
                _ => {
                    let hostcall_arg = value_stack.pop().unwrap_or(0);
                    let start = alloc_register(&mut register_cursor);
                    ir3.instructions.push(Ir3Instruction::Move {
                        dst: start,
                        src: hostcall_arg,
                    });
                    (start, 1)
                }
            };

            if flow_requires_runtime_check(op.flow.as_ref(), &capability) {
                required_capabilities.insert(IFC_RUNTIME_GUARD_CAPABILITY.to_string());
                let guard_dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::HostCall {
                    capability: CapabilityTag(IFC_RUNTIME_GUARD_CAPABILITY.to_string()),
                    args: RegRange {
                        start: start_reg,
                        count: arg_count,
                    },
                    dst: guard_dst,
                });
            }
            required_capabilities.insert(capability.0.clone());
            let dst = alloc_register(&mut register_cursor);
            ir3.instructions.push(Ir3Instruction::HostCall {
                capability,
                args: RegRange {
                    start: start_reg,
                    count: arg_count,
                },
                dst,
            });
            value_stack.push(dst);
            continue;
        }

        match &op.inner {
            Ir1Op::LoadLiteral { value } => {
                let dst = alloc_register(&mut register_cursor);
                lower_literal_to_ir3(value, dst, &mut ir3.instructions, &mut ir3.constant_pool);
                value_stack.push(dst);
            }
            Ir1Op::LoadBinding { binding_id } => {
                if scoped_binding_ids.contains(binding_id) {
                    let name = shared_top_level_capture_names_by_id
                        .get(binding_id)
                        .cloned()
                        .or_else(|| binding_id_to_name.get(binding_id).cloned())
                        .unwrap_or_else(|| format!("__binding_{binding_id}"));
                    let dst = alloc_register(&mut register_cursor);
                    let pool_index = push_constant(&mut ir3.constant_pool, &name);
                    ir3.instructions.push(Ir3Instruction::LoadScoped {
                        dst,
                        name_pool_index: pool_index,
                    });
                    value_stack.push(dst);
                } else {
                    let source_reg = *binding_registers
                        .entry(*binding_id)
                        .or_insert_with(|| registers.pin(*binding_id, &mut register_cursor));
                    let dst = alloc_register(&mut register_cursor);
                    ir3.instructions.push(Ir3Instruction::Move {
                        dst,
                        src: source_reg,
                    });
                    value_stack.push(dst);
                }
            }
            Ir1Op::StoreBinding { binding_id } => {
                let src = value_stack.pop().unwrap_or(0);
                if scoped_binding_ids.contains(binding_id) {
                    let name = shared_top_level_capture_names_by_id
                        .get(binding_id)
                        .cloned()
                        .or_else(|| binding_id_to_name.get(binding_id).cloned())
                        .unwrap_or_else(|| format!("__binding_{binding_id}"));
                    let pool_index = push_constant(&mut ir3.constant_pool, &name);
                    let initializes_shared_lexical = shared_top_level_capture_names_by_id
                        .contains_key(binding_id)
                        && top_level_declared_binding_ids.contains(binding_id)
                        && binding_id_to_kind
                            .get(binding_id)
                            .copied()
                            .is_some_and(binding_requires_runtime_initialization);
                    if initializes_shared_lexical {
                        ir3.instructions.push(Ir3Instruction::InitBinding {
                            name_pool_index: pool_index,
                            src,
                        });
                    } else {
                        ir3.instructions.push(Ir3Instruction::StoreScoped {
                            src,
                            name_pool_index: pool_index,
                        });
                    }
                    value_stack.push(src);
                } else {
                    let dst = *binding_registers
                        .entry(*binding_id)
                        .or_insert_with(|| registers.pin(*binding_id, &mut register_cursor));
                    ir3.instructions.push(Ir3Instruction::Move { dst, src });
                    value_stack.push(dst);
                }
            }
            Ir1Op::Call { arg_count } => {
                let count = *arg_count as usize;
                // Stack layout: [..., callee, arg0, arg1, ...]; we pop `count`
                // args plus the callee, so `count + 1` slots must be present.
                if count.saturating_add(1) > value_stack.len() {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in Call",
                    });
                }
                let mut args = Vec::with_capacity(count);
                for _ in 0..count {
                    args.push(value_stack.pop().unwrap_or(0));
                }
                args.reverse();
                let callee = value_stack.pop().unwrap_or(0);

                let start_reg = register_cursor;
                for arg_reg in args {
                    let dst = alloc_register(&mut register_cursor);
                    ir3.instructions
                        .push(Ir3Instruction::Move { dst, src: arg_reg });
                }

                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::Call {
                    callee,
                    args: RegRange {
                        start: start_reg,
                        count: *arg_count,
                    },
                    dst,
                });
                value_stack.push(dst);
            }
            Ir1Op::CallMethod { arg_count } => {
                let count = *arg_count as usize;
                // Stack layout: [..., callee, receiver, arg0, arg1, ...]
                // Pop args first, then receiver, then callee, so `count + 2`
                // slots must be present.
                if count.saturating_add(2) > value_stack.len() {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in CallMethod",
                    });
                }
                let mut args = Vec::with_capacity(count);
                for _ in 0..count {
                    args.push(value_stack.pop().unwrap_or(0));
                }
                args.reverse();
                let receiver = value_stack.pop().unwrap_or(0);
                let callee = value_stack.pop().unwrap_or(0);

                let start_reg = register_cursor;
                for arg_reg in args {
                    let dst = alloc_register(&mut register_cursor);
                    ir3.instructions
                        .push(Ir3Instruction::Move { dst, src: arg_reg });
                }

                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::CallMethod {
                    receiver,
                    callee,
                    args: RegRange {
                        start: start_reg,
                        count: *arg_count,
                    },
                    dst,
                });
                value_stack.push(dst);
            }
            Ir1Op::ImportModule { specifier } => {
                let string_reg = alloc_register(&mut register_cursor);
                let pool_index = push_constant(&mut ir3.constant_pool, specifier.clone());
                ir3.instructions.push(Ir3Instruction::LoadStr {
                    dst: string_reg,
                    pool_index,
                });
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::ImportModule {
                    specifier: string_reg,
                    dst,
                });
                value_stack.push(dst);
            }
            Ir1Op::ExportBinding { name, .. } => {
                let src = value_stack.pop().unwrap_or(0);
                let pool_index = push_constant(&mut ir3.constant_pool, name);
                ir3.instructions.push(Ir3Instruction::ExportBinding {
                    name_pool_index: pool_index,
                    src,
                });
                value_stack.push(src);
            }
            Ir1Op::Await => {
                return Err(unsupported_frontier_expression_error(
                    "top_level_await",
                    "FE-LOWER-TOP-LEVEL-AWAIT-0001",
                    "core.async_module_evaluation",
                    "top-level await requires asynchronous module evaluation",
                    None,
                ));
            }
            Ir1Op::AsyncFunctionStart => {
                return Err(LoweringPipelineError::InvariantViolation {
                    detail: "AsyncFunctionStart is only valid at the start of a function body",
                });
            }
            Ir1Op::GeneratorBodyStart => {
                ir3.instructions.push(Ir3Instruction::GeneratorBodyStart);
            }
            Ir1Op::Yield { delegate } => {
                let value_reg = value_stack.pop().unwrap_or(0);
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::Yield {
                    value: value_reg,
                    delegate: *delegate,
                    resume_dst: dst,
                });
                value_stack.push(dst);
            }
            Ir1Op::Return => {
                // The main loop only processes module-level Returns
                // (function body Returns are handled in the deferred
                // function loop).  At module level the completion value
                // is always in register 0 (kept up-to-date by Pop),
                // so use register 0 regardless of value_stack state
                // which may be stale after control flow (switch, if).
                let _discard = value_stack.pop();
                ir3.instructions.push(Ir3Instruction::Return { value: 0 });
            }
            Ir1Op::Nop | Ir1Op::Pop => {
                let register = value_stack.pop().unwrap_or(0);
                if matches!(op.inner, Ir1Op::Pop) {
                    // Expression-statement completion: move the discarded
                    // value into register 0 so the interpreter returns it as
                    // the script completion value when execution falls off
                    // the end of the instruction stream.
                    ir3.instructions.push(Ir3Instruction::Move {
                        dst: 0,
                        src: register,
                    });
                    if value_stack.is_empty() && iterator_cleanup_labels.is_empty() {
                        registers.finish_statement(&mut register_cursor);
                    }
                } else {
                    ir3.instructions.push(Ir3Instruction::Move {
                        dst: register,
                        src: register,
                    });
                    value_stack.push(register);
                }
            }
            Ir1Op::BeginTry {
                catch_label,
                finally_label,
            } => {
                // Only mark as catch-entry when there is a real catch handler
                // (i.e., catch_label != finally_label).  For try/finally without
                // catch, exceptions go directly to the finally block and
                // EnterCatch must NOT be emitted — it would consume the pending
                // exception before EndFinally can re-throw it.
                if finally_label.as_ref() != Some(catch_label)
                    && !explicit_finally_entry_labels.contains(catch_label)
                {
                    catch_entry_labels.insert(*catch_label);
                }
                let instr_idx = ir3.instructions.len();
                ir3.instructions.push(Ir3Instruction::BeginTry {
                    catch_target: 0,
                    finally_target: None,
                });
                pending_jumps.push(PendingJump::TryCatch {
                    instruction_index: instr_idx,
                    catch_label_id: *catch_label,
                    finally_label_id: *finally_label,
                });
            }
            Ir1Op::EndTry => {
                ir3.instructions.push(Ir3Instruction::EndTry);
            }
            Ir1Op::EnterFinally => {
                ir3.instructions.push(Ir3Instruction::EnterFinally);
            }
            Ir1Op::EndFinally => {
                ir3.instructions.push(Ir3Instruction::EndFinally);
            }
            Ir1Op::DiscardAbruptCompletion => {
                ir3.instructions
                    .push(Ir3Instruction::DiscardAbruptCompletion);
            }
            Ir1Op::BinaryOp { operator } => {
                let rhs = value_stack.pop().unwrap_or(0);
                let lhs = value_stack.pop().unwrap_or(0);
                let dst = alloc_register(&mut register_cursor);
                let instr = match operator {
                    BinaryOperator::Add => Ir3Instruction::Add { dst, lhs, rhs },
                    BinaryOperator::Subtract => Ir3Instruction::Sub { dst, lhs, rhs },
                    BinaryOperator::Multiply => Ir3Instruction::Mul { dst, lhs, rhs },
                    BinaryOperator::Divide => Ir3Instruction::Div { dst, lhs, rhs },
                    BinaryOperator::Remainder => Ir3Instruction::Mod { dst, lhs, rhs },
                    BinaryOperator::Exponentiate => Ir3Instruction::Exp { dst, lhs, rhs },
                    BinaryOperator::LessThan => Ir3Instruction::Lt { dst, lhs, rhs },
                    BinaryOperator::LessThanOrEqual => Ir3Instruction::Lte { dst, lhs, rhs },
                    BinaryOperator::GreaterThan => Ir3Instruction::Gt { dst, lhs, rhs },
                    BinaryOperator::GreaterThanOrEqual => Ir3Instruction::Gte { dst, lhs, rhs },
                    BinaryOperator::Equal => Ir3Instruction::Eq { dst, lhs, rhs },
                    BinaryOperator::StrictEqual => Ir3Instruction::StrictEq { dst, lhs, rhs },
                    BinaryOperator::NotEqual => Ir3Instruction::NotEq { dst, lhs, rhs },
                    BinaryOperator::StrictNotEqual => Ir3Instruction::StrictNotEq { dst, lhs, rhs },
                    BinaryOperator::BitwiseAnd => Ir3Instruction::BitAnd { dst, lhs, rhs },
                    BinaryOperator::BitwiseOr => Ir3Instruction::BitOr { dst, lhs, rhs },
                    BinaryOperator::BitwiseXor => Ir3Instruction::BitXor { dst, lhs, rhs },
                    BinaryOperator::LeftShift => Ir3Instruction::Shl { dst, lhs, rhs },
                    BinaryOperator::RightShift => Ir3Instruction::Shr { dst, lhs, rhs },
                    BinaryOperator::UnsignedRightShift => Ir3Instruction::Ushr { dst, lhs, rhs },
                    BinaryOperator::Instanceof => Ir3Instruction::InstanceOf { dst, lhs, rhs },
                    BinaryOperator::In => Ir3Instruction::InOp { dst, lhs, rhs },
                    BinaryOperator::LogicalAnd
                    | BinaryOperator::LogicalOr
                    | BinaryOperator::NullishCoalescing => {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "logical operators must be short-circuit lowered before IR3",
                        });
                    }
                };
                ir3.instructions.push(instr);
                value_stack.push(dst);
            }
            Ir1Op::UnaryOp { operator } => {
                let src = value_stack.pop().unwrap_or(0);
                let dst = alloc_register(&mut register_cursor);
                let instr = match operator {
                    UnaryOperator::Negate => Ir3Instruction::UnaryNeg { dst, src },
                    UnaryOperator::BitwiseNot => Ir3Instruction::BitNot { dst, src },
                    UnaryOperator::LogicalNot => Ir3Instruction::LogicalNot { dst, src },
                    UnaryOperator::Typeof => Ir3Instruction::TypeOf { dst, src },
                    UnaryOperator::Void => Ir3Instruction::Void { dst, src },
                    UnaryOperator::Delete => {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "delete must lower through delete_property or literal-true path before IR3",
                        });
                    }
                    UnaryOperator::UnaryPlus => Ir3Instruction::UnaryPlus { dst, src },
                };
                ir3.instructions.push(instr);
                value_stack.push(dst);
            }
            Ir1Op::AssignOp {
                binding_id,
                operator,
            } => {
                if scoped_binding_ids.contains(binding_id) {
                    let src = value_stack.pop().unwrap_or(0);
                    let name = shared_top_level_capture_names_by_id
                        .get(binding_id)
                        .cloned()
                        .or_else(|| binding_id_to_name.get(binding_id).cloned())
                        .unwrap_or_else(|| format!("__binding_{binding_id}"));
                    let pool_index = push_constant(&mut ir3.constant_pool, &name);
                    let result = if *operator == AssignmentOperator::Assign {
                        ir3.instructions.push(Ir3Instruction::StoreScoped {
                            src,
                            name_pool_index: pool_index,
                        });
                        src
                    } else if matches!(
                        operator,
                        AssignmentOperator::LogicalAndAssign
                            | AssignmentOperator::LogicalOrAssign
                            | AssignmentOperator::NullishCoalescingAssign
                    ) {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "logical compound assignments must be short-circuit lowered before IR3",
                        });
                    } else {
                        let lhs = alloc_register(&mut register_cursor);
                        ir3.instructions.push(Ir3Instruction::LoadScoped {
                            dst: lhs,
                            name_pool_index: pool_index,
                        });
                        let result = alloc_register(&mut register_cursor);
                        ir3.instructions
                            .push(lower_assign_op_to_ir3(*operator, result, lhs, src));
                        ir3.instructions.push(Ir3Instruction::StoreScoped {
                            src: result,
                            name_pool_index: pool_index,
                        });
                        result
                    };
                    value_stack.push(result);
                    continue;
                }
                let dst = *binding_registers
                    .entry(*binding_id)
                    .or_insert_with(|| registers.pin(*binding_id, &mut register_cursor));
                let src = value_stack.pop().unwrap_or(0);
                match operator {
                    AssignmentOperator::Assign => {
                        ir3.instructions.push(Ir3Instruction::Move { dst, src });
                    }
                    AssignmentOperator::AddAssign => {
                        ir3.instructions.push(Ir3Instruction::Add {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::SubtractAssign => {
                        ir3.instructions.push(Ir3Instruction::Sub {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::MultiplyAssign => {
                        ir3.instructions.push(Ir3Instruction::Mul {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::DivideAssign => {
                        ir3.instructions.push(Ir3Instruction::Div {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::RemainderAssign => {
                        ir3.instructions.push(Ir3Instruction::Mod {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::ExponentiateAssign => {
                        ir3.instructions.push(Ir3Instruction::Exp {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::LeftShiftAssign => {
                        ir3.instructions.push(Ir3Instruction::Shl {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::RightShiftAssign => {
                        ir3.instructions.push(Ir3Instruction::Shr {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::UnsignedRightShiftAssign => {
                        ir3.instructions.push(Ir3Instruction::Ushr {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::BitwiseAndAssign => {
                        ir3.instructions.push(Ir3Instruction::BitAnd {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::BitwiseOrAssign => {
                        ir3.instructions.push(Ir3Instruction::BitOr {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::BitwiseXorAssign => {
                        ir3.instructions.push(Ir3Instruction::BitXor {
                            dst,
                            lhs: dst,
                            rhs: src,
                        });
                    }
                    AssignmentOperator::LogicalAndAssign
                    | AssignmentOperator::LogicalOrAssign
                    | AssignmentOperator::NullishCoalescingAssign => {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "logical compound assignments must be short-circuit lowered before IR3",
                        });
                    }
                }
                value_stack.push(dst);
            }
            Ir1Op::Label { id } => {
                // Record the label target FIRST so that catch_target in
                // BeginTry points TO the EnterCatch instruction, not past it.
                let target = u32::try_from(ir3.instructions.len()).map_err(|_| {
                    LoweringPipelineError::InvariantViolation {
                        detail: "IR3 instruction stream exceeds addressable size",
                    }
                })?;
                if label_targets.insert(*id, target).is_some() {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "IR2 contains duplicate label ids",
                    });
                }
                // If this label is a catch handler entry, emit EnterCatch
                // so the runtime can provide the exception value.
                if catch_entry_labels.contains(id) {
                    let dst = alloc_register(&mut register_cursor);
                    ir3.instructions.push(Ir3Instruction::EnterCatch { dst });
                    value_stack.push(dst);
                }
                if iterator_cleanup_labels
                    .remove(id)
                    .is_some_and(|expected| value_stack.last() == Some(&expected))
                {
                    value_stack.pop();
                }
            }
            Ir1Op::Jump { label_id } => {
                let instruction_index = ir3.instructions.len();
                ir3.instructions.push(Ir3Instruction::Jump { target: 0 });
                pending_jumps.push(PendingJump::Unconditional {
                    instruction_index,
                    label_id: *label_id,
                });
            }
            Ir1Op::JumpIfFalsy { label_id } => {
                let cond = value_stack.pop().unwrap_or(0);
                let truthy_skip_index = ir3.instructions.len();
                ir3.instructions
                    .push(Ir3Instruction::JumpIf { cond, target: 0 });
                let falsy_jump_index = ir3.instructions.len();
                ir3.instructions.push(Ir3Instruction::Jump { target: 0 });
                pending_jumps.push(PendingJump::JumpIfFalsy {
                    truthy_skip_index,
                    falsy_jump_index,
                    label_id: *label_id,
                });
                value_stack.push(cond);
            }
            Ir1Op::JumpIfFalsyConsume { label_id } => {
                let cond = value_stack.pop().unwrap_or(0);
                let truthy_skip_index = ir3.instructions.len();
                ir3.instructions
                    .push(Ir3Instruction::JumpIf { cond, target: 0 });
                let falsy_jump_index = ir3.instructions.len();
                ir3.instructions.push(Ir3Instruction::Jump { target: 0 });
                pending_jumps.push(PendingJump::JumpIfFalsy {
                    truthy_skip_index,
                    falsy_jump_index,
                    label_id: *label_id,
                });
            }
            Ir1Op::JumpIfTruthy { label_id } => {
                let cond = value_stack.pop().unwrap_or(0);
                let instruction_index = ir3.instructions.len();
                ir3.instructions
                    .push(Ir3Instruction::JumpIf { cond, target: 0 });
                pending_jumps.push(PendingJump::Conditional {
                    instruction_index,
                    label_id: *label_id,
                });
            }
            Ir1Op::JumpIfNullish { label_id } => {
                let cond = value_stack.pop().unwrap_or(0);
                let instruction_index = ir3.instructions.len();
                ir3.instructions
                    .push(Ir3Instruction::JumpIfNullish { cond, target: 0 });
                pending_jumps.push(PendingJump::Conditional {
                    instruction_index,
                    label_id: *label_id,
                });
            }
            Ir1Op::GetProperty { key } | Ir1Op::GetPropertyWithReceiver { key } => {
                let receiver = matches!(&op.inner, Ir1Op::GetPropertyWithReceiver { .. })
                    .then(|| value_stack.pop().unwrap_or(0));
                let (obj, key_reg) = match key {
                    Ir1PropertyKey::Static(key) => {
                        let obj = value_stack.pop().unwrap_or(0);
                        let key_reg = alloc_register(&mut register_cursor);
                        let pool_index = push_constant(&mut ir3.constant_pool, key.clone());
                        ir3.instructions.push(Ir3Instruction::LoadStr {
                            dst: key_reg,
                            pool_index,
                        });
                        (obj, key_reg)
                    }
                    Ir1PropertyKey::Dynamic => {
                        let key_reg = value_stack.pop().unwrap_or(0);
                        let obj = value_stack.pop().unwrap_or(0);
                        (obj, key_reg)
                    }
                };
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(match receiver {
                    Some(receiver) => Ir3Instruction::GetPropertyWithReceiver {
                        obj,
                        key: key_reg,
                        receiver,
                        dst,
                    },
                    None => Ir3Instruction::GetProperty {
                        obj,
                        key: key_reg,
                        dst,
                    },
                });
                value_stack.push(dst);
            }
            Ir1Op::SetProperty { key }
            | Ir1Op::SetPropertyStrict { key }
            | Ir1Op::SetPropertyWithReceiver { key }
            | Ir1Op::SetPropertyWithReceiverStrict { key }
            | Ir1Op::DefineOwnProperty { key, .. } => {
                let receiver = matches!(
                    &op.inner,
                    Ir1Op::SetPropertyWithReceiver { .. }
                        | Ir1Op::SetPropertyWithReceiverStrict { .. }
                )
                .then(|| value_stack.pop().unwrap_or(0));
                let val = value_stack.pop().unwrap_or(0);
                let (obj, key_reg) = match key {
                    Ir1PropertyKey::Static(key) => {
                        let obj = value_stack.pop().unwrap_or(0);
                        let key_reg = alloc_register(&mut register_cursor);
                        let pool_index = push_constant(&mut ir3.constant_pool, key.clone());
                        ir3.instructions.push(Ir3Instruction::LoadStr {
                            dst: key_reg,
                            pool_index,
                        });
                        (obj, key_reg)
                    }
                    Ir1PropertyKey::Dynamic => {
                        let key_reg = value_stack.pop().unwrap_or(0);
                        let obj = value_stack.pop().unwrap_or(0);
                        (obj, key_reg)
                    }
                };
                ir3.instructions.push(lower_property_set_to_ir3(
                    &op.inner, obj, key_reg, val, receiver,
                ));
                value_stack.push(val);
            }
            Ir1Op::DefineMethod { key } | Ir1Op::DefineAccessor { key, .. } => {
                let func = value_stack.pop().unwrap_or(0);
                let (obj, key_reg) = match key {
                    Ir1PropertyKey::Static(key) => {
                        let obj = value_stack.pop().unwrap_or(0);
                        let key_reg = alloc_register(&mut register_cursor);
                        let pool_index = push_constant(&mut ir3.constant_pool, key.clone());
                        ir3.instructions.push(Ir3Instruction::LoadStr {
                            dst: key_reg,
                            pool_index,
                        });
                        (obj, key_reg)
                    }
                    Ir1PropertyKey::Dynamic => {
                        let key_reg = value_stack.pop().unwrap_or(0);
                        let obj = value_stack.pop().unwrap_or(0);
                        (obj, key_reg)
                    }
                };
                ir3.instructions.push(match &op.inner {
                    Ir1Op::DefineAccessor { kind, .. } => Ir3Instruction::DefineAccessor {
                        obj,
                        key: key_reg,
                        func,
                        kind: *kind,
                    },
                    _ => Ir3Instruction::DefineMethod {
                        obj,
                        key: key_reg,
                        func,
                    },
                });
                value_stack.push(obj);
            }
            Ir1Op::DeleteProperty { key } | Ir1Op::DeletePropertyStrict { key } => {
                let (obj, key_reg) = match key {
                    Ir1PropertyKey::Static(key) => {
                        let obj = value_stack.pop().unwrap_or(0);
                        let key_reg = alloc_register(&mut register_cursor);
                        let pool_index = push_constant(&mut ir3.constant_pool, key.clone());
                        ir3.instructions.push(Ir3Instruction::LoadStr {
                            dst: key_reg,
                            pool_index,
                        });
                        (obj, key_reg)
                    }
                    Ir1PropertyKey::Dynamic => {
                        let key_reg = value_stack.pop().unwrap_or(0);
                        let obj = value_stack.pop().unwrap_or(0);
                        (obj, key_reg)
                    }
                };
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions
                    .push(if matches!(&op.inner, Ir1Op::DeletePropertyStrict { .. }) {
                        Ir3Instruction::DeletePropertyStrict {
                            obj,
                            key: key_reg,
                            dst,
                        }
                    } else {
                        Ir3Instruction::DeleteProperty {
                            obj,
                            key: key_reg,
                            dst,
                        }
                    });
                value_stack.push(dst);
            }
            Ir1Op::NewArray { count } => {
                let cnt = *count as usize;
                if cnt > value_stack.len() {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in NewArray",
                    });
                }
                let mut elements = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    elements.push(value_stack.pop().unwrap_or(0));
                }
                elements.reverse();

                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::NewArray { dst });

                // ArrayCreate establishes an own length before defining its
                // elements. Ordinary property reads and native methods must
                // not infer this observable value from present index keys.
                let length_key = alloc_register(&mut register_cursor);
                let length_value = alloc_register(&mut register_cursor);
                let length_pool = push_constant(&mut ir3.constant_pool, "length");
                ir3.instructions.push(Ir3Instruction::LoadStr {
                    dst: length_key,
                    pool_index: length_pool,
                });
                ir3.instructions.push(Ir3Instruction::LoadInt {
                    dst: length_value,
                    value: i64::from(*count),
                });
                ir3.instructions.push(Ir3Instruction::SetProperty {
                    obj: dst,
                    key: length_key,
                    val: length_value,
                });

                for (i, val_reg) in elements.into_iter().enumerate() {
                    let key_str = i.to_string();
                    let key_reg = alloc_register(&mut register_cursor);
                    let pool_index = push_constant(&mut ir3.constant_pool, &key_str);
                    ir3.instructions.push(Ir3Instruction::LoadStr {
                        dst: key_reg,
                        pool_index,
                    });
                    ir3.instructions.push(Ir3Instruction::DefineOwnProperty {
                        obj: dst,
                        key: key_reg,
                        val: val_reg,
                        enumerable: true,
                        infer_name: false,
                        accessor_kind: None,
                    });
                }
                value_stack.push(dst);
            }
            Ir1Op::NewObject { count } => {
                let cnt = *count as usize;
                if cnt
                    .checked_mul(2)
                    .is_none_or(|needed| needed > value_stack.len())
                {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in NewObject",
                    });
                }
                let mut properties = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    let val = value_stack.pop().unwrap_or(0);
                    let key = value_stack.pop().unwrap_or(0);
                    properties.push((key, val));
                }
                properties.reverse();

                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::NewObject { dst });

                for (key_reg, val_reg) in properties {
                    ir3.instructions.push(Ir3Instruction::DefineOwnProperty {
                        obj: dst,
                        key: key_reg,
                        val: val_reg,
                        enumerable: true,
                        infer_name: false,
                        accessor_kind: None,
                    });
                }
                value_stack.push(dst);
            }
            Ir1Op::ArrayPush => {
                // Stack: [..., array, element] -> [..., array]
                let element = value_stack.pop().unwrap_or(0);
                let array = value_stack.pop().unwrap_or(0);
                ir3.instructions
                    .push(Ir3Instruction::ArrayPush { array, element });
                value_stack.push(array);
            }
            Ir1Op::ArraySlice => {
                // Stack: [..., array, start_index] -> [..., sliced_array]
                let start = value_stack.pop().unwrap_or(0);
                let array = value_stack.pop().unwrap_or(0);
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions
                    .push(Ir3Instruction::ArraySlice { array, start, dst });
                value_stack.push(dst);
            }
            Ir1Op::SpreadIntoArray => {
                // Stack: [..., array, iterable] -> [..., array]
                let iterable = value_stack.pop().unwrap_or(0);
                let array = value_stack.pop().unwrap_or(0);
                ir3.instructions
                    .push(Ir3Instruction::SpreadIntoArray { array, iterable });
                value_stack.push(array);
            }
            Ir1Op::SpreadIntoObject => {
                // Stack: [..., target, source] -> [..., target]
                let source = value_stack.pop().unwrap_or(0);
                let target = value_stack.pop().unwrap_or(0);
                ir3.instructions
                    .push(Ir3Instruction::SpreadIntoObject { target, source });
                value_stack.push(target);
            }
            Ir1Op::CopyDataProperties { excluded_count } => {
                // Stack: [..., target, source, excluded...] -> [..., target].
                // Materialize exclusions into a contiguous range so arbitrary
                // valid IR1 producers do not have to pre-allocate one.
                let excluded_len = *excluded_count as usize;
                if excluded_len
                    .checked_add(2)
                    .is_none_or(|needed| needed > value_stack.len())
                {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in CopyDataProperties",
                    });
                }
                let mut excluded_regs = Vec::with_capacity(excluded_len);
                for _ in 0..excluded_len {
                    excluded_regs.push(value_stack.pop().unwrap_or(0));
                }
                excluded_regs.reverse();
                let source = value_stack.pop().unwrap_or(0);
                let target = value_stack.pop().unwrap_or(0);
                let excluded_start = register_cursor;
                for src in excluded_regs {
                    let dst = alloc_register(&mut register_cursor);
                    ir3.instructions.push(Ir3Instruction::Move { dst, src });
                }
                let value_dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::CopyDataProperties {
                    target,
                    source,
                    excluded: RegRange {
                        start: excluded_start,
                        count: *excluded_count,
                    },
                    value_dst,
                });
                value_stack.push(target);
            }
            Ir1Op::Throw => {
                let value = value_stack.pop().unwrap_or(0);
                ir3.instructions.push(Ir3Instruction::Throw { value });
            }
            Ir1Op::LoadThis => {
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::LoadThis { dst });
                value_stack.push(dst);
            }
            Ir1Op::LoadNewTarget => {
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::LoadNewTarget { dst });
                value_stack.push(dst);
            }
            Ir1Op::LoadSuper => {
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::LoadSuper { dst });
                value_stack.push(dst);
            }
            Ir1Op::DeclareFunction {
                binding_id,
                name,
                param_names,
                body_ops,
                free_vars,
                free_var_ids,
                free_var_outer_ids,
                local_lexical_bindings,
                is_generator,
                rest_param_index,
                ..
            } => {
                if free_vars.len() != free_var_ids.len()
                    || free_vars.len() != free_var_outer_ids.len()
                {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Function capture metadata lengths differ",
                    });
                }
                let dst = *binding_registers
                    .entry(*binding_id)
                    .or_insert_with(|| registers.pin(*binding_id, &mut register_cursor));
                let runtime_free_vars: Vec<String> = free_vars
                    .iter()
                    .zip(free_var_outer_ids.iter())
                    .map(|(name, outer_id)| {
                        shared_top_level_capture_names_by_id
                            .get(outer_id)
                            .cloned()
                            .unwrap_or_else(|| name.clone())
                    })
                    .collect();
                let temp_free_vars: Vec<(&String, &BindingId)> = runtime_free_vars
                    .iter()
                    .zip(free_var_outer_ids.iter())
                    .filter(|(runtime_name, outer_id)| {
                        shared_top_level_capture_names_by_id.get(outer_id) != Some(*runtime_name)
                            && !(injected_scope_binding_ids.contains(outer_id)
                                && binding_id_to_name.get(outer_id) == Some(*runtime_name))
                    })
                    .collect();
                {
                    // If the function has free variables, put the current
                    // scope's bindings onto the scope chain so
                    // CreateClosure can capture them.
                    let pushed_temp_scope = !temp_free_vars.is_empty();
                    if pushed_temp_scope {
                        ir3.instructions.push(Ir3Instruction::PushScope);
                        for (fv, outer_binding_id) in &temp_free_vars {
                            emit_temporary_capture_alias(
                                &mut ir3,
                                fv,
                                binding_registers.get(outer_binding_id).copied(),
                            )?;
                        }
                    }
                    let function_index = deferred_functions.len() as u32 + 1;
                    deferred_functions.push(DeferredFunction {
                        body_ops: body_ops.as_slice(),
                        param_names: param_names.as_slice(),
                        name: Some(name.as_str()),
                        free_vars: runtime_free_vars,
                        free_var_ids: free_var_ids.as_slice(),
                        local_lexical_bindings: local_lexical_bindings
                            .as_deref()
                            .map_or(&[][..], Vec::as_slice),
                        is_generator: *is_generator,
                        is_arrow: false,
                        arrow_lexical_context: ArrowLexicalContextUsage::default(),
                        rest_param_index: *rest_param_index,
                    });
                    if *is_generator && is_async_function_body(body_ops) {
                        ir3.instructions.push(Ir3Instruction::CreateAsyncGenerator {
                            dst,
                            function_index,
                            capture_count: free_vars.len() as u32,
                        });
                    } else if *is_generator {
                        ir3.instructions.push(Ir3Instruction::CreateGenerator {
                            dst,
                            function_index,
                            capture_count: free_vars.len() as u32,
                        });
                    } else if is_async_function_body(body_ops) {
                        ir3.instructions.push(Ir3Instruction::CreateAsyncFunction {
                            dst,
                            function_index,
                            capture_count: free_vars.len() as u32,
                        });
                    } else {
                        ir3.instructions.push(Ir3Instruction::CreateClosure {
                            dst,
                            function_index,
                            capture_count: free_vars.len() as u32,
                        });
                    }
                    if let Some(runtime_name) = shared_top_level_capture_names_by_id.get(binding_id)
                    {
                        let pool_idx = push_constant(&mut ir3.constant_pool, runtime_name);
                        if binding_id_to_kind.get(binding_id).is_some_and(|kind| {
                            matches!(kind, BindingKind::Let | BindingKind::Const)
                        }) {
                            ir3.instructions.push(Ir3Instruction::InitBinding {
                                src: dst,
                                name_pool_index: pool_idx,
                            });
                        } else {
                            ir3.instructions.push(Ir3Instruction::StoreScoped {
                                src: dst,
                                name_pool_index: pool_idx,
                            });
                        }
                    }
                    if pushed_temp_scope {
                        ir3.instructions.push(Ir3Instruction::PopScope);
                    }
                }
                value_stack.push(dst);
            }
            Ir1Op::CreateFunction {
                name,
                param_names,
                body_ops,
                free_vars,
                free_var_ids,
                free_var_outer_ids,
                local_lexical_bindings,
                is_generator,
                is_arrow,
                rest_param_index,
            } => {
                if free_vars.len() != free_var_ids.len()
                    || free_vars.len() != free_var_outer_ids.len()
                {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Function capture metadata lengths differ",
                    });
                }
                let dst = alloc_register(&mut register_cursor);
                let runtime_free_vars: Vec<String> = free_vars
                    .iter()
                    .zip(free_var_outer_ids.iter())
                    .map(|(name, outer_id)| {
                        shared_top_level_capture_names_by_id
                            .get(outer_id)
                            .cloned()
                            .unwrap_or_else(|| name.clone())
                    })
                    .collect();
                let temp_free_vars: Vec<(&String, &BindingId)> = runtime_free_vars
                    .iter()
                    .zip(free_var_outer_ids.iter())
                    .filter(|(runtime_name, outer_id)| {
                        shared_top_level_capture_names_by_id.get(outer_id) != Some(*runtime_name)
                            && !(injected_scope_binding_ids.contains(outer_id)
                                && binding_id_to_name.get(outer_id) == Some(*runtime_name))
                    })
                    .collect();
                // If the function has free variables, put them on the
                // scope chain before capturing.
                let pushed_temp_scope = !temp_free_vars.is_empty();
                if pushed_temp_scope {
                    ir3.instructions.push(Ir3Instruction::PushScope);
                    for (fv, outer_binding_id) in &temp_free_vars {
                        emit_temporary_capture_alias(
                            &mut ir3,
                            fv,
                            binding_registers.get(outer_binding_id).copied(),
                        )?;
                    }
                }
                let function_index = deferred_functions.len() as u32 + 1;
                let arrow_lexical_context = if *is_arrow {
                    arrow_lexical_context_usage(body_ops)
                } else {
                    ArrowLexicalContextUsage::default()
                };
                deferred_functions.push(DeferredFunction {
                    body_ops: body_ops.as_slice(),
                    param_names: param_names.as_slice(),
                    name: name.as_deref(),
                    free_vars: runtime_free_vars,
                    free_var_ids: free_var_ids.as_slice(),
                    local_lexical_bindings: local_lexical_bindings
                        .as_deref()
                        .map_or(&[][..], Vec::as_slice),
                    is_generator: *is_generator,
                    is_arrow: *is_arrow,
                    arrow_lexical_context,
                    rest_param_index: *rest_param_index,
                });
                let pushed_arrow_lexical_scope = emit_arrow_lexical_capture_scope(
                    &mut ir3,
                    &mut register_cursor,
                    arrow_lexical_context,
                    false,
                );
                if *is_generator && is_async_function_body(body_ops) {
                    ir3.instructions.push(Ir3Instruction::CreateAsyncGenerator {
                        dst,
                        function_index,
                        capture_count: free_vars.len() as u32,
                    });
                } else if *is_generator {
                    ir3.instructions.push(Ir3Instruction::CreateGenerator {
                        dst,
                        function_index,
                        capture_count: free_vars.len() as u32,
                    });
                } else if is_async_function_body(body_ops) {
                    ir3.instructions.push(Ir3Instruction::CreateAsyncFunction {
                        dst,
                        function_index,
                        capture_count: free_vars.len() as u32,
                    });
                } else {
                    ir3.instructions.push(Ir3Instruction::CreateClosure {
                        dst,
                        function_index,
                        capture_count: free_vars.len() as u32,
                    });
                }
                if pushed_arrow_lexical_scope {
                    ir3.instructions.push(Ir3Instruction::PopScope);
                }
                if pushed_temp_scope {
                    ir3.instructions.push(Ir3Instruction::PopScope);
                }
                value_stack.push(dst);
            }
            Ir1Op::ForInInit => {
                let src = value_stack
                    .pop()
                    .ok_or(LoweringPipelineError::InvariantViolation {
                        detail: "ForInInit requires an object register on the value stack",
                    })?;
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions
                    .push(Ir3Instruction::ForInInit { src, dst });
                value_stack.push(dst);
            }
            Ir1Op::ForOfInit => {
                let src = value_stack
                    .pop()
                    .ok_or(LoweringPipelineError::InvariantViolation {
                        detail: "ForOfInit requires an iterable register on the value stack",
                    })?;
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions
                    .push(Ir3Instruction::ForOfInit { src, dst });
                value_stack.push(dst);
            }
            Ir1Op::ForInNext { done_label } => {
                let iterator = value_stack.last().copied().ok_or(
                    LoweringPipelineError::InvariantViolation {
                        detail: "ForInNext requires an active iterator register on the value stack",
                    },
                )?;
                let value_dst = alloc_register(&mut register_cursor);
                let instruction_index = ir3.instructions.len();
                ir3.instructions.push(Ir3Instruction::ForInNext {
                    iterator,
                    value_dst,
                    done_target: 0,
                });
                pending_jumps.push(PendingJump::IteratorDoneTarget {
                    instruction_index,
                    label_id: *done_label,
                });
                iterator_cleanup_labels
                    .entry(*done_label)
                    .or_insert(iterator);
                value_stack.push(value_dst);
            }
            Ir1Op::ForOfNext { done_label } => {
                let iterator = value_stack.last().copied().ok_or(
                    LoweringPipelineError::InvariantViolation {
                        detail: "ForOfNext requires an active iterator register on the value stack",
                    },
                )?;
                let value_dst = alloc_register(&mut register_cursor);
                let instruction_index = ir3.instructions.len();
                ir3.instructions.push(Ir3Instruction::ForOfNext {
                    iterator,
                    value_dst,
                    done_target: 0,
                });
                pending_jumps.push(PendingJump::IteratorDoneTarget {
                    instruction_index,
                    label_id: *done_label,
                });
                iterator_cleanup_labels
                    .entry(*done_label)
                    .or_insert(iterator);
                value_stack.push(value_dst);
            }
            Ir1Op::IteratorClose { reason } => {
                let iterator = value_stack.pop().ok_or(LoweringPipelineError::InvariantViolation {
                    detail: "IteratorClose requires an active iterator register on the value stack",
                })?;
                ir3.instructions.push(Ir3Instruction::IteratorClose {
                    iterator,
                    reason: *reason,
                });
            }
            Ir1Op::ConstructSuper { arg_count } => {
                let count = *arg_count as usize;
                if count > value_stack.len() {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in ConstructSuper",
                    });
                }
                let mut arg_regs = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    arg_regs.push(value_stack.pop().unwrap_or(0));
                }
                arg_regs.reverse();
                let dst = alloc_register(&mut register_cursor);
                let args = if arg_regs.is_empty() {
                    RegRange { start: 0, count: 0 }
                } else {
                    let start_reg = register_cursor;
                    for &src in &arg_regs {
                        let contiguous_dst = alloc_register(&mut register_cursor);
                        ir3.instructions.push(Ir3Instruction::Move {
                            dst: contiguous_dst,
                            src,
                        });
                    }
                    RegRange {
                        start: start_reg,
                        count: arg_regs.len() as u32,
                    }
                };
                ir3.instructions
                    .push(Ir3Instruction::ConstructSuper { args, dst });
                value_stack.push(dst);
            }
            Ir1Op::RegisterDerivedConstructor {
                default_constructor,
            } => {
                let parent =
                    value_stack
                        .pop()
                        .ok_or(LoweringPipelineError::InvariantViolation {
                            detail: "RegisterDerivedConstructor requires a parent value",
                        })?;
                let constructor =
                    value_stack
                        .pop()
                        .ok_or(LoweringPipelineError::InvariantViolation {
                            detail: "RegisterDerivedConstructor requires a constructor value",
                        })?;
                ir3.instructions
                    .push(Ir3Instruction::RegisterDerivedConstructor {
                        constructor,
                        parent,
                        default_constructor: *default_constructor,
                    });
            }
            Ir1Op::Construct { arg_count } => {
                // Pop callee + arg_count args from value stack; push result.
                let count = *arg_count as usize;
                // We need `count` args + 1 callee.
                if count
                    .checked_add(1)
                    .is_none_or(|needed| needed > value_stack.len())
                {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in Construct",
                    });
                }
                let mut arg_regs = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    arg_regs.push(value_stack.pop().unwrap_or(0));
                }
                arg_regs.reverse();
                let callee = value_stack.pop().unwrap_or(0);
                let dst = alloc_register(&mut register_cursor);
                // Copy args into contiguous registers so RegRange is valid.
                let args = if arg_regs.is_empty() {
                    RegRange { start: 0, count: 0 }
                } else {
                    let start_reg = register_cursor;
                    for &src in &arg_regs {
                        let contiguous_dst = alloc_register(&mut register_cursor);
                        ir3.instructions.push(Ir3Instruction::Move {
                            dst: contiguous_dst,
                            src,
                        });
                    }
                    RegRange {
                        start: start_reg,
                        count: arg_regs.len() as u32,
                    }
                };
                ir3.instructions
                    .push(Ir3Instruction::Construct { callee, args, dst });
                value_stack.push(dst);
            }
            Ir1Op::TemplateLiteral { quasi_count } => {
                // Pop interleaved quasis and expressions.
                // quasi_count quasis + (quasi_count - 1) expressions.
                let total = if *quasi_count == 0 {
                    0
                } else {
                    (*quasi_count as usize) + (*quasi_count as usize).saturating_sub(1)
                };
                if total > value_stack.len() {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in TemplateLiteral",
                    });
                }
                // Pop part registers in reverse order and collect them.
                let mut part_regs: Vec<u32> = Vec::with_capacity(total.min(1024));
                for _ in 0..total {
                    part_regs.push(value_stack.pop().unwrap_or(0));
                }
                part_regs.reverse();
                let dst = alloc_register(&mut register_cursor);
                if part_regs.is_empty() {
                    // Empty template literal => empty string.
                    ir3.instructions
                        .push(Ir3Instruction::Move { dst, src: dst });
                } else {
                    // Copy parts into contiguous registers so RegRange is valid.
                    let start_reg = register_cursor;
                    for &src in &part_regs {
                        let contiguous_dst = alloc_register(&mut register_cursor);
                        ir3.instructions.push(Ir3Instruction::Move {
                            dst: contiguous_dst,
                            src,
                        });
                    }
                    let parts = RegRange {
                        start: start_reg,
                        count: part_regs.len() as u32,
                    };
                    ir3.instructions
                        .push(Ir3Instruction::TemplateLiteral { parts, dst });
                }
                value_stack.push(dst);
            }
            Ir1Op::HostCall {
                capability,
                arg_count,
            } => {
                let count = *arg_count as usize;
                if count > value_stack.len() {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Value stack underflow in HostCall",
                    });
                }
                let mut args = Vec::with_capacity(count);
                for _ in 0..count {
                    args.push(value_stack.pop().unwrap_or(0));
                }
                args.reverse();
                let start_reg = register_cursor;
                for arg_reg in args {
                    let contiguous_dst = alloc_register(&mut register_cursor);
                    ir3.instructions.push(Ir3Instruction::Move {
                        dst: contiguous_dst,
                        src: arg_reg,
                    });
                }
                let dst = alloc_register(&mut register_cursor);
                ir3.instructions.push(Ir3Instruction::HostCall {
                    capability: CapabilityTag(capability.clone()),
                    args: RegRange {
                        start: start_reg,
                        count: *arg_count,
                    },
                    dst,
                });
                value_stack.push(dst);
            }
        }
    }

    for pending_jump in pending_jumps {
        match pending_jump {
            PendingJump::Unconditional {
                instruction_index,
                label_id,
            } => {
                let target = *label_targets.get(&label_id).ok_or(
                    LoweringPipelineError::InvariantViolation {
                        detail: "lowered control-flow references missing label",
                    },
                )?;
                ir3.instructions[instruction_index] = Ir3Instruction::Jump { target };
            }
            PendingJump::Conditional {
                instruction_index,
                label_id,
            } => {
                let target = *label_targets.get(&label_id).ok_or(
                    LoweringPipelineError::InvariantViolation {
                        detail: "lowered control-flow references missing label",
                    },
                )?;
                match &mut ir3.instructions[instruction_index] {
                    Ir3Instruction::JumpIf {
                        target: jump_target,
                        ..
                    }
                    | Ir3Instruction::JumpIfNullish {
                        target: jump_target,
                        ..
                    } => {
                        *jump_target = target;
                    }
                    _ => {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "conditional lowering emitted unexpected instruction shape",
                        });
                    }
                }
            }
            PendingJump::JumpIfFalsy {
                truthy_skip_index,
                falsy_jump_index,
                label_id,
            } => {
                let falsy_target = *label_targets.get(&label_id).ok_or(
                    LoweringPipelineError::InvariantViolation {
                        detail: "lowered control-flow references missing label",
                    },
                )?;
                let truthy_target = u32::try_from(falsy_jump_index + 1).map_err(|_| {
                    LoweringPipelineError::InvariantViolation {
                        detail: "IR3 instruction stream exceeds addressable size",
                    }
                })?;
                let cond = match ir3.instructions[truthy_skip_index] {
                    Ir3Instruction::JumpIf { cond, .. } => cond,
                    _ => {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "conditional lowering emitted unexpected instruction shape",
                        });
                    }
                };
                ir3.instructions[truthy_skip_index] = Ir3Instruction::JumpIf {
                    cond,
                    target: truthy_target,
                };
                ir3.instructions[falsy_jump_index] = Ir3Instruction::Jump {
                    target: falsy_target,
                };
            }
            PendingJump::IteratorDoneTarget {
                instruction_index,
                label_id,
            } => {
                let target = *label_targets.get(&label_id).ok_or(
                    LoweringPipelineError::InvariantViolation {
                        detail: "iterator lowering references missing label",
                    },
                )?;
                match &mut ir3.instructions[instruction_index] {
                    Ir3Instruction::ForInNext { done_target, .. }
                    | Ir3Instruction::ForOfNext { done_target, .. } => {
                        *done_target = target;
                    }
                    _ => {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "iterator lowering emitted unexpected instruction shape",
                        });
                    }
                }
            }
            PendingJump::TryCatch {
                instruction_index,
                catch_label_id,
                finally_label_id,
            } => {
                let catch_target = *label_targets.get(&catch_label_id).ok_or(
                    LoweringPipelineError::InvariantViolation {
                        detail: "try/catch lowering references missing catch label",
                    },
                )?;
                let finally_target = if let Some(fl_id) = finally_label_id {
                    Some(*label_targets.get(&fl_id).ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "try/finally lowering references missing finally label",
                        },
                    )?)
                } else {
                    None
                };
                ir3.instructions[instruction_index] = Ir3Instruction::BeginTry {
                    catch_target,
                    finally_target,
                };
            }
        }
    }

    if main_capture_scope_pushed {
        ir3.instructions.push(Ir3Instruction::PopScope);
    }

    if !matches!(ir3.instructions.last(), Some(Ir3Instruction::Halt)) {
        ir3.instructions.push(Ir3Instruction::Halt);
    }
    ir3.function_table.push(Ir3FunctionDesc {
        entry: 0,
        arity: 0,
        frame_size: registers.frame_size(register_cursor),
        name: Some("main".to_string()),
        is_generator: false,
        rest_param_index: None,
    });

    // ── Deferred function bodies ──────────────────────────────────────
    // Each body is lowered with its own register frame (starting at 0)
    // and appended after the main Halt.  Use index-based iteration so
    // that nested DeclareFunction / CreateFunction discovered inside a
    // body can push new entries without conflicting with the borrow.
    let mut deferred_idx = 0;
    while deferred_idx < deferred_functions.len() {
        let DeferredFunction {
            body_ops,
            param_names,
            name: fn_name,
            free_vars,
            free_var_ids,
            local_lexical_bindings: fn_local_lexical_bindings,
            is_generator: fn_is_generator,
            is_arrow: fn_is_arrow,
            arrow_lexical_context: fn_arrow_lexical_context,
            rest_param_index: fn_rest_param_index,
        } = {
            let deferred = &mut deferred_functions[deferred_idx];
            DeferredFunction {
                body_ops: deferred.body_ops,
                param_names: deferred.param_names,
                name: deferred.name,
                free_vars: std::mem::take(&mut deferred.free_vars),
                free_var_ids: deferred.free_var_ids,
                local_lexical_bindings: deferred.local_lexical_bindings,
                is_generator: deferred.is_generator,
                is_arrow: deferred.is_arrow,
                arrow_lexical_context: deferred.arrow_lexical_context,
                rest_param_index: deferred.rest_param_index,
            }
        };
        deferred_idx += 1;
        validate_deferred_rest_parameter_abi(param_names.len(), fn_rest_param_index)?;
        let fn_is_async = is_async_function_body(body_ops);
        let free_vars = &free_vars;
        let entry = u32::try_from(ir3.instructions.len()).map_err(|_| {
            LoweringPipelineError::InvariantViolation {
                detail: "IR3 instruction stream exceeds addressable size",
            }
        })?;
        let arity = u32::try_from(param_names.len()).map_err(|_| {
            LoweringPipelineError::InvariantViolation {
                detail: "Function parameter count exceeds the IR3 positional ABI",
            }
        })?;
        let mut fn_reg: Reg = 0;
        let mut fn_binding_regs = BTreeMap::<BindingId, Reg>::new();
        let mut fn_value_stack: Vec<Reg> = Vec::new();
        // bd-fqlfw.2.11.4: register discarded by the most recent function-body
        // `Pop`, so an immediately-following explicit `Return` (whose IR1 is
        // `[eval X, Pop, Return]`) can deliver that value instead of reading r0.
        let mut fn_last_popped: Option<Reg> = None;
        let mut fn_label_targets = BTreeMap::<u32, u32>::new();
        let mut fn_pending_jumps = Vec::<PendingJump>::new();
        let mut fn_catch_entry_labels = BTreeSet::<u32>::new();
        let fn_explicit_finally_entry_labels = body_ops
            .windows(2)
            .filter_map(|pair| match (&pair[0], &pair[1]) {
                (Ir1Op::Label { id }, Ir1Op::EnterFinally) => Some(*id),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        // Iterator registers to drop from the value stack when their loop's
        // done-label lands (bd-ddloz; mirrors the top-level pass).
        let mut fn_iterator_cleanup_labels = BTreeMap::<u32, Reg>::new();

        // Allocate parameter registers r0..rN-1.
        for (i, _pname) in param_names.iter().enumerate() {
            fn_binding_regs.insert(i as BindingId, i as Reg);
            fn_reg = fn_reg.max(i as Reg + 1);
        }

        // When this function has free variables, put parameters on the
        // scope chain so LoadScoped can find them alongside captured
        // outer bindings.
        if !free_vars.is_empty() {
            ir3.instructions.push(Ir3Instruction::PushScope);
            for (i, pname) in param_names.iter().enumerate() {
                let pool_idx = push_constant(&mut ir3.constant_pool, pname);
                ir3.instructions.push(Ir3Instruction::DeclareBinding {
                    name_pool_index: pool_idx,
                    kind: 0,
                });
                ir3.instructions.push(Ir3Instruction::InitBinding {
                    name_pool_index: pool_idx,
                    src: i as Reg,
                });
            }
        }

        // Exact free-variable binding_id -> name mapping, carried from IR1
        // via `free_var_ids` (paired index-wise with `free_vars` by
        // `collect_free_vars`). Replaces the old first-appearance zip
        // heuristic, which silently mis-bound names whenever the body's
        // first-use order diverged from the alphabetical `free_vars` order
        // (recursion, captured `let`s, multi-free-var closures) and swept
        // body locals into the free-var set (bd-snlhk; the engine shipped
        // the same fix as bd-g0aok).
        let fv_id_to_name: BTreeMap<BindingId, String> = free_var_ids
            .iter()
            .zip(free_vars.iter())
            .map(|(id, name)| (*id, name.clone()))
            .collect();

        let local_lexical_binding_by_id: BTreeMap<BindingId, ResolvedBinding> =
            fn_local_lexical_bindings
                .iter()
                .cloned()
                .map(|binding| (binding.binding_id, binding))
                .collect();

        // Collect the exact local binding IDs that child closures capture.
        // Name-only or ordinal reconstruction cannot distinguish nested
        // lexical shadows and can mirror an unrelated earlier local.
        let mut child_captured_bindings = BTreeMap::<BindingId, String>::new();
        for body_op in body_ops {
            let capture_metadata = match body_op {
                Ir1Op::CreateFunction {
                    free_vars,
                    free_var_ids,
                    free_var_outer_ids,
                    ..
                }
                | Ir1Op::DeclareFunction {
                    free_vars,
                    free_var_ids,
                    free_var_outer_ids,
                    ..
                } => Some((free_vars, free_var_ids, free_var_outer_ids)),
                _ => None,
            };
            let Some((names, body_ids, outer_ids)) = capture_metadata else {
                continue;
            };
            if names.len() != body_ids.len() || names.len() != outer_ids.len() {
                return Err(LoweringPipelineError::InvariantViolation {
                    detail: "Nested function capture metadata lengths differ",
                });
            }
            for (name, outer_id) in names.iter().zip(outer_ids.iter()) {
                if name.starts_with(CLASS_EXPRESSION_CONSTRUCTOR_SELF_CAPTURE_PREFIX)
                    || name.starts_with(CLASS_EXPRESSION_METHOD_SELF_CAPTURE_PREFIX)
                    || name.starts_with(FUNCTION_EXPRESSION_SELF_CAPTURE_PREFIX)
                {
                    // Constructor-self and method-self are deliberately
                    // distinct aliases of one class binding. Preserve them
                    // per nested closure instead of collapsing them by id.
                    continue;
                }
                let runtime_name = fv_id_to_name
                    .get(outer_id)
                    .cloned()
                    .unwrap_or_else(|| lexical_capture_cell_name(name, *outer_id));
                child_captured_bindings.insert(*outer_id, runtime_name);
            }
        }
        let has_capturing_children = !child_captured_bindings.is_empty();
        let mut function_capture_names = child_captured_bindings.clone();
        function_capture_names.extend(
            fv_id_to_name
                .iter()
                .map(|(binding_id, name)| (*binding_id, name.clone())),
        );

        // Child closures snapshot scope-frame structure when they are created.
        // Materialize every local capture cell at function entry so a child
        // created before the source declaration still observes later writes.
        if has_capturing_children {
            ir3.instructions.push(Ir3Instruction::PushScope);
            for (binding_id, name) in &child_captured_bindings {
                if fv_id_to_name.get(binding_id) == Some(name) {
                    // The inherited free-variable cell already has the exact
                    // name the child will resolve; do not shadow it.
                    continue;
                }
                let inherited = if let Some(outer_name) = fv_id_to_name.get(binding_id) {
                    let src = alloc_register(&mut fn_reg);
                    let outer_pool_idx = push_constant(&mut ir3.constant_pool, outer_name);
                    ir3.instructions.push(Ir3Instruction::LoadScoped {
                        dst: src,
                        name_pool_index: outer_pool_idx,
                    });
                    Some(src)
                } else {
                    fn_binding_regs.get(binding_id).copied()
                };
                let pool_idx = push_constant(&mut ir3.constant_pool, name);
                ir3.instructions.push(Ir3Instruction::DeclareBinding {
                    name_pool_index: pool_idx,
                    kind: local_lexical_binding_by_id
                        .get(binding_id)
                        .map_or(0, |binding| {
                            if binding.kind == BindingKind::Parameter {
                                // Captured parameter cells participate in the
                                // source-ordered parameter TDZ. A runtime Param
                                // cell is hoisted/initialized, so use a mutable
                                // lexical cell and initialize it at its formal
                                // prologue step instead.
                                runtime_binding_kind_code(BindingKind::Let)
                            } else {
                                runtime_binding_kind_code(binding.kind)
                            }
                        }),
                });
                if let Some(src) = inherited {
                    ir3.instructions.push(Ir3Instruction::InitBinding {
                        name_pool_index: pool_idx,
                        src,
                    });
                }
            }
        }

        // Classify and infer the whole function body as one flow frame before
        // lowering it.  Per-op classification alone loses the accumulated
        // source label needed to guard a later declassification hostcall.
        // Borrowing `&'a Ir1Op` avoids cloning nested function bodies on every
        // deferred emission (bd-qzf31).
        let body_ir2_ops = classify_and_infer_ir1_body_flow(body_ops);
        let mut fn_registers = StatementRegisters::plan(
            &mut fn_reg,
            body_ir2_ops
                .iter()
                .filter(|op| op.effect != EffectBoundary::HostcallEffect)
                .map(|op| op.inner),
            |id| !fn_binding_regs.contains_key(id) && !function_capture_names.contains_key(id),
        );
        for ir2_op in &body_ir2_ops {
            let body_ir1 = ir2_op.inner;
            // An explicit source return is encoded as `[value, Pop, Return]`.
            // Treat the remembered Pop register as an adjacency marker so a
            // control-flow carrier left below it on the linear value stack
            // cannot replace the return value, and an older expression Pop
            // cannot leak into a later synthetic fall-off return.
            let return_value_from_preceding_pop = fn_last_popped.take();
            if matches!(ir2_op.effect, EffectBoundary::HostcallEffect) {
                let capability = ir2_op
                    .required_capability
                    .clone()
                    .unwrap_or_else(|| CapabilityTag("hostcall.invoke".to_string()));
                let (start_reg, arg_count) = match body_ir1 {
                    Ir1Op::HostCall { arg_count, .. } => {
                        let count = *arg_count;
                        if count as usize > fn_value_stack.len() {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "Value stack underflow in function-body HostCall",
                            });
                        }
                        let mut args = Vec::with_capacity(count as usize);
                        for _ in 0..count {
                            args.push(fn_value_stack.pop().unwrap_or(0));
                        }
                        args.reverse();
                        let start = fn_reg;
                        for arg_reg in args {
                            let dst = alloc_register(&mut fn_reg);
                            ir3.instructions
                                .push(Ir3Instruction::Move { dst, src: arg_reg });
                        }
                        (start, count)
                    }
                    _ => {
                        let hostcall_arg = fn_value_stack.pop().unwrap_or(0);
                        let start = alloc_register(&mut fn_reg);
                        ir3.instructions.push(Ir3Instruction::Move {
                            dst: start,
                            src: hostcall_arg,
                        });
                        (start, 1)
                    }
                };

                if flow_requires_runtime_check(ir2_op.flow.as_ref(), &capability) {
                    required_capabilities.insert(IFC_RUNTIME_GUARD_CAPABILITY.to_string());
                    let guard_dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(Ir3Instruction::HostCall {
                        capability: CapabilityTag(IFC_RUNTIME_GUARD_CAPABILITY.to_string()),
                        args: RegRange {
                            start: start_reg,
                            count: arg_count,
                        },
                        dst: guard_dst,
                    });
                }
                required_capabilities.insert(capability.0.clone());
                let dst = alloc_register(&mut fn_reg);
                ir3.instructions.push(Ir3Instruction::HostCall {
                    capability,
                    args: RegRange {
                        start: start_reg,
                        count: arg_count,
                    },
                    dst,
                });
                fn_value_stack.push(dst);
                continue;
            }
            // We handle a core subset of ops that appear in function bodies.
            match body_ir1 {
                Ir1Op::LoadLiteral { value } => {
                    let dst = alloc_register(&mut fn_reg);
                    match value {
                        Ir1Literal::Integer(n) => {
                            ir3.instructions
                                .push(Ir3Instruction::LoadInt { dst, value: *n });
                        }
                        Ir1Literal::Float(bits) => {
                            ir3.instructions
                                .push(Ir3Instruction::LoadFloat { dst, bits: *bits });
                        }
                        Ir1Literal::String(s) => {
                            let pool_index = push_constant(&mut ir3.constant_pool, s.clone());
                            ir3.instructions
                                .push(Ir3Instruction::LoadStr { dst, pool_index });
                        }
                        Ir1Literal::Boolean(b) => {
                            ir3.instructions
                                .push(Ir3Instruction::LoadBool { dst, value: *b });
                        }
                        Ir1Literal::Null => {
                            ir3.instructions.push(Ir3Instruction::LoadNull { dst });
                        }
                        Ir1Literal::Undefined => {
                            ir3.instructions.push(Ir3Instruction::LoadUndefined { dst });
                        }
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::LoadBinding { binding_id } => {
                    if let Some(name) = fv_id_to_name
                        .get(binding_id)
                        .or_else(|| child_captured_bindings.get(binding_id))
                    {
                        // Free variables and locals shared with a child both
                        // live in the scope chain rather than a private register.
                        let dst = alloc_register(&mut fn_reg);
                        let pool_idx = push_constant(&mut ir3.constant_pool, name);
                        ir3.instructions.push(Ir3Instruction::LoadScoped {
                            dst,
                            name_pool_index: pool_idx,
                        });
                        fn_value_stack.push(dst);
                    } else {
                        let src = *fn_binding_regs
                            .entry(*binding_id)
                            .or_insert_with(|| fn_registers.pin(*binding_id, &mut fn_reg));
                        let dst = alloc_register(&mut fn_reg);
                        ir3.instructions.push(Ir3Instruction::Move { dst, src });
                        fn_value_stack.push(dst);
                    }
                }
                Ir1Op::StoreBinding { binding_id } => {
                    if let Some(name) = fv_id_to_name.get(binding_id) {
                        let src = fn_value_stack.pop().unwrap_or(0);
                        let pool_idx = push_constant(&mut ir3.constant_pool, name);
                        ir3.instructions.push(Ir3Instruction::StoreScoped {
                            src,
                            name_pool_index: pool_idx,
                        });
                        if let Some(child_name) = child_captured_bindings.get(binding_id)
                            && child_name != name
                        {
                            let child_pool_idx = push_constant(&mut ir3.constant_pool, child_name);
                            ir3.instructions.push(Ir3Instruction::StoreScoped {
                                src,
                                name_pool_index: child_pool_idx,
                            });
                        }
                        fn_value_stack.push(src);
                        continue;
                    }
                    if let Some(name) = child_captured_bindings.get(binding_id) {
                        let src = fn_value_stack.pop().unwrap_or(0);
                        let pool_idx = push_constant(&mut ir3.constant_pool, name);
                        if local_lexical_binding_by_id.contains_key(binding_id) {
                            ir3.instructions.push(Ir3Instruction::InitBinding {
                                src,
                                name_pool_index: pool_idx,
                            });
                        } else {
                            ir3.instructions.push(Ir3Instruction::StoreScoped {
                                src,
                                name_pool_index: pool_idx,
                            });
                        }
                        fn_value_stack.push(src);
                        continue;
                    }
                    let dst = *fn_binding_regs
                        .entry(*binding_id)
                        .or_insert_with(|| fn_registers.pin(*binding_id, &mut fn_reg));
                    let src = fn_value_stack.pop().unwrap_or(0);
                    ir3.instructions.push(Ir3Instruction::Move { dst, src });
                    fn_value_stack.push(dst);
                }
                Ir1Op::BinaryOp { operator } => {
                    let rhs = fn_value_stack.pop().unwrap_or(0);
                    let lhs = fn_value_stack.pop().unwrap_or(0);
                    let dst = alloc_register(&mut fn_reg);
                    let instr = lower_binary_op_to_ir3(*operator, dst, lhs, rhs);
                    ir3.instructions.push(instr);
                    fn_value_stack.push(dst);
                }
                Ir1Op::UnaryOp { operator } => {
                    let operand = fn_value_stack.pop().unwrap_or(0);
                    let dst = alloc_register(&mut fn_reg);
                    let instr = lower_unary_op_to_ir3(*operator, dst, operand);
                    ir3.instructions.push(instr);
                    fn_value_stack.push(dst);
                }
                Ir1Op::Return => {
                    // bd-fqlfw.2.11.4: deliver the actual return value. The
                    // synthetic fall-off-end return (`[LoadLiteral Undefined,
                    // Return]`, no Pop — appended ~line 2164) leaves its value on
                    // the stack. An explicit `return X` (`[eval X, Pop, Return]`)
                    // must prefer the immediately preceding Pop register over
                    // any iterator/control carrier remaining below it.
                    let value = return_value_from_preceding_pop
                        .or_else(|| fn_value_stack.pop())
                        .unwrap_or(0);
                    ir3.instructions.push(Ir3Instruction::Return { value });
                }
                Ir1Op::Call { arg_count } => {
                    let count = *arg_count as usize;
                    let mut args = Vec::with_capacity(count);
                    for _ in 0..count {
                        args.push(fn_value_stack.pop().unwrap_or(0));
                    }
                    args.reverse();
                    let callee = fn_value_stack.pop().unwrap_or(0);
                    let start_reg = fn_reg;
                    for arg_reg in &args {
                        let dst = alloc_register(&mut fn_reg);
                        ir3.instructions
                            .push(Ir3Instruction::Move { dst, src: *arg_reg });
                    }
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(Ir3Instruction::Call {
                        callee,
                        args: RegRange {
                            start: start_reg,
                            count: count as u32,
                        },
                        dst,
                    });
                    fn_value_stack.push(dst);
                }
                Ir1Op::CallMethod { arg_count } => {
                    let count = *arg_count as usize;
                    let mut args = Vec::with_capacity(count);
                    for _ in 0..count {
                        args.push(fn_value_stack.pop().unwrap_or(0));
                    }
                    args.reverse();
                    let receiver = fn_value_stack.pop().unwrap_or(0);
                    let callee = fn_value_stack.pop().unwrap_or(0);
                    let start_reg = fn_reg;
                    for arg_reg in &args {
                        let dst = alloc_register(&mut fn_reg);
                        ir3.instructions
                            .push(Ir3Instruction::Move { dst, src: *arg_reg });
                    }
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(Ir3Instruction::CallMethod {
                        receiver,
                        callee,
                        args: RegRange {
                            start: start_reg,
                            count: count as u32,
                        },
                        dst,
                    });
                    fn_value_stack.push(dst);
                }
                Ir1Op::Label { id } => {
                    let target = u32::try_from(ir3.instructions.len()).map_err(|_| {
                        LoweringPipelineError::InvariantViolation {
                            detail: "IR3 instruction stream exceeds addressable size",
                        }
                    })?;
                    if fn_label_targets.insert(*id, target).is_some() {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "Deferred function body contains duplicate label ids",
                        });
                    }
                    if fn_catch_entry_labels.contains(id) {
                        let dst = alloc_register(&mut fn_reg);
                        ir3.instructions.push(Ir3Instruction::EnterCatch { dst });
                        fn_value_stack.push(dst);
                    }
                    // A for..in/of done-label lands with the iterator
                    // register still on the value stack; drop it so the
                    // stack stays balanced (bd-ddloz; mirrors the
                    // top-level pass).
                    if fn_iterator_cleanup_labels
                        .remove(id)
                        .is_some_and(|expected| fn_value_stack.last() == Some(&expected))
                    {
                        fn_value_stack.pop();
                    }
                }
                Ir1Op::Jump { label_id } => {
                    let idx = ir3.instructions.len();
                    ir3.instructions.push(Ir3Instruction::Jump { target: 0 });
                    fn_pending_jumps.push(PendingJump::Unconditional {
                        instruction_index: idx,
                        label_id: *label_id,
                    });
                }
                Ir1Op::JumpIfFalsy { label_id } => {
                    // Jump to `label_id` when the condition is FALSY. The
                    // interpreter's `JumpIf` jumps on TRUTHY, so a bare
                    // `JumpIf { cond, target: label }` here INVERTED every
                    // function-body conditional and loop test — `if (c) {..}`
                    // skipped its body when `c` was true and a `for`/`while`
                    // test fell straight through to the loop end, so a
                    // loop-accumulate IIFE returned its pre-loop value
                    // (bd-my5ar). Emit the same two-instruction
                    // "skip-on-truthy, then unconditional jump-to-label"
                    // pattern the module-level loop uses (`PendingJump::JumpIfFalsy`).
                    // Non-consuming: the condition register stays on the value
                    // stack for the trailing `Pop` the lowering emits after the test.
                    let cond = fn_value_stack.pop().unwrap_or(0);
                    let truthy_skip_index = ir3.instructions.len();
                    ir3.instructions
                        .push(Ir3Instruction::JumpIf { cond, target: 0 });
                    let falsy_jump_index = ir3.instructions.len();
                    ir3.instructions.push(Ir3Instruction::Jump { target: 0 });
                    fn_pending_jumps.push(PendingJump::JumpIfFalsy {
                        truthy_skip_index,
                        falsy_jump_index,
                        label_id: *label_id,
                    });
                    fn_value_stack.push(cond);
                }
                Ir1Op::JumpIfFalsyConsume { label_id } => {
                    // Same falsy-jump shape as `JumpIfFalsy`, but consumes the
                    // condition register (does not leave it on the value stack).
                    let cond = fn_value_stack.pop().unwrap_or(0);
                    let truthy_skip_index = ir3.instructions.len();
                    ir3.instructions
                        .push(Ir3Instruction::JumpIf { cond, target: 0 });
                    let falsy_jump_index = ir3.instructions.len();
                    ir3.instructions.push(Ir3Instruction::Jump { target: 0 });
                    fn_pending_jumps.push(PendingJump::JumpIfFalsy {
                        truthy_skip_index,
                        falsy_jump_index,
                        label_id: *label_id,
                    });
                }
                Ir1Op::JumpIfTruthy { label_id } => {
                    let cond = fn_value_stack.pop().unwrap_or(0);
                    let idx = ir3.instructions.len();
                    ir3.instructions
                        .push(Ir3Instruction::JumpIf { cond, target: 0 });
                    fn_pending_jumps.push(PendingJump::Conditional {
                        instruction_index: idx,
                        label_id: *label_id,
                    });
                }
                Ir1Op::JumpIfNullish { label_id } => {
                    let cond = fn_value_stack.pop().ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail:
                                "JumpIfNullish requires a condition register in a function body",
                        },
                    )?;
                    let instruction_index = ir3.instructions.len();
                    ir3.instructions
                        .push(Ir3Instruction::JumpIfNullish { cond, target: 0 });
                    fn_pending_jumps.push(PendingJump::Conditional {
                        instruction_index,
                        label_id: *label_id,
                    });
                }
                Ir1Op::Pop | Ir1Op::Nop => {
                    let reg = fn_value_stack.pop().unwrap_or(0);
                    if matches!(body_ir1, Ir1Op::Pop) {
                        // bd-fqlfw.2.11.4: a function-body `Pop` must DISCARD the
                        // expression value, NOT route it through register 0. r0 is
                        // the function's first parameter (the calling convention
                        // writes args to the callee window at r0,r1,...), so the
                        // old `Move { dst: 0, src: reg }` clobbered param0 —
                        // corrupting any `return <param0>` (or re-read of param0)
                        // that followed an expression statement. Remember the
                        // discarded register so an immediately-following `Return`
                        // (the IR1 for `return X` is `[eval X, Pop, Return]`, whose
                        // `Pop` empties the value stack) delivers the actual value
                        // rather than underflowing to r0. The module-level Pop
                        // handler keeps its r0-completion convention (it reserves
                        // r0); only this deferred function-body loop changes. The
                        // engine lane already discards here (bd-62un6).
                        fn_last_popped = Some(reg);
                        // Return consumes this saved slot immediately, before
                        // emitting any instruction that could overwrite it.
                        if fn_value_stack.is_empty() && fn_iterator_cleanup_labels.is_empty() {
                            fn_registers.finish_statement(&mut fn_reg);
                        }
                    }
                }
                Ir1Op::AssignOp {
                    binding_id,
                    operator,
                } => {
                    let src = fn_value_stack.pop().unwrap_or(0);
                    if let Some(name) = fv_id_to_name
                        .get(binding_id)
                        .or_else(|| child_captured_bindings.get(binding_id))
                    {
                        let pool_idx = push_constant(&mut ir3.constant_pool, name);
                        let result = if *operator == AssignmentOperator::Assign {
                            ir3.instructions.push(Ir3Instruction::StoreScoped {
                                src,
                                name_pool_index: pool_idx,
                            });
                            src
                        } else if matches!(
                            operator,
                            AssignmentOperator::LogicalAndAssign
                                | AssignmentOperator::LogicalOrAssign
                                | AssignmentOperator::NullishCoalescingAssign
                        ) {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "logical compound assignments must be short-circuit lowered before IR3",
                            });
                        } else {
                            let lhs = alloc_register(&mut fn_reg);
                            ir3.instructions.push(Ir3Instruction::LoadScoped {
                                dst: lhs,
                                name_pool_index: pool_idx,
                            });
                            let result = alloc_register(&mut fn_reg);
                            let instr = lower_assign_op_to_ir3(*operator, result, lhs, src);
                            ir3.instructions.push(instr);
                            ir3.instructions.push(Ir3Instruction::StoreScoped {
                                src: result,
                                name_pool_index: pool_idx,
                            });
                            result
                        };
                        if let Some(child_name) = child_captured_bindings.get(binding_id)
                            && child_name != name
                        {
                            let child_pool_idx = push_constant(&mut ir3.constant_pool, child_name);
                            ir3.instructions.push(Ir3Instruction::StoreScoped {
                                src: result,
                                name_pool_index: child_pool_idx,
                            });
                        }
                        fn_value_stack.push(result);
                        continue;
                    }
                    let dst = *fn_binding_regs
                        .entry(*binding_id)
                        .or_insert_with(|| fn_registers.pin(*binding_id, &mut fn_reg));
                    if *operator == AssignmentOperator::Assign {
                        ir3.instructions.push(Ir3Instruction::Move { dst, src });
                    } else {
                        let result = alloc_register(&mut fn_reg);
                        let instr = lower_assign_op_to_ir3(*operator, result, dst, src);
                        ir3.instructions.push(instr);
                        ir3.instructions
                            .push(Ir3Instruction::Move { dst, src: result });
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::GetProperty { key } | Ir1Op::GetPropertyWithReceiver { key } => {
                    let receiver = matches!(body_ir1, Ir1Op::GetPropertyWithReceiver { .. })
                        .then(|| fn_value_stack.pop().unwrap_or(0));
                    let (obj, key_reg) = match key {
                        Ir1PropertyKey::Static(k) => {
                            let obj = fn_value_stack.pop().unwrap_or(0);
                            let kr = alloc_register(&mut fn_reg);
                            let pool_index = push_constant(&mut ir3.constant_pool, k.clone());
                            ir3.instructions.push(Ir3Instruction::LoadStr {
                                dst: kr,
                                pool_index,
                            });
                            (obj, kr)
                        }
                        Ir1PropertyKey::Dynamic => {
                            let kr = fn_value_stack.pop().unwrap_or(0);
                            let obj = fn_value_stack.pop().unwrap_or(0);
                            (obj, kr)
                        }
                    };
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(match receiver {
                        Some(receiver) => Ir3Instruction::GetPropertyWithReceiver {
                            obj,
                            key: key_reg,
                            receiver,
                            dst,
                        },
                        None => Ir3Instruction::GetProperty {
                            obj,
                            key: key_reg,
                            dst,
                        },
                    });
                    fn_value_stack.push(dst);
                }
                Ir1Op::SetProperty { key }
                | Ir1Op::SetPropertyStrict { key }
                | Ir1Op::SetPropertyWithReceiver { key }
                | Ir1Op::SetPropertyWithReceiverStrict { key }
                | Ir1Op::DefineOwnProperty { key, .. } => {
                    let receiver = matches!(
                        body_ir1,
                        Ir1Op::SetPropertyWithReceiver { .. }
                            | Ir1Op::SetPropertyWithReceiverStrict { .. }
                    )
                    .then(|| fn_value_stack.pop().unwrap_or(0));
                    let value = fn_value_stack.pop().unwrap_or(0);
                    let (obj, key_reg) = match key {
                        Ir1PropertyKey::Static(k) => {
                            let obj = fn_value_stack.pop().unwrap_or(0);
                            let kr = alloc_register(&mut fn_reg);
                            let pool_index = push_constant(&mut ir3.constant_pool, k.clone());
                            ir3.instructions.push(Ir3Instruction::LoadStr {
                                dst: kr,
                                pool_index,
                            });
                            (obj, kr)
                        }
                        Ir1PropertyKey::Dynamic => {
                            let kr = fn_value_stack.pop().unwrap_or(0);
                            let obj = fn_value_stack.pop().unwrap_or(0);
                            (obj, kr)
                        }
                    };
                    ir3.instructions.push(lower_property_set_to_ir3(
                        body_ir1, obj, key_reg, value, receiver,
                    ));
                    fn_value_stack.push(value);
                }
                Ir1Op::DefineMethod { key } | Ir1Op::DefineAccessor { key, .. } => {
                    let func = fn_value_stack.pop().unwrap_or(0);
                    let (obj, key_reg) = match key {
                        Ir1PropertyKey::Static(key) => {
                            let obj = fn_value_stack.pop().unwrap_or(0);
                            let key_reg = alloc_register(&mut fn_reg);
                            let pool_index = push_constant(&mut ir3.constant_pool, key.clone());
                            ir3.instructions.push(Ir3Instruction::LoadStr {
                                dst: key_reg,
                                pool_index,
                            });
                            (obj, key_reg)
                        }
                        Ir1PropertyKey::Dynamic => {
                            let key_reg = fn_value_stack.pop().unwrap_or(0);
                            let obj = fn_value_stack.pop().unwrap_or(0);
                            (obj, key_reg)
                        }
                    };
                    ir3.instructions.push(match body_ir1 {
                        Ir1Op::DefineAccessor { kind, .. } => Ir3Instruction::DefineAccessor {
                            obj,
                            key: key_reg,
                            func,
                            kind: *kind,
                        },
                        _ => Ir3Instruction::DefineMethod {
                            obj,
                            key: key_reg,
                            func,
                        },
                    });
                    fn_value_stack.push(obj);
                }
                Ir1Op::DeleteProperty { key } | Ir1Op::DeletePropertyStrict { key } => {
                    let (obj, key_reg) = match key {
                        Ir1PropertyKey::Static(key) => {
                            let obj = fn_value_stack.pop().ok_or(
                                LoweringPipelineError::InvariantViolation {
                                    detail:
                                        "DeleteProperty requires an object register in a function body",
                                },
                            )?;
                            let key_reg = alloc_register(&mut fn_reg);
                            let pool_index = push_constant(&mut ir3.constant_pool, key.clone());
                            ir3.instructions.push(Ir3Instruction::LoadStr {
                                dst: key_reg,
                                pool_index,
                            });
                            (obj, key_reg)
                        }
                        Ir1PropertyKey::Dynamic => {
                            let key_reg = fn_value_stack.pop().ok_or(
                                LoweringPipelineError::InvariantViolation {
                                    detail:
                                        "DeleteProperty requires a key register in a function body",
                                },
                            )?;
                            let obj = fn_value_stack.pop().ok_or(
                                LoweringPipelineError::InvariantViolation {
                                    detail:
                                        "DeleteProperty requires an object register in a function body",
                                },
                            )?;
                            (obj, key_reg)
                        }
                    };
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(
                        if matches!(body_ir1, Ir1Op::DeletePropertyStrict { .. }) {
                            Ir3Instruction::DeletePropertyStrict {
                                obj,
                                key: key_reg,
                                dst,
                            }
                        } else {
                            Ir3Instruction::DeleteProperty {
                                obj,
                                key: key_reg,
                                dst,
                            }
                        },
                    );
                    fn_value_stack.push(dst);
                }
                Ir1Op::LoadThis => {
                    let dst = alloc_register(&mut fn_reg);
                    if fn_is_arrow {
                        if !fn_arrow_lexical_context.this_value {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "arrow this load missing lexical capture metadata",
                            });
                        }
                        let name_pool_index =
                            push_constant(&mut ir3.constant_pool, ARROW_LEXICAL_THIS_CAPTURE);
                        ir3.instructions.push(Ir3Instruction::LoadScoped {
                            dst,
                            name_pool_index,
                        });
                    } else {
                        ir3.instructions.push(Ir3Instruction::LoadThis { dst });
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::LoadNewTarget => {
                    let dst = alloc_register(&mut fn_reg);
                    if fn_is_arrow {
                        if !fn_arrow_lexical_context.new_target {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "arrow new.target load missing lexical capture metadata",
                            });
                        }
                        let name_pool_index =
                            push_constant(&mut ir3.constant_pool, ARROW_LEXICAL_NEW_TARGET_CAPTURE);
                        ir3.instructions.push(Ir3Instruction::LoadScoped {
                            dst,
                            name_pool_index,
                        });
                    } else {
                        ir3.instructions.push(Ir3Instruction::LoadNewTarget { dst });
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::LoadSuper => {
                    let dst = alloc_register(&mut fn_reg);
                    if fn_is_arrow {
                        if !fn_arrow_lexical_context.super_value {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "arrow super load missing lexical capture metadata",
                            });
                        }
                        let name_pool_index =
                            push_constant(&mut ir3.constant_pool, ARROW_LEXICAL_SUPER_CAPTURE);
                        ir3.instructions.push(Ir3Instruction::LoadScoped {
                            dst,
                            name_pool_index,
                        });
                    } else {
                        ir3.instructions.push(Ir3Instruction::LoadSuper { dst });
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::NewArray { count } => {
                    let cnt = *count as usize;
                    let mut elems = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        elems.push(fn_value_stack.pop().unwrap_or(0));
                    }
                    elems.reverse();
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(Ir3Instruction::NewArray { dst });
                    let length_key = alloc_register(&mut fn_reg);
                    let length_value = alloc_register(&mut fn_reg);
                    let length_pool = push_constant(&mut ir3.constant_pool, "length");
                    ir3.instructions.push(Ir3Instruction::LoadStr {
                        dst: length_key,
                        pool_index: length_pool,
                    });
                    ir3.instructions.push(Ir3Instruction::LoadInt {
                        dst: length_value,
                        value: i64::from(*count),
                    });
                    ir3.instructions.push(Ir3Instruction::SetProperty {
                        obj: dst,
                        key: length_key,
                        val: length_value,
                    });
                    for (i, val_reg) in elems.into_iter().enumerate() {
                        let key_reg = alloc_register(&mut fn_reg);
                        let pool_index = push_constant(&mut ir3.constant_pool, i.to_string());
                        ir3.instructions.push(Ir3Instruction::LoadStr {
                            dst: key_reg,
                            pool_index,
                        });
                        ir3.instructions.push(Ir3Instruction::DefineOwnProperty {
                            obj: dst,
                            key: key_reg,
                            val: val_reg,
                            enumerable: true,
                            infer_name: false,
                            accessor_kind: None,
                        });
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::NewObject { count } => {
                    let cnt = *count as usize;
                    let mut properties = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        let val = fn_value_stack.pop().unwrap_or(0);
                        let key = fn_value_stack.pop().unwrap_or(0);
                        properties.push((key, val));
                    }
                    properties.reverse();
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(Ir3Instruction::NewObject { dst });
                    for (key_reg, val_reg) in properties {
                        ir3.instructions.push(Ir3Instruction::DefineOwnProperty {
                            obj: dst,
                            key: key_reg,
                            val: val_reg,
                            enumerable: true,
                            infer_name: false,
                            accessor_kind: None,
                        });
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::ArrayPush => {
                    // Stack: [..., array, element] -> [..., array]
                    let element = fn_value_stack.pop().unwrap_or(0);
                    let array = fn_value_stack.pop().unwrap_or(0);
                    ir3.instructions
                        .push(Ir3Instruction::ArrayPush { array, element });
                    fn_value_stack.push(array);
                }
                Ir1Op::ArraySlice => {
                    // Stack: [..., array, start_index] -> [..., sliced_array]
                    let start = fn_value_stack.pop().unwrap_or(0);
                    let array = fn_value_stack.pop().unwrap_or(0);
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions
                        .push(Ir3Instruction::ArraySlice { array, start, dst });
                    fn_value_stack.push(dst);
                }
                Ir1Op::SpreadIntoArray => {
                    // Stack: [..., array, iterable] -> [..., array]
                    let iterable = fn_value_stack.pop().unwrap_or(0);
                    let array = fn_value_stack.pop().unwrap_or(0);
                    ir3.instructions
                        .push(Ir3Instruction::SpreadIntoArray { array, iterable });
                    fn_value_stack.push(array);
                }
                Ir1Op::SpreadIntoObject => {
                    // Stack: [..., target, source] -> [..., target]
                    let source = fn_value_stack.pop().unwrap_or(0);
                    let target = fn_value_stack.pop().unwrap_or(0);
                    ir3.instructions
                        .push(Ir3Instruction::SpreadIntoObject { target, source });
                    fn_value_stack.push(target);
                }
                Ir1Op::CopyDataProperties { excluded_count } => {
                    // Stack: [..., target, source, excluded...] -> [..., target].
                    let excluded_len = *excluded_count as usize;
                    if excluded_len
                        .checked_add(2)
                        .is_none_or(|needed| needed > fn_value_stack.len())
                    {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "Value stack underflow in deferred CopyDataProperties",
                        });
                    }
                    let mut excluded_regs = Vec::with_capacity(excluded_len);
                    for _ in 0..excluded_len {
                        excluded_regs.push(fn_value_stack.pop().unwrap_or(0));
                    }
                    excluded_regs.reverse();
                    let source = fn_value_stack.pop().unwrap_or(0);
                    let target = fn_value_stack.pop().unwrap_or(0);
                    let excluded_start = fn_reg;
                    for src in excluded_regs {
                        let dst = alloc_register(&mut fn_reg);
                        ir3.instructions.push(Ir3Instruction::Move { dst, src });
                    }
                    let value_dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(Ir3Instruction::CopyDataProperties {
                        target,
                        source,
                        excluded: RegRange {
                            start: excluded_start,
                            count: *excluded_count,
                        },
                        value_dst,
                    });
                    fn_value_stack.push(target);
                }
                Ir1Op::Throw => {
                    let value = fn_value_stack.pop().unwrap_or(0);
                    ir3.instructions.push(Ir3Instruction::Throw { value });
                }
                Ir1Op::BeginTry {
                    catch_label,
                    finally_label,
                } => {
                    if finally_label.as_ref() != Some(catch_label)
                        && !fn_explicit_finally_entry_labels.contains(catch_label)
                    {
                        fn_catch_entry_labels.insert(*catch_label);
                    }
                    let instruction_index = ir3.instructions.len();
                    ir3.instructions.push(Ir3Instruction::BeginTry {
                        catch_target: 0,
                        finally_target: None,
                    });
                    fn_pending_jumps.push(PendingJump::TryCatch {
                        instruction_index,
                        catch_label_id: *catch_label,
                        finally_label_id: *finally_label,
                    });
                }
                Ir1Op::EndTry => {
                    ir3.instructions.push(Ir3Instruction::EndTry);
                }
                Ir1Op::EnterFinally => {
                    ir3.instructions.push(Ir3Instruction::EnterFinally);
                }
                Ir1Op::EndFinally => {
                    ir3.instructions.push(Ir3Instruction::EndFinally);
                }
                Ir1Op::DiscardAbruptCompletion => {
                    ir3.instructions
                        .push(Ir3Instruction::DiscardAbruptCompletion);
                }
                // Nested function definitions inside function bodies.
                Ir1Op::DeclareFunction {
                    binding_id: inner_bid,
                    body_ops: inner_body,
                    param_names: inner_params,
                    name: inner_name,
                    free_vars: inner_fv,
                    free_var_ids: inner_fv_ids,
                    free_var_outer_ids: inner_fv_outer_ids,
                    local_lexical_bindings: inner_local_lexical_bindings,
                    is_generator: inner_gen,
                    rest_param_index: inner_rest,
                } if !inner_body.is_empty() => {
                    let dst = *fn_binding_regs
                        .entry(*inner_bid)
                        .or_insert_with(|| fn_registers.pin(*inner_bid, &mut fn_reg));
                    let inner_runtime_fv: Vec<String> = inner_fv
                        .iter()
                        .zip(inner_fv_outer_ids.iter())
                        .map(|(name, outer_id)| {
                            if name.starts_with(CLASS_EXPRESSION_CONSTRUCTOR_SELF_CAPTURE_PREFIX)
                                || name.starts_with(CLASS_EXPRESSION_METHOD_SELF_CAPTURE_PREFIX)
                                || name.starts_with(FUNCTION_EXPRESSION_SELF_CAPTURE_PREFIX)
                            {
                                return name.clone();
                            }
                            child_captured_bindings
                                .get(outer_id)
                                .or_else(|| fv_id_to_name.get(outer_id))
                                .cloned()
                                .unwrap_or_else(|| name.clone())
                        })
                        .collect();
                    let function_index = deferred_functions.len() as u32 + 1;
                    let pushed_capture_scope = emit_exact_nested_capture_scope(
                        &mut ir3,
                        &mut fn_binding_regs,
                        &function_capture_names,
                        &mut fn_reg,
                        &mut fn_registers,
                        &inner_runtime_fv,
                        (inner_fv_ids, inner_fv_outer_ids),
                    )?;
                    deferred_functions.push(DeferredFunction {
                        body_ops: inner_body.as_slice(),
                        param_names: inner_params.as_slice(),
                        name: Some(inner_name.as_str()),
                        free_vars: inner_runtime_fv,
                        free_var_ids: inner_fv_ids.as_slice(),
                        local_lexical_bindings: inner_local_lexical_bindings
                            .as_deref()
                            .map_or(&[][..], Vec::as_slice),
                        is_generator: *inner_gen,
                        is_arrow: false,
                        arrow_lexical_context: ArrowLexicalContextUsage::default(),
                        rest_param_index: *inner_rest,
                    });
                    if *inner_gen && is_async_function_body(inner_body) {
                        ir3.instructions.push(Ir3Instruction::CreateAsyncGenerator {
                            dst,
                            function_index,
                            capture_count: inner_fv.len() as u32,
                        });
                    } else if *inner_gen {
                        ir3.instructions.push(Ir3Instruction::CreateGenerator {
                            dst,
                            function_index,
                            capture_count: inner_fv.len() as u32,
                        });
                    } else if is_async_function_body(inner_body) {
                        ir3.instructions.push(Ir3Instruction::CreateAsyncFunction {
                            dst,
                            function_index,
                            capture_count: inner_fv.len() as u32,
                        });
                    } else {
                        ir3.instructions.push(Ir3Instruction::CreateClosure {
                            dst,
                            function_index,
                            capture_count: inner_fv.len() as u32,
                        });
                    }
                    if let Some(name) = child_captured_bindings.get(inner_bid) {
                        let pool_idx = push_constant(&mut ir3.constant_pool, name);
                        if local_lexical_binding_by_id.contains_key(inner_bid) {
                            ir3.instructions.push(Ir3Instruction::InitBinding {
                                src: dst,
                                name_pool_index: pool_idx,
                            });
                        } else {
                            ir3.instructions.push(Ir3Instruction::StoreScoped {
                                src: dst,
                                name_pool_index: pool_idx,
                            });
                        }
                    }
                    if pushed_capture_scope {
                        ir3.instructions.push(Ir3Instruction::PopScope);
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::CreateFunction {
                    body_ops: inner_body,
                    param_names: inner_params,
                    name: inner_name,
                    free_vars: inner_fv,
                    free_var_ids: inner_fv_ids,
                    free_var_outer_ids: inner_fv_outer_ids,
                    local_lexical_bindings: inner_local_lexical_bindings,
                    is_generator: inner_gen,
                    is_arrow: inner_is_arrow,
                    rest_param_index: inner_rest,
                } => {
                    let dst = alloc_register(&mut fn_reg);
                    let inner_runtime_fv: Vec<String> = inner_fv
                        .iter()
                        .zip(inner_fv_outer_ids.iter())
                        .map(|(name, outer_id)| {
                            if name.starts_with(CLASS_EXPRESSION_CONSTRUCTOR_SELF_CAPTURE_PREFIX)
                                || name.starts_with(CLASS_EXPRESSION_METHOD_SELF_CAPTURE_PREFIX)
                                || name.starts_with(FUNCTION_EXPRESSION_SELF_CAPTURE_PREFIX)
                            {
                                return name.clone();
                            }
                            child_captured_bindings
                                .get(outer_id)
                                .or_else(|| fv_id_to_name.get(outer_id))
                                .cloned()
                                .unwrap_or_else(|| name.clone())
                        })
                        .collect();
                    let function_index = deferred_functions.len() as u32 + 1;
                    let inner_arrow_lexical_context = if *inner_is_arrow {
                        arrow_lexical_context_usage(inner_body)
                    } else {
                        ArrowLexicalContextUsage::default()
                    };
                    let pushed_capture_scope = emit_exact_nested_capture_scope(
                        &mut ir3,
                        &mut fn_binding_regs,
                        &function_capture_names,
                        &mut fn_reg,
                        &mut fn_registers,
                        &inner_runtime_fv,
                        (inner_fv_ids, inner_fv_outer_ids),
                    )?;
                    deferred_functions.push(DeferredFunction {
                        body_ops: inner_body.as_slice(),
                        param_names: inner_params.as_slice(),
                        name: inner_name.as_deref(),
                        free_vars: inner_runtime_fv,
                        free_var_ids: inner_fv_ids.as_slice(),
                        local_lexical_bindings: inner_local_lexical_bindings
                            .as_deref()
                            .map_or(&[][..], Vec::as_slice),
                        is_generator: *inner_gen,
                        is_arrow: *inner_is_arrow,
                        arrow_lexical_context: inner_arrow_lexical_context,
                        rest_param_index: *inner_rest,
                    });
                    let pushed_arrow_lexical_scope = emit_arrow_lexical_capture_scope(
                        &mut ir3,
                        &mut fn_reg,
                        inner_arrow_lexical_context,
                        fn_is_arrow,
                    );
                    if *inner_gen && is_async_function_body(inner_body) {
                        ir3.instructions.push(Ir3Instruction::CreateAsyncGenerator {
                            dst,
                            function_index,
                            capture_count: inner_fv.len() as u32,
                        });
                    } else if *inner_gen {
                        ir3.instructions.push(Ir3Instruction::CreateGenerator {
                            dst,
                            function_index,
                            capture_count: inner_fv.len() as u32,
                        });
                    } else if is_async_function_body(inner_body) {
                        ir3.instructions.push(Ir3Instruction::CreateAsyncFunction {
                            dst,
                            function_index,
                            capture_count: inner_fv.len() as u32,
                        });
                    } else {
                        ir3.instructions.push(Ir3Instruction::CreateClosure {
                            dst,
                            function_index,
                            capture_count: inner_fv.len() as u32,
                        });
                    }
                    if pushed_arrow_lexical_scope {
                        ir3.instructions.push(Ir3Instruction::PopScope);
                    }
                    if pushed_capture_scope {
                        ir3.instructions.push(Ir3Instruction::PopScope);
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::Yield { delegate } => {
                    let value_reg = fn_value_stack.pop().unwrap_or(0);
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions.push(Ir3Instruction::Yield {
                        value: value_reg,
                        delegate: *delegate,
                        resume_dst: dst,
                    });
                    fn_value_stack.push(dst);
                }
                Ir1Op::GeneratorBodyStart => {
                    ir3.instructions.push(Ir3Instruction::GeneratorBodyStart);
                }
                Ir1Op::Await => {
                    if !fn_is_async {
                        return Err(unsupported_frontier_expression_error(
                            "await_outside_async_function",
                            "FE-LOWER-AWAIT-CONTEXT-0001",
                            "core.async_function_context",
                            "await requires an async function activation",
                            None,
                        ));
                    }
                    let current = fn_value_stack.pop().unwrap_or(0);
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions
                        .push(Ir3Instruction::Move { dst, src: current });
                    ir3.instructions
                        .push(Ir3Instruction::AwaitValue { promise_reg: dst });
                    fn_value_stack.push(dst);
                }
                Ir1Op::AsyncFunctionStart => {
                    if !fn_is_async {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "AsyncFunctionStart must precede the function parameter prologue",
                        });
                    }
                }
                // Iterator-protocol ops (bd-ddloz): mirror the top-level
                // pass. Previously these fell through to the nop arm below,
                // so a for..of/for..in inside a function body kept its loop
                // jumps but lost its iterator init/advance and spun to
                // instruction-budget exhaustion.
                Ir1Op::ForInInit => {
                    let src = fn_value_stack.pop().ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "ForInInit requires an iterable register on the value stack",
                        },
                    )?;
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions
                        .push(Ir3Instruction::ForInInit { src, dst });
                    fn_value_stack.push(dst);
                }
                Ir1Op::ForOfInit => {
                    let src = fn_value_stack.pop().ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "ForOfInit requires an iterable register on the value stack",
                        },
                    )?;
                    let dst = alloc_register(&mut fn_reg);
                    ir3.instructions
                        .push(Ir3Instruction::ForOfInit { src, dst });
                    fn_value_stack.push(dst);
                }
                Ir1Op::ForInNext { done_label } => {
                    let iterator = fn_value_stack.last().copied().ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail:
                                "ForInNext requires an active iterator register on the value stack",
                        },
                    )?;
                    let value_dst = alloc_register(&mut fn_reg);
                    let instruction_index = ir3.instructions.len();
                    ir3.instructions.push(Ir3Instruction::ForInNext {
                        iterator,
                        value_dst,
                        done_target: 0,
                    });
                    fn_pending_jumps.push(PendingJump::IteratorDoneTarget {
                        instruction_index,
                        label_id: *done_label,
                    });
                    fn_iterator_cleanup_labels
                        .entry(*done_label)
                        .or_insert(iterator);
                    fn_value_stack.push(value_dst);
                }
                Ir1Op::ForOfNext { done_label } => {
                    let iterator = fn_value_stack.last().copied().ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail:
                                "ForOfNext requires an active iterator register on the value stack",
                        },
                    )?;
                    let value_dst = alloc_register(&mut fn_reg);
                    let instruction_index = ir3.instructions.len();
                    ir3.instructions.push(Ir3Instruction::ForOfNext {
                        iterator,
                        value_dst,
                        done_target: 0,
                    });
                    fn_pending_jumps.push(PendingJump::IteratorDoneTarget {
                        instruction_index,
                        label_id: *done_label,
                    });
                    fn_iterator_cleanup_labels
                        .entry(*done_label)
                        .or_insert(iterator);
                    fn_value_stack.push(value_dst);
                }
                Ir1Op::IteratorClose { reason } => {
                    let iterator = fn_value_stack.pop().ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail:
                                "IteratorClose requires an active iterator register on the value stack",
                        },
                    )?;
                    ir3.instructions.push(Ir3Instruction::IteratorClose {
                        iterator,
                        reason: *reason,
                    });
                }
                Ir1Op::ConstructSuper { arg_count } => {
                    let count = *arg_count as usize;
                    if count > fn_value_stack.len() {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "Value stack underflow in nested ConstructSuper",
                        });
                    }
                    let mut arg_regs = Vec::with_capacity(count.min(1024));
                    for _ in 0..count {
                        arg_regs.push(fn_value_stack.pop().unwrap_or(0));
                    }
                    arg_regs.reverse();
                    let dst = alloc_register(&mut fn_reg);
                    let args = if arg_regs.is_empty() {
                        RegRange { start: 0, count: 0 }
                    } else {
                        let start_reg = fn_reg;
                        for &src in &arg_regs {
                            let contiguous_dst = alloc_register(&mut fn_reg);
                            ir3.instructions.push(Ir3Instruction::Move {
                                dst: contiguous_dst,
                                src,
                            });
                        }
                        RegRange {
                            start: start_reg,
                            count: arg_regs.len() as u32,
                        }
                    };
                    ir3.instructions
                        .push(Ir3Instruction::ConstructSuper { args, dst });
                    fn_value_stack.push(dst);
                }
                Ir1Op::RegisterDerivedConstructor {
                    default_constructor,
                } => {
                    let parent =
                        fn_value_stack
                            .pop()
                            .ok_or(LoweringPipelineError::InvariantViolation {
                                detail: "nested RegisterDerivedConstructor requires a parent value",
                            })?;
                    let constructor = fn_value_stack.pop().ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail:
                                "nested RegisterDerivedConstructor requires a constructor value",
                        },
                    )?;
                    ir3.instructions
                        .push(Ir3Instruction::RegisterDerivedConstructor {
                            constructor,
                            parent,
                            default_constructor: *default_constructor,
                        });
                }
                Ir1Op::Construct { arg_count } => {
                    let count = *arg_count as usize;
                    if count
                        .checked_add(1)
                        .is_none_or(|needed| needed > fn_value_stack.len())
                    {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "Value stack underflow in function-body Construct",
                        });
                    }
                    let mut args = Vec::with_capacity(count.min(1024));
                    for _ in 0..count {
                        args.push(fn_value_stack.pop().unwrap_or(0));
                    }
                    args.reverse();
                    let callee = fn_value_stack.pop().unwrap_or(0);
                    let dst = alloc_register(&mut fn_reg);
                    let args = if args.is_empty() {
                        RegRange { start: 0, count: 0 }
                    } else {
                        let start = fn_reg;
                        for src in args {
                            let contiguous_dst = alloc_register(&mut fn_reg);
                            ir3.instructions.push(Ir3Instruction::Move {
                                dst: contiguous_dst,
                                src,
                            });
                        }
                        RegRange {
                            start,
                            count: *arg_count,
                        }
                    };
                    ir3.instructions
                        .push(Ir3Instruction::Construct { callee, args, dst });
                    fn_value_stack.push(dst);
                }
                Ir1Op::TemplateLiteral { quasi_count } => {
                    let quasi_count = *quasi_count as usize;
                    let part_count = if quasi_count == 0 {
                        0
                    } else {
                        quasi_count
                            .checked_mul(2)
                            .and_then(|n| n.checked_sub(1))
                            .ok_or(LoweringPipelineError::InvariantViolation {
                                detail: "Function-body template literal part count overflow",
                            })?
                    };
                    if part_count > fn_value_stack.len() {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "Value stack underflow in function-body TemplateLiteral",
                        });
                    }
                    let mut parts = Vec::with_capacity(part_count.min(1024));
                    for _ in 0..part_count {
                        parts.push(fn_value_stack.pop().unwrap_or(0));
                    }
                    parts.reverse();

                    let dst = alloc_register(&mut fn_reg);
                    if parts.is_empty() {
                        let pool_index = push_constant(&mut ir3.constant_pool, "");
                        ir3.instructions
                            .push(Ir3Instruction::LoadStr { dst, pool_index });
                    } else {
                        let start = fn_reg;
                        for src in parts {
                            let contiguous_dst = alloc_register(&mut fn_reg);
                            ir3.instructions.push(Ir3Instruction::Move {
                                dst: contiguous_dst,
                                src,
                            });
                        }
                        ir3.instructions.push(Ir3Instruction::TemplateLiteral {
                            parts: RegRange {
                                start,
                                count: part_count as u32,
                            },
                            dst,
                        });
                    }
                    fn_value_stack.push(dst);
                }
                Ir1Op::ImportModule { .. } => {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "ImportModule is not valid in a deferred function body",
                    });
                }
                Ir1Op::ExportBinding { .. } => {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "ExportBinding is not valid in a deferred function body",
                    });
                }
                Ir1Op::DeclareFunction { .. } => {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "Deferred function declaration has an empty body",
                    });
                }
                Ir1Op::HostCall { .. } => {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "HostCall bypassed function-body capability lowering",
                    });
                }
            }
        }

        // Ensure function body ends with Return.
        if !matches!(ir3.instructions.last(), Some(Ir3Instruction::Return { .. })) {
            // bd-fqlfw.2.11.4: fall-off-end returns `undefined` per spec, NOT r0
            // (which now holds param0, since the function-body Pop no longer
            // routes the completion value through r0). This tail is normally
            // unreachable — the IR1 builder already appends a synthetic
            // `[LoadLiteral Undefined, Return]` (~line 2164) — but keep it
            // spec-correct should a future body-lowering path skip that.
            let undef = alloc_register(&mut fn_reg);
            ir3.instructions
                .push(Ir3Instruction::LoadUndefined { dst: undef });
            ir3.instructions
                .push(Ir3Instruction::Return { value: undef });
        }

        // Resolve pending jumps within this function body.
        for pj in fn_pending_jumps {
            match pj {
                PendingJump::Unconditional {
                    instruction_index,
                    label_id,
                } => {
                    let target = *fn_label_targets.get(&label_id).ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "function-body control-flow references missing label",
                        },
                    )?;
                    ir3.instructions[instruction_index] = Ir3Instruction::Jump { target };
                }
                PendingJump::Conditional {
                    instruction_index,
                    label_id,
                } => {
                    let target = *fn_label_targets.get(&label_id).ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "function-body control-flow references missing label",
                        },
                    )?;
                    match &mut ir3.instructions[instruction_index] {
                        Ir3Instruction::JumpIf {
                            target: jump_target,
                            ..
                        }
                        | Ir3Instruction::JumpIfNullish {
                            target: jump_target,
                            ..
                        } => {
                            *jump_target = target;
                        }
                        _ => {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "function-body conditional lowering emitted unexpected instruction shape",
                            });
                        }
                    }
                }
                PendingJump::JumpIfFalsy {
                    truthy_skip_index,
                    falsy_jump_index,
                    label_id,
                } => {
                    // Wire the two-instruction falsy-jump pattern emitted above:
                    // `JumpIf` skips the unconditional `Jump` when the condition
                    // is truthy (so control falls through past the loop/if
                    // target); the `Jump` carries the falsy branch to `label_id`.
                    let falsy_target = *fn_label_targets.get(&label_id).ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "function-body control-flow references missing label",
                        },
                    )?;
                    let truthy_target = u32::try_from(falsy_jump_index + 1).map_err(|_| {
                        LoweringPipelineError::InvariantViolation {
                            detail: "IR3 instruction stream exceeds addressable size",
                        }
                    })?;
                    let cond = match ir3.instructions[truthy_skip_index] {
                        Ir3Instruction::JumpIf { cond, .. } => cond,
                        _ => {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "function-body conditional lowering emitted unexpected instruction shape",
                            });
                        }
                    };
                    ir3.instructions[truthy_skip_index] = Ir3Instruction::JumpIf {
                        cond,
                        target: truthy_target,
                    };
                    ir3.instructions[falsy_jump_index] = Ir3Instruction::Jump {
                        target: falsy_target,
                    };
                }
                PendingJump::IteratorDoneTarget {
                    instruction_index,
                    label_id,
                } => {
                    // Fail closed on a missing done-label: a ForIn/ForOfNext
                    // whose done_target stays 0 would jump into unrelated
                    // code instead of exiting the loop (bd-ddloz).
                    let target = *fn_label_targets.get(&label_id).ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "iterator lowering references missing label",
                        },
                    )?;
                    match &mut ir3.instructions[instruction_index] {
                        Ir3Instruction::ForInNext { done_target, .. }
                        | Ir3Instruction::ForOfNext { done_target, .. } => {
                            *done_target = target;
                        }
                        _ => {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "iterator lowering emitted unexpected instruction shape",
                            });
                        }
                    }
                }
                PendingJump::TryCatch {
                    instruction_index,
                    catch_label_id,
                    finally_label_id,
                } => {
                    let catch_target = *fn_label_targets.get(&catch_label_id).ok_or(
                        LoweringPipelineError::InvariantViolation {
                            detail: "function try/catch lowering references missing catch label",
                        },
                    )?;
                    let finally_target = if let Some(finally_label_id) = finally_label_id {
                        Some(*fn_label_targets.get(&finally_label_id).ok_or(
                            LoweringPipelineError::InvariantViolation {
                                detail: "function try/finally lowering references missing finally label",
                            },
                        )?)
                    } else {
                        None
                    };
                    ir3.instructions[instruction_index] = Ir3Instruction::BeginTry {
                        catch_target,
                        finally_target,
                    };
                }
            }
        }

        ir3.function_table.push(Ir3FunctionDesc {
            entry,
            arity,
            frame_size: fn_registers.frame_size(fn_reg),
            name: fn_name.map(str::to_string),
            is_generator: fn_is_generator,
            rest_param_index: fn_rest_param_index,
        });
    }

    ir3.required_capabilities = required_capabilities
        .into_iter()
        .map(CapabilityTag)
        .collect();

    // Lowering historical object/array literals now emits explicit own
    // definitions. Their source hash remains historical, but the emitted
    // instruction wire must advertise the schema that can execute it.
    if ir3.instructions.iter().any(|instruction| {
        matches!(
            instruction,
            Ir3Instruction::DefineOwnProperty { .. }
                | Ir3Instruction::SetPropertyStrict { .. }
                | Ir3Instruction::SetPropertyWithReceiverStrict { .. }
                | Ir3Instruction::DeletePropertyStrict { .. }
        )
    }) {
        ir3.header.schema_version = IrSchemaVersion::CURRENT;
    }

    verify_ir3_specialization(&ir3).map_err(lowering_error_from_ir_error)?;

    let source_hash_matches = ir3.header.source_hash.as_ref() == Some(&ir2_hash);
    let has_main_function = !ir3.function_table.is_empty();
    // Function bodies are appended after the main Halt, so the last
    // instruction may be a Return from the final deferred body.  Check
    // that a Halt exists anywhere in the stream (the main block always
    // emits one at the end of its own instruction window).
    let has_terminal_halt = ir3
        .instructions
        .iter()
        .any(|i| matches!(i, Ir3Instruction::Halt));
    let instruction_len = ir3.instructions.len();
    let control_flow_targets_resolved =
        ir3.instructions
            .iter()
            .all(|instruction| match instruction {
                Ir3Instruction::Jump { target }
                | Ir3Instruction::JumpIf { target, .. }
                | Ir3Instruction::JumpIfNullish { target, .. }
                | Ir3Instruction::ForInNext {
                    done_target: target,
                    ..
                }
                | Ir3Instruction::ForOfNext {
                    done_target: target,
                    ..
                } => (*target as usize) < instruction_len,
                _ => true,
            });
    let checks = vec![
        InvariantCheck {
            name: "source_hash_linkage".to_string(),
            passed: source_hash_matches,
            detail: "IR3 source_hash references IR2 hash".to_string(),
        },
        InvariantCheck {
            name: "function_table_present".to_string(),
            passed: has_main_function,
            detail: "IR3 function table contains a deterministic main entry".to_string(),
        },
        InvariantCheck {
            name: "terminal_halt_instruction".to_string(),
            passed: has_terminal_halt,
            detail: "IR3 instruction stream ends with HALT".to_string(),
        },
        InvariantCheck {
            name: "resolved_control_flow_targets".to_string(),
            passed: control_flow_targets_resolved,
            detail: "IR3 jump targets resolve to concrete instruction indices".to_string(),
        },
    ];
    ensure_checks_pass(&checks, "IR3 invariants failed")?;

    let ir3_hash = ir3.content_hash();
    Ok(LoweringPassResult {
        ledger_entry: IsomorphismLedgerEntry {
            pass_id: "ir2_to_ir3".to_string(),
            input_hash: hash_string(&ir2_hash),
            output_hash: hash_string(&ir3_hash),
            input_op_count: ir2.ops.len() as u64,
            output_op_count: ir3.instructions.len() as u64,
        },
        witness: PassWitness {
            pass_id: "ir2_to_ir3".to_string(),
            input_hash: hash_string(&ir2_hash),
            output_hash: hash_string(&ir3_hash),
            rollback_token: hash_string(&ir2_hash),
            invariant_checks: checks,
        },
        module: ir3,
    })
}

#[cfg(test)]
fn build_ir2_flow_proof_artifact(
    ir2: &Ir2Module,
    context: &LoweringContext,
) -> Result<Ir2FlowProofArtifact, LoweringPipelineError> {
    build_ir2_flow_proof_artifact_with_nested_sites(ir2, None, context)
}

fn build_ir2_flow_proof_artifact_with_nested_sites(
    ir2: &Ir2Module,
    precomputed_nested_sites: Option<&[NestedIr2AnalysisSite]>,
    context: &LoweringContext,
) -> Result<Ir2FlowProofArtifact, LoweringPipelineError> {
    let mut lattice =
        Ir2FlowLattice::with_decision_id(context.policy_id.clone(), context.decision_id.clone());
    let mut artifact = Ir2FlowProofArtifact {
        schema_version: IFC_FLOW_PROOF_SCHEMA_VERSION.to_string(),
        artifact_id: String::new(),
        trace_id: context.trace_id.clone(),
        decision_id: context.decision_id.clone(),
        policy_id: context.policy_id.clone(),
        module_id: ir2.header.source_label.clone(),
        proved_flows: Vec::new(),
        denied_flows: Vec::new(),
        required_declassifications: Vec::new(),
        runtime_checkpoints: Vec::new(),
    };

    let mut process_site = |op_index: usize,
                            site_body_path: &[usize],
                            required_capability: Option<&CapabilityTag>,
                            flow: &FlowAnnotation|
     -> Result<(), LoweringPipelineError> {
        // Keep the v1 `op_index` namespace compatible with authority consumers:
        // nested operations point at their enclosing top-level function op.
        let op_index_u64 = op_index as u64;
        let body_path = site_body_path
            .iter()
            .map(|index| *index as u64)
            .collect::<Vec<_>>();
        let source_label = flow.data_label.clone();
        let sink_clearance_label = flow.sink_clearance.clone();
        let source_class = LabelClass::from_label(&source_label);
        let sink_clearance = sink_label_to_clearance(&sink_clearance_label);
        let capability = required_capability.map(|cap| cap.0.clone());
        let mut obligation_hint = None;

        if flow.declassification_required
            && let Some(required_capability) = required_capability
            && flow_capability_supports_declassification(required_capability)
        {
            let obligation_id = if site_body_path.is_empty() {
                format!("declass-op-{op_index}")
            } else {
                let body_path = site_body_path
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join("-");
                format!("declass-op-{op_index}-body-{body_path}")
            };
            if !lattice.obligations().contains_key(&obligation_id) {
                lattice
                    .register_obligation(DeclassificationObligation {
                        obligation_id: obligation_id.clone(),
                        source_label: source_class.clone(),
                        target_clearance: sink_clearance.clone(),
                        decision_contract_id: context.decision_id.clone(),
                        declassification_route_ref: capability.clone(),
                        requires_operator_approval: true,
                        max_uses: 0,
                        use_count: 0,
                    })
                    .map_err(|err| LoweringPipelineError::FlowLatticeFailure {
                        detail: err.to_string(),
                    })?;
            }
            obligation_hint = Some(obligation_id);
        }

        if let Some(required_capability) = required_capability
            && flow_requires_runtime_checkpoint(Some(flow), required_capability)
        {
            artifact
                .runtime_checkpoints
                .push(RuntimeCheckpointArtifactEntry {
                    op_index: op_index_u64,
                    body_path: body_path.clone(),
                    source_label,
                    sink_clearance: sink_clearance_label,
                    capability,
                    reason: runtime_checkpoint_reason(flow, required_capability),
                });
            return Ok(());
        }

        match lattice.check_flow_with_obligation_hint(
            &source_class,
            &sink_clearance,
            obligation_hint.as_deref(),
            &context.trace_id,
        ) {
            LatticeFlowCheckResult::LegalByLattice => {
                artifact.proved_flows.push(FlowProofArtifactEntry {
                    op_index: op_index_u64,
                    body_path: body_path.clone(),
                    source_label,
                    sink_clearance: sink_clearance_label,
                    capability,
                    proof_method: ProofMethod::StaticAnalysis,
                });
            }
            LatticeFlowCheckResult::RequiresDeclassification { obligation_id } => {
                let obligation = lattice.obligations().get(&obligation_id).ok_or_else(|| {
                    LoweringPipelineError::FlowLatticeFailure {
                        detail: format!(
                            "missing declassification obligation metadata for {obligation_id}"
                        ),
                    }
                })?;
                artifact
                    .required_declassifications
                    .push(RequiredDeclassificationArtifactEntry {
                        op_index: op_index_u64,
                        body_path: body_path.clone(),
                        source_label,
                        sink_clearance: sink_clearance_label,
                        capability,
                        obligation_id,
                        decision_contract_id: obligation.decision_contract_id.clone(),
                        declassification_route_ref: obligation.declassification_route_ref.clone(),
                        requires_operator_approval: obligation.requires_operator_approval,
                        receipt_linkage_required: true,
                        replay_command_hint: REQUIRED_DECLASSIFICATION_REPLAY_COMMAND_HINT
                            .to_string(),
                    });
            }
            LatticeFlowCheckResult::Blocked { .. } => {
                artifact.denied_flows.push(DeniedFlowArtifactEntry {
                    op_index: op_index_u64,
                    body_path,
                    source_label,
                    sink_clearance: sink_clearance_label,
                    capability,
                    reason: "no_lattice_or_declassification_path".to_string(),
                    error_code: IFC_FLOW_PROOF_ERROR_CODE.to_string(),
                });
            }
        }
        Ok(())
    };

    for (op_index, op) in ir2.ops.iter().enumerate() {
        if let Some(flow) = op.flow.as_ref() {
            process_site(op_index, &[], op.required_capability.as_ref(), flow)?;
        }
    }

    let computed_nested;
    let nested_sites = match precomputed_nested_sites {
        Some(sites) => sites,
        None => {
            computed_nested = collect_nested_ir2_analysis(ir2.ops.iter().map(|op| &op.inner)).0;
            &computed_nested
        }
    };
    for site in nested_sites {
        if let Some(flow) = site.flow.as_ref() {
            process_site(
                site.op_index,
                &site.body_path,
                site.required_capability.as_ref(),
                flow,
            )?;
        }
    }

    let artifact = artifact.finalize();
    if let Some(first_denied) = artifact.denied_flows.first() {
        return Err(LoweringPipelineError::UnauthorizedFlow {
            op_index: first_denied.op_index as usize,
            source_label: first_denied.source_label.clone(),
            sink_clearance: first_denied.sink_clearance.clone(),
            detail: format!(
                "artifact_id={} denied_flow_count={} reason={}",
                artifact.artifact_id,
                artifact.denied_flows.len(),
                first_denied.reason
            ),
        });
    }

    Ok(artifact)
}

fn compute_ir2_flow_artifact_id(artifact: &Ir2FlowProofArtifact) -> String {
    let mut preimage = artifact.clone();
    preimage.artifact_id.clear();
    let encoded = serde_json::to_vec(&preimage).unwrap();
    let hash = ContentHash::compute(&encoded);
    format!("sha256:{}", hex::encode(hash.as_bytes()))
}

fn sink_label_to_clearance(label: &Label) -> Clearance {
    match label {
        Label::Public => Clearance::NeverSink,
        Label::Internal => Clearance::RestrictedSink,
        Label::Confidential => Clearance::AuditedSink,
        Label::Secret => Clearance::SealedSink,
        Label::TopSecret => Clearance::OpenSink,
        Label::Custom { level, .. } => match level {
            0 => Clearance::NeverSink,
            1 => Clearance::RestrictedSink,
            2 => Clearance::AuditedSink,
            3 => Clearance::SealedSink,
            _ => Clearance::OpenSink,
        },
    }
}

fn flow_capability_supports_declassification(capability: &CapabilityTag) -> bool {
    let normalized = capability.0.to_ascii_lowercase();
    normalized.contains("declassify") || normalized.contains("declassification")
}

fn flow_requires_runtime_checkpoint(
    flow: Option<&FlowAnnotation>,
    capability: &CapabilityTag,
) -> bool {
    let capability_is_dynamic = capability.0 == "hostcall.invoke";
    let flow_is_ambiguous = flow.is_some_and(|annotation| {
        matches!(annotation.data_label, Label::Custom { .. })
            || matches!(annotation.sink_clearance, Label::Custom { .. })
    });
    capability_is_dynamic || flow_is_ambiguous
}

fn runtime_checkpoint_reason(flow: &FlowAnnotation, capability: &CapabilityTag) -> String {
    if capability.0 == "hostcall.invoke" {
        return "dynamic_capability".to_string();
    }
    if matches!(flow.data_label, Label::Custom { .. }) {
        return "ambiguous_data_label".to_string();
    }
    if matches!(flow.sink_clearance, Label::Custom { .. }) {
        return "ambiguous_sink_clearance".to_string();
    }
    "runtime_checkpoint_required".to_string()
}

/// Binding conflict result from `check_binding_conflict`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BindingConflict {
    /// No conflict — proceed with allocation.
    None,
    /// Semantic error — the redeclaration is invalid.
    Error(SemanticErrorCode),
}

/// Check whether declaring `name` with `new_kind` conflicts with an existing
/// binding of `existing_kind` in the same scope.
///
/// ES2020 rules (simplified):
/// - `let`/`const` + `let`/`const` in same scope → error
/// - `let`/`const` + `var` in same scope → error (either direction)
/// - `let`/`const` + `import` in same scope → error
/// - `var` + `var` in same scope → legal (reuse)
/// - `import` + `import` in same scope → error
/// - Any duplicate in module-scope `import` → error
fn check_binding_conflict(existing_kind: BindingKind, new_kind: BindingKind) -> BindingConflict {
    match (existing_kind, new_kind) {
        // var + var is legal (redeclaration merges).
        (BindingKind::Var, BindingKind::Var) => BindingConflict::None,
        // FunctionDecl + FunctionDecl in same scope is legal in non-strict mode.
        (BindingKind::FunctionDecl, BindingKind::FunctionDecl) => BindingConflict::None,
        // var + FunctionDecl and reverse are legal (hoisting merges).
        (BindingKind::Var, BindingKind::FunctionDecl)
        | (BindingKind::FunctionDecl, BindingKind::Var) => BindingConflict::None,
        // let/const redeclared as let/const.
        (BindingKind::Let | BindingKind::Const, BindingKind::Let | BindingKind::Const) => {
            BindingConflict::Error(SemanticErrorCode::DuplicateLetConstDeclaration)
        }
        // var conflicts with let/const.
        (BindingKind::Let | BindingKind::Const, BindingKind::Var) => {
            BindingConflict::Error(SemanticErrorCode::LexicalConflictsWithVar)
        }
        (BindingKind::Var, BindingKind::Let | BindingKind::Const) => {
            BindingConflict::Error(SemanticErrorCode::VarConflictsWithLexical)
        }
        // import + anything else in same scope.
        (BindingKind::Import, _) | (_, BindingKind::Import) => {
            BindingConflict::Error(SemanticErrorCode::DuplicateImportBinding)
        }
        // let/const + FunctionDecl or reverse.
        (BindingKind::Let | BindingKind::Const, BindingKind::FunctionDecl)
        | (BindingKind::FunctionDecl, BindingKind::Let | BindingKind::Const) => {
            BindingConflict::Error(SemanticErrorCode::DuplicateLetConstDeclaration)
        }
        // Parameter + let/const in the same scope.
        (BindingKind::Parameter, BindingKind::Let | BindingKind::Const)
        | (BindingKind::Let | BindingKind::Const, BindingKind::Parameter) => {
            BindingConflict::Error(SemanticErrorCode::DuplicateLetConstDeclaration)
        }
        // Parameter + var is legal (function-scoped merge).
        (BindingKind::Parameter, BindingKind::Var) | (BindingKind::Var, BindingKind::Parameter) => {
            BindingConflict::None
        }
        // Parameter + Parameter (duplicate params — only error in strict mode,
        // currently always allowed since we don't track strict mode yet).
        (BindingKind::Parameter, BindingKind::Parameter) => BindingConflict::None,
        // Parameter + FunctionDecl is legal.
        (BindingKind::Parameter, BindingKind::FunctionDecl)
        | (BindingKind::FunctionDecl, BindingKind::Parameter) => BindingConflict::None,
        // FunctionDecl + let/const is already handled above.
        // Import + Import is already handled above.
        // FunctionDecl + Import / Import + FunctionDecl is already handled above.
    }
}

fn alloc_binding(
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope: ScopeId,
    name: &str,
    kind: BindingKind,
) -> Result<BindingId, SemanticError> {
    if let Some(existing_id) = binding_lookup.get(name) {
        // Find existing binding to check its kind.
        let existing_kind = bindings
            .iter()
            .find(|b| b.binding_id == *existing_id)
            .map(|b| b.kind);

        if let Some(existing_kind) = existing_kind {
            match check_binding_conflict(existing_kind, kind) {
                BindingConflict::None => {
                    // Legal re-declaration; reuse existing binding.
                    return Ok(*existing_id);
                }
                BindingConflict::Error(code) => {
                    return Err(SemanticError::new(code, Some(name.to_string()), None));
                }
            }
        }
        // Reserved bindings are inserted into the lookup before their
        // declarations are lowered so exports and forward references can
        // share a stable binding ID.
        bindings.push(ResolvedBinding {
            name: name.to_string(),
            binding_id: *existing_id,
            scope,
            kind,
        });
        return Ok(*existing_id);
    }

    let binding_id = *binding_index;
    *binding_index = binding_index.saturating_add(1);
    bindings.push(ResolvedBinding {
        name: name.to_string(),
        binding_id,
        scope,
        kind,
    });
    binding_lookup.insert(name.to_string(), binding_id);
    Ok(binding_id)
}

fn alloc_internal_binding(
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope: ScopeId,
    purpose: &str,
) -> Result<BindingId, LoweringPipelineError> {
    let name = format!("<internal:{purpose}:{}>", *binding_index);
    alloc_binding(
        bindings,
        binding_lookup,
        binding_index,
        scope,
        &name,
        BindingKind::Let,
    )
    .map_err(LoweringPipelineError::SemanticViolation)
}

#[allow(clippy::too_many_arguments)]
fn lower_class_expression_to_ir1(
    name: Option<&str>,
    super_class: Option<&Expression>,
    body: &[MethodDefinition],
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
    label_counter: &mut u32,
) -> Result<(), LoweringPipelineError> {
    let previous_strictness = binding_lookup.insert(STRICT_MODE_CONTEXT.to_string(), 0);
    let constructor = body
        .iter()
        .find(|method| method.kind == MethodKind::Constructor);
    let class_binding = alloc_internal_binding(
        bindings,
        binding_lookup,
        binding_index,
        scope_id,
        "class_expression",
    )?;
    let ctor_enclosing_self_binding =
        name.and_then(|self_name| binding_lookup.insert(self_name.to_string(), class_binding));
    let mut body_ops = Vec::new();
    let mut body_bindings = Vec::new();
    let mut body_lookup = BTreeMap::new();
    inherit_function_strictness(binding_lookup, &mut body_lookup, None);
    let mut body_binding_index: BindingId = 0;
    let body_scope = ScopeId { depth: 0, index: 0 };
    let mut body_label_counter: u32 = 0;
    let FunctionParameterPlan {
        param_names,
        parameter_steps,
        parameter_bindings,
        rest_param_index,
    } = if let Some(ctor) = constructor {
        allocate_function_parameter_bindings(
            &ctor.params,
            &mut body_bindings,
            &mut body_lookup,
            &mut body_binding_index,
            body_scope,
        )?
    } else {
        FunctionParameterPlan::default()
    };
    let parameter_binding_names = body_lookup.keys().cloned().collect();
    let parameter_prologue_captures = lower_function_parameter_prologue(
        &parameter_steps,
        &parameter_bindings,
        binding_lookup,
        &mut body_ops,
        &mut body_bindings,
        &body_lookup,
        &mut body_binding_index,
        body_scope,
        &mut body_label_counter,
    )?;
    let mut ctor_pre_lower_names = if let Some(ctor) = constructor {
        let pre_lower_names = prepare_function_body_bindings(
            Some(&ctor.body.body),
            parameter_binding_names,
            &mut body_lookup,
            &mut body_binding_index,
        );
        merge_unshadowed_parameter_prologue_captures(
            &parameter_prologue_captures,
            &mut body_lookup,
        );
        seed_function_outer_static_bindings(
            binding_lookup,
            &mut body_lookup,
            &mut body_binding_index,
        );
        for stmt in &ctor.body.body {
            lower_statement_to_ir1(
                stmt,
                &mut body_ops,
                &mut body_bindings,
                &mut body_lookup,
                &mut body_binding_index,
                body_scope,
                &mut body_label_counter,
            )?;
        }
        pre_lower_names
    } else {
        body_lookup.keys().cloned().collect()
    };
    if !matches!(body_ops.last(), Some(Ir1Op::Return)) {
        body_ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::Undefined,
        });
        body_ops.push(Ir1Op::Return);
    }
    let unresolved_ctor_names = rewrite_unresolved_class_body_loads(
        &mut body_ops,
        &body_lookup,
        &ctor_pre_lower_names,
        binding_lookup,
    );
    ctor_pre_lower_names.extend(unresolved_ctor_names);
    let (mut ctor_free_vars, mut ctor_free_var_ids, mut ctor_free_var_outer_ids) =
        collect_free_vars(
            &body_lookup,
            &ctor_pre_lower_names,
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
        );
    append_shadowed_parameter_prologue_captures(
        &parameter_prologue_captures,
        &mut ctor_free_vars,
        &mut ctor_free_var_ids,
        &mut ctor_free_var_outer_ids,
        bindings,
        binding_lookup,
        binding_index,
        scope_id,
    );
    if let Some(self_name) = name {
        rewrite_private_self_capture(
            class_binding,
            class_expression_constructor_self_capture_name(self_name, class_binding),
            &mut ctor_free_vars,
            &ctor_free_var_outer_ids,
        );
    }
    let ctor_local_lexical_bindings =
        collect_function_local_lexical_bindings(&body_bindings, &ctor_free_var_ids, &body_ops);
    restore_class_expression_self_binding(binding_lookup, name, ctor_enclosing_self_binding);
    ops.push(Ir1Op::CreateFunction {
        name: name.map(str::to_string),
        param_names,
        body_ops,
        free_vars: ctor_free_vars,
        free_var_ids: ctor_free_var_ids,
        free_var_outer_ids: ctor_free_var_outer_ids,
        local_lexical_bindings: ctor_local_lexical_bindings,
        is_generator: false,
        is_arrow: false,
        rest_param_index,
    });
    ops.push(Ir1Op::StoreBinding {
        binding_id: class_binding,
    });
    ops.push(Ir1Op::Nop);

    if let Some(super_expr) = super_class {
        let super_binding = alloc_internal_binding(
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            "class_expression_super",
        )?;
        lower_expression_to_ir1(
            super_expr,
            ops,
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            label_counter,
        )?;
        ops.push(Ir1Op::StoreBinding {
            binding_id: super_binding,
        });
        ops.push(Ir1Op::Pop);

        ops.push(Ir1Op::LoadBinding {
            binding_id: class_binding,
        });
        ops.push(Ir1Op::LoadBinding {
            binding_id: super_binding,
        });
        ops.push(Ir1Op::RegisterDerivedConstructor {
            default_constructor: constructor.is_none(),
        });

        ops.push(Ir1Op::LoadBinding {
            binding_id: class_binding,
        });
        ops.push(Ir1Op::GetProperty {
            key: Ir1PropertyKey::Static("prototype".into()),
        });
        ops.push(Ir1Op::LoadBinding {
            binding_id: super_binding,
        });
        ops.push(Ir1Op::GetProperty {
            key: Ir1PropertyKey::Static("prototype".into()),
        });
        ops.push(Ir1Op::SetProperty {
            key: Ir1PropertyKey::Static("__proto__".into()),
        });
        ops.push(Ir1Op::Nop);
    }

    for method in body
        .iter()
        .filter(|method| method.kind != MethodKind::Constructor)
    {
        let method_property_key = canonical_static_object_property_key(&method.key)
            .unwrap_or_else(|_| JsString::from("anonymous_method"));
        // Function names remain a display/debug carrier. Property identity
        // is kept separately in exact UTF-16 below.
        let method_name = property_key_function_display_name(&method_property_key);
        let mut method_body_ops = if method.kind.is_async() {
            vec![Ir1Op::AsyncFunctionStart]
        } else {
            Vec::new()
        };
        let mut method_bindings = Vec::new();
        let mut method_lookup = BTreeMap::new();
        inherit_function_strictness(binding_lookup, &mut method_lookup, None);
        let mut method_binding_index: BindingId = 0;
        let method_scope = ScopeId { depth: 0, index: 0 };
        let mut method_label_counter: u32 = 0;
        let FunctionParameterPlan {
            param_names: method_param_names,
            parameter_steps: method_parameter_steps,
            parameter_bindings: method_parameter_bindings,
            rest_param_index: method_rest_param_index,
        } = allocate_function_parameter_bindings(
            &method.params,
            &mut method_bindings,
            &mut method_lookup,
            &mut method_binding_index,
            method_scope,
        )?;
        if method_rest_param_index.is_some()
            && matches!(method.kind, MethodKind::Get | MethodKind::Set)
        {
            return Err(unsupported_frontier_expression_error(
                "accessor_rest_parameters",
                "FE-LOWER-UNSUPPORTED-ACCESSOR-REST-0001",
                "core.accessor_rest_parameter_runtime",
                "getter and setter functions cannot declare rest parameters",
                Some(method.span.clone()),
            ));
        }
        let method_enclosing_self_binding =
            name.and_then(|self_name| binding_lookup.insert(self_name.to_string(), class_binding));
        let parameter_binding_names = method_lookup.keys().cloned().collect();
        let parameter_prologue_captures = lower_function_parameter_prologue(
            &method_parameter_steps,
            &method_parameter_bindings,
            binding_lookup,
            &mut method_body_ops,
            &mut method_bindings,
            &method_lookup,
            &mut method_binding_index,
            method_scope,
            &mut method_label_counter,
        )?;
        if method.kind.is_generator() {
            method_body_ops.push(Ir1Op::GeneratorBodyStart);
        }
        let mut method_pre_lower_names = prepare_function_body_bindings(
            Some(&method.body.body),
            parameter_binding_names,
            &mut method_lookup,
            &mut method_binding_index,
        );
        merge_unshadowed_parameter_prologue_captures(
            &parameter_prologue_captures,
            &mut method_lookup,
        );
        seed_function_outer_static_bindings(
            binding_lookup,
            &mut method_lookup,
            &mut method_binding_index,
        );
        for stmt in &method.body.body {
            lower_statement_to_ir1(
                stmt,
                &mut method_body_ops,
                &mut method_bindings,
                &mut method_lookup,
                &mut method_binding_index,
                method_scope,
                &mut method_label_counter,
            )?;
        }
        if !matches!(method_body_ops.last(), Some(Ir1Op::Return)) {
            method_body_ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined,
            });
            method_body_ops.push(Ir1Op::Return);
        }
        let unresolved_method_names = rewrite_unresolved_class_body_loads(
            &mut method_body_ops,
            &method_lookup,
            &method_pre_lower_names,
            binding_lookup,
        );
        method_pre_lower_names.extend(unresolved_method_names);
        let (mut method_free_vars, mut method_free_var_ids, mut method_free_var_outer_ids) =
            collect_free_vars(
                &method_lookup,
                &method_pre_lower_names,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
            );
        append_shadowed_parameter_prologue_captures(
            &parameter_prologue_captures,
            &mut method_free_vars,
            &mut method_free_var_ids,
            &mut method_free_var_outer_ids,
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
        );
        if let Some(self_name) = name {
            rewrite_private_self_capture(
                class_binding,
                class_expression_method_self_capture_name(self_name, class_binding),
                &mut method_free_vars,
                &method_free_var_outer_ids,
            );
        }
        let method_local_lexical_bindings = collect_function_local_lexical_bindings(
            &method_bindings,
            &method_free_var_ids,
            &method_body_ops,
        );
        restore_class_expression_self_binding(binding_lookup, name, method_enclosing_self_binding);

        let method_super_binding = if super_class.is_some() {
            Some(alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                "class_expression_method_super",
            )?)
        } else {
            None
        };

        ops.push(Ir1Op::LoadBinding {
            binding_id: class_binding,
        });
        if !method.is_static {
            ops.push(Ir1Op::GetProperty {
                key: Ir1PropertyKey::Static("prototype".into()),
            });
        }
        if method.computed {
            lower_expression_to_ir1(
                &method.key,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
        }
        ops.push(Ir1Op::CreateFunction {
            name: (!method.computed).then_some(method_name.clone()),
            param_names: method_param_names,
            body_ops: method_body_ops,
            free_vars: method_free_vars,
            free_var_ids: method_free_var_ids,
            free_var_outer_ids: method_free_var_outer_ids,
            local_lexical_bindings: method_local_lexical_bindings,
            is_generator: method.kind.is_generator(),
            is_arrow: false,
            rest_param_index: method_rest_param_index,
        });
        if let Some(method_binding) = method_super_binding {
            ops.push(Ir1Op::StoreBinding {
                binding_id: method_binding,
            });
        }

        ops.push(Ir1Op::DefineOwnProperty {
            key: if method.computed {
                Ir1PropertyKey::Dynamic
            } else {
                Ir1PropertyKey::Static(method_property_key)
            },
            enumerable: false,
            infer_name: method.computed
                && !matches!(method.kind, MethodKind::Get | MethodKind::Set),
            accessor_kind: match method.kind {
                MethodKind::Get => Some(AccessorKind::Get),
                MethodKind::Set => Some(AccessorKind::Set),
                _ => None,
            },
        });
        ops.push(Ir1Op::Nop);

        if let (Some(super_expr), Some(method_binding)) = (super_class, method_super_binding) {
            ops.push(Ir1Op::LoadBinding {
                binding_id: method_binding,
            });
            lower_expression_to_ir1(
                super_expr,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                scope_id,
                label_counter,
            )?;
            if !method.is_static {
                ops.push(Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static("prototype".into()),
                });
            }
            ops.push(Ir1Op::SetProperty {
                key: Ir1PropertyKey::Static(IR_SUPER_PROTOTYPE_PROPERTY.into()),
            });
            ops.push(Ir1Op::Nop);
        }
    }

    ops.push(Ir1Op::LoadBinding {
        binding_id: class_binding,
    });
    restore_strictness_context(binding_lookup, previous_strictness);
    Ok(())
}

fn canonical_static_object_property_key(
    key: &Expression,
) -> Result<JsString, LoweringPipelineError> {
    match key {
        Expression::Identifier(name) => Ok(JsString::from(name)),
        Expression::StringLiteral(value) => Ok(value.clone()),
        Expression::NumericLiteral(value) => Ok(JsString::from(value.to_string())),
        Expression::FloatLiteral(bits) => {
            let mut buffer = ryu_js::Buffer::new();
            Ok(JsString::from(buffer.format(f64::from_bits(*bits))))
        }
        _ => Err(unsupported_frontier_expression_error(
            "object_literal_static_property_key",
            "FE-LOWER-UNSUPPORTED-STATIC-OBJECT-KEY-0001",
            "core.object_literal_static_property_key",
            "static object property keys require a canonical property-name AST form",
            None,
        )),
    }
}

/// Produce the legacy UTF-8 function-name carrier without reusing it as the
/// property identity. Exact property keys use an unambiguous code-unit label
/// for display metadata while the IR key retains its original `JsString`.
fn property_key_function_display_name(key: &JsString) -> String {
    if let Some(name) = key.as_str() {
        return name.to_string();
    }

    let mut display = String::from("[property:");
    for (index, unit) in key.encode_utf16().enumerate() {
        if index != 0 {
            display.push('_');
        }
        std::fmt::Write::write_fmt(&mut display, format_args!("{unit:04X}"))
            .expect("writing property-key code units to a String cannot fail");
    }
    display.push(']');
    display
}

fn push_member_get(ops: &mut Vec<Ir1Op>, object: &Expression, key: Ir1PropertyKey) {
    if matches!(object, Expression::Super) {
        ops.push(Ir1Op::LoadThis);
        ops.push(Ir1Op::GetPropertyWithReceiver { key });
    } else {
        ops.push(Ir1Op::GetProperty { key });
    }
}

fn push_member_set(ops: &mut Vec<Ir1Op>, object: &Expression, key: Ir1PropertyKey, strict: bool) {
    if matches!(object, Expression::Super) {
        ops.push(Ir1Op::LoadThis);
        ops.push(if strict {
            Ir1Op::SetPropertyWithReceiverStrict { key }
        } else {
            Ir1Op::SetPropertyWithReceiver { key }
        });
    } else {
        ops.push(if strict {
            Ir1Op::SetPropertyStrict { key }
        } else {
            Ir1Op::SetProperty { key }
        });
    }
}

fn lower_expression_to_ir1(
    expression: &Expression,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
) -> Result<(), LoweringPipelineError> {
    match expression {
        Expression::Identifier(name) => {
            if let Some(value) = unshadowed_global_value(binding_lookup, name) {
                ops.push(Ir1Op::LoadLiteral { value });
                return Ok(());
            }
            // `Symbol` is the one supported static builtin global that also
            // has a first-class callable value. Materialize it before the
            // non-materialized-global fallback while preserving lexical
            // shadowing.
            if let Some(capability) = static_builtin_global_factory_capability(name, binding_lookup)
            {
                ops.push(Ir1Op::HostCall {
                    capability: capability.to_string(),
                    arg_count: 0,
                });
                return Ok(());
            }
            // Core has no heap-backed global objects for the remaining static
            // builtin receivers; `require` and `console` are supported only
            // through call-lowering seams. An unbound bare read is therefore
            // undefined and must not create a forward-reference entry that
            // poisons a later supported static call such as
            // `Math.nope; Math.abs(1)` (bd-zql4d) or a later unshadowed
            // `require('x')` after lowering a nested closure (bd-x0ld5).
            if is_non_materialized_intrinsic_global(name)
                && !binding_lookup.contains_key(name.as_str())
            {
                ops.push(Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined,
                });
                return Ok(());
            }
            // Identifier references look up an existing binding or create
            // a forward-reference placeholder.  This must NOT trigger the
            // duplicate-declaration conflict check that applies only to
            // actual VariableDeclaration / Import sites.
            let binding_id = if let Some(existing) = binding_lookup.get(name.as_str()) {
                *existing
            } else {
                let id = *binding_index;
                *binding_index = binding_index.saturating_add(1);
                bindings.push(ResolvedBinding {
                    name: name.clone(),
                    binding_id: id,
                    scope: root_scope_id,
                    kind: BindingKind::Let,
                });
                binding_lookup.insert(name.clone(), id);
                id
            };
            ops.push(Ir1Op::LoadBinding { binding_id });
        }
        Expression::StringLiteral(value) => {
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::String(value.clone()),
            });
        }
        Expression::NumericLiteral(value) => {
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(*value),
            });
        }
        Expression::FloatLiteral(bits) => {
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Float(*bits),
            });
        }
        Expression::BooleanLiteral(value) => {
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Boolean(*value),
            });
        }
        Expression::NullLiteral => {
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Null,
            });
        }
        Expression::UndefinedLiteral => {
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined,
            });
        }
        Expression::Await(inner) => {
            lower_expression_to_ir1(
                inner,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::Await);
        }
        Expression::Yield { argument, delegate } => {
            if *delegate && is_async_function_body(ops) {
                return Err(unsupported_frontier_expression_error(
                    "async_generator_yield_star",
                    "FE-LOWER-ASYNC-GENERATOR-DELEGATE-0001",
                    "core.async_generator_delegation",
                    "async generator delegated iteration is not yet supported",
                    None,
                ));
            }
            if let Some(arg) = argument {
                lower_expression_to_ir1(
                    arg,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
            } else {
                ops.push(Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined,
                });
            }
            ops.push(Ir1Op::Yield {
                delegate: *delegate,
            });
        }
        Expression::Raw(_) => return Err(raw_expression_lowering_error(None)),
        Expression::SpreadElement(inner) => {
            // Spread in expression position: lower the inner expression.
            // The actual spreading (iteration into array/object/call) is
            // handled at the call site (array literal, object literal, call).
            // At expression level, spread just evaluates to the inner value.
            lower_expression_to_ir1(
                inner,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
        }
        Expression::RegExpLiteral { pattern, flags } => {
            // Load pattern and flags as string literals, then create RegExp.
            // For now, emit a hostcall to regexp:create.
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::String(pattern.clone().into()),
            });
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::String(flags.clone().into()),
            });
            ops.push(Ir1Op::HostCall {
                capability: "regexp:create".to_string(),
                arg_count: 2,
            });
        }
        Expression::Binary {
            operator,
            left,
            right,
        } => {
            if matches!(
                operator,
                BinaryOperator::LogicalAnd
                    | BinaryOperator::LogicalOr
                    | BinaryOperator::NullishCoalescing
            ) {
                let temp_binding = alloc_internal_binding(
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    "short_circuit",
                )?;
                let eval_rhs_label = alloc_label(label_counter);
                let end_label = alloc_label(label_counter);

                lower_expression_to_ir1(
                    left,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                ops.push(Ir1Op::StoreBinding {
                    binding_id: temp_binding,
                });
                ops.push(Ir1Op::Pop);
                ops.push(Ir1Op::LoadBinding {
                    binding_id: temp_binding,
                });

                match operator {
                    BinaryOperator::LogicalAnd => ops.push(Ir1Op::JumpIfTruthy {
                        label_id: eval_rhs_label,
                    }),
                    BinaryOperator::LogicalOr => ops.push(Ir1Op::JumpIfFalsyConsume {
                        label_id: eval_rhs_label,
                    }),
                    BinaryOperator::NullishCoalescing => ops.push(Ir1Op::JumpIfNullish {
                        label_id: eval_rhs_label,
                    }),
                    _ => {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "unexpected operator in logical assignment",
                        });
                    }
                }

                ops.push(Ir1Op::Jump {
                    label_id: end_label,
                });
                ops.push(Ir1Op::Label { id: eval_rhs_label });
                lower_expression_to_ir1(
                    right,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                ops.push(Ir1Op::StoreBinding {
                    binding_id: temp_binding,
                });
                ops.push(Ir1Op::Pop);
                ops.push(Ir1Op::Label { id: end_label });
                ops.push(Ir1Op::LoadBinding {
                    binding_id: temp_binding,
                });
                return Ok(());
            }

            lower_expression_to_ir1(
                left,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            lower_expression_to_ir1(
                right,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::BinaryOp {
                operator: *operator,
            });
        }
        Expression::Unary {
            operator, argument, ..
        } => {
            if *operator == UnaryOperator::Delete {
                match argument.as_ref() {
                    Expression::Identifier(name)
                        if unshadowed_global_value(binding_lookup, name).is_some() =>
                    {
                        // The immutable global properties are non-configurable.
                        // Strict-mode identifier deletes are rejected by parsing.
                        ops.push(Ir1Op::LoadLiteral {
                            value: Ir1Literal::Boolean(false),
                        });
                    }
                    Expression::Member {
                        object,
                        property,
                        computed,
                    } => {
                        lower_expression_to_ir1(
                            object,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        let key = lower_member_property_key_to_ir1(
                            property,
                            *computed,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(if is_strict_context(binding_lookup) {
                            Ir1Op::DeletePropertyStrict { key }
                        } else {
                            Ir1Op::DeleteProperty { key }
                        });
                    }
                    _ => {
                        lower_expression_to_ir1(
                            argument,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(Ir1Op::Pop);
                        ops.push(Ir1Op::LoadLiteral {
                            value: Ir1Literal::Boolean(true),
                        });
                    }
                }
                return Ok(());
            }

            lower_expression_to_ir1(
                argument,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::UnaryOp {
                operator: *operator,
            });
        }
        Expression::Update {
            operator,
            argument,
            prefix,
        } => {
            // ES `++`/`--` operate numerically (ToNumber), writing the operand
            // back as operand ± 1 and yielding the PRIOR value for a postfix
            // update or the NEW value for a prefix update. The parser emits
            // `Update` for identifier and member targets (bd-xi3bk, bd-rmxao);
            // any other operand is not a valid reference.
            let step_operator = match operator {
                UpdateOperator::Increment => BinaryOperator::Add,
                UpdateOperator::Decrement => BinaryOperator::Subtract,
            };

            match argument.as_ref() {
                Expression::Identifier(name) => {
                    if let Some(value) = unshadowed_global_value(binding_lookup, name) {
                        ops.push(Ir1Op::LoadLiteral { value });
                        ops.push(Ir1Op::UnaryOp {
                            operator: UnaryOperator::UnaryPlus,
                        });
                        if *prefix {
                            ops.push(Ir1Op::LoadLiteral {
                                value: Ir1Literal::Integer(1),
                            });
                            ops.push(Ir1Op::BinaryOp {
                                operator: step_operator,
                            });
                        }
                        emit_immutable_global_write_strict_check(ops, binding_lookup, name);
                        return Ok(());
                    }
                    let binding_id = if let Some(existing) = binding_lookup.get(name.as_str()) {
                        *existing
                    } else {
                        let id = *binding_index;
                        *binding_index = binding_index.saturating_add(1);
                        bindings.push(ResolvedBinding {
                            name: name.clone(),
                            binding_id: id,
                            scope: root_scope_id,
                            kind: BindingKind::Let,
                        });
                        binding_lookup.insert(name.clone(), id);
                        id
                    };

                    // Read the operand and ToNumber-coerce it (unary `+`): ES
                    // `++`/`--` always operate numerically, unlike `x += 1` which
                    // would string-concatenate a string operand.
                    ops.push(Ir1Op::LoadBinding { binding_id });
                    ops.push(Ir1Op::UnaryOp {
                        operator: UnaryOperator::UnaryPlus,
                    });

                    // A postfix update yields the PRIOR numeric value, so stash it
                    // before the write (there is no stack-dup op; use a binding).
                    let prior_binding = if *prefix {
                        None
                    } else {
                        let tmp = alloc_internal_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            "update_prior_value",
                        )?;
                        ops.push(Ir1Op::StoreBinding { binding_id: tmp });
                        Some(tmp)
                    };

                    // new = prior ± 1, written back through `AssignOp` (scope/
                    // capture aware). The store leaves the new value on the stack.
                    ops.push(Ir1Op::LoadLiteral {
                        value: Ir1Literal::Integer(1),
                    });
                    ops.push(Ir1Op::BinaryOp {
                        operator: step_operator,
                    });
                    ops.push(Ir1Op::AssignOp {
                        binding_id,
                        operator: AssignmentOperator::Assign,
                    });

                    // Prefix: keep the new value. Postfix: drop it and reload the
                    // stashed prior value as the expression result.
                    if let Some(tmp) = prior_binding {
                        ops.push(Ir1Op::Pop);
                        ops.push(Ir1Op::LoadBinding { binding_id: tmp });
                    }
                }
                Expression::Member {
                    object,
                    property,
                    computed,
                } => {
                    // A consumed member-target update (`obj.x++`, `a[i]--`) needs
                    // the same ToNumber + prior/new result semantics as an
                    // identifier target, but the object and computed key must be
                    // evaluated ONCE and reused for both the load and the store
                    // (single-eval — bd-rmxao). Stash them in internal bindings.
                    let object_binding = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "update_object",
                    )?;
                    lower_expression_to_ir1(
                        object,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: object_binding,
                    });
                    ops.push(Ir1Op::Pop);

                    let (key, dynamic_key_binding) = if *computed {
                        let key_binding = alloc_internal_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            "update_key",
                        )?;
                        lower_expression_to_ir1(
                            property,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(Ir1Op::StoreBinding {
                            binding_id: key_binding,
                        });
                        ops.push(Ir1Op::Pop);
                        (Ir1PropertyKey::Dynamic, Some(key_binding))
                    } else {
                        (
                            lower_member_property_key_to_ir1(
                                property,
                                false,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                root_scope_id,
                                label_counter,
                            )?,
                            None,
                        )
                    };

                    // prior = ToNumber(obj[key])
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: object_binding,
                    });
                    if let Some(key_binding) = dynamic_key_binding {
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: key_binding,
                        });
                    }
                    push_member_get(ops, object, key.clone());
                    ops.push(Ir1Op::UnaryOp {
                        operator: UnaryOperator::UnaryPlus,
                    });

                    let prior_binding = if *prefix {
                        None
                    } else {
                        let tmp = alloc_internal_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            "update_prior_value",
                        )?;
                        ops.push(Ir1Op::StoreBinding { binding_id: tmp });
                        Some(tmp)
                    };

                    // new = prior ± 1
                    ops.push(Ir1Op::LoadLiteral {
                        value: Ir1Literal::Integer(1),
                    });
                    ops.push(Ir1Op::BinaryOp {
                        operator: step_operator,
                    });

                    // Write `new` back through the stashed reference. SetProperty
                    // needs the object (and key) beneath the value, so stash the
                    // new value and reload the reference before it.
                    let result_binding = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "update_result",
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: result_binding,
                    });
                    ops.push(Ir1Op::Pop);
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: object_binding,
                    });
                    if let Some(key_binding) = dynamic_key_binding {
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: key_binding,
                        });
                    }
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: result_binding,
                    });
                    // SetProperty leaves the new value on the stack (the prefix
                    // result). For a postfix update, drop it and reload the prior.
                    push_member_set(ops, object, key, is_strict_context(binding_lookup));
                    if let Some(tmp) = prior_binding {
                        ops.push(Ir1Op::Pop);
                        ops.push(Ir1Op::LoadBinding { binding_id: tmp });
                    }
                }
                _ => {
                    return Err(unsupported_frontier_expression_error(
                        "update_target",
                        "FE-LOWER-UPDATE-0001",
                        "lower_ir0_to_ir1.update_target",
                        "update expression operand must be an identifier or member expression",
                        None,
                    ));
                }
            }
        }
        Expression::Assignment {
            operator,
            left,
            right,
        } => {
            if let Expression::Identifier(name) = left.as_ref() {
                if let Some(value) = unshadowed_global_value(binding_lookup, name) {
                    match operator {
                        AssignmentOperator::LogicalAndAssign
                        | AssignmentOperator::LogicalOrAssign
                        | AssignmentOperator::NullishCoalescingAssign => {
                            let should_eval_rhs = match operator {
                                AssignmentOperator::LogicalAndAssign => name == "Infinity",
                                AssignmentOperator::LogicalOrAssign => name != "Infinity",
                                AssignmentOperator::NullishCoalescingAssign => name == "undefined",
                                _ => false,
                            };
                            if !should_eval_rhs {
                                ops.push(Ir1Op::LoadLiteral { value });
                                return Ok(());
                            }
                            lower_expression_to_ir1(
                                right,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                root_scope_id,
                                label_counter,
                            )?;
                            emit_immutable_global_write_strict_check(ops, binding_lookup, name);
                            return Ok(());
                        }
                        _ => {}
                    }
                    if let Some(binary_operator) = compound_assignment_binary_operator(*operator) {
                        ops.push(Ir1Op::LoadLiteral { value });
                        lower_expression_to_ir1(
                            right,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(Ir1Op::BinaryOp {
                            operator: binary_operator,
                        });
                    } else {
                        lower_expression_to_ir1(
                            right,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                    }
                    emit_immutable_global_write_strict_check(ops, binding_lookup, name);
                    return Ok(());
                }
                let binding_id = if let Some(existing) = binding_lookup.get(name.as_str()) {
                    *existing
                } else {
                    let id = *binding_index;
                    *binding_index = binding_index.saturating_add(1);
                    bindings.push(ResolvedBinding {
                        name: name.clone(),
                        binding_id: id,
                        scope: root_scope_id,
                        kind: BindingKind::Let,
                    });
                    binding_lookup.insert(name.clone(), id);
                    id
                };

                match operator {
                    AssignmentOperator::LogicalAndAssign
                    | AssignmentOperator::LogicalOrAssign
                    | AssignmentOperator::NullishCoalescingAssign => {
                        let eval_rhs_label = alloc_label(label_counter);
                        let end_label = alloc_label(label_counter);

                        ops.push(Ir1Op::LoadBinding { binding_id });
                        match operator {
                            AssignmentOperator::LogicalAndAssign => {
                                ops.push(Ir1Op::JumpIfTruthy {
                                    label_id: eval_rhs_label,
                                });
                            }
                            AssignmentOperator::LogicalOrAssign => {
                                ops.push(Ir1Op::JumpIfFalsyConsume {
                                    label_id: eval_rhs_label,
                                });
                            }
                            AssignmentOperator::NullishCoalescingAssign => {
                                ops.push(Ir1Op::JumpIfNullish {
                                    label_id: eval_rhs_label,
                                });
                            }
                            _ => {
                                return Err(LoweringPipelineError::InvariantViolation {
                                    detail: "unexpected operator in logical assignment",
                                });
                            }
                        }
                        ops.push(Ir1Op::Jump {
                            label_id: end_label,
                        });
                        ops.push(Ir1Op::Label { id: eval_rhs_label });
                        lower_expression_to_ir1(
                            right,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(Ir1Op::AssignOp {
                            binding_id,
                            operator: AssignmentOperator::Assign,
                        });
                        ops.push(Ir1Op::Pop);
                        ops.push(Ir1Op::Label { id: end_label });
                        ops.push(Ir1Op::LoadBinding { binding_id });
                        return Ok(());
                    }
                    _ => {}
                }

                if let Some(binary_operator) = compound_assignment_binary_operator(*operator) {
                    // GetValue(left) precedes RHS evaluation for a compound
                    // assignment. Besides preserving the pre-RHS value when
                    // the RHS mutates this binding, the early load is where a
                    // parameter TDZ check must fire.
                    ops.push(Ir1Op::LoadBinding { binding_id });
                    lower_expression_to_ir1(
                        right,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::BinaryOp {
                        operator: binary_operator,
                    });
                    ops.push(Ir1Op::AssignOp {
                        binding_id,
                        operator: AssignmentOperator::Assign,
                    });
                } else {
                    lower_expression_to_ir1(
                        right,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::AssignOp {
                        binding_id,
                        operator: *operator,
                    });
                }
            } else if let Expression::Member {
                object,
                property,
                computed,
            } = left.as_ref()
            {
                if matches!(
                    operator,
                    AssignmentOperator::LogicalAndAssign
                        | AssignmentOperator::LogicalOrAssign
                        | AssignmentOperator::NullishCoalescingAssign
                ) {
                    let object_binding = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "member_assignment_object",
                    )?;
                    lower_expression_to_ir1(
                        object,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: object_binding,
                    });
                    ops.push(Ir1Op::Pop);

                    let (key, dynamic_key_binding) = if *computed {
                        let key_binding = alloc_internal_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            "member_assignment_key",
                        )?;
                        lower_expression_to_ir1(
                            property,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(Ir1Op::StoreBinding {
                            binding_id: key_binding,
                        });
                        ops.push(Ir1Op::Pop);
                        (Ir1PropertyKey::Dynamic, Some(key_binding))
                    } else {
                        (
                            lower_member_property_key_to_ir1(
                                property,
                                false,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                root_scope_id,
                                label_counter,
                            )?,
                            None,
                        )
                    };

                    ops.push(Ir1Op::LoadBinding {
                        binding_id: object_binding,
                    });
                    if let Some(key_binding) = dynamic_key_binding {
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: key_binding,
                        });
                    }
                    push_member_get(ops, object, key.clone());

                    let current_binding = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "member_assignment_current",
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: current_binding,
                    });
                    ops.push(Ir1Op::Pop);

                    let eval_rhs_label = alloc_label(label_counter);
                    let end_label = alloc_label(label_counter);

                    // Both paths reach `end_label` with nothing pushed and the
                    // expression's value in `current_binding` (the RHS once
                    // assigned), which is read after the join. Leaving a value
                    // on the stack from each path instead named two different
                    // registers, so the short-circuit path produced whatever the
                    // assignment path's register held.
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: current_binding,
                    });
                    match operator {
                        AssignmentOperator::LogicalAndAssign => {
                            ops.push(Ir1Op::JumpIfTruthy {
                                label_id: eval_rhs_label,
                            });
                        }
                        AssignmentOperator::LogicalOrAssign => {
                            ops.push(Ir1Op::JumpIfFalsyConsume {
                                label_id: eval_rhs_label,
                            });
                        }
                        AssignmentOperator::NullishCoalescingAssign => {
                            ops.push(Ir1Op::JumpIfNullish {
                                label_id: eval_rhs_label,
                            });
                        }
                        _ => {
                            return Err(LoweringPipelineError::InvariantViolation {
                                detail: "unexpected operator in member logical assignment",
                            });
                        }
                    }
                    ops.push(Ir1Op::Jump {
                        label_id: end_label,
                    });
                    ops.push(Ir1Op::Label { id: eval_rhs_label });

                    lower_expression_to_ir1(
                        right,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: current_binding,
                    });
                    ops.push(Ir1Op::Pop);
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: object_binding,
                    });
                    if let Some(key_binding) = dynamic_key_binding {
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: key_binding,
                        });
                    }
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: current_binding,
                    });
                    push_member_set(ops, object, key, is_strict_context(binding_lookup));
                    ops.push(Ir1Op::Pop);
                    ops.push(Ir1Op::Label { id: end_label });
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: current_binding,
                    });
                    return Ok(());
                }

                if let Some(binary_operator) = compound_assignment_binary_operator(*operator) {
                    // Non-logical compound member assignment (`obj.x += rhs`,
                    // `a[i] *= rhs`, …): the operand and key must be evaluated
                    // ONCE, the current property value loaded and combined with the
                    // RHS, then written back. The prior bare `SetProperty` path
                    // ignored `operator` and stored the RHS alone, so `obj.x += 1`
                    // set `obj.x = 1` rather than `obj.x + 1` (bd-rmxao). Stash the
                    // object (and computed key) in internal bindings so the same
                    // reference feeds both the load and the store without re-
                    // evaluating a side-effecting object/key expression.
                    let object_binding = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "member_compound_object",
                    )?;
                    lower_expression_to_ir1(
                        object,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: object_binding,
                    });
                    ops.push(Ir1Op::Pop);

                    let (key, dynamic_key_binding) = if *computed {
                        let key_binding = alloc_internal_binding(
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            "member_compound_key",
                        )?;
                        lower_expression_to_ir1(
                            property,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(Ir1Op::StoreBinding {
                            binding_id: key_binding,
                        });
                        ops.push(Ir1Op::Pop);
                        (Ir1PropertyKey::Dynamic, Some(key_binding))
                    } else {
                        (
                            lower_member_property_key_to_ir1(
                                property,
                                false,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                root_scope_id,
                                label_counter,
                            )?,
                            None,
                        )
                    };

                    // current = obj[key]
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: object_binding,
                    });
                    if let Some(key_binding) = dynamic_key_binding {
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: key_binding,
                        });
                    }
                    push_member_get(ops, object, key.clone());

                    // combined = current <op> rhs (current is the deeper stack
                    // slot / lhs; BinaryOp pops rhs then lhs).
                    lower_expression_to_ir1(
                        right,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::BinaryOp {
                        operator: binary_operator,
                    });

                    // SetProperty needs the object (and key) beneath the value, so
                    // stash the combined value and reload the reference before it.
                    let result_binding = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "member_compound_result",
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: result_binding,
                    });
                    ops.push(Ir1Op::Pop);
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: object_binding,
                    });
                    if let Some(key_binding) = dynamic_key_binding {
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: key_binding,
                        });
                    }
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: result_binding,
                    });
                    // SetProperty leaves the assigned value on the stack, so the
                    // compound assignment yields the combined value (as ES requires).
                    push_member_set(ops, object, key, is_strict_context(binding_lookup));
                    return Ok(());
                }

                lower_expression_to_ir1(
                    object,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                let key = lower_member_property_key_to_ir1(
                    property,
                    *computed,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                lower_expression_to_ir1(
                    right,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                push_member_set(ops, object, key, is_strict_context(binding_lookup));
            } else {
                return Err(unsupported_frontier_expression_error(
                    "assignment_target",
                    "FE-LOWER-ASSIGN-0001",
                    "lower_ir0_to_ir1.assignment_target",
                    "assignment to non-lvalue target is not supported; only identifiers and member expressions are valid assignment targets",
                    None,
                ));
            }
        }
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            // Both branches store into a shared temporary binding so the
            // result is in a single register regardless of which branch
            // executed at runtime (the value_stack is tracked linearly and
            // would otherwise reference a register from only one branch).
            let result_binding = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                "cond_result",
            )?;

            lower_expression_to_ir1(
                test,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            let else_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);
            ops.push(Ir1Op::JumpIfFalsy {
                label_id: else_label,
            });
            ops.push(Ir1Op::Pop);
            lower_expression_to_ir1(
                consequent,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::StoreBinding {
                binding_id: result_binding,
            });
            ops.push(Ir1Op::Pop);
            ops.push(Ir1Op::Jump {
                label_id: end_label,
            });
            ops.push(Ir1Op::Label { id: else_label });
            lower_expression_to_ir1(
                alternate,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::StoreBinding {
                binding_id: result_binding,
            });
            ops.push(Ir1Op::Pop);
            ops.push(Ir1Op::Label { id: end_label });
            ops.push(Ir1Op::LoadBinding {
                binding_id: result_binding,
            });
        }
        Expression::Call { callee, arguments } => {
            // The shared for-await renderer receives private AST intrinsics
            // from the parser, so guest globals and `.call` replacements do
            // not intercept language iteration. CallMethod preserves the
            // ordinary invocation, budget, capability and GC machinery.
            if let Expression::Identifier(name) = callee.as_ref() {
                use crate::ts_normalization::for_await;
                let arity = match name.as_str() {
                    for_await::CALL_INTRINSIC => Some(2),
                    for_await::TYPE_ERROR_INTRINSIC => Some(1),
                    for_await::ASYNC_ITERATOR_INTRINSIC | for_await::ITERATOR_INTRINSIC => Some(0),
                    _ => None,
                };
                if let Some(arity) = arity {
                    if arguments.len() != arity {
                        return Err(LoweringPipelineError::InvariantViolation {
                            detail: "invalid for-await intrinsic arity",
                        });
                    }
                    for argument in arguments {
                        lower_expression_to_ir1(
                            argument,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                    }
                    if name == for_await::CALL_INTRINSIC {
                        ops.push(Ir1Op::CallMethod { arg_count: 0 });
                    } else {
                        ops.push(Ir1Op::HostCall {
                            capability: match name.as_str() {
                                for_await::TYPE_ERROR_INTRINSIC => "builtin:TypeError",
                                for_await::ASYNC_ITERATOR_INTRINSIC => {
                                    "builtin:SymbolAsyncIterator"
                                }
                                _ => "builtin:SymbolIterator",
                            }
                            .to_string(),
                            arg_count: arity as u32,
                        });
                    }
                    return Ok(());
                }
            }
            if matches!(callee.as_ref(), Expression::Super) {
                if arguments
                    .iter()
                    .any(|argument| matches!(argument, Expression::SpreadElement(_)))
                {
                    let arg_count = lower_spread_argument_array_to_ir1(
                        arguments,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::HostCall {
                        capability: "builtin:ConstructSuperSpread".to_string(),
                        arg_count,
                    });
                    return Ok(());
                }
                for arg in arguments {
                    lower_expression_to_ir1(
                        arg,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::ConstructSuper {
                    arg_count: arguments.len() as u32,
                });
                return Ok(());
            }
            if arguments
                .iter()
                .any(|argument| matches!(argument, Expression::SpreadElement(_)))
            {
                return lower_spread_call_to_ir1(
                    callee,
                    arguments,
                    false,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                );
            }
            if let Expression::Member {
                object,
                property,
                computed,
            } = callee.as_ref()
                && matches!(object.as_ref(), Expression::Super)
            {
                ops.push(Ir1Op::LoadSuper);
                let key = lower_member_property_key_to_ir1(
                    property,
                    *computed,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                push_member_get(ops, object, key);
                ops.push(Ir1Op::LoadThis);
                for arg in arguments {
                    lower_expression_to_ir1(
                        arg,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::CallMethod {
                    arg_count: arguments.len() as u32,
                });
                return Ok(());
            }
            if let Expression::Identifier(name) = callee.as_ref()
                && name == "require"
                && !binding_lookup.contains_key(name.as_str())
            {
                for arg in arguments {
                    lower_expression_to_ir1(
                        arg,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::HostCall {
                    capability: "module:require".to_string(),
                    arg_count: arguments.len() as u32,
                });
                return Ok(());
            }
            // bd-tu0c3: pure-compute Node `path` builtins. Recognized member
            // calls on a confirmed path-module alias (`const path =
            // require('path')`), on its `.posix`/`.win32` namespaces, or on an
            // inline `require('path')` receiver lower to `builtin:Path*`
            // hostcalls. The receiver is deliberately NOT lowered — the
            // recognized require declaration is elided and recognition is
            // purely syntactic. Arity is validated at dispatch (variadic
            // join/resolve, optional basename ext). Mirror of the
            // franken-engine call-arm interception.
            if let Some(capability) = path_builtin_call_capability(callee, binding_lookup) {
                for arg in arguments {
                    lower_expression_to_ir1(
                        arg,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::HostCall {
                    capability: capability.to_string(),
                    arg_count: arguments.len() as u32,
                });
                return Ok(());
            }
            // bd-qmy52: pure-compute Node `querystring` and `os` builtins.
            // Recognized member calls on a confirmed module alias or an
            // inline `require('querystring')` / `require('os')` receiver
            // lower to `builtin:Querystring*` / `builtin:Os*` hostcalls,
            // exactly like the path interception above (receiver NOT lowered;
            // arity validated at dispatch). Mirror of the franken-engine
            // call-arm interception.
            if let Some(capability) = querystring_builtin_call_capability(callee, binding_lookup)
                .or_else(|| os_builtin_call_capability(callee, binding_lookup))
            {
                for arg in arguments {
                    lower_expression_to_ir1(
                        arg,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::HostCall {
                    capability: capability.to_string(),
                    arg_count: arguments.len() as u32,
                });
                return Ok(());
            }
            // Connect source console/timer calls to the executable hostcalls.
            // Intrinsic globals use lexical shadowing rather than a
            // materialized global object in the current core runtime.
            if let Some(capability) = console_builtin_call_capability(callee, binding_lookup)
                .or_else(|| timer_builtin_call_capability(callee, binding_lookup))
            {
                for arg in arguments {
                    lower_expression_to_ir1(
                        arg,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                let mut arg_count = arguments.len() as u32;
                if matches!(capability, "timer:setTimeout" | "timer:setInterval") && arg_count == 1
                {
                    ops.push(Ir1Op::LoadLiteral {
                        value: Ir1Literal::Integer(0),
                    });
                    arg_count = 2;
                }
                ops.push(Ir1Op::HostCall {
                    capability: capability.to_string(),
                    arg_count,
                });
                return Ok(());
            }
            // Core has no global-object registry, so supported static methods
            // on bare unshadowed globals resolve directly to hostcalls.
            if let Some(capability) = static_builtin_call_capability(callee, binding_lookup) {
                for arg in arguments {
                    lower_expression_to_ir1(
                        arg,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::HostCall {
                    capability: capability.to_string(),
                    arg_count: arguments.len() as u32,
                });
                return Ok(());
            }
            // Detect method calls: obj.method(args) → CallMethod with receiver
            let is_method = matches!(callee.as_ref(), Expression::Member { .. });
            if is_method {
                if let Expression::Member {
                    object,
                    property,
                    computed,
                } = callee.as_ref()
                {
                    // Push receiver (object) first
                    lower_expression_to_ir1(
                        object,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    // Push the method (GetProperty on the object)
                    // We need to duplicate the object ref for GetProperty
                    // Store object in a temp binding
                    let receiver_binding = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "method_receiver",
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: receiver_binding,
                    });
                    // Object is still on stack from StoreBinding (it pushes back)
                    // GetProperty pops object and pushes property value
                    let key = lower_member_property_key_to_ir1(
                        property,
                        *computed,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    push_member_get(ops, object, key);
                    // Now stack has: [... receiver_binding_val, method_val]
                    // Push receiver again for CallMethod
                    ops.push(Ir1Op::LoadBinding {
                        binding_id: receiver_binding,
                    });
                    // Push args
                    for arg in arguments {
                        lower_expression_to_ir1(
                            arg,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                    }
                    ops.push(Ir1Op::CallMethod {
                        arg_count: arguments.len() as u32,
                    });
                }
            } else {
                lower_expression_to_ir1(
                    callee,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                for arg in arguments {
                    lower_expression_to_ir1(
                        arg,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::Call {
                    arg_count: arguments.len() as u32,
                });
            }
        }
        Expression::Member {
            object,
            property,
            computed,
        } => {
            // bd-cue2u / bd-n8eta.4.3: unshadowed `Array.isArray` and
            // well-known `Symbol.*` member reads materialize deterministic
            // first-class builtin values. Direct static calls are intercepted
            // earlier, while lexical bindings fall through to ordinary
            // property access.
            if let Some(capability) = static_builtin_member_factory_capability(
                object,
                property,
                *computed,
                binding_lookup,
            ) {
                ops.push(Ir1Op::HostCall {
                    capability: capability.to_string(),
                    arg_count: 0,
                });
                return Ok(());
            }
            // bd-tu0c3: `path.sep` / `path.delimiter` (and the
            // `.posix`/`.win32` namespace forms) on a confirmed path-module
            // alias are deterministic platform constants; lower them directly
            // to string literals. The receiver is deliberately NOT lowered (no
            // real path module object). Mirror of the franken-engine
            // member-arm interception.
            if let Some(constant) =
                path_member_constant(object, property, *computed, binding_lookup)
            {
                ops.push(Ir1Op::LoadLiteral {
                    value: Ir1Literal::String(constant.into()),
                });
                return Ok(());
            }
            // bd-qmy52: recognized `os` property READS on a confirmed
            // os-module alias. `os.EOL` / `os.devNull` lower to string
            // literals; `os.constants` lowers to a 0-arg `builtin:OsConstants`
            // HostCall allocating the nested `{ signals, errno, priority }`
            // object so chained reads (`os.constants.signals.SIGINT`) and
            // bare reads (`typeof os.constants`) both work on a real heap
            // object. Mirror of the franken-engine member-arm interception.
            if let Some(lowering) =
                os_member_read_lowering(object, property, *computed, binding_lookup)
            {
                match lowering {
                    OsMemberReadLowering::StringConstant(constant) => {
                        ops.push(Ir1Op::LoadLiteral {
                            value: Ir1Literal::String(constant.into()),
                        });
                    }
                    OsMemberReadLowering::ConstantsHostcall => {
                        ops.push(Ir1Op::HostCall {
                            capability: "builtin:OsConstants".to_string(),
                            arg_count: 0,
                        });
                    }
                }
                return Ok(());
            }
            lower_expression_to_ir1(
                object,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            let key = lower_member_property_key_to_ir1(
                property,
                *computed,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            push_member_get(ops, object, key);
        }
        Expression::OptionalMember {
            object,
            property,
            computed,
        } => {
            // Desugar `obj?.prop` / `obj?.[expr]` into:
            //   temp_obj = <object>
            //   if (temp_obj == null || temp_obj == undefined) goto skip
            //   result = temp_obj.<property>
            //   goto end
            //   skip: result = undefined
            //   end: push result
            let temp_obj = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                "opt_member_obj",
            )?;
            let result_binding = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                "opt_member_result",
            )?;
            let skip_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);

            // Evaluate the object expression and store into temp.
            lower_expression_to_ir1(
                object,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::StoreBinding {
                binding_id: temp_obj,
            });
            ops.push(Ir1Op::Pop);

            // Nullish check: if object is null/undefined, short-circuit.
            ops.push(Ir1Op::LoadBinding {
                binding_id: temp_obj,
            });
            ops.push(Ir1Op::JumpIfNullish {
                label_id: skip_label,
            });

            // Not-nullish path: perform property access.
            ops.push(Ir1Op::LoadBinding {
                binding_id: temp_obj,
            });
            let key = lower_member_property_key_to_ir1(
                property,
                *computed,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::GetProperty { key });
            ops.push(Ir1Op::StoreBinding {
                binding_id: result_binding,
            });
            ops.push(Ir1Op::Pop);
            ops.push(Ir1Op::Jump {
                label_id: end_label,
            });

            // Nullish path: produce undefined.
            ops.push(Ir1Op::Label { id: skip_label });
            ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined,
            });
            ops.push(Ir1Op::StoreBinding {
                binding_id: result_binding,
            });
            ops.push(Ir1Op::Pop);

            // End: load the result.
            ops.push(Ir1Op::Label { id: end_label });
            ops.push(Ir1Op::LoadBinding {
                binding_id: result_binding,
            });
        }
        Expression::OptionalCall { callee, arguments } => {
            if arguments
                .iter()
                .any(|argument| matches!(argument, Expression::SpreadElement(_)))
            {
                return lower_spread_call_to_ir1(
                    callee,
                    arguments,
                    true,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                );
            }
            // Retain a member reference's receiver while checking its callable
            // value. Property lookup precedes arguments, and neither the base
            // nor the key/getter may be evaluated again when invoking it.
            let temp_callee = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                "opt_call_callee",
            )?;
            let result_binding = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                "opt_call_result",
            )?;
            let skip_label = alloc_label(label_counter);
            let end_label = alloc_label(label_counter);

            let member = match callee.as_ref() {
                Expression::Member {
                    object,
                    property,
                    computed,
                } if static_builtin_member_factory_capability(
                    object,
                    property,
                    *computed,
                    binding_lookup,
                )
                .is_none() =>
                {
                    Some((object.as_ref(), property.as_ref(), *computed, false))
                }
                Expression::OptionalMember {
                    object,
                    property,
                    computed,
                } => Some((object.as_ref(), property.as_ref(), *computed, true)),
                _ => None,
            };
            let receiver_binding = if let Some((object, property, computed, optional)) = member {
                if matches!(object, Expression::Super) {
                    ops.push(Ir1Op::LoadSuper);
                    let key = lower_member_property_key_to_ir1(
                        property,
                        computed,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    push_member_get(ops, object, key);
                    None
                } else {
                    let receiver = alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "opt_call_receiver",
                    )?;
                    lower_expression_to_ir1(
                        object,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    ops.push(Ir1Op::StoreBinding {
                        binding_id: receiver,
                    });
                    if optional {
                        // Keep the selected guard's provenance for the
                        // undefined result; skip keys and arguments together.
                        ops.push(Ir1Op::StoreBinding {
                            binding_id: result_binding,
                        });
                        ops.push(Ir1Op::JumpIfNullish {
                            label_id: skip_label,
                        });
                        ops.push(Ir1Op::LoadBinding {
                            binding_id: receiver,
                        });
                    }
                    let key = lower_member_property_key_to_ir1(
                        property,
                        computed,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                    push_member_get(ops, object, key);
                    Some(receiver)
                }
            } else {
                // Preserve first-class intrinsic member factories, such as
                // Array.isArray, in the core's existing global representation.
                lower_expression_to_ir1(
                    callee,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                None
            };
            ops.push(Ir1Op::StoreBinding {
                binding_id: temp_callee,
            });
            ops.push(Ir1Op::StoreBinding {
                binding_id: result_binding,
            });
            ops.push(Ir1Op::JumpIfNullish {
                label_id: skip_label,
            });

            ops.push(Ir1Op::LoadBinding {
                binding_id: temp_callee,
            });
            if let Some(binding_id) = receiver_binding {
                ops.push(Ir1Op::LoadBinding { binding_id });
            } else if member.is_some_and(|(object, _, _, _)| matches!(object, Expression::Super)) {
                ops.push(Ir1Op::LoadThis);
            }
            for arg in arguments {
                lower_expression_to_ir1(
                    arg,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
            }
            if member.is_some() {
                ops.push(Ir1Op::CallMethod {
                    arg_count: arguments.len() as u32,
                });
            } else {
                ops.push(Ir1Op::Call {
                    arg_count: arguments.len() as u32,
                });
            }
            ops.push(Ir1Op::StoreBinding {
                binding_id: result_binding,
            });
            ops.push(Ir1Op::Pop);
            ops.push(Ir1Op::Jump {
                label_id: end_label,
            });

            ops.push(Ir1Op::Label { id: skip_label });
            ops.push(Ir1Op::LoadBinding {
                binding_id: result_binding,
            });
            ops.push(Ir1Op::UnaryOp {
                operator: UnaryOperator::Void,
            });
            ops.push(Ir1Op::StoreBinding {
                binding_id: result_binding,
            });
            ops.push(Ir1Op::Pop);

            ops.push(Ir1Op::Label { id: end_label });
            ops.push(Ir1Op::LoadBinding {
                binding_id: result_binding,
            });
        }
        Expression::This => {
            ops.push(Ir1Op::LoadThis);
        }
        Expression::NewTarget => {
            ops.push(Ir1Op::LoadNewTarget);
        }
        Expression::Super => {
            ops.push(Ir1Op::LoadSuper);
        }
        Expression::ArrayLiteral(elements) => {
            let has_spread = elements
                .iter()
                .any(|elem| matches!(elem, Some(Expression::SpreadElement(_))));
            let has_holes = elements.iter().any(Option::is_none);

            if has_spread || has_holes {
                // Elisions advance length without creating an own indexed
                // property. Retain the fresh array in a private binding so
                // holes after a spread use its current, dynamic length.
                let array_binding = if has_holes {
                    Some(alloc_internal_binding(
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        "sparse_array_literal",
                    )?)
                } else {
                    None
                };
                ops.push(Ir1Op::NewArray { count: 0 });
                if let Some(binding_id) = array_binding {
                    ops.push(Ir1Op::StoreBinding { binding_id });
                }
                for elem in elements {
                    match elem {
                        Some(Expression::SpreadElement(inner)) => {
                            // Lower the iterable
                            lower_expression_to_ir1(
                                inner,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                root_scope_id,
                                label_counter,
                            )?;
                            ops.push(Ir1Op::SpreadIntoArray);
                        }
                        Some(expr) => {
                            // Lower normal element
                            lower_expression_to_ir1(
                                expr,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                root_scope_id,
                                label_counter,
                            )?;
                            ops.push(Ir1Op::ArrayPush);
                        }
                        None => {
                            let binding_id = array_binding.expect("elisions retain their array");
                            // Keep the array below this assignment's operands
                            // so subsequent pushes/spreads retain the target.
                            ops.push(Ir1Op::LoadBinding { binding_id });
                            ops.push(Ir1Op::LoadBinding { binding_id });
                            ops.push(Ir1Op::GetProperty {
                                key: Ir1PropertyKey::Static("length".into()),
                            });
                            ops.push(Ir1Op::LoadLiteral {
                                value: Ir1Literal::Integer(1),
                            });
                            ops.push(Ir1Op::BinaryOp {
                                operator: BinaryOperator::Add,
                            });
                            ops.push(Ir1Op::SetProperty {
                                key: Ir1PropertyKey::Static("length".into()),
                            });
                            ops.push(Ir1Op::Pop);
                        }
                    }
                }
            } else {
                // Dense literals retain the compact batch construction path.
                for expr in elements.iter().flatten() {
                    lower_expression_to_ir1(
                        expr,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::NewArray {
                    count: elements.len() as u32,
                });
            }
        }
        Expression::ObjectLiteral(properties) => {
            // Data-only literals retain the compact batch path. Spreads and
            // methods/accessors require an incrementally retained target object.
            let has_spread = properties
                .iter()
                .any(|prop| matches!(&prop.value, Expression::SpreadElement(_)));
            let has_method = properties
                .iter()
                .any(|prop| prop.kind != ObjectPropertyKind::Data);
            let has_proto_setter = properties.iter().any(|prop| {
                prop.kind == ObjectPropertyKind::Data
                    && !prop.computed
                    && !prop.shorthand
                    && canonical_static_object_property_key(&prop.key)
                        .is_ok_and(|key| key.as_str() == Some("__proto__"))
            });

            if has_spread || has_method || has_proto_setter {
                // With spreads/methods, use incremental construction:
                // 1. Create empty object
                // 2. Apply each entry in source order while retaining it.
                ops.push(Ir1Op::NewObject { count: 0 });
                for prop in properties {
                    if let Expression::SpreadElement(inner) = &prop.value {
                        // Spread property - lower the source object and spread
                        lower_expression_to_ir1(
                            inner,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(Ir1Op::SpreadIntoObject);
                    } else if prop.kind != ObjectPropertyKind::Data {
                        // Computed keys are evaluated exactly once, before the
                        // function value is created, matching PropertyDefinitionEvaluation.
                        let key = if prop.computed {
                            lower_expression_to_ir1(
                                &prop.key,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                root_scope_id,
                                label_counter,
                            )?;
                            Ir1PropertyKey::Dynamic
                        } else {
                            Ir1PropertyKey::Static(canonical_static_object_property_key(&prop.key)?)
                        };
                        lower_expression_to_ir1(
                            &prop.value,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(match prop.kind {
                            ObjectPropertyKind::Get => Ir1Op::DefineAccessor {
                                key,
                                kind: AccessorKind::Get,
                            },
                            ObjectPropertyKind::Set => Ir1Op::DefineAccessor {
                                key,
                                kind: AccessorKind::Set,
                            },
                            ObjectPropertyKind::Method => Ir1Op::DefineMethod { key },
                            ObjectPropertyKind::Data => unreachable!("data property handled below"),
                        });
                    } else if !prop.computed
                        && !prop.shorthand
                        && canonical_static_object_property_key(&prop.key)
                            .is_ok_and(|key| key.as_str() == Some("__proto__"))
                    {
                        // Annex B.3.1: non-computed, non-shorthand `__proto__: v`
                        // mutates [[Prototype]] directly while preserving the
                        // object literal receiver on the operand stack.
                        lower_expression_to_ir1(
                            &prop.value,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        ops.push(Ir1Op::HostCall {
                            capability: "builtin:ObjectLiteralSetPrototype".to_string(),
                            arg_count: 2,
                        });
                    } else {
                        // Data property - emit key and value, then merge a
                        // one-property temporary object into the target.
                        if prop.computed {
                            lower_expression_to_ir1(
                                &prop.key,
                                ops,
                                bindings,
                                binding_lookup,
                                binding_index,
                                root_scope_id,
                                label_counter,
                            )?;
                        } else {
                            let key_str = canonical_static_object_property_key(&prop.key)?;
                            ops.push(Ir1Op::LoadLiteral {
                                value: Ir1Literal::String(key_str),
                            });
                        }
                        lower_expression_to_ir1(
                            &prop.value,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                        // A bare SetProperty would consume the target and leave
                        // the assigned value on the stack, which is correct for
                        // assignments but breaks incremental object literals
                        // (bd-oca1s, bd-ibsn4).
                        ops.push(Ir1Op::NewObject { count: 1 });
                        ops.push(Ir1Op::SpreadIntoObject);
                    }
                }
            } else {
                // No spreads - use original batch approach
                for prop in properties {
                    if prop.computed {
                        lower_expression_to_ir1(
                            &prop.key,
                            ops,
                            bindings,
                            binding_lookup,
                            binding_index,
                            root_scope_id,
                            label_counter,
                        )?;
                    } else {
                        let key_str = canonical_static_object_property_key(&prop.key)?;
                        ops.push(Ir1Op::LoadLiteral {
                            value: Ir1Literal::String(key_str),
                        });
                    }
                    lower_expression_to_ir1(
                        &prop.value,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                ops.push(Ir1Op::NewObject {
                    count: properties.len() as u32,
                });
            }
        }
        Expression::ArrowFunction {
            params,
            body,
            is_async,
        } => {
            // Lower arrow function body with its own fresh scope.
            let mut body_ops = if *is_async {
                vec![Ir1Op::AsyncFunctionStart]
            } else {
                Vec::new()
            };
            let mut body_bindings = Vec::new();
            let mut body_lookup = BTreeMap::new();
            inherit_function_strictness(
                binding_lookup,
                &mut body_lookup,
                match body {
                    ArrowBody::Block(block) => Some(&block.body),
                    ArrowBody::Expression(_) => None,
                },
            );
            let mut body_binding_index: BindingId = 0;
            let body_scope = ScopeId { depth: 0, index: 0 };
            let mut body_label_counter: u32 = 0;
            let FunctionParameterPlan {
                param_names,
                parameter_steps,
                parameter_bindings,
                rest_param_index,
            } = allocate_function_parameter_bindings(
                params,
                &mut body_bindings,
                &mut body_lookup,
                &mut body_binding_index,
                body_scope,
            )?;
            let parameter_binding_names = body_lookup.keys().cloned().collect();
            let parameter_prologue_captures = lower_function_parameter_prologue(
                &parameter_steps,
                &parameter_bindings,
                binding_lookup,
                &mut body_ops,
                &mut body_bindings,
                &body_lookup,
                &mut body_binding_index,
                body_scope,
                &mut body_label_counter,
            )?;
            let pre_lower_names = prepare_function_body_bindings(
                match body {
                    ArrowBody::Block(block) => Some(block.body.as_slice()),
                    ArrowBody::Expression(_) => None,
                },
                parameter_binding_names,
                &mut body_lookup,
                &mut body_binding_index,
            );
            merge_unshadowed_parameter_prologue_captures(
                &parameter_prologue_captures,
                &mut body_lookup,
            );
            seed_function_outer_static_bindings(
                binding_lookup,
                &mut body_lookup,
                &mut body_binding_index,
            );
            match body {
                ArrowBody::Expression(expr) => {
                    lower_expression_to_ir1(
                        expr,
                        &mut body_ops,
                        &mut body_bindings,
                        &mut body_lookup,
                        &mut body_binding_index,
                        body_scope,
                        &mut body_label_counter,
                    )?;
                }
                ArrowBody::Block(block) => {
                    for stmt in &block.body {
                        lower_statement_to_ir1(
                            stmt,
                            &mut body_ops,
                            &mut body_bindings,
                            &mut body_lookup,
                            &mut body_binding_index,
                            body_scope,
                            &mut body_label_counter,
                        )?;
                    }
                }
            }
            // Ensure body ends with a return.
            if !matches!(body_ops.last(), Some(Ir1Op::Return)) {
                if *is_async && matches!(body, ArrowBody::Block(_)) {
                    body_ops.push(Ir1Op::LoadLiteral {
                        value: Ir1Literal::Undefined,
                    });
                }
                body_ops.push(Ir1Op::Return);
            }
            let (mut arrow_free_vars, mut arrow_free_var_ids, mut arrow_free_var_outer_ids) =
                collect_free_vars(
                    &body_lookup,
                    &pre_lower_names,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                );
            append_shadowed_parameter_prologue_captures(
                &parameter_prologue_captures,
                &mut arrow_free_vars,
                &mut arrow_free_var_ids,
                &mut arrow_free_var_outer_ids,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
            );
            let arrow_local_lexical_bindings = collect_function_local_lexical_bindings(
                &body_bindings,
                &arrow_free_var_ids,
                &body_ops,
            );
            ops.push(Ir1Op::CreateFunction {
                name: None,
                param_names,
                body_ops,
                free_vars: arrow_free_vars,
                free_var_ids: arrow_free_var_ids,
                free_var_outer_ids: arrow_free_var_outer_ids,
                local_lexical_bindings: arrow_local_lexical_bindings,
                is_generator: false,
                is_arrow: true,
                rest_param_index,
            });
        }
        Expression::Function {
            name,
            params,
            body,
            is_generator,
            is_async,
        } => {
            // Same as ArrowFunction but with a BlockStatement body and optional name.
            // A named function expression owns a private outer cell. Install
            // the source spelling only while lowering its parameter/body
            // environments; the runtime marker is initialized cyclically by
            // CreateClosure before the closure becomes observable.
            let function_self_binding = if let Some(function_name) = name {
                let binding_id = alloc_internal_binding(
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    "function_expression_self",
                )?;
                let previous = binding_lookup.insert(function_name.clone(), binding_id);
                Some((function_name.as_str(), binding_id, previous))
            } else {
                None
            };
            let mut body_ops = if *is_async {
                vec![Ir1Op::AsyncFunctionStart]
            } else {
                Vec::new()
            };
            let mut body_bindings = Vec::new();
            let mut body_lookup = BTreeMap::new();
            inherit_function_strictness(binding_lookup, &mut body_lookup, Some(&body.body));
            let mut body_binding_index: BindingId = 0;
            let body_scope = ScopeId { depth: 0, index: 0 };
            let mut body_label_counter: u32 = 0;
            let FunctionParameterPlan {
                param_names,
                parameter_steps,
                parameter_bindings,
                rest_param_index,
            } = allocate_function_parameter_bindings(
                params,
                &mut body_bindings,
                &mut body_lookup,
                &mut body_binding_index,
                body_scope,
            )?;
            let parameter_binding_names = body_lookup.keys().cloned().collect();
            let parameter_prologue_captures = lower_function_parameter_prologue(
                &parameter_steps,
                &parameter_bindings,
                binding_lookup,
                &mut body_ops,
                &mut body_bindings,
                &body_lookup,
                &mut body_binding_index,
                body_scope,
                &mut body_label_counter,
            )?;
            if *is_generator {
                body_ops.push(Ir1Op::GeneratorBodyStart);
            }
            let pre_lower_names = prepare_function_body_bindings(
                Some(&body.body),
                parameter_binding_names,
                &mut body_lookup,
                &mut body_binding_index,
            );
            merge_unshadowed_parameter_prologue_captures(
                &parameter_prologue_captures,
                &mut body_lookup,
            );
            seed_function_outer_static_bindings(
                binding_lookup,
                &mut body_lookup,
                &mut body_binding_index,
            );
            for stmt in &body.body {
                lower_statement_to_ir1(
                    stmt,
                    &mut body_ops,
                    &mut body_bindings,
                    &mut body_lookup,
                    &mut body_binding_index,
                    body_scope,
                    &mut body_label_counter,
                )?;
            }
            if !matches!(body_ops.last(), Some(Ir1Op::Return)) {
                body_ops.push(Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined,
                });
                body_ops.push(Ir1Op::Return);
            }
            let (mut fn_free_vars, mut fn_free_var_ids, mut fn_free_var_outer_ids) =
                collect_free_vars(
                    &body_lookup,
                    &pre_lower_names,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                );
            append_shadowed_parameter_prologue_captures(
                &parameter_prologue_captures,
                &mut fn_free_vars,
                &mut fn_free_var_ids,
                &mut fn_free_var_outer_ids,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
            );
            if let Some((function_name, binding_id, _)) = &function_self_binding {
                rewrite_private_self_capture(
                    *binding_id,
                    function_expression_self_capture_name(function_name, *binding_id),
                    &mut fn_free_vars,
                    &fn_free_var_outer_ids,
                );
            }
            let fn_local_lexical_bindings = collect_function_local_lexical_bindings(
                &body_bindings,
                &fn_free_var_ids,
                &body_ops,
            );
            if let Some((function_name, _, previous)) = function_self_binding {
                if let Some(previous) = previous {
                    binding_lookup.insert(function_name.to_string(), previous);
                } else {
                    binding_lookup.remove(function_name);
                }
            }
            ops.push(Ir1Op::CreateFunction {
                name: name.clone(),
                param_names,
                body_ops,
                free_vars: fn_free_vars,
                free_var_ids: fn_free_var_ids,
                free_var_outer_ids: fn_free_var_outer_ids,
                local_lexical_bindings: fn_local_lexical_bindings,
                is_generator: *is_generator,
                is_arrow: false,
                rest_param_index,
            });
        }
        Expression::New { callee, arguments } => {
            if arguments
                .iter()
                .any(|argument| matches!(argument, Expression::SpreadElement(_)))
            {
                let promise_constructor = matches!(callee.as_ref(), Expression::Identifier(name)
                    if name == "Promise" && !binding_lookup.contains_key(name));
                if !promise_constructor {
                    // Evaluate the constructor before expanding the argument
                    // list. IsConstructor is checked after iteration, just as
                    // it is for the ordinary Construct instruction.
                    lower_expression_to_ir1(
                        callee,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                let arg_count = lower_spread_argument_array_to_ir1(
                    arguments,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
                ops.push(Ir1Op::HostCall {
                    capability: if promise_constructor {
                        "spread:promise:constructor"
                    } else {
                        "builtin:ConstructSpread"
                    }
                    .to_string(),
                    arg_count: arg_count + u32::from(!promise_constructor),
                });
                return Ok(());
            }
            if matches!(callee.as_ref(), Expression::Identifier(name)
                if name == "Promise" && !binding_lookup.contains_key(name))
            {
                for argument in arguments {
                    lower_expression_to_ir1(
                        argument,
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
                // A missing executor must throw synchronously. Reserve the
                // zero-argument internal hostcall for raw pending allocation.
                if arguments.is_empty() {
                    ops.push(Ir1Op::LoadLiteral {
                        value: Ir1Literal::Undefined,
                    });
                }
                ops.push(Ir1Op::HostCall {
                    capability: "promise:constructor".to_string(),
                    arg_count: arguments.len().max(1) as u32,
                });
                return Ok(());
            }
            lower_expression_to_ir1(
                callee,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            for arg in arguments {
                lower_expression_to_ir1(
                    arg,
                    ops,
                    bindings,
                    binding_lookup,
                    binding_index,
                    root_scope_id,
                    label_counter,
                )?;
            }
            ops.push(Ir1Op::Construct {
                arg_count: arguments.len() as u32,
            });
        }
        Expression::TemplateLiteral {
            quasis,
            expressions,
        } => {
            // Interleave quasis and expressions: quasi[0], expr[0], quasi[1], ..., quasi[N-1]
            for (i, quasi) in quasis.iter().enumerate() {
                ops.push(Ir1Op::LoadLiteral {
                    value: Ir1Literal::String(quasi.clone().into()),
                });
                if i < expressions.len() {
                    lower_expression_to_ir1(
                        &expressions[i],
                        ops,
                        bindings,
                        binding_lookup,
                        binding_index,
                        root_scope_id,
                        label_counter,
                    )?;
                }
            }
            ops.push(Ir1Op::TemplateLiteral {
                quasi_count: quasis.len() as u32,
            });
        }
        Expression::ClassExpression {
            name,
            super_class,
            body,
        } => {
            lower_class_expression_to_ir1(
                name.as_deref(),
                super_class.as_deref(),
                body,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
        }
    }
    Ok(())
}

/// Static-only intrinsics keep their original effect identity when their
/// arguments are dynamic. The interpreter unwraps `spread:` only for its
/// closed set of executable hostcalls and runs that same checked hostcall.
fn spread_call_hostcall_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    if matches!(callee, Expression::Identifier(name)
        if name == "require" && !binding_lookup.contains_key(name))
    {
        return Some("module:require");
    }
    path_builtin_call_capability(callee, binding_lookup)
        .or_else(|| querystring_builtin_call_capability(callee, binding_lookup))
        .or_else(|| os_builtin_call_capability(callee, binding_lookup))
        .or_else(|| console_builtin_call_capability(callee, binding_lookup))
        .or_else(|| timer_builtin_call_capability(callee, binding_lookup))
        .or_else(|| static_builtin_call_capability(callee, binding_lookup))
}

/// Keep the reference (callee and receiver) separate from its argument list.
/// A member getter runs once before any iterator, optional calls skip argument
/// evaluation, and guest `.apply`/`.call` replacements cannot intercept spread.
#[allow(clippy::too_many_arguments)]
fn lower_spread_call_to_ir1(
    callee: &Expression,
    arguments: &[Expression],
    optional_call: bool,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
) -> Result<(), LoweringPipelineError> {
    if let Some(capability) = spread_call_hostcall_capability(callee, binding_lookup) {
        let arg_count = lower_spread_argument_array_to_ir1(
            arguments,
            ops,
            bindings,
            binding_lookup,
            binding_index,
            root_scope_id,
            label_counter,
        )?;
        ops.push(Ir1Op::HostCall {
            capability: format!("spread:{capability}"),
            arg_count,
        });
        return Ok(());
    }

    let member = match callee {
        Expression::Member {
            object,
            property,
            computed,
        } => Some((object.as_ref(), property.as_ref(), *computed, false)),
        Expression::OptionalMember {
            object,
            property,
            computed,
        } => Some((object.as_ref(), property.as_ref(), *computed, true)),
        _ => None,
    };
    let has_optional_member = member.is_some_and(|(_, _, _, optional)| optional);
    let guarded = optional_call || has_optional_member;
    let skip_label = guarded.then(|| alloc_label(label_counter));
    let end_label = guarded.then(|| alloc_label(label_counter));
    let result_binding = if guarded {
        Some(alloc_internal_binding(
            bindings,
            binding_lookup,
            binding_index,
            root_scope_id,
            "spread_call_result",
        )?)
    } else {
        None
    };

    let receiver_binding = if let Some((object, property, computed, optional)) = member {
        if matches!(object, Expression::Super) {
            ops.push(Ir1Op::LoadSuper);
            let key = lower_member_property_key_to_ir1(
                property,
                computed,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            push_member_get(ops, object, key);
            None
        } else {
            let receiver = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                "spread_call_receiver",
            )?;
            lower_expression_to_ir1(
                object,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::StoreBinding {
                binding_id: receiver,
            });
            if optional {
                // The nullish check consumes the stored receiver. Reload it
                // only on the path that will actually evaluate the key/getter.
                ops.push(Ir1Op::StoreBinding {
                    binding_id: result_binding.expect("optional member has a result binding"),
                });
                ops.push(Ir1Op::JumpIfNullish {
                    label_id: skip_label.expect("optional member has a skip label"),
                });
                ops.push(Ir1Op::LoadBinding {
                    binding_id: receiver,
                });
            }
            let key = lower_member_property_key_to_ir1(
                property,
                computed,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            push_member_get(ops, object, key);
            Some(receiver)
        }
    } else {
        lower_expression_to_ir1(
            callee,
            ops,
            bindings,
            binding_lookup,
            binding_index,
            root_scope_id,
            label_counter,
        )?;
        None
    };
    if optional_call {
        let callee_binding = alloc_internal_binding(
            bindings,
            binding_lookup,
            binding_index,
            root_scope_id,
            "spread_call_callee",
        )?;
        ops.push(Ir1Op::StoreBinding {
            binding_id: callee_binding,
        });
        ops.push(Ir1Op::StoreBinding {
            binding_id: result_binding.expect("optional call has a result binding"),
        });
        ops.push(Ir1Op::JumpIfNullish {
            label_id: skip_label.expect("optional call has a skip label"),
        });
        ops.push(Ir1Op::LoadBinding {
            binding_id: callee_binding,
        });
    }
    if let Some(binding_id) = receiver_binding {
        ops.push(Ir1Op::LoadBinding { binding_id });
    } else if member.is_some_and(|(object, _, _, _)| matches!(object, Expression::Super)) {
        ops.push(Ir1Op::LoadThis);
    } else {
        ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::Undefined,
        });
    }
    let arg_count = lower_spread_argument_array_to_ir1(
        arguments,
        ops,
        bindings,
        binding_lookup,
        binding_index,
        root_scope_id,
        label_counter,
    )?;
    ops.push(Ir1Op::HostCall {
        capability: "builtin:CallSpread".to_string(),
        arg_count: arg_count + 2,
    });
    if let (Some(result), Some(skip_label), Some(end_label)) =
        (result_binding, skip_label, end_label)
    {
        ops.push(Ir1Op::StoreBinding { binding_id: result });
        ops.push(Ir1Op::Pop);
        ops.push(Ir1Op::Jump {
            label_id: end_label,
        });
        ops.push(Ir1Op::Label { id: skip_label });
        // Preserve the selected nullish guard's provenance even though no
        // argument list (and therefore no spread adapter) is evaluated.
        ops.push(Ir1Op::LoadBinding { binding_id: result });
        ops.push(Ir1Op::UnaryOp {
            operator: UnaryOperator::Void,
        });
        ops.push(Ir1Op::StoreBinding { binding_id: result });
        ops.push(Ir1Op::Pop);
        ops.push(Ir1Op::Label { id: end_label });
        ops.push(Ir1Op::LoadBinding { binding_id: result });
    }
    Ok(())
}

/// Expand a call argument list using the actual iterator protocol.
/// Keep the fresh array in an inaccessible binding so each loop has a fixed
/// register footprint, regardless of the number of values it produces. The
/// ordinary ForOf instructions retain getter/iterator throws and labels and
/// charge every iteration against the execution budget.
#[allow(clippy::too_many_arguments)]
fn lower_spread_argument_array_to_ir1(
    arguments: &[Expression],
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
) -> Result<u32, LoweringPipelineError> {
    let array_binding = alloc_internal_binding(
        bindings,
        binding_lookup,
        binding_index,
        root_scope_id,
        "super_arguments",
    )?;
    ops.push(Ir1Op::NewArray { count: 0 });
    ops.push(Ir1Op::StoreBinding {
        binding_id: array_binding,
    });
    ops.push(Ir1Op::Pop);
    let mut iterator_bindings = Vec::new();

    for argument in arguments {
        if let Expression::SpreadElement(iterable) = argument {
            lower_expression_to_ir1(
                iterable,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::ForOfInit);
            let iterator_binding = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                "super_argument_iterator",
            )?;
            ops.push(Ir1Op::StoreBinding {
                binding_id: iterator_binding,
            });
            iterator_bindings.push(iterator_binding);
            let element_binding = alloc_internal_binding(
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                "super_argument",
            )?;
            let loop_label = alloc_label(label_counter);
            let done_label = alloc_label(label_counter);
            ops.push(Ir1Op::Label { id: loop_label });
            ops.push(Ir1Op::ForOfNext { done_label });
            ops.push(Ir1Op::StoreBinding {
                binding_id: element_binding,
            });
            ops.push(Ir1Op::Pop);
            ops.push(Ir1Op::LoadBinding {
                binding_id: array_binding,
            });
            ops.push(Ir1Op::LoadBinding {
                binding_id: element_binding,
            });
            ops.push(Ir1Op::ArrayPush);
            ops.push(Ir1Op::Pop);
            ops.push(Ir1Op::Jump {
                label_id: loop_label,
            });
            // ForOfNext's done target removes its retained iterator from the
            // lowering stack. IteratorStep/IteratorValue abrupt completions
            // propagate directly, as required for argument-list spread.
            ops.push(Ir1Op::Label { id: done_label });
        } else {
            ops.push(Ir1Op::LoadBinding {
                binding_id: array_binding,
            });
            lower_expression_to_ir1(
                argument,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
            )?;
            ops.push(Ir1Op::ArrayPush);
            ops.push(Ir1Op::Pop);
        }
    }
    ops.push(Ir1Op::LoadBinding {
        binding_id: array_binding,
    });
    // Retain the completed iterators as provenance operands. Even a spread
    // that yields nothing can determine the list's length and the positions
    // of later arguments; its final `done` label must reach the constructor.
    let arg_count = u32::try_from(iterator_bindings.len().saturating_add(1)).map_err(|_| {
        LoweringPipelineError::InvariantViolation {
            detail: "super argument provenance exceeds addressable operand count",
        }
    })?;
    for binding_id in iterator_bindings {
        ops.push(Ir1Op::LoadBinding { binding_id });
    }
    Ok(arg_count)
}

#[allow(clippy::too_many_arguments)]
fn lower_member_property_key_to_ir1(
    property: &Expression,
    computed: bool,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut Vec<ResolvedBinding>,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
) -> Result<Ir1PropertyKey, LoweringPipelineError> {
    if computed {
        lower_expression_to_ir1(
            property,
            ops,
            bindings,
            binding_lookup,
            binding_index,
            root_scope_id,
            label_counter,
        )?;
        return Ok(Ir1PropertyKey::Dynamic);
    }

    let key = match property {
        Expression::Identifier(name) => JsString::from(name),
        Expression::StringLiteral(value) => value.clone(),
        Expression::NumericLiteral(value) => JsString::from(value.to_string()),
        _ => JsString::from("unknown"),
    };
    Ok(Ir1PropertyKey::Static(key))
}

fn classify_ir1_op(
    op: &Ir1Op,
) -> (
    EffectBoundary,
    Option<CapabilityTag>,
    Option<FlowAnnotation>,
) {
    match op {
        Ir1Op::ImportModule { .. } => (
            EffectBoundary::ReadEffect,
            Some(CapabilityTag("module.import".to_string())),
            Some(FlowAnnotation {
                data_label: Label::Internal,
                sink_clearance: Label::Internal,
                declassification_required: false,
            }),
        ),
        Ir1Op::HostCall { capability, .. } => (
            EffectBoundary::HostcallEffect,
            Some(CapabilityTag(capability.clone())),
            Some(FlowAnnotation {
                data_label: Label::Confidential,
                sink_clearance: Label::Confidential,
                declassification_required: false,
            }),
        ),
        Ir1Op::Call { .. } | Ir1Op::CallMethod { .. } => (
            // User-defined function calls are pure; they must reach the
            // regular Ir1Op::Call → Ir3Instruction::Call lowering path
            // so the interpreter can set up a call frame and execute the
            // function body.  Hostcall-grade IFC gating, when required,
            // should be emitted as a separate guard instruction rather
            // than hijacking the call itself.
            EffectBoundary::Pure,
            None,
            None,
        ),
        Ir1Op::Await | Ir1Op::Yield { .. } => (
            EffectBoundary::ReadEffect,
            None,
            Some(FlowAnnotation {
                data_label: Label::Internal,
                sink_clearance: Label::Internal,
                declassification_required: false,
            }),
        ),
        Ir1Op::LoadLiteral {
            value: Ir1Literal::String(raw),
        } => {
            if let Some(capability) = extract_hostcall_capability(raw) {
                return (
                    EffectBoundary::HostcallEffect,
                    Some(CapabilityTag(capability)),
                    Some(FlowAnnotation {
                        data_label: Label::Confidential,
                        sink_clearance: Label::Confidential,
                        declassification_required: false,
                    }),
                );
            }
            (EffectBoundary::Pure, None, None)
        }
        Ir1Op::Throw
        | Ir1Op::BeginTry { .. }
        | Ir1Op::EndTry
        | Ir1Op::EnterFinally
        | Ir1Op::EndFinally
        | Ir1Op::DiscardAbruptCompletion => (
            EffectBoundary::ReadEffect,
            None,
            Some(FlowAnnotation {
                data_label: Label::Internal,
                sink_clearance: Label::Internal,
                declassification_required: false,
            }),
        ),
        Ir1Op::GetProperty { .. }
        | Ir1Op::SetProperty { .. }
        | Ir1Op::SetPropertyStrict { .. }
        | Ir1Op::GetPropertyWithReceiver { .. }
        | Ir1Op::SetPropertyWithReceiver { .. }
        | Ir1Op::SetPropertyWithReceiverStrict { .. }
        | Ir1Op::DefineMethod { .. }
        | Ir1Op::DefineAccessor { .. }
        | Ir1Op::DefineOwnProperty { .. }
        | Ir1Op::DeleteProperty { .. }
        | Ir1Op::DeletePropertyStrict { .. }
        | Ir1Op::CopyDataProperties { .. } => (EffectBoundary::ReadEffect, None, None),
        Ir1Op::ForInInit
        | Ir1Op::ForInNext { .. }
        | Ir1Op::ForOfInit
        | Ir1Op::ForOfNext { .. }
        | Ir1Op::IteratorClose { .. }
        | Ir1Op::Construct { .. }
        | Ir1Op::ConstructSuper { .. }
        | Ir1Op::RegisterDerivedConstructor { .. }
        | Ir1Op::TemplateLiteral { .. } => (EffectBoundary::ReadEffect, None, None),
        _ => (EffectBoundary::Pure, None, None),
    }
}

struct BorrowedIr2Op<'a> {
    inner: &'a Ir1Op,
    effect: EffectBoundary,
    required_capability: Option<CapabilityTag>,
    flow: Option<FlowAnnotation>,
}

struct FlowInferenceState {
    binding_labels: BTreeMap<BindingId, Label>,
    last_label: Label,
    metrics: FlowInferenceMetrics,
}

impl FlowInferenceState {
    fn new() -> Self {
        Self {
            binding_labels: BTreeMap::new(),
            last_label: Label::Public,
            metrics: FlowInferenceMetrics {
                total_flow_ops: 0,
                static_proven_ops: 0,
                runtime_check_ops: 0,
            },
        }
    }

    fn step(
        &mut self,
        inner: &Ir1Op,
        effect: &EffectBoundary,
        required_capability: Option<&CapabilityTag>,
        flow: &mut Option<FlowAnnotation>,
    ) {
        let inferred_data_label =
            infer_data_label_for_op(inner, &self.binding_labels, self.last_label.clone());
        let inferred_sink_clearance =
            infer_sink_clearance(effect, required_capability, &inferred_data_label);
        let requires_declassification = !inferred_data_label.can_flow_to(&inferred_sink_clearance);
        let runtime_guard_needed = required_capability.is_some_and(|capability| {
            flow_requires_runtime_check(
                Some(&FlowAnnotation {
                    data_label: inferred_data_label.clone(),
                    sink_clearance: inferred_sink_clearance.clone(),
                    declassification_required: requires_declassification,
                }),
                capability,
            )
        });
        let should_annotate = flow.is_some() || !matches!(effect, EffectBoundary::Pure);
        if should_annotate {
            self.metrics.total_flow_ops = self.metrics.total_flow_ops.saturating_add(1);
            if requires_declassification || runtime_guard_needed {
                self.metrics.runtime_check_ops = self.metrics.runtime_check_ops.saturating_add(1);
            } else {
                self.metrics.static_proven_ops = self.metrics.static_proven_ops.saturating_add(1);
            }
            *flow = Some(FlowAnnotation {
                data_label: inferred_data_label.clone(),
                sink_clearance: inferred_sink_clearance,
                declassification_required: requires_declassification,
            });
        } else {
            *flow = None;
        }

        if let Ir1Op::StoreBinding { binding_id } = inner {
            self.binding_labels
                .insert(*binding_id, inferred_data_label.clone());
        }
        if let Ir1Op::LoadBinding { binding_id } = inner
            && let Some(existing) = self.binding_labels.get(binding_id)
        {
            self.last_label = existing.clone();
            return;
        }
        self.last_label = inferred_data_label;
    }
}

fn classify_and_infer_ir1_body_flow(body_ops: &[Ir1Op]) -> Vec<BorrowedIr2Op<'_>> {
    let mut state = FlowInferenceState::new();
    let mut out = Vec::with_capacity(body_ops.len());
    for inner in body_ops {
        let (effect, required_capability, mut flow) = classify_ir1_op(inner);
        state.step(inner, &effect, required_capability.as_ref(), &mut flow);
        out.push(BorrowedIr2Op {
            inner,
            effect,
            required_capability,
            flow,
        });
    }
    out
}

fn infer_ir2_flow_annotations(ir2: &mut Ir2Module) -> FlowInferenceMetrics {
    infer_ir2_flow_annotations_for_ops(&mut ir2.ops)
}

fn infer_ir2_flow_annotations_for_ops(ops: &mut [Ir2Op]) -> FlowInferenceMetrics {
    let mut state = FlowInferenceState::new();
    for op in ops {
        state.step(
            &op.inner,
            &op.effect,
            op.required_capability.as_ref(),
            &mut op.flow,
        );
    }
    state.metrics
}

fn infer_data_label_for_op(
    op: &Ir1Op,
    binding_labels: &BTreeMap<BindingId, Label>,
    last_label: Label,
) -> Label {
    match op {
        Ir1Op::LoadLiteral {
            value: Ir1Literal::String(raw),
        } => {
            let lowered = raw.to_ascii_lowercase();
            if lowered.contains("secret")
                || lowered.contains("token")
                || lowered.contains("api_key")
                || lowered.contains("password")
                || lowered.contains("credential")
            {
                Label::Secret
            } else {
                Label::Public
            }
        }
        Ir1Op::LoadLiteral { .. } => Label::Public,
        Ir1Op::LoadBinding { binding_id } => binding_labels
            .get(binding_id)
            .cloned()
            .unwrap_or(Label::Internal),
        Ir1Op::StoreBinding { .. } => last_label,
        Ir1Op::ImportModule { .. } | Ir1Op::Await | Ir1Op::Yield { .. } => Label::Internal,
        Ir1Op::Call { .. } => last_label,
        Ir1Op::ExportBinding { .. } => last_label,
        Ir1Op::Return | Ir1Op::Nop => last_label,
        // New IR1 ops (binary/unary/assign/control-flow) — propagate last label
        _ => last_label,
    }
}

fn infer_sink_clearance(
    effect: &EffectBoundary,
    required_capability: Option<&CapabilityTag>,
    data_label: &Label,
) -> Label {
    if let Some(capability) = required_capability {
        // A spread adapter invokes the same static hostcall with a dynamic
        // argument list; it must inherit that hostcall's original clearance.
        let capability = capability
            .0
            .strip_prefix("spread:")
            .unwrap_or(&capability.0);
        if matches!(
            capability,
            "builtin:ConstructSuperSpread"
                | "builtin:CallSpread"
                | "builtin:ConstructSpread"
                | "builtin:DestructureIteratorInit"
                | "builtin:DestructureIteratorNext"
                | "builtin:DestructureIteratorElide"
                | "builtin:DestructureIteratorDone"
                | "builtin:DestructureValue"
                | "builtin:ObjectLiteralSetPrototype"
                | "builtin:ObjectDefineProperty"
                | "builtin:ObjectGetOwnPropertyDescriptor"
                | "builtin:ReflectDefineProperty"
        ) {
            // These exact language operations preserve argument and property
            // labels. They do not export their inputs. Any external effect
            // performed by a constructor, getter, or setter retains its own
            // clearance check; similarly named capabilities are not exempt.
            return data_label.clone();
        }
        return sink_clearance_from_capability(capability);
    }

    match effect {
        EffectBoundary::NetworkEffect => Label::Public,
        EffectBoundary::FsEffect => Label::Internal,
        EffectBoundary::ReadEffect | EffectBoundary::WriteEffect => Label::Internal,
        EffectBoundary::HostcallEffect => Label::Internal,
        EffectBoundary::Pure => data_label.clone(),
    }
}

fn sink_clearance_from_capability(capability: &str) -> Label {
    let normalized = capability.to_ascii_lowercase();
    if normalized == "hostcall.invoke" {
        return Label::Internal;
    }
    if normalized.contains("net.")
        || normalized.contains("net_")
        || normalized.contains("network")
        || normalized.contains("process.")
        || normalized.contains("process_")
        || normalized.contains("spawn")
    {
        return Label::Public;
    }
    if normalized.contains("credential") || normalized.contains("key_material") {
        return Label::TopSecret;
    }
    if normalized.contains("secret") || normalized.contains("token") || normalized.contains("key") {
        return Label::Secret;
    }
    if normalized.contains("fs.read") {
        return Label::Internal;
    }
    if normalized.contains("fs.write")
        || normalized.contains("module.import")
        || normalized.contains("import")
    {
        return Label::Internal;
    }
    if normalized.contains("declassify") {
        return Label::Public;
    }
    Label::Internal
}

fn flow_requires_runtime_check(flow: Option<&FlowAnnotation>, capability: &CapabilityTag) -> bool {
    let capability_is_dynamic = capability.0 == "hostcall.invoke";
    let flow_is_ambiguous = flow.is_some_and(|annotation| {
        matches!(annotation.data_label, Label::Custom { .. })
            || matches!(annotation.sink_clearance, Label::Custom { .. })
    });
    let flow_requires_declassification =
        flow.is_some_and(|annotation| annotation.declassification_required);
    capability_is_dynamic || flow_is_ambiguous || flow_requires_declassification
}

fn extract_hostcall_capability(raw: &str) -> Option<String> {
    for (marker, terminator) in [("hostcall<\"", "\">"), ("hostcall<\\\"", "\\\">")] {
        let Some(start) = raw.find(marker) else {
            continue;
        };
        let remainder = &raw[start + marker.len()..];
        let Some(end) = remainder.find(terminator) else {
            continue;
        };
        let capability = remainder[..end].trim();
        if !capability.is_empty() {
            return Some(capability.to_string());
        }
    }

    None
}

fn lower_literal_to_ir3(
    value: &Ir1Literal,
    dst: Reg,
    instructions: &mut Vec<Ir3Instruction>,
    constant_pool: &mut Vec<JsString>,
) {
    match value {
        Ir1Literal::String(text) => {
            let pool_index = push_constant(constant_pool, text.clone());
            instructions.push(Ir3Instruction::LoadStr { dst, pool_index });
        }
        Ir1Literal::Integer(value) => {
            instructions.push(Ir3Instruction::LoadInt { dst, value: *value })
        }
        Ir1Literal::Float(bits) => {
            instructions.push(Ir3Instruction::LoadFloat { dst, bits: *bits })
        }
        Ir1Literal::Boolean(value) => {
            instructions.push(Ir3Instruction::LoadBool { dst, value: *value })
        }
        Ir1Literal::Null => instructions.push(Ir3Instruction::LoadNull { dst }),
        Ir1Literal::Undefined => instructions.push(Ir3Instruction::LoadUndefined { dst }),
    }
}

fn push_constant(pool: &mut Vec<JsString>, value: impl Into<JsString>) -> u32 {
    let value = value.into();
    if let Some(index) = pool.iter().position(|entry| entry == &value) {
        return u32::try_from(index).unwrap_or(u32::MAX);
    }

    pool.push(value);
    u32::try_from(pool.len() - 1).unwrap_or(u32::MAX)
}

// Only a Pop that empties the value stack releases expression temporaries.
// In particular an enclosing iterator, switch discriminant, or expression
// operand prevents a nested Pop from reclaiming its slot. Bindings are still
// created lazily so forward and cyclic closure captures retain their semantics.
struct StatementRegisters {
    reserved: BTreeMap<BindingId, Reg>,
    pinned_end: Reg,
    high_water: Reg,
}

impl StatementRegisters {
    fn plan<'a>(
        cursor: &mut Reg,
        ops: impl Iterator<Item = &'a Ir1Op>,
        is_local: impl Fn(&BindingId) -> bool,
    ) -> Self {
        // Reserve definitely register-backed locals below expression scratch.
        // Publishing them in the live binding map still waits until first use,
        // preserving whether a forward capture can see an initialized binding.
        let mut reserved = BTreeMap::new();
        for op in ops {
            if let Ir1Op::LoadBinding { binding_id }
            | Ir1Op::StoreBinding { binding_id }
            | Ir1Op::AssignOp { binding_id, .. } = op
                && is_local(binding_id)
            {
                reserved
                    .entry(*binding_id)
                    .or_insert_with(|| alloc_register(cursor));
            }
        }
        Self {
            reserved,
            pinned_end: *cursor,
            high_water: *cursor,
        }
    }

    fn pin(&mut self, id: BindingId, cursor: &mut Reg) -> Reg {
        if let Some(register) = self.reserved.remove(&id) {
            return register;
        }
        // A newly encountered binding can be read before its first store, or
        // reached only on one arm of a branch. Give it a never-used slot.
        *cursor = (*cursor).max(self.high_water);
        let register = alloc_register(cursor);
        self.pinned_end = *cursor;
        register
    }

    fn finish_statement(&mut self, cursor: &mut Reg) {
        self.high_water = self.high_water.max(*cursor);
        *cursor = self.pinned_end;
    }

    fn frame_size(&self, cursor: Reg) -> Reg {
        self.high_water.max(cursor).max(1)
    }
}

fn alloc_register(cursor: &mut Reg) -> Reg {
    let register = *cursor;
    *cursor = cursor.checked_add(1).unwrap_or(u32::MAX);
    register
}

fn scope_binding_ids_are_unique(scopes: &[ScopeNode]) -> bool {
    let mut seen = BTreeSet::<BindingId>::new();
    for scope in scopes {
        for binding in &scope.bindings {
            if !seen.insert(binding.binding_id) {
                return false;
            }
        }
    }
    true
}

fn hash_string(hash: &ContentHash) -> String {
    format!("sha256:{}", hex::encode(hash.as_bytes()))
}

fn lowering_error_from_ir_error(error: IrError) -> LoweringPipelineError {
    LoweringPipelineError::IrContractValidation {
        code: error.code.as_str().to_string(),
        level: error.level,
        message: error.message,
    }
}

fn ensure_checks_pass(
    checks: &[InvariantCheck],
    failure_detail: &'static str,
) -> Result<(), LoweringPipelineError> {
    if checks.iter().any(|check| !check.passed) {
        return Err(LoweringPipelineError::InvariantViolation {
            detail: failure_detail,
        });
    }
    Ok(())
}

fn success_event(context: &LoweringContext, event: &str) -> LoweringEvent {
    LoweringEvent {
        trace_id: context.trace_id.clone(),
        decision_id: context.decision_id.clone(),
        policy_id: context.policy_id.clone(),
        component: COMPONENT.to_string(),
        event: event.to_string(),
        outcome: "pass".to_string(),
        error_code: None,
    }
}

fn failure_event(context: &LoweringContext, event: &str, error_code: &str) -> LoweringEvent {
    LoweringEvent {
        trace_id: context.trace_id.clone(),
        decision_id: context.decision_id.clone(),
        policy_id: context.policy_id.clone(),
        component: COMPONENT.to_string(),
        event: event.to_string(),
        outcome: "fail".to_string(),
        error_code: Some(error_code.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{
        ArrowBody, AssignmentOperator, BinaryOperator, BindingPattern, BlockStatement,
        BreakStatement, CatchClause, ContinueStatement, DoWhileStatement, ExportDeclaration,
        ExportKind, Expression, ExpressionStatement, ForInStatement, ForOfStatement, ForStatement,
        FunctionDeclaration, FunctionParam, IfStatement, ImportDeclaration, LabeledStatement,
        MethodDefinition, MethodKind, ObjectPatternProperty, ObjectProperty, ObjectPropertyKind,
        ParseGoal, ReturnStatement, SourceSpan, Statement, SwitchCase, SwitchStatement, SyntaxTree,
        ThrowStatement, TryCatchStatement, UnaryOperator, VariableDeclaration,
        VariableDeclarationKind, VariableDeclarator, WhileStatement,
    };
    use crate::baseline_interpreter::{ConsoleLevel, InterpreterConfig, QuickJsLane, Value};
    use crate::capability::RuntimeCapability;
    use crate::parser::{CanonicalEs2020Parser, Es2020Parser};
    use crate::parser_gap_inventory::{ParserGapSiteId, UnsupportedSyntaxDiagnostic};

    fn span() -> SourceSpan {
        SourceSpan::new(0, 1, 1, 1, 1, 2)
    }

    fn script_ir0() -> Ir0Module {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(42),
                span: span(),
            })],
            span: span(),
        };
        Ir0Module::from_syntax_tree(tree, "fixture.js")
    }

    #[test]
    fn lowering_rejects_backversioned_derived_constructor_ops_bd_ppfz7() {
        let source_hash = ContentHash::compute(b"core-derived-lowering-schema");
        let legacy_version = crate::ir_contract::IrSchemaVersion {
            major: 0,
            minor: 10,
            patch: 0,
        };

        let mut malformed_ir1 = Ir1Module::new(source_hash, "legacy-derived-ir1.js");
        malformed_ir1.header.schema_version = legacy_version;
        malformed_ir1.ops = vec![Ir1Op::ConstructSuper { arg_count: 0 }];
        assert!(lower_ir1_to_ir2(&malformed_ir1).is_err());

        let inner = Ir1Op::RegisterDerivedConstructor {
            default_constructor: false,
        };
        let (effect, required_capability, flow) = classify_ir1_op(&inner);
        let mut malformed_ir2 = Ir2Module::new(source_hash, "legacy-derived-ir2.js");
        malformed_ir2.header.schema_version = legacy_version;
        malformed_ir2.ops = vec![Ir2Op {
            inner,
            effect,
            required_capability,
            flow,
        }];
        assert!(lower_ir2_to_ir3(&malformed_ir2).is_err());

        let mut legacy_ir1 = Ir1Module::new(source_hash, "legacy-ir1.js");
        legacy_ir1.header.schema_version = legacy_version;
        legacy_ir1.ops = vec![Ir1Op::Nop];
        let legacy_ir2 = lower_ir1_to_ir2(&legacy_ir1)
            .expect("legacy IR1 without newer operations should lower")
            .module;
        assert_eq!(legacy_ir2.header.schema_version, legacy_version);
        let legacy_ir3 = lower_ir2_to_ir3(&legacy_ir2)
            .expect("legacy IR2 without newer operations should lower")
            .module;
        assert_eq!(legacy_ir3.header.schema_version, legacy_version);
    }

    fn lower_source_to_ir1_bd_n8eta_4_3(source: &str) -> Ir1Module {
        let tree = CanonicalEs2020Parser
            .parse(source, ParseGoal::Script)
            .expect("bd-n8eta.4.3 lowering source should parse");
        lower_ir0_to_ir1(&Ir0Module::from_syntax_tree(tree, "bd_n8eta_4_3.js"))
            .expect("bd-n8eta.4.3 source should lower to IR1")
            .module
    }

    fn host_calls_bd_n8eta_4_3(ops: &[Ir1Op]) -> Vec<(&str, u32)> {
        fn visit<'a>(ops: &'a [Ir1Op], calls: &mut Vec<(&'a str, u32)>) {
            for op in ops {
                if let Ir1Op::HostCall {
                    capability,
                    arg_count,
                } = op
                {
                    calls.push((capability.as_str(), *arg_count));
                }
                if let Some(body_ops) = nested_function_body(op) {
                    visit(body_ops, calls);
                }
            }
        }

        let mut calls = Vec::new();
        visit(ops, &mut calls);
        calls
    }

    fn lower_rest_source_to_ir3(source: &str) -> Result<Ir3Module, LoweringPipelineError> {
        let tree = CanonicalEs2020Parser
            .parse(source, ParseGoal::Script)
            .expect("rest-parameter regression source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "rest_params.js");
        lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-rest", "decision-rest", "policy-rest"),
        )
        .map(|output| output.ir3)
    }

    fn lower_exception_source_to_ir3_bd_47p8z(source: &str) -> Ir3Module {
        let tree = CanonicalEs2020Parser
            .parse(source, ParseGoal::Script)
            .expect("exception-lowering regression source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd_47p8z.js");
        lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-bd-47p8z", "decision-bd-47p8z", "policy-bd-47p8z"),
        )
        .expect("exception-lowering regression source should lower")
        .ir3
    }

    fn execute_exception_module_bd_47p8z(module: &Ir3Module) -> Value {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        QuickJsLane::with_config(config)
            .execute(module, "trace-bd-47p8z")
            .expect("exception-lowering regression should execute")
            .value
    }

    fn lower_and_execute_deferred_source_bd_6pvhn(source: &str) -> (Ir1Module, Ir3Module, Value) {
        let tree = CanonicalEs2020Parser
            .parse(source, ParseGoal::Script)
            .expect("deferred-operation regression source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd_6pvhn.js");
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("deferred-operation regression should lower to IR1")
            .module;
        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("deferred-operation regression should lower to IR2")
            .module;
        let module = lower_ir2_to_ir3(&ir2)
            .expect("deferred-operation regression should lower to IR3")
            .module;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        let value = QuickJsLane::with_config(config)
            .execute(&module, "trace-bd-6pvhn")
            .expect("deferred-operation regression should execute")
            .value;
        (ir1, module, value)
    }

    // Source Promise jobs and async functions share the executable pipeline;
    // tests/async_source.rs covers suspension, resumption and completion.

    fn deferred_ir1_body_bd_6pvhn<'a>(ir1: &'a Ir1Module, name: &str) -> &'a [Ir1Op] {
        ir1.ops
            .iter()
            .find_map(|op| match op {
                Ir1Op::DeclareFunction {
                    name: function_name,
                    body_ops,
                    ..
                } if function_name == name => Some(body_ops.as_slice()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing IR1 deferred body for {name}"))
    }

    fn deferred_ir3_body_bd_6pvhn<'a>(module: &'a Ir3Module, name: &str) -> &'a [Ir3Instruction] {
        let start = module
            .function_table
            .iter()
            .find(|desc| desc.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("missing IR3 deferred body for {name}"))
            .entry as usize;
        let end = module
            .function_table
            .iter()
            .map(|desc| desc.entry as usize)
            .filter(|entry| *entry > start)
            .min()
            .unwrap_or(module.instructions.len());
        &module.instructions[start..end]
    }

    fn malformed_deferred_ir2_bd_6pvhn(body_ops: Vec<Ir1Op>) -> Ir2Module {
        let mut ir1 = Ir1Module::new(
            ContentHash::compute(b"malformed-deferred-ir0"),
            "bd_6pvhn_malformed.js",
        );
        ir1.ops.push(Ir1Op::DeclareFunction {
            name: "outer".to_string(),
            binding_id: 0,
            param_names: Vec::new(),
            body_ops,
            free_vars: Vec::new(),
            free_var_ids: Vec::new(),
            free_var_outer_ids: Vec::new(),
            local_lexical_bindings: None,
            is_generator: false,
            rest_param_index: None,
        });
        lower_ir1_to_ir2(&ir1)
            .expect("hand-built deferred IR1 should reach IR2 validation")
            .module
    }

    #[test]
    fn lower_ir0_to_ir1_emits_witness_and_scope() {
        let ir0 = script_ir0();
        let result = lower_ir0_to_ir1(&ir0).expect("IR0->IR1 should succeed");

        assert_eq!(result.witness.pass_id, "ir0_to_ir1");
        assert_eq!(result.module.header.level, IrLevel::Ir1);
        assert_eq!(result.module.scopes.len(), 1);
        assert!(!result.module.ops.is_empty());
        assert!(
            result
                .witness
                .invariant_checks
                .iter()
                .all(|check| check.passed)
        );
    }

    #[test]
    fn unbound_symbol_global_materializes_first_class_factory_bd_n8eta_4_3() {
        let ir1 = lower_source_to_ir1_bd_n8eta_4_3(
            "const factory = Symbol; const value = factory('description'); value;",
        );

        assert_eq!(
            host_calls_bd_n8eta_4_3(&ir1.ops),
            vec![("builtin:SymbolFunction", 0)]
        );
    }

    #[test]
    fn static_symbol_object_and_reflect_calls_lower_explicitly_bd_n8eta_4_3() {
        let ir1 = lower_source_to_ir1_bd_n8eta_4_3(
            "Symbol.for('first');\
             Symbol.keyFor(Symbol.for('second'));\
             Object.entries({});\
             Object.assign({}, {});\
             Object.getOwnPropertyNames({});\
             Object.getOwnPropertySymbols({});\
             Reflect.ownKeys({});",
        );

        assert_eq!(
            host_calls_bd_n8eta_4_3(&ir1.ops),
            vec![
                ("builtin:SymbolFor", 1),
                ("builtin:SymbolFor", 1),
                ("builtin:SymbolKeyFor", 1),
                ("builtin:ObjectEntries", 1),
                ("builtin:ObjectAssign", 2),
                ("builtin:ObjectGetOwnPropertyNames", 1),
                ("builtin:ObjectGetOwnPropertySymbols", 1),
                ("builtin:ReflectOwnKeys", 1),
            ]
        );
    }

    #[test]
    fn well_known_symbol_member_reads_lower_explicitly_bd_n8eta_4_3() {
        let ir1 = lower_source_to_ir1_bd_n8eta_4_3(
            "Symbol.iterator;\
             Symbol['toPrimitive'];\
             Symbol.hasInstance;\
             Symbol['toStringTag'];\
             Symbol.species;\
             Symbol['isConcatSpreadable'];\
             Symbol.unscopables;\
             Symbol['asyncIterator'];\
             Symbol.match;\
             Symbol['matchAll'];\
             Symbol.replace;\
             Symbol['search'];\
             Symbol.split;",
        );

        assert_eq!(
            host_calls_bd_n8eta_4_3(&ir1.ops),
            vec![
                ("builtin:SymbolIterator", 0),
                ("builtin:SymbolToPrimitive", 0),
                ("builtin:SymbolHasInstance", 0),
                ("builtin:SymbolToStringTag", 0),
                ("builtin:SymbolSpecies", 0),
                ("builtin:SymbolIsConcatSpreadable", 0),
                ("builtin:SymbolUnscopables", 0),
                ("builtin:SymbolAsyncIterator", 0),
                ("builtin:SymbolMatch", 0),
                ("builtin:SymbolMatchAll", 0),
                ("builtin:SymbolReplace", 0),
                ("builtin:SymbolSearch", 0),
                ("builtin:SymbolSplit", 0),
            ]
        );
    }

    #[test]
    fn captured_lexical_globals_shadow_symbol_object_and_reflect_lowering_bd_n8eta_4_3() {
        let ir1 = lower_source_to_ir1_bd_n8eta_4_3(
            "const Symbol = { for: 1, iterator: 2 };\
             const Object = { entries: 3, getOwnPropertySymbols: 4 };\
             const Reflect = { ownKeys: 5 };\
             function read() {\
                 Symbol.for('value');\
                 Object.entries({});\
                 Object.getOwnPropertySymbols({});\
                 Reflect.ownKeys({});\
                 return Symbol.iterator;\
             }\
             read();",
        );

        assert!(host_calls_bd_n8eta_4_3(&ir1.ops).is_empty());
    }

    #[test]
    fn console_member_calls_lower_to_existing_hostcalls_bd_lmchj() {
        let ir1 = lower_source_to_ir1_bd_n8eta_4_3(
            "console.log('alpha', 7);\
             console['error']('bad');\
             console.warn();\
             console.info(true);",
        );

        assert_eq!(
            host_calls_bd_n8eta_4_3(&ir1.ops),
            vec![
                ("console:log", 2),
                ("console:error", 1),
                ("console:warn", 0),
                ("console:info", 1),
            ]
        );
    }

    #[test]
    fn console_lowering_fails_closed_for_shadowed_dynamic_and_unknown_members_bd_lmchj() {
        let shadowed = lower_source_to_ir1_bd_n8eta_4_3(
            "const console = { log: function(value) { return value; } };\
             function invoke() { return console.log(7); }\
             invoke();",
        );
        assert!(host_calls_bd_n8eta_4_3(&shadowed.ops).is_empty());
        let (_, _, shadowed_value) = lower_and_execute_deferred_source_bd_6pvhn(
            "const console = { log: function(value) { return value; } };\
             function invoke() { return console.log(7); }\
             invoke();",
        );
        assert_eq!(shadowed_value, Value::Int(7));

        let unsupported = lower_source_to_ir1_bd_n8eta_4_3(
            "const method = 'log';\
             console[method]('dynamic');\
             console.debug('unknown');",
        );
        assert!(host_calls_bd_n8eta_4_3(&unsupported.ops).is_empty());
    }

    #[test]
    fn console_source_executes_through_capture_only_core_hostcalls_bd_lmchj() {
        let tree = CanonicalEs2020Parser
            .parse(
                "console.log('alpha', 7);\
                 console['error']('bad');\
                 console.warn();\
                 console.info(true);",
                ParseGoal::Script,
            )
            .expect("console regression source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd_lmchj_console.js");
        let module = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-bd-lmchj", "decision-bd-lmchj", "policy-bd-lmchj"),
        )
        .expect("console regression source should lower through IR3")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        let result = QuickJsLane::with_config(config)
            .execute(&module, "trace-bd-lmchj")
            .expect("console regression source should execute");

        assert_eq!(result.console_output.len(), 4);
        assert_eq!(result.console_output[0].level, ConsoleLevel::Log);
        assert_eq!(result.console_output[0].message, "alpha 7");
        assert_eq!(result.console_output[1].level, ConsoleLevel::Error);
        assert_eq!(result.console_output[1].message, "bad");
        assert_eq!(result.console_output[2].level, ConsoleLevel::Warn);
        assert_eq!(result.console_output[2].message, "");
        assert_eq!(result.console_output[3].level, ConsoleLevel::Info);
        assert_eq!(result.console_output[3].message, "true");
        assert_eq!(result.value, Value::Undefined);
    }

    #[test]
    fn lower_ir1_to_ir2_collects_capabilities_deterministically() {
        let ir0 = script_ir0();
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("IR0->IR1 should succeed")
            .module;
        let result = lower_ir1_to_ir2(&ir1).expect("IR1->IR2 should succeed");

        assert_eq!(result.witness.pass_id, "ir1_to_ir2");
        assert_eq!(result.module.header.level, IrLevel::Ir2);
        assert!(
            result
                .witness
                .invariant_checks
                .iter()
                .all(|check| check.passed)
        );
        assert!(
            result
                .witness
                .invariant_checks
                .iter()
                .any(|check| check.name == "ir2_static_flow_coverage_ratio")
        );
    }

    #[test]
    fn lower_ir1_to_ir2_zero_flow_ops_reports_zero_static_coverage() {
        let ir1 = Ir1Module::new(ContentHash::compute(b"zero-flow-ir0"), "zero_flow.js");
        let result = lower_ir1_to_ir2(&ir1).expect("IR1->IR2 should succeed");
        let coverage = result
            .witness
            .invariant_checks
            .iter()
            .find(|check| check.name == "ir2_static_flow_coverage_ratio")
            .expect("coverage check should be present");

        assert!(coverage.passed);
        assert!(coverage.detail.contains("static_coverage_millionths=0"));
        assert!(coverage.detail.contains("total_flow_ops=0"));
    }

    #[test]
    fn lower_ir2_to_ir3_produces_exec_instructions() {
        let ir0 = script_ir0();
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("IR0->IR1 should succeed")
            .module;
        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("IR1->IR2 should succeed")
            .module;
        let result = lower_ir2_to_ir3(&ir2).expect("IR2->IR3 should succeed");

        assert_eq!(result.witness.pass_id, "ir2_to_ir3");
        assert_eq!(result.module.header.level, IrLevel::Ir3);
        assert!(!result.module.instructions.is_empty());
        assert!(matches!(
            result.module.instructions.last(),
            Some(Ir3Instruction::Halt)
        ));
        assert!(
            result
                .witness
                .invariant_checks
                .iter()
                .all(|check| check.passed)
        );
    }

    #[test]
    fn lower_ir2_to_ir3_resolves_jump_if_falsy_targets() {
        let mut ir2 = Ir2Module::new(ContentHash::compute(b"jump-if-falsy"), "jump_if_falsy.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::LoadLiteral {
                value: Ir1Literal::Boolean(false),
            },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::JumpIfFalsy { label_id: 7 },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(1),
            },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::Return,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::Label { id: 7 },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(2),
            },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::Return,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });

        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("IR2->IR3 should resolve conditional control-flow")
            .module;

        // The condition value (`LoadBool false`) lands in register 1, not 0:
        // module-level binding/temporary allocation starts at register 1 because
        // r0 is reserved for the script completion value (bd-fqlfw.2.11.1). The
        // jump TARGETS (instruction indices 3 and 5) are unaffected by register
        // numbering. (bd-7duxc: this assertion's `cond: 0` was stale after the
        // register-0 reservation landed.)
        assert!(matches!(
            ir3.instructions.get(1),
            Some(Ir3Instruction::JumpIf { cond: 1, target: 3 })
        ));
        assert!(matches!(
            ir3.instructions.get(2),
            Some(Ir3Instruction::Jump { target: 5 })
        ));
        assert!(
            ir3.instructions
                .iter()
                .all(|instruction| match instruction {
                    Ir3Instruction::Jump { target }
                    | Ir3Instruction::JumpIf { target, .. }
                    | Ir3Instruction::JumpIfNullish { target, .. } => {
                        *target != 0
                    }
                    _ => true,
                })
        );
    }

    #[test]
    fn lower_ir2_to_ir3_rejects_missing_jump_labels() {
        let mut ir2 = Ir2Module::new(ContentHash::compute(b"missing-label"), "missing_label.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::Jump { label_id: 42 },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });

        let err = lower_ir2_to_ir3(&ir2).expect_err("missing label should fail closed");
        assert_eq!(
            err,
            LoweringPipelineError::InvariantViolation {
                detail: "lowered control-flow references missing label",
            }
        );
    }

    #[test]
    fn lower_ir2_to_ir3_call_fails_closed_when_callee_missing() {
        // A `Call` needs `arg_count + 1` stack slots (the args plus the callee).
        // With an empty value stack, even `arg_count == 0` must fail closed on
        // the absent callee rather than silently defaulting it to register 0.
        let mut ir2 = Ir2Module::new(ContentHash::compute(b"call-underflow"), "call_underflow.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::Call { arg_count: 0 },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });

        let err = lower_ir2_to_ir3(&ir2).expect_err("missing callee should fail closed");
        assert_eq!(
            err,
            LoweringPipelineError::InvariantViolation {
                detail: "Value stack underflow in Call",
            }
        );
    }

    #[test]
    fn lower_ir2_to_ir3_call_method_fails_closed_on_underflow() {
        // A `CallMethod` needs `arg_count + 2` stack slots (the args plus the
        // receiver and the callee). An empty stack must fail closed instead of
        // popping defaulted register-0 values for the receiver and callee.
        let mut ir2 = Ir2Module::new(
            ContentHash::compute(b"call-method-underflow"),
            "call_method_underflow.js",
        );
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::CallMethod { arg_count: 0 },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });

        let err = lower_ir2_to_ir3(&ir2).expect_err("missing receiver/callee should fail closed");
        assert_eq!(
            err,
            LoweringPipelineError::InvariantViolation {
                detail: "Value stack underflow in CallMethod",
            }
        );
    }

    #[test]
    fn lower_ir2_to_ir3_emits_begin_try_end_try_instructions() {
        let mut ir2 = Ir2Module::new(ContentHash::compute(b"begin-try"), "begin_try.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::BeginTry {
                catch_label: 1,
                finally_label: None,
            },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(9),
            },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::EndTry,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::Label { id: 1 },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::Return,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });

        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("IR2->IR3 should emit BeginTry/EndTry instructions")
            .module;

        assert!(matches!(
            ir3.instructions.first(),
            Some(Ir3Instruction::BeginTry { .. })
        ));
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EndTry))
        );
        // Catch label should produce an EnterCatch instruction
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EnterCatch { .. }))
        );
    }

    #[test]
    fn dynamic_hostcall_paths_insert_runtime_ifc_guard() {
        let mut ir1 = Ir1Module::new(ContentHash::compute(b"flow-ir0"), "dynamic_flow.js");
        ir1.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::String("secret_token".into()),
        });
        ir1.ops.push(Ir1Op::HostCall {
            capability: "hostcall.invoke".to_string(),
            arg_count: 1,
        });
        ir1.ops.push(Ir1Op::Return);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("IR1->IR2 should succeed")
            .module;
        let call_op = ir2
            .ops
            .iter()
            .find(|op| matches!(op.inner, Ir1Op::HostCall { .. }))
            .expect("hostcall op");
        assert!(
            call_op
                .flow
                .as_ref()
                .expect("flow annotation")
                .declassification_required
        );

        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("IR2->IR3 should succeed")
            .module;
        let hostcall_caps: Vec<&str> = ir3
            .instructions
            .iter()
            .filter_map(|instruction| match instruction {
                Ir3Instruction::HostCall { capability, .. } => Some(capability.0.as_str()),
                _ => None,
            })
            .collect();
        assert!(hostcall_caps.contains(&IFC_RUNTIME_GUARD_CAPABILITY));
        assert!(hostcall_caps.contains(&"hostcall.invoke"));

        let guard_index = ir3
            .instructions
            .iter()
            .position(|instruction| {
                matches!(
                    instruction,
                    Ir3Instruction::HostCall { capability, .. }
                    if capability.0 == IFC_RUNTIME_GUARD_CAPABILITY
                )
            })
            .expect("guard hostcall");
        let invoke_index = ir3
            .instructions
            .iter()
            .position(|instruction| {
                matches!(
                    instruction,
                    Ir3Instruction::HostCall { capability, .. }
                    if capability.0 == "hostcall.invoke"
                )
            })
            .expect("dynamic hostcall");
        assert!(guard_index < invoke_index);
    }

    #[test]
    fn import_module_capability_survives_ir2_to_ir3_bd_iyp3h() {
        let mut ir1 = Ir1Module::new(
            ContentHash::compute(b"module-import-capability"),
            "module_import_capability.js",
        );
        ir1.ops.push(Ir1Op::ImportModule {
            specifier: "./dependency.js".into(),
        });
        ir1.ops.push(Ir1Op::Return);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("ImportModule should lower to IR2")
            .module;
        assert_eq!(
            ir2.required_capabilities,
            vec![CapabilityTag("module.import".to_string())]
        );

        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("ImportModule should lower to IR3")
            .module;
        assert_eq!(
            ir3.required_capabilities,
            vec![CapabilityTag("module.import".to_string())]
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::ImportModule { .. }))
        );
    }

    #[test]
    fn commonjs_first_class_require_declares_module_load_bd_iyp3h() {
        let tree = CanonicalEs2020Parser
            .parse(
                "const load = require; load('./dependency.cjs');",
                ParseGoal::Script,
            )
            .expect("CommonJS source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "entry.cjs");
        let output = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-bd-iyp3h", "decision-bd-iyp3h", "policy-bd-iyp3h"),
        )
        .expect("CommonJS source should lower");

        assert!(
            output
                .ir3
                .required_capabilities
                .iter()
                .any(|capability| capability.0 == "module_load"),
            "first-class CommonJS require must remain visible to policy even without HostCall IR"
        );
    }

    #[test]
    fn nested_dynamic_hostcall_is_guarded_and_accounted_for_in_ir2() {
        let mut ir1 = Ir1Module::new(ContentHash::compute(b"nested-flow-ir0"), "nested_flow.js");
        ir1.ops.push(Ir1Op::DeclareFunction {
            name: "nestedFlow".to_string(),
            binding_id: 0,
            param_names: Vec::new(),
            body_ops: vec![
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::String("secret_token".into()),
                },
                Ir1Op::HostCall {
                    capability: "hostcall.invoke".to_string(),
                    arg_count: 1,
                },
                Ir1Op::Pop,
                Ir1Op::Return,
            ],
            free_vars: Vec::new(),
            free_var_ids: Vec::new(),
            free_var_outer_ids: Vec::new(),
            local_lexical_bindings: None,
            is_generator: false,
            rest_param_index: None,
        });
        ir1.ops.push(Ir1Op::Pop);
        ir1.ops.push(Ir1Op::Return);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("nested dynamic hostcall should lower to IR2")
            .module;
        assert!(
            ir2.required_capabilities
                .iter()
                .any(|capability| capability.0 == "hostcall.invoke")
        );
        let context = LoweringContext::new("nested-trace", "nested-decision", "nested-policy");
        let proof = build_ir2_flow_proof_artifact(&ir2, &context)
            .expect("nested dynamic flow should produce a proof artifact");
        assert!(proof.runtime_checkpoints.iter().any(|entry| {
            entry.op_index == 0
                && entry.capability.as_deref() == Some("hostcall.invoke")
                && entry.reason == "dynamic_capability"
        }));

        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("nested dynamic hostcall should lower to IR3")
            .module;
        let guard_index = ir3
            .instructions
            .iter()
            .position(|instruction| {
                matches!(
                    instruction,
                    Ir3Instruction::HostCall { capability, .. }
                        if capability.0 == IFC_RUNTIME_GUARD_CAPABILITY
                )
            })
            .expect("nested dynamic hostcall must have an IFC guard");
        let invoke_index = ir3
            .instructions
            .iter()
            .position(|instruction| {
                matches!(
                    instruction,
                    Ir3Instruction::HostCall { capability, .. }
                        if capability.0 == "hostcall.invoke"
                )
            })
            .expect("nested dynamic hostcall must be emitted");
        assert!(guard_index < invoke_index);
    }

    #[test]
    fn nested_declassification_hostcall_uses_inferred_function_flow_for_guard() {
        let mut ir1 = Ir1Module::new(
            ContentHash::compute(b"nested-declass-flow-ir0"),
            "nested_declass_flow.js",
        );
        ir1.ops.push(Ir1Op::DeclareFunction {
            name: "nestedDeclassFlow".to_string(),
            binding_id: 0,
            param_names: Vec::new(),
            body_ops: vec![
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::String("secret_token".into()),
                },
                Ir1Op::HostCall {
                    capability: "declassify.audit".to_string(),
                    arg_count: 1,
                },
                Ir1Op::Pop,
                Ir1Op::Return,
            ],
            free_vars: Vec::new(),
            free_var_ids: Vec::new(),
            free_var_outer_ids: Vec::new(),
            local_lexical_bindings: None,
            is_generator: false,
            rest_param_index: None,
        });
        ir1.ops.push(Ir1Op::Pop);
        ir1.ops.push(Ir1Op::Return);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("nested declassification hostcall should lower to IR2")
            .module;
        let context = LoweringContext::new(
            "nested-declass-trace",
            "nested-declass-decision",
            "nested-declass-policy",
        );
        let proof = build_ir2_flow_proof_artifact(&ir2, &context)
            .expect("nested declassification should produce an obligation");
        assert!(proof.required_declassifications.iter().any(|entry| {
            entry.op_index == 0 && entry.capability.as_deref() == Some("declassify.audit")
        }));

        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("nested declassification hostcall should lower to IR3")
            .module;
        let guard_index = ir3
            .instructions
            .iter()
            .position(|instruction| {
                matches!(
                    instruction,
                    Ir3Instruction::HostCall { capability, .. }
                        if capability.0 == IFC_RUNTIME_GUARD_CAPABILITY
                )
            })
            .expect("nested declassification hostcall must have an IFC guard");
        let declassify_index = ir3
            .instructions
            .iter()
            .position(|instruction| {
                matches!(
                    instruction,
                    Ir3Instruction::HostCall { capability, .. }
                        if capability.0 == "declassify.audit"
                )
            })
            .expect("nested declassification hostcall must be emitted");
        assert!(guard_index < declassify_index);
    }

    #[test]
    fn mismatched_function_capture_metadata_fails_closed() {
        let mut ir2 = Ir2Module::new(
            ContentHash::compute(b"mismatched-capture-metadata"),
            "mismatched_capture.js",
        );
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::CreateFunction {
                name: Some("badCapture".to_string()),
                param_names: Vec::new(),
                body_ops: vec![Ir1Op::Return],
                free_vars: vec!["captured".to_string()],
                free_var_ids: Vec::new(),
                free_var_outer_ids: vec![0],
                local_lexical_bindings: None,
                is_generator: false,
                is_arrow: false,
                rest_param_index: None,
            },
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
        });

        let error = lower_ir2_to_ir3(&ir2)
            .expect_err("parallel capture vectors with different lengths must fail closed");
        assert_eq!(
            error,
            LoweringPipelineError::InvariantViolation {
                detail: "Function capture metadata lengths differ",
            }
        );
    }

    #[test]
    fn statically_proven_hostcall_skips_runtime_ifc_guard() {
        let mut ir1 = Ir1Module::new(ContentHash::compute(b"flow-ir0"), "static_flow.js");
        ir1.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::String("hostcall<\"fs.read\">".into()),
        });
        ir1.ops.push(Ir1Op::Return);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("IR1->IR2 should succeed")
            .module;
        let hostcall_op = ir2
            .ops
            .iter()
            .find(|op| matches!(op.effect, EffectBoundary::HostcallEffect))
            .expect("hostcall op");
        let flow = hostcall_op.flow.as_ref().expect("flow annotation");
        assert!(!flow.declassification_required);
        assert_eq!(flow.data_label, Label::Public);

        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("IR2->IR3 should succeed")
            .module;
        let hostcall_caps: Vec<&str> = ir3
            .instructions
            .iter()
            .filter_map(|instruction| match instruction {
                Ir3Instruction::HostCall { capability, .. } => Some(capability.0.as_str()),
                _ => None,
            })
            .collect();
        assert!(hostcall_caps.contains(&"fs.read"));
        assert!(!hostcall_caps.contains(&IFC_RUNTIME_GUARD_CAPABILITY));
    }

    #[test]
    fn ir2_flow_proof_artifact_records_static_proof() {
        let mut ir1 = Ir1Module::new(ContentHash::compute(b"flow-ir0"), "static_flow.js");
        ir1.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::String("hostcall<\"fs.read\">".into()),
        });
        ir1.ops.push(Ir1Op::Return);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("IR1->IR2 should succeed")
            .module;
        let context = LoweringContext::new("trace-static", "decision-static", "policy-static");
        let artifact = build_ir2_flow_proof_artifact(&ir2, &context)
            .expect("static flow artifact should succeed");

        assert!(artifact.denied_flows.is_empty());
        assert!(artifact.required_declassifications.is_empty());
        assert!(artifact.runtime_checkpoints.is_empty());
        assert!(
            artifact
                .proved_flows
                .iter()
                .any(|entry| entry.proof_method == ProofMethod::StaticAnalysis
                    && entry.capability.as_deref() == Some("fs.read"))
        );
        assert!(artifact.artifact_id.starts_with("sha256:"));
    }

    #[test]
    fn ir2_flow_proof_artifact_records_dynamic_runtime_checkpoint() {
        let mut ir1 = Ir1Module::new(ContentHash::compute(b"flow-ir0"), "dynamic_flow.js");
        ir1.ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::String("secret_token".into()),
        });
        ir1.ops.push(Ir1Op::HostCall {
            capability: "hostcall.invoke".to_string(),
            arg_count: 1,
        });
        ir1.ops.push(Ir1Op::Return);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("IR1->IR2 should succeed")
            .module;
        let context = LoweringContext::new("trace-dyn", "decision-dyn", "policy-dyn");
        let artifact = build_ir2_flow_proof_artifact(&ir2, &context)
            .expect("dynamic flow artifact should succeed");

        assert!(artifact.denied_flows.is_empty());
        assert!(artifact.proved_flows.is_empty());
        assert!(artifact.required_declassifications.is_empty());
        assert_eq!(artifact.runtime_checkpoints.len(), 1);
        assert_eq!(artifact.runtime_checkpoints[0].reason, "dynamic_capability");
        assert_eq!(
            artifact.runtime_checkpoints[0].capability.as_deref(),
            Some("hostcall.invoke")
        );
    }

    #[test]
    fn ir2_flow_proof_artifact_detects_required_declassification() {
        let mut ir2 = Ir2Module::new(ContentHash::compute(b"ir1"), "declass_fixture.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::HostCall {
                capability: "declassify.audit".to_string(),
                arg_count: 1,
            },
            effect: EffectBoundary::HostcallEffect,
            required_capability: Some(CapabilityTag("declassify.audit".to_string())),
            flow: Some(FlowAnnotation {
                data_label: Label::Secret,
                sink_clearance: Label::Public,
                declassification_required: true,
            }),
        });

        let context = LoweringContext::new("trace-declass", "decision-declass", "policy-declass");
        let artifact = build_ir2_flow_proof_artifact(&ir2, &context)
            .expect("declassification route should be tracked");

        assert!(artifact.denied_flows.is_empty());
        assert!(artifact.proved_flows.is_empty());
        assert_eq!(artifact.required_declassifications.len(), 1);
        assert_eq!(
            artifact.required_declassifications[0].obligation_id,
            "declass-op-0"
        );
        assert_eq!(
            artifact.required_declassifications[0].decision_contract_id,
            "decision-declass"
        );
        assert_eq!(
            artifact.required_declassifications[0]
                .declassification_route_ref
                .as_deref(),
            Some("declassify.audit")
        );
        assert!(artifact.required_declassifications[0].requires_operator_approval);
        assert!(artifact.required_declassifications[0].receipt_linkage_required);
        assert_eq!(
            artifact.required_declassifications[0].replay_command_hint,
            REQUIRED_DECLASSIFICATION_REPLAY_COMMAND_HINT
        );
        assert!(
            !artifact.required_declassifications[0]
                .replay_command_hint
                .contains("--obligation")
        );
    }

    #[test]
    fn ir2_flow_proof_artifact_keeps_distinct_obligation_ids_for_repeated_matching_flows() {
        let mut ir2 = Ir2Module::new(ContentHash::compute(b"ir1"), "declass_repeat_fixture.js");
        for _ in 0..2 {
            ir2.ops.push(Ir2Op {
                inner: Ir1Op::HostCall {
                    capability: "declassify.audit".to_string(),
                    arg_count: 1,
                },
                effect: EffectBoundary::HostcallEffect,
                required_capability: Some(CapabilityTag("declassify.audit".to_string())),
                flow: Some(FlowAnnotation {
                    data_label: Label::Secret,
                    sink_clearance: Label::Public,
                    declassification_required: true,
                }),
            });
        }

        let context = LoweringContext::new("trace-repeat", "decision-repeat", "policy-repeat");
        let artifact = build_ir2_flow_proof_artifact(&ir2, &context)
            .expect("repeated declassification routes should be tracked independently");

        assert!(artifact.denied_flows.is_empty());
        assert!(artifact.proved_flows.is_empty());
        assert_eq!(artifact.required_declassifications.len(), 2);
        assert_eq!(
            artifact.required_declassifications[0].obligation_id,
            "declass-op-0"
        );
        assert_eq!(
            artifact.required_declassifications[1].obligation_id,
            "declass-op-1"
        );
        assert_eq!(artifact.required_declassifications[0].op_index, 0);
        assert_eq!(artifact.required_declassifications[1].op_index, 1);
    }

    #[test]
    fn ir2_flow_proof_artifact_rejects_unauthorized_static_flow() {
        let mut ir2 = Ir2Module::new(ContentHash::compute(b"ir1"), "denied_fixture.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::HostCall {
                capability: "fs.write".to_string(),
                arg_count: 1,
            },
            effect: EffectBoundary::HostcallEffect,
            required_capability: Some(CapabilityTag("fs.write".to_string())),
            flow: Some(FlowAnnotation {
                data_label: Label::Secret,
                sink_clearance: Label::Public,
                declassification_required: true,
            }),
        });

        let context = LoweringContext::new("trace-deny", "decision-deny", "policy-deny");
        let err = build_ir2_flow_proof_artifact(&ir2, &context).expect_err("must fail closed");

        match err {
            LoweringPipelineError::UnauthorizedFlow {
                op_index,
                source_label,
                sink_clearance,
                detail,
            } => {
                assert_eq!(op_index, 0);
                assert_eq!(source_label, Label::Secret);
                assert_eq!(sink_clearance, Label::Public);
                assert!(detail.contains("artifact_id=sha256:"));
                assert!(detail.contains("denied_flow_count=1"));
            }
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn ir2_flow_proof_artifact_is_deterministic() {
        let mut ir2 = Ir2Module::new(ContentHash::compute(b"ir1"), "deterministic_fixture.js");
        ir2.ops.push(Ir2Op {
            inner: Ir1Op::HostCall {
                capability: "declassify.audit".to_string(),
                arg_count: 1,
            },
            effect: EffectBoundary::HostcallEffect,
            required_capability: Some(CapabilityTag("declassify.audit".to_string())),
            flow: Some(FlowAnnotation {
                data_label: Label::Secret,
                sink_clearance: Label::Public,
                declassification_required: true,
            }),
        });

        let context = LoweringContext::new("trace-det", "decision-det", "policy-det");
        let first = build_ir2_flow_proof_artifact(&ir2, &context).expect("first");
        let second = build_ir2_flow_proof_artifact(&ir2, &context).expect("second");

        assert_eq!(first, second);
        let first_json = serde_json::to_string(&first).unwrap();
        let second_json = serde_json::to_string(&second).unwrap();
        assert_eq!(first_json, second_json);
    }

    #[test]
    fn pipeline_output_includes_flow_proof_artifact() {
        let ir0 = script_ir0();
        let context =
            LoweringContext::new("trace-artifact", "decision-artifact", "policy-artifact");
        let output = lower_ir0_to_ir3(&ir0, &context).expect("pipeline should succeed");

        assert_eq!(
            output.ir2_flow_proof_artifact.schema_version,
            IFC_FLOW_PROOF_SCHEMA_VERSION
        );
        assert!(
            output
                .ir2_flow_proof_artifact
                .artifact_id
                .starts_with("sha256:")
        );
    }

    #[test]
    fn pipeline_emits_structured_events_with_governance_fields() {
        let ir0 = script_ir0();
        let context = LoweringContext::new("trace-a", "decision-a", "policy-a");
        let output = lower_ir0_to_ir3(&ir0, &context).expect("pipeline should succeed");

        assert_eq!(output.events.len(), 4);
        assert!(output.events.iter().all(|event| {
            !event.trace_id.is_empty()
                && !event.decision_id.is_empty()
                && !event.policy_id.is_empty()
                && !event.component.is_empty()
                && !event.event.is_empty()
                && !event.outcome.is_empty()
        }));
        assert!(
            output
                .events
                .iter()
                .any(|event| event.event == "ir2_flow_check_completed")
        );
        assert_eq!(output.witnesses.len(), 3);
        assert_eq!(output.isomorphism_ledger.len(), 3);
    }

    #[test]
    fn pipeline_is_deterministic_for_identical_input() {
        let ir0 = script_ir0();
        let context = LoweringContext::new("trace-b", "decision-b", "policy-b");
        let first = lower_ir0_to_ir3(&ir0, &context).expect("first run should succeed");
        let second = lower_ir0_to_ir3(&ir0, &context).expect("second run should succeed");

        assert_eq!(first.ir1.content_hash(), second.ir1.content_hash());
        assert_eq!(first.ir2.content_hash(), second.ir2.content_hash());
        assert_eq!(first.ir3.content_hash(), second.ir3.content_hash());
        assert_eq!(first.witnesses, second.witnesses);
        assert_eq!(first.isomorphism_ledger, second.isomorphism_ledger);
    }

    #[test]
    fn empty_ir0_body_fails_deterministically() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: Vec::new(),
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "empty.js");
        let error = lower_ir0_to_ir1(&ir0).expect_err("empty IR0 should fail");
        assert_eq!(error, LoweringPipelineError::EmptyIr0Body);
    }

    // ================================================================
    // Additional coverage tests
    // ================================================================

    // -- LoweringContext --

    #[test]
    fn lowering_context_new() {
        let ctx = LoweringContext::new("trace-1", "decision-1", "policy-1");
        assert_eq!(ctx.trace_id, "trace-1");
        assert_eq!(ctx.decision_id, "decision-1");
        assert_eq!(ctx.policy_id, "policy-1");
    }

    #[test]
    fn lowering_context_serde_roundtrip() {
        let ctx = LoweringContext::new("t", "d", "p");
        let json = serde_json::to_string(&ctx).unwrap();
        let parsed: LoweringContext = serde_json::from_str(&json).unwrap();
        assert_eq!(ctx, parsed);
    }

    // -- LoweringEvent serde --

    #[test]
    fn lowering_event_serde_roundtrip() {
        let event = LoweringEvent {
            trace_id: "t".to_string(),
            decision_id: "d".to_string(),
            policy_id: "p".to_string(),
            component: "lowering_pipeline".to_string(),
            event: "test".to_string(),
            outcome: "pass".to_string(),
            error_code: Some("FE-LOWER-0001".to_string()),
        };
        let json = serde_json::to_string(&event).unwrap();
        let parsed: LoweringEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(event, parsed);
    }

    // -- InvariantCheck serde --

    #[test]
    fn invariant_check_serde_roundtrip() {
        let check = InvariantCheck {
            name: "test_check".to_string(),
            passed: true,
            detail: "detail".to_string(),
        };
        let json = serde_json::to_string(&check).unwrap();
        let parsed: InvariantCheck = serde_json::from_str(&json).unwrap();
        assert_eq!(check, parsed);
    }

    // -- PassWitness serde --

    #[test]
    fn pass_witness_serde_roundtrip() {
        let witness = PassWitness {
            pass_id: "ir0_to_ir1".to_string(),
            input_hash: "sha256:abc".to_string(),
            output_hash: "sha256:def".to_string(),
            rollback_token: "sha256:abc".to_string(),
            invariant_checks: vec![InvariantCheck {
                name: "check1".to_string(),
                passed: true,
                detail: "ok".to_string(),
            }],
        };
        let json = serde_json::to_string(&witness).unwrap();
        let parsed: PassWitness = serde_json::from_str(&json).unwrap();
        assert_eq!(witness, parsed);
    }

    // -- IsomorphismLedgerEntry serde --

    #[test]
    fn isomorphism_ledger_entry_serde_roundtrip() {
        let entry = IsomorphismLedgerEntry {
            pass_id: "ir1_to_ir2".to_string(),
            input_hash: "sha256:123".to_string(),
            output_hash: "sha256:456".to_string(),
            input_op_count: 10,
            output_op_count: 15,
        };
        let json = serde_json::to_string(&entry).unwrap();
        let parsed: IsomorphismLedgerEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(entry, parsed);
    }

    // -- FlowInferenceMetrics --

    #[test]
    fn flow_inference_metrics_zero_ops_returns_zero() {
        let metrics = FlowInferenceMetrics {
            total_flow_ops: 0,
            static_proven_ops: 0,
            runtime_check_ops: 0,
        };
        assert_eq!(metrics.static_coverage_millionths(), 0);
    }

    #[test]
    fn flow_inference_metrics_all_static() {
        let metrics = FlowInferenceMetrics {
            total_flow_ops: 10,
            static_proven_ops: 10,
            runtime_check_ops: 0,
        };
        assert_eq!(metrics.static_coverage_millionths(), 1_000_000);
    }

    #[test]
    fn flow_inference_metrics_half_static() {
        let metrics = FlowInferenceMetrics {
            total_flow_ops: 10,
            static_proven_ops: 5,
            runtime_check_ops: 5,
        };
        assert_eq!(metrics.static_coverage_millionths(), 500_000);
    }

    #[test]
    fn flow_inference_metrics_one_of_many_static() {
        let metrics = FlowInferenceMetrics {
            total_flow_ops: 8,
            static_proven_ops: 1,
            runtime_check_ops: 7,
        };
        assert_eq!(metrics.static_coverage_millionths(), 125_000);
    }

    #[test]
    fn flow_inference_metrics_none_static() {
        let metrics = FlowInferenceMetrics {
            total_flow_ops: 4,
            static_proven_ops: 0,
            runtime_check_ops: 4,
        };
        assert_eq!(metrics.static_coverage_millionths(), 0);
    }

    // -- extract_hostcall_capability --

    #[test]
    fn extract_hostcall_capability_valid() {
        assert_eq!(
            extract_hostcall_capability("hostcall<\"fs.read\">"),
            Some("fs.read".to_string())
        );
    }

    #[test]
    fn extract_hostcall_capability_embedded() {
        assert_eq!(
            extract_hostcall_capability("something hostcall<\"net.write\"> more"),
            Some("net.write".to_string())
        );
    }

    #[test]
    fn extract_hostcall_capability_accepts_parser_preserved_escape_form() {
        assert_eq!(
            extract_hostcall_capability(r#"hostcall<\"net.write\">"#),
            Some("net.write".to_string())
        );
    }

    #[test]
    fn extract_hostcall_capability_no_marker() {
        assert_eq!(extract_hostcall_capability("plain string"), None);
    }

    #[test]
    fn extract_hostcall_capability_empty_capability() {
        assert_eq!(extract_hostcall_capability("hostcall<\"\">"), None);
    }

    #[test]
    fn extract_hostcall_capability_whitespace_only() {
        assert_eq!(extract_hostcall_capability("hostcall<\"   \">"), None);
    }

    #[test]
    fn extract_hostcall_capability_missing_close() {
        assert_eq!(extract_hostcall_capability("hostcall<\"fs.read"), None);
    }

    // -- sink_clearance_from_capability --

    #[test]
    fn sink_clearance_hostcall_invoke() {
        assert_eq!(
            sink_clearance_from_capability("hostcall.invoke"),
            Label::Internal
        );
    }

    #[test]
    fn sink_clearance_network_capabilities() {
        assert_eq!(sink_clearance_from_capability("net.write"), Label::Public);
        assert_eq!(sink_clearance_from_capability("net_connect"), Label::Public);
        assert_eq!(
            sink_clearance_from_capability("network.send"),
            Label::Public
        );
        assert_eq!(
            sink_clearance_from_capability("process.spawn"),
            Label::Public
        );
        assert_eq!(
            sink_clearance_from_capability("process_exec"),
            Label::Public
        );
        assert_eq!(
            sink_clearance_from_capability("spawn_worker"),
            Label::Public
        );
    }

    #[test]
    fn sink_clearance_credential_capabilities() {
        assert_eq!(
            sink_clearance_from_capability("credential.read"),
            Label::TopSecret
        );
        assert_eq!(
            sink_clearance_from_capability("key_material.derive"),
            Label::TopSecret
        );
    }

    #[test]
    fn sink_clearance_secret_capabilities() {
        assert_eq!(sink_clearance_from_capability("read_secret"), Label::Secret);
        assert_eq!(
            sink_clearance_from_capability("token.validate"),
            Label::Secret
        );
        assert_eq!(
            sink_clearance_from_capability("api_key.fetch"),
            Label::Secret
        );
    }

    #[test]
    fn sink_clearance_fs_capabilities() {
        assert_eq!(sink_clearance_from_capability("fs.read"), Label::Internal);
        assert_eq!(sink_clearance_from_capability("fs.write"), Label::Internal);
    }

    #[test]
    fn sink_clearance_import_capabilities() {
        assert_eq!(
            sink_clearance_from_capability("module.import"),
            Label::Internal
        );
        assert_eq!(
            sink_clearance_from_capability("import.resolve"),
            Label::Internal
        );
    }

    #[test]
    fn sink_clearance_declassify() {
        assert_eq!(
            sink_clearance_from_capability("declassify.check"),
            Label::Public
        );
    }

    #[test]
    fn sink_clearance_unknown_defaults_internal() {
        assert_eq!(sink_clearance_from_capability("custom.op"), Label::Internal);
    }

    // -- classify_ir1_op --

    #[test]
    fn classify_import_module() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::ImportModule {
            specifier: "mod".into(),
        });
        assert_eq!(effect, EffectBoundary::ReadEffect);
        assert!(cap.is_some());
        assert_eq!(cap.unwrap().0, "module.import");
        assert!(flow.is_some());
    }

    #[test]
    fn classify_call() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::Call { arg_count: 1 });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_await() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::Await);
        assert_eq!(effect, EffectBoundary::ReadEffect);
        assert!(cap.is_none());
        assert!(flow.is_some());
    }

    #[test]
    fn classify_load_literal_string_hostcall() {
        let (effect, cap, _flow) = classify_ir1_op(&Ir1Op::LoadLiteral {
            value: Ir1Literal::String("hostcall<\"fs.read\">".into()),
        });
        assert_eq!(effect, EffectBoundary::HostcallEffect);
        assert!(cap.is_some());
        assert_eq!(cap.unwrap().0, "fs.read");
    }

    #[test]
    fn classify_load_literal_string_plain() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::LoadLiteral {
            value: Ir1Literal::String("hello".into()),
        });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_load_literal_integer() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::LoadLiteral {
            value: Ir1Literal::Integer(42),
        });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_load_literal_boolean() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::LoadLiteral {
            value: Ir1Literal::Boolean(true),
        });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_load_literal_null() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::LoadLiteral {
            value: Ir1Literal::Null,
        });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_load_literal_undefined() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::LoadLiteral {
            value: Ir1Literal::Undefined,
        });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_load_binding() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::LoadBinding { binding_id: 0 });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_store_binding() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::StoreBinding { binding_id: 0 });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_export_binding() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::ExportBinding {
            name: "foo".to_string(),
            binding_id: 0,
        });
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_return() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::Return);
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_nop() {
        let (effect, cap, flow) = classify_ir1_op(&Ir1Op::Nop);
        assert_eq!(effect, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    // -- push_constant dedup --

    #[test]
    fn push_constant_deduplicates() {
        let mut pool = Vec::new();
        let idx1 = push_constant(&mut pool, "hello");
        let idx2 = push_constant(&mut pool, "world");
        let idx3 = push_constant(&mut pool, "hello");
        assert_eq!(idx1, 0);
        assert_eq!(idx2, 1);
        assert_eq!(idx3, 0); // dedup
        assert_eq!(pool.len(), 2);
    }

    // -- lower_literal_to_ir3 --

    #[test]
    fn lower_literal_string_to_ir3() {
        let mut instructions = Vec::new();
        let mut pool = Vec::new();
        lower_literal_to_ir3(
            &Ir1Literal::String("hello".into()),
            0,
            &mut instructions,
            &mut pool,
        );
        assert_eq!(instructions.len(), 1);
        assert!(matches!(
            instructions[0],
            Ir3Instruction::LoadStr {
                dst: 0,
                pool_index: 0
            }
        ));
        assert_eq!(pool, vec!["hello"]);
    }

    #[test]
    fn lower_literal_integer_to_ir3() {
        let mut instructions = Vec::new();
        let mut pool = Vec::new();
        lower_literal_to_ir3(&Ir1Literal::Integer(99), 1, &mut instructions, &mut pool);
        assert_eq!(instructions.len(), 1);
        assert!(matches!(
            instructions[0],
            Ir3Instruction::LoadInt { dst: 1, value: 99 }
        ));
        assert!(pool.is_empty());
    }

    #[test]
    fn lower_literal_boolean_to_ir3() {
        let mut instructions = Vec::new();
        let mut pool = Vec::new();
        lower_literal_to_ir3(&Ir1Literal::Boolean(true), 2, &mut instructions, &mut pool);
        assert_eq!(instructions.len(), 1);
        assert!(matches!(
            instructions[0],
            Ir3Instruction::LoadBool {
                dst: 2,
                value: true
            }
        ));
    }

    #[test]
    fn lower_literal_null_to_ir3() {
        let mut instructions = Vec::new();
        let mut pool = Vec::new();
        lower_literal_to_ir3(&Ir1Literal::Null, 3, &mut instructions, &mut pool);
        assert_eq!(instructions.len(), 1);
        assert!(matches!(
            instructions[0],
            Ir3Instruction::LoadNull { dst: 3 }
        ));
    }

    #[test]
    fn lower_literal_undefined_to_ir3() {
        let mut instructions = Vec::new();
        let mut pool = Vec::new();
        lower_literal_to_ir3(&Ir1Literal::Undefined, 4, &mut instructions, &mut pool);
        assert_eq!(instructions.len(), 1);
        assert!(matches!(
            instructions[0],
            Ir3Instruction::LoadUndefined { dst: 4 }
        ));
    }

    // -- flow_requires_runtime_check --

    #[test]
    fn flow_requires_runtime_check_dynamic_capability() {
        let cap = CapabilityTag("hostcall.invoke".to_string());
        assert!(flow_requires_runtime_check(None, &cap));
    }

    #[test]
    fn flow_requires_runtime_check_declassification() {
        let cap = CapabilityTag("fs.read".to_string());
        let annotation = FlowAnnotation {
            data_label: Label::Secret,
            sink_clearance: Label::Public,
            declassification_required: true,
        };
        assert!(flow_requires_runtime_check(Some(&annotation), &cap));
    }

    #[test]
    fn flow_requires_runtime_check_custom_label() {
        let cap = CapabilityTag("fs.read".to_string());
        let annotation = FlowAnnotation {
            data_label: Label::Custom {
                name: "my_label".to_string(),
                level: 50,
            },
            sink_clearance: Label::Internal,
            declassification_required: false,
        };
        assert!(flow_requires_runtime_check(Some(&annotation), &cap));
    }

    #[test]
    fn flow_requires_runtime_check_static_safe() {
        let cap = CapabilityTag("fs.read".to_string());
        let annotation = FlowAnnotation {
            data_label: Label::Internal,
            sink_clearance: Label::Internal,
            declassification_required: false,
        };
        assert!(!flow_requires_runtime_check(Some(&annotation), &cap));
    }

    #[test]
    fn flow_requires_runtime_check_none_flow_static_cap() {
        let cap = CapabilityTag("fs.read".to_string());
        assert!(!flow_requires_runtime_check(None, &cap));
    }

    // -- LoweringPipelineError Display --

    #[test]
    fn lowering_pipeline_error_display_empty_ir0() {
        let err = LoweringPipelineError::EmptyIr0Body;
        assert_eq!(err.to_string(), "IR0 module has no statements");
    }

    #[test]
    fn lowering_pipeline_error_display_ir_contract() {
        let err = LoweringPipelineError::IrContractValidation {
            code: "FE-IR-001".to_string(),
            level: IrLevel::Ir1,
            message: "bad scope".to_string(),
        };
        let display = err.to_string();
        assert!(display.contains("FE-IR-001"));
        assert!(display.contains("bad scope"));
    }

    #[test]
    fn lowering_pipeline_error_display_invariant() {
        let err = LoweringPipelineError::InvariantViolation {
            detail: "duplicate binding IDs in IR1 scope graph",
        };
        assert!(err.to_string().contains("duplicate binding IDs"));
    }

    #[test]
    fn lowering_pipeline_error_display_unsupported_syntax() {
        let err = LoweringPipelineError::UnsupportedSyntax(Box::new(
            UnsupportedSyntaxDiagnostic::from_site(
                ParserGapSiteId::ForInStatementPlaceholder,
                "ir0",
                Some(span()),
            ),
        ));
        let display = err.to_string();
        assert!(display.contains("FE-PARSER-GAP-FOR-IN-0001"));
        assert!(display.contains("lower_ir0_to_ir1.for_in_placeholder"));
    }

    // -- Module lowering with imports --

    #[test]
    fn lower_module_with_import() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![Statement::Import(ImportDeclaration {
                clause: ImportClause::Default {
                    local: "_".to_string(),
                },
                source: "lodash".into(),
                binding: Some("_".to_string()),
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "module_import.mjs");
        let result = lower_ir0_to_ir1(&ir0).expect("should succeed");

        let has_import = result
            .module
            .ops
            .iter()
            .any(|op| matches!(op, Ir1Op::ImportModule { specifier } if specifier == "lodash"));
        assert!(has_import);
        assert_eq!(result.module.scopes[0].kind, ScopeKind::Module);
    }

    #[test]
    fn lowering_keeps_import_and_reexport_exact_sources_distinct_bd_lfq44() {
        let tree = CanonicalEs2020Parser
            .parse(
                r#"import "\uD800"; export {} from "\uDC00""#,
                ParseGoal::Module,
            )
            .expect("exact module sources should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "exact_module_sources.mjs");
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("exact module sources should lower to IR1")
            .module;
        let specifiers: Vec<&JsString> = ir1
            .ops
            .iter()
            .filter_map(|op| match op {
                Ir1Op::ImportModule { specifier } => Some(specifier),
                _ => None,
            })
            .collect();

        assert_eq!(specifiers.len(), 2);
        assert_eq!(specifiers[0].code_units_vec(), vec![0xD800]);
        assert_eq!(specifiers[1].code_units_vec(), vec![0xDC00]);
        assert_ne!(specifiers[0], specifiers[1]);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("exact module sources should lower to IR2")
            .module;
        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("exact module sources should lower to IR3")
            .module;
        assert!(
            ir3.constant_pool
                .iter()
                .any(|value| value.code_units_vec() == vec![0xD800])
        );
        assert!(
            ir3.constant_pool
                .iter()
                .any(|value| value.code_units_vec() == vec![0xDC00])
        );
    }

    #[test]
    fn lower_module_with_default_export() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![
                Statement::VariableDeclaration(VariableDeclaration {
                    kind: VariableDeclarationKind::Const,
                    declarations: vec![VariableDeclarator {
                        pattern: BindingPattern::Identifier("__default_export_0".to_string()),
                        initializer: Some(Expression::NumericLiteral(7)),
                        span: span(),
                    }],
                    span: span(),
                }),
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::Default(Expression::NumericLiteral(42)),
                    span: span(),
                }),
            ],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "default_export.mjs");
        let result = lower_ir0_to_ir1(&ir0).expect("should succeed");

        let has_export = result
            .module
            .ops
            .iter()
            .any(|op| matches!(op, Ir1Op::ExportBinding { name, .. } if name == "default"));
        assert!(has_export);
    }

    #[test]
    fn lower_module_with_named_export() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![
                Statement::VariableDeclaration(VariableDeclaration {
                    kind: VariableDeclarationKind::Const,
                    declarations: vec![VariableDeclarator {
                        pattern: BindingPattern::Identifier("foo".to_string()),
                        initializer: Some(Expression::NumericLiteral(1)),
                        span: span(),
                    }],
                    span: span(),
                }),
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::NamedClause("{ foo as published }".into()),
                    span: span(),
                }),
            ],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "named_export.mjs");
        let result = lower_ir0_to_ir1(&ir0).expect("should succeed");

        let has_export = result
            .module
            .ops
            .iter()
            .any(|op| matches!(op, Ir1Op::ExportBinding { name, .. } if name == "published"));
        assert!(has_export);
    }

    #[test]
    fn lower_module_with_reexport_named_clause() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![Statement::Export(ExportDeclaration {
                kind: ExportKind::NamedClause("{ foo as bar } from \"./dep.js\"".into()),
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "named_reexport.mjs");
        let result = lower_ir0_to_ir1(&ir0).expect("re-export should lower");

        let has_import =
            result.module.ops.iter().any(
                |op| matches!(op, Ir1Op::ImportModule { specifier } if specifier == "./dep.js"),
            );
        assert!(has_import);
        let has_export = result
            .module
            .ops
            .iter()
            .any(|op| matches!(op, Ir1Op::ExportBinding { name, .. } if name == "bar"));
        assert!(has_export);
    }

    #[test]
    fn lower_reexport_uses_cooked_module_source_bd_vltnh() {
        let tree = CanonicalEs2020Parser
            .parse(
                r#"export { foo as bar } from ".\u002Fdep.js""#,
                ParseGoal::Module,
            )
            .expect("escaped re-export source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "named_reexport_escape.mjs");
        let result = lower_ir0_to_ir1(&ir0).expect("escaped re-export should lower");

        assert!(
            result.module.ops.iter().any(
                |op| matches!(op, Ir1Op::ImportModule { specifier } if specifier == "./dep.js")
            )
        );
    }

    #[test]
    fn lower_module_with_named_export_unknown_binding() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![Statement::Export(ExportDeclaration {
                kind: ExportKind::NamedClause("{ bar }".into()),
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "named_unknown.mjs");
        let err = lower_ir0_to_ir1(&ir0).expect_err("undeclared export should fail");
        assert!(matches!(
            err,
            LoweringPipelineError::SemanticViolation(SemanticError {
                code: SemanticErrorCode::UndeclaredExportBinding,
                ..
            })
        ));
    }

    #[test]
    fn lower_module_with_named_export_before_declaration() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::NamedClause("{ foo }".into()),
                    span: span(),
                }),
                Statement::VariableDeclaration(VariableDeclaration {
                    kind: VariableDeclarationKind::Const,
                    declarations: vec![VariableDeclarator {
                        pattern: BindingPattern::Identifier("foo".to_string()),
                        initializer: Some(Expression::NumericLiteral(3)),
                        span: span(),
                    }],
                    span: span(),
                }),
            ],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "named_export_before_decl.mjs");
        let result = lower_ir0_to_ir1(&ir0).expect("forward export should lower");

        let has_export = result
            .module
            .ops
            .iter()
            .any(|op| matches!(op, Ir1Op::ExportBinding { name, .. } if name == "foo"));
        assert!(has_export);
    }

    #[test]
    fn lower_switch_discriminant_internal_binding_avoids_user_name_collision() {
        let ir0 = stmt_ir0(vec![
            Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Let,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::Identifier(
                        "__franken_switch_discriminant_1".to_string(),
                    ),
                    initializer: Some(Expression::NumericLiteral(0)),
                    span: span(),
                }],
                span: span(),
            }),
            Statement::Switch(SwitchStatement {
                discriminant: Expression::Identifier("x".into()),
                cases: vec![SwitchCase {
                    test: Some(Expression::NumericLiteral(1)),
                    consequent: vec![Statement::Break(BreakStatement {
                        label: None,
                        span: span(),
                    })],
                    span: span(),
                }],
                span: span(),
            }),
        ]);
        let result = lower_ir0_to_ir1(&ir0).expect("internal switch temp should stay hidden");
        assert!(
            result
                .module
                .scopes
                .first()
                .expect("root scope")
                .bindings
                .iter()
                .any(|binding| binding.name == "__franken_switch_discriminant_1")
        );
    }

    // -- Module lowering with await --

    #[test]
    fn lower_await_expression() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::Await(Box::new(Expression::Identifier(
                    "promise".to_string(),
                ))),
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "await.js");
        let result = lower_ir0_to_ir1(&ir0).expect("should succeed");

        let has_await = result
            .module
            .ops
            .iter()
            .any(|op| matches!(op, Ir1Op::Await));
        assert!(has_await);
    }

    #[test]
    fn lower_var_declaration_without_initializer_loads_undefined() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Var,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::Identifier("counter".to_string()),
                    initializer: None,
                    span: span(),
                }],
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "var_undefined.js");
        let result = lower_ir0_to_ir1(&ir0).expect("should succeed");

        let counter_binding = result.module.scopes[0]
            .bindings
            .iter()
            .find(|binding| binding.name == "counter")
            .expect("counter binding must exist");
        assert_eq!(counter_binding.kind, BindingKind::Var);
        assert!(matches!(
            result.module.ops.as_slice(),
            [
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined
                },
                Ir1Op::StoreBinding { binding_id },
                Ir1Op::Pop,
                Ir1Op::Return
            ] if *binding_id == counter_binding.binding_id
        ));
    }

    #[test]
    fn lower_var_declaration_hoists_bindings_before_initializers() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Var,
                declarations: vec![
                    VariableDeclarator {
                        pattern: BindingPattern::Identifier("y".to_string()),
                        initializer: Some(Expression::Identifier("x".to_string())),
                        span: span(),
                    },
                    VariableDeclarator {
                        pattern: BindingPattern::Identifier("x".to_string()),
                        initializer: Some(Expression::NumericLiteral(1)),
                        span: span(),
                    },
                ],
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "var_hoist.js");
        let result = lower_ir0_to_ir1(&ir0).expect("should succeed");

        let scope = &result.module.scopes[0];
        let y_binding = scope
            .bindings
            .iter()
            .find(|binding| binding.name == "y")
            .expect("y binding must exist");
        let x_binding = scope
            .bindings
            .iter()
            .find(|binding| binding.name == "x")
            .expect("x binding must exist");
        assert_eq!(y_binding.kind, BindingKind::Var);
        assert_eq!(x_binding.kind, BindingKind::Var);

        assert!(matches!(
            result.module.ops.as_slice(),
            [
                Ir1Op::LoadBinding {
                    binding_id: load_x_binding_id
                },
                Ir1Op::StoreBinding {
                    binding_id: store_y_binding_id
                },
                Ir1Op::Pop,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::Integer(1)
                },
                Ir1Op::StoreBinding {
                    binding_id: store_x_binding_id
                },
                Ir1Op::Pop,
                Ir1Op::Return
            ] if *load_x_binding_id == x_binding.binding_id
                && *store_y_binding_id == y_binding.binding_id
                && *store_x_binding_id == x_binding.binding_id
        ));
    }

    #[test]
    fn lower_let_declaration_uses_let_binding_kind() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Let,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::Identifier("value".to_string()),
                    initializer: Some(Expression::NumericLiteral(7)),
                    span: span(),
                }],
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "let_binding.js");
        let result = lower_ir0_to_ir1(&ir0).expect("should succeed");

        let binding = result.module.scopes[0]
            .bindings
            .iter()
            .find(|binding| binding.name == "value")
            .expect("value binding must exist");
        assert_eq!(binding.kind, BindingKind::Let);
    }

    #[test]
    fn lower_const_declaration_uses_const_binding_kind() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Const,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::Identifier("answer".to_string()),
                    initializer: Some(Expression::NumericLiteral(42)),
                    span: span(),
                }],
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "const_binding.js");
        let result = lower_ir0_to_ir1(&ir0).expect("should succeed");

        let binding = result.module.scopes[0]
            .bindings
            .iter()
            .find(|binding| binding.name == "answer")
            .expect("answer binding must exist");
        assert_eq!(binding.kind, BindingKind::Const);
    }

    // -- Raw expression with call --

    #[test]
    fn lower_raw_expression_with_call_pattern() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::Raw("console.log(42)".to_string()),
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "raw_call.js");
        let error = lower_ir0_to_ir1(&ir0)
            .expect_err("opaque source cannot become a string and fabricated call");
        let LoweringPipelineError::UnsupportedSyntax(diagnostic) = error else {
            panic!("expected unsupported syntax, got {error:?}");
        };
        assert_eq!(diagnostic.diagnostic_code, "FE-LOWER-RAW-EXPRESSION-0001");
        assert_eq!(diagnostic.span, Some(span()));
    }

    #[test]
    fn lower_raw_expression_without_call_pattern() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::Raw("console".to_string()),
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "raw_no_call.js");
        let error = lower_ir0_to_ir1(&ir0)
            .expect_err("an opaque identifier must also be parsed before lowering");
        let LoweringPipelineError::UnsupportedSyntax(diagnostic) = error else {
            panic!("expected unsupported syntax, got {error:?}");
        };
        assert_eq!(diagnostic.diagnostic_code, "FE-LOWER-RAW-EXPRESSION-0001");
        assert_eq!(diagnostic.span, Some(span()));
    }

    #[test]
    fn raw_nodes_in_deserialized_deferred_and_discarded_syntax_are_rejected() {
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};

        fn replace_marker(
            value: &mut serde_json::Value,
            marker: &serde_json::Value,
            raw: &serde_json::Value,
        ) -> usize {
            if value == marker {
                *value = raw.clone();
                return 1;
            }
            match value {
                serde_json::Value::Array(values) => values
                    .iter_mut()
                    .map(|value| replace_marker(value, marker, raw))
                    .sum(),
                serde_json::Value::Object(fields) => fields
                    .values_mut()
                    .map(|value| replace_marker(value, marker, raw))
                    .sum(),
                _ => 0,
            }
        }

        let marker = serde_json::to_value(Expression::StringLiteral("opaque-marker".into()))
            .expect("serialize marker");
        let raw = serde_json::to_value(Expression::Raw("a::b".into()))
            .expect("opaque AST nodes remain deserializable");
        let context = LoweringContext::new("raw-trace", "raw-decision", "raw-policy");
        for source in [
            "if (false) { 'opaque-marker'; }",
            "if (true) {} else { 'opaque-marker'; }",
            "function never() { return 'opaque-marker'; }",
            "function never(value = 'opaque-marker') { return value; }",
            "const never = function(value = 'opaque-marker') { return value; };",
            "const never = () => 'opaque-marker';",
            "const never = () => { return 'opaque-marker'; };",
            "const object = { get value() { return 'opaque-marker'; } };",
            "const object = { ['opaque-marker']: 1 };",
            "class Never { ['opaque-marker']() {} }",
            "class Never { method(value = 'opaque-marker') {} }",
            "class Never extends 'opaque-marker' {}",
            "const Never = class { method() { return 'opaque-marker'; } };",
            "const { ['opaque-marker']: value } = {};",
            "const [value = 'opaque-marker'] = [];",
            "try { 'opaque-marker'; } catch (error) {}",
            "try { 1; } catch (error) { 'opaque-marker'; }",
            "try { 1; } finally { 'opaque-marker'; }",
            "false && 'opaque-marker';",
            "true ? 1 : 'opaque-marker';",
            "while (false) { 'opaque-marker'; }",
            "do { 'opaque-marker'; } while (false);",
            "for (let index = 0; false; index++) { 'opaque-marker'; }",
            "for (let value of []) { 'opaque-marker'; }",
            "for (let value in {}) { 'opaque-marker'; }",
            "label: { break label; 'opaque-marker'; }",
            "switch (1) { case 2: 'opaque-marker'; }",
            "function* never() { yield 'opaque-marker'; }",
            "async function never() { await 'opaque-marker'; }",
            "null?.['opaque-marker'];",
            "null?.('opaque-marker');",
            "['opaque-marker'];",
        ] {
            let tree = CanonicalEs2020Parser
                .parse(source, ParseGoal::Script)
                .unwrap_or_else(|error| panic!("{source}: {error}"));
            let mut wire = serde_json::to_value(tree).expect("serialize source tree");
            assert_eq!(replace_marker(&mut wire, &marker, &raw), 1, "{source}");
            let tree = serde_json::from_value(wire).expect("deserialize opaque source tree");
            let ir0 = Ir0Module::from_syntax_tree(tree, "opaque-input.js");
            let error = lower_ir0_to_ir1(&ir0).expect_err(source);
            let LoweringPipelineError::UnsupportedSyntax(diagnostic) = &error else {
                panic!("{source}: expected unsupported syntax, got {error:?}");
            };
            assert_eq!(diagnostic.diagnostic_code, "FE-LOWER-RAW-EXPRESSION-0001");
            assert!(
                diagnostic.span.is_some(),
                "{source}: missing statement span"
            );
            assert_eq!(
                lower_ir0_to_ir3(&ir0, &context).expect_err(source),
                error,
                "{source}: the complete pipeline must preserve admission refusal",
            );
        }
    }

    #[test]
    fn parsed_unsupported_source_is_rejected_before_executable_ir() {
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};

        for goal in [ParseGoal::Script, ParseGoal::Module] {
            for source in ["a::b;", "const value = a::b;", "function never() { a::b; }"] {
                // The legacy parser may retain an opaque node or reject the
                // source itself. Neither route may produce executable IR.
                match CanonicalEs2020Parser.parse(source, goal) {
                    Ok(tree) => {
                        let ir0 = Ir0Module::from_syntax_tree(tree, "unsupported-source.js");
                        let error = lower_ir0_to_ir1(&ir0).expect_err(source);
                        assert!(
                            matches!(error, LoweringPipelineError::UnsupportedSyntax(_)),
                            "{source}: {error:?}",
                        );
                    }
                    Err(error) => assert_eq!(
                        error.code,
                        ParseErrorCode::UnsupportedSyntax,
                        "{source}: rejection must identify unsupported syntax",
                    ),
                }
            }
        }
    }

    #[test]
    fn raw_default_exports_are_rejected_at_module_admission() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![Statement::Export(ExportDeclaration {
                kind: ExportKind::Default(Expression::Raw("a::b".into())),
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "opaque-export.mjs");
        let error = lower_ir0_to_ir1(&ir0).expect_err("opaque export cannot be executable");
        let LoweringPipelineError::UnsupportedSyntax(diagnostic) = error else {
            panic!("expected unsupported syntax, got {error:?}");
        };
        assert_eq!(diagnostic.diagnostic_code, "FE-LOWER-RAW-EXPRESSION-0001");
        assert_eq!(diagnostic.span, Some(span()));
    }

    // -- Full pipeline with imports/exports --

    #[test]
    fn full_pipeline_module_with_import_and_export() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![
                Statement::Import(ImportDeclaration {
                    clause: ImportClause::Default {
                        local: "_".to_string(),
                    },
                    source: "lodash".into(),
                    binding: Some("_".to_string()),
                    span: span(),
                }),
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::Default(Expression::Identifier("_".to_string())),
                    span: span(),
                }),
            ],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "full_pipeline.mjs");
        let context = LoweringContext::new("trace-fp", "decision-fp", "policy-fp");
        let output = lower_ir0_to_ir3(&ir0, &context).expect("full pipeline should succeed");

        assert_eq!(output.witnesses.len(), 3);
        assert_eq!(output.isomorphism_ledger.len(), 3);
        assert_eq!(output.events.len(), 4);
        assert!(
            output
                .events
                .iter()
                .all(|e| e.outcome == "pass" && e.component == "lowering_pipeline")
        );
        assert!(matches!(
            output.ir3.instructions.last(),
            Some(Ir3Instruction::Halt)
        ));
    }

    // -- Pipeline with string literal --

    #[test]
    fn full_pipeline_string_literal() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::StringLiteral("hello world".into()),
                span: span(),
            })],
            span: span(),
        };
        let ir0 = Ir0Module::from_syntax_tree(tree, "string_lit.js");
        let context = LoweringContext::new("trace-sl", "decision-sl", "policy-sl");
        let output = lower_ir0_to_ir3(&ir0, &context).expect("pipeline should succeed");

        assert!(
            output
                .ir3
                .constant_pool
                .contains(&JsString::from("hello world"))
        );
    }

    #[test]
    fn quoted_surrogate_literals_reach_runtime_as_exact_units_bd_vltnh() {
        for (source, expected_units) in [
            (r#""\uD800";"#, vec![0xD800]),
            (r#""\uDC00";"#, vec![0xDC00]),
            (r#""a\uD800b";"#, vec![0x0061, 0xD800, 0x0062]),
            (r#""\uD83D\uDE00";"#, vec![0xD83D, 0xDE00]),
        ] {
            let expected = JsString::from_code_units(&expected_units);
            let (ir1, ir3, value) = lower_and_execute_deferred_source_bd_6pvhn(source);

            assert!(ir1.ops.iter().any(|op| matches!(
                op,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::String(literal)
                } if literal == &expected
            )));
            assert!(ir3.constant_pool.contains(&expected));
            assert_eq!(value, Value::Str(expected), "source {source:?}");
        }
    }

    // -- scope_binding_ids_are_unique --

    #[test]
    fn scope_binding_ids_unique_empty() {
        assert!(scope_binding_ids_are_unique(&[]));
    }

    #[test]
    fn scope_binding_ids_unique_single_scope() {
        let scope = ScopeNode {
            scope_id: ScopeId { depth: 0, index: 0 },
            parent: None,
            kind: ScopeKind::Global,
            bindings: vec![
                ResolvedBinding {
                    name: "a".to_string(),
                    binding_id: 0,
                    scope: ScopeId { depth: 0, index: 0 },
                    kind: BindingKind::Let,
                },
                ResolvedBinding {
                    name: "b".to_string(),
                    binding_id: 1,
                    scope: ScopeId { depth: 0, index: 0 },
                    kind: BindingKind::Let,
                },
            ],
        };
        assert!(scope_binding_ids_are_unique(&[scope]));
    }

    #[test]
    fn scope_binding_ids_duplicate_detected() {
        let scope = ScopeNode {
            scope_id: ScopeId { depth: 0, index: 0 },
            parent: None,
            kind: ScopeKind::Global,
            bindings: vec![
                ResolvedBinding {
                    name: "a".to_string(),
                    binding_id: 0,
                    scope: ScopeId { depth: 0, index: 0 },
                    kind: BindingKind::Let,
                },
                ResolvedBinding {
                    name: "b".to_string(),
                    binding_id: 0, // duplicate
                    scope: ScopeId { depth: 0, index: 0 },
                    kind: BindingKind::Let,
                },
            ],
        };
        assert!(!scope_binding_ids_are_unique(&[scope]));
    }

    // -- infer_data_label_for_op --

    #[test]
    fn infer_data_label_secret_patterns() {
        let labels = BTreeMap::new();
        let secret = infer_data_label_for_op(
            &Ir1Op::LoadLiteral {
                value: Ir1Literal::String("my_secret_key".into()),
            },
            &labels,
            Label::Public,
        );
        assert_eq!(secret, Label::Secret);

        let token = infer_data_label_for_op(
            &Ir1Op::LoadLiteral {
                value: Ir1Literal::String("AUTH_TOKEN".into()),
            },
            &labels,
            Label::Public,
        );
        assert_eq!(token, Label::Secret);

        let api_key = infer_data_label_for_op(
            &Ir1Op::LoadLiteral {
                value: Ir1Literal::String("my_api_key_here".into()),
            },
            &labels,
            Label::Public,
        );
        assert_eq!(api_key, Label::Secret);

        let password = infer_data_label_for_op(
            &Ir1Op::LoadLiteral {
                value: Ir1Literal::String("user_password".into()),
            },
            &labels,
            Label::Public,
        );
        assert_eq!(password, Label::Secret);

        let credential = infer_data_label_for_op(
            &Ir1Op::LoadLiteral {
                value: Ir1Literal::String("credential_store".into()),
            },
            &labels,
            Label::Public,
        );
        assert_eq!(credential, Label::Secret);
    }

    #[test]
    fn infer_data_label_public_string() {
        let labels = BTreeMap::new();
        let public = infer_data_label_for_op(
            &Ir1Op::LoadLiteral {
                value: Ir1Literal::String("hello world".into()),
            },
            &labels,
            Label::Public,
        );
        assert_eq!(public, Label::Public);
    }

    #[test]
    fn infer_data_label_numeric_literal() {
        let labels = BTreeMap::new();
        let label = infer_data_label_for_op(
            &Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(42),
            },
            &labels,
            Label::Secret,
        );
        assert_eq!(label, Label::Public);
    }

    #[test]
    fn infer_data_label_load_binding_known() {
        let mut labels = BTreeMap::new();
        labels.insert(5u32, Label::Confidential);
        let label = infer_data_label_for_op(
            &Ir1Op::LoadBinding { binding_id: 5 },
            &labels,
            Label::Public,
        );
        assert_eq!(label, Label::Confidential);
    }

    #[test]
    fn infer_data_label_load_binding_unknown() {
        let labels = BTreeMap::new();
        let label = infer_data_label_for_op(
            &Ir1Op::LoadBinding { binding_id: 99 },
            &labels,
            Label::Public,
        );
        assert_eq!(label, Label::Internal);
    }

    #[test]
    fn infer_data_label_import_is_internal() {
        let labels = BTreeMap::new();
        let label = infer_data_label_for_op(
            &Ir1Op::ImportModule {
                specifier: "lodash".into(),
            },
            &labels,
            Label::Public,
        );
        assert_eq!(label, Label::Internal);
    }

    #[test]
    fn infer_data_label_return_uses_last_label() {
        let labels = BTreeMap::new();
        let label = infer_data_label_for_op(&Ir1Op::Return, &labels, Label::Confidential);
        assert_eq!(label, Label::Confidential);
    }

    // -- success_event / failure_event --

    #[test]
    fn success_event_fields() {
        let ctx = LoweringContext::new("t", "d", "p");
        let event = success_event(&ctx, "test_pass");
        assert_eq!(event.trace_id, "t");
        assert_eq!(event.decision_id, "d");
        assert_eq!(event.policy_id, "p");
        assert_eq!(event.component, "lowering_pipeline");
        assert_eq!(event.event, "test_pass");
        assert_eq!(event.outcome, "pass");
        assert!(event.error_code.is_none());
    }

    #[test]
    fn failure_event_fields() {
        let ctx = LoweringContext::new("t", "d", "p");
        let event = failure_event(&ctx, "test_fail", "FE-LOWER-9999");
        assert_eq!(event.outcome, "fail");
        assert_eq!(event.error_code, Some("FE-LOWER-9999".to_string()));
    }

    // -- infer_sink_clearance --

    #[test]
    fn infer_sink_clearance_network_effect() {
        let label = infer_sink_clearance(&EffectBoundary::NetworkEffect, None, &Label::Secret);
        assert_eq!(label, Label::Public);
    }

    #[test]
    fn infer_sink_clearance_fs_effect() {
        let label = infer_sink_clearance(&EffectBoundary::FsEffect, None, &Label::Secret);
        assert_eq!(label, Label::Internal);
    }

    #[test]
    fn infer_sink_clearance_read_effect() {
        let label = infer_sink_clearance(&EffectBoundary::ReadEffect, None, &Label::Secret);
        assert_eq!(label, Label::Internal);
    }

    #[test]
    fn infer_sink_clearance_write_effect() {
        let label = infer_sink_clearance(&EffectBoundary::WriteEffect, None, &Label::Secret);
        assert_eq!(label, Label::Internal);
    }

    #[test]
    fn infer_sink_clearance_hostcall_effect() {
        let label = infer_sink_clearance(&EffectBoundary::HostcallEffect, None, &Label::Secret);
        assert_eq!(label, Label::Internal);
    }

    #[test]
    fn infer_sink_clearance_pure_uses_data_label() {
        let label = infer_sink_clearance(&EffectBoundary::Pure, None, &Label::Secret);
        assert_eq!(label, Label::Secret);
    }

    #[test]
    fn infer_sink_clearance_with_capability_overrides() {
        let cap = CapabilityTag("net.write".to_string());
        let label = infer_sink_clearance(&EffectBoundary::Pure, Some(&cap), &Label::Secret);
        assert_eq!(label, Label::Public);
    }

    // -- alloc_register --

    #[test]
    fn alloc_register_increments() {
        let mut cursor: Reg = 0;
        let r0 = alloc_register(&mut cursor);
        let r1 = alloc_register(&mut cursor);
        let r2 = alloc_register(&mut cursor);
        assert_eq!(r0, 0);
        assert_eq!(r1, 1);
        assert_eq!(r2, 2);
        assert_eq!(cursor, 3);
    }

    // -- hash_string --

    #[test]
    fn hash_string_format() {
        let hash = ContentHash::compute(b"test");
        let s = hash_string(&hash);
        assert!(s.starts_with("sha256:"));
        assert_eq!(s.len(), 7 + 64); // "sha256:" + 64 hex chars
    }

    // -- ensure_checks_pass --

    #[test]
    fn ensure_checks_pass_all_pass() {
        let checks = vec![
            InvariantCheck {
                name: "a".to_string(),
                passed: true,
                detail: "ok".to_string(),
            },
            InvariantCheck {
                name: "b".to_string(),
                passed: true,
                detail: "ok".to_string(),
            },
        ];
        assert!(ensure_checks_pass(&checks, "should not fail").is_ok());
    }

    #[test]
    fn ensure_checks_pass_one_fails() {
        let checks = vec![
            InvariantCheck {
                name: "a".to_string(),
                passed: true,
                detail: "ok".to_string(),
            },
            InvariantCheck {
                name: "b".to_string(),
                passed: false,
                detail: "bad".to_string(),
            },
        ];
        let err = ensure_checks_pass(&checks, "test failure").unwrap_err();
        assert!(matches!(
            err,
            LoweringPipelineError::InvariantViolation {
                detail: "test failure"
            }
        ));
    }

    // -- Enrichment: PearlTower 2026-02-26 --

    #[test]
    fn lowering_pipeline_error_display_distinct() {
        use crate::ifc_artifacts::Label;
        use crate::ir_contract::IrLevel;
        let variants: Vec<LoweringPipelineError> = vec![
            LoweringPipelineError::EmptyIr0Body,
            LoweringPipelineError::IrContractValidation {
                code: "E001".into(),
                level: IrLevel::Ir1,
                message: "msg".into(),
            },
            LoweringPipelineError::InvariantViolation { detail: "bad" },
            LoweringPipelineError::FlowLatticeFailure {
                detail: "fail".into(),
            },
            LoweringPipelineError::UnauthorizedFlow {
                op_index: 0,
                source_label: Label::Public,
                sink_clearance: Label::Public,
                detail: "x".into(),
            },
            LoweringPipelineError::UnsupportedSyntax(Box::new(
                UnsupportedSyntaxDiagnostic::from_site(
                    ParserGapSiteId::TemplateLiteralRawPlaceholder,
                    "ir0",
                    None,
                ),
            )),
        ];
        let set: std::collections::BTreeSet<String> =
            variants.iter().map(|e| format!("{e}")).collect();
        assert_eq!(set.len(), variants.len());
    }

    #[test]
    fn lowering_pipeline_error_is_std_error() {
        let e = LoweringPipelineError::EmptyIr0Body;
        let _: &dyn std::error::Error = &e;
    }

    #[test]
    fn ir2_flow_proof_artifact_serde_roundtrip() {
        let artifact = Ir2FlowProofArtifact {
            schema_version: "1.0".into(),
            artifact_id: "art-1".into(),
            trace_id: "t-1".into(),
            decision_id: "d-1".into(),
            policy_id: "p-1".into(),
            module_id: "m-1".into(),
            proved_flows: vec![],
            denied_flows: vec![],
            required_declassifications: vec![],
            runtime_checkpoints: vec![],
        };
        let json = serde_json::to_string(&artifact).unwrap();
        let back: Ir2FlowProofArtifact = serde_json::from_str(&json).unwrap();
        assert_eq!(artifact, back);
    }

    #[test]
    fn lowering_pipeline_output_serde_roundtrip() {
        let ctx = LoweringContext::new("t", "d", "p");
        let ir0 = script_ir0();
        let output = lower_ir0_to_ir3(&ir0, &ctx).unwrap();
        let json = serde_json::to_string(&output).unwrap();
        let back: LoweringPipelineOutput = serde_json::from_str(&json).unwrap();
        assert_eq!(output, back);
    }

    #[test]
    fn lowering_pass_result_serde_roundtrip() {
        let result = LoweringPassResult {
            module: "test_module".to_string(),
            witness: PassWitness {
                pass_id: "p1".into(),
                input_hash: "ih".into(),
                output_hash: "oh".into(),
                rollback_token: "rt".into(),
                invariant_checks: vec![InvariantCheck {
                    name: "check1".into(),
                    passed: true,
                    detail: "ok".into(),
                }],
            },
            ledger_entry: IsomorphismLedgerEntry {
                pass_id: "p1".into(),
                input_hash: "ih".into(),
                output_hash: "oh".into(),
                input_op_count: 5,
                output_op_count: 4,
            },
        };
        let json = serde_json::to_string(&result).unwrap();
        let back: LoweringPassResult<String> = serde_json::from_str(&json).unwrap();
        assert_eq!(result, back);
    }

    // ================================================================
    // Expression lowering enrichment
    // ================================================================

    fn expr_ir0(expression: Expression) -> Ir0Module {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression,
                span: span(),
            })],
            span: span(),
        };
        Ir0Module::from_syntax_tree(tree, "expr_fixture.js")
    }

    fn stmt_ir0(stmts: Vec<Statement>) -> Ir0Module {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: stmts,
            span: span(),
        };
        Ir0Module::from_syntax_tree(tree, "stmt_fixture.js")
    }

    fn basic_class_expression(name: Option<&str>) -> Expression {
        Expression::ClassExpression {
            name: name.map(str::to_string),
            super_class: None,
            body: vec![],
        }
    }

    fn complex_class_expression() -> Expression {
        Expression::ClassExpression {
            name: Some("Derived".to_string()),
            super_class: Some(Box::new(Expression::Identifier("Base".to_string()))),
            body: vec![
                MethodDefinition {
                    key: Expression::Identifier("constructor".to_string()),
                    kind: MethodKind::Constructor,
                    params: vec![FunctionParam {
                        pattern: BindingPattern::Identifier("value".to_string()),
                        span: span(),
                    }],
                    body: BlockStatement {
                        body: vec![Statement::Return(ReturnStatement {
                            argument: Some(Expression::Identifier("value".to_string())),
                            span: span(),
                        })],
                        span: span(),
                    },
                    is_static: false,
                    computed: false,
                    span: span(),
                },
                MethodDefinition {
                    key: Expression::Identifier("method".to_string()),
                    kind: MethodKind::Method,
                    params: vec![],
                    body: BlockStatement {
                        body: vec![Statement::Return(ReturnStatement {
                            argument: Some(Expression::NumericLiteral(7)),
                            span: span(),
                        })],
                        span: span(),
                    },
                    is_static: false,
                    computed: false,
                    span: span(),
                },
            ],
        }
    }

    fn assert_class_expression_lowers(expression: Expression) -> Ir1Module {
        let result = lower_ir0_to_ir1(&expr_ir0(expression))
            .expect("class expression should lower to executable constructor IR");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::CreateFunction { .. })),
            "class expression lowering should create a constructor function"
        );
        result.module
    }

    #[test]
    fn lower_binary_expression() {
        let ir0 = expr_ir0(Expression::Binary {
            operator: BinaryOperator::Add,
            left: Box::new(Expression::NumericLiteral(1)),
            right: Box::new(Expression::NumericLiteral(2)),
        });
        let result = lower_ir0_to_ir1(&ir0).expect("binary should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::BinaryOp {
                operator: BinaryOperator::Add
            }
        )));
    }

    #[test]
    fn anonymous_class_expression_lowers() {
        assert_class_expression_lowers(basic_class_expression(None));
    }

    #[test]
    fn named_class_expression_lowers() {
        assert_class_expression_lowers(basic_class_expression(Some("NamedClass")));
    }

    #[test]
    fn named_class_expression_uses_private_constructor_and_method_captures_bd_va13y() {
        let tree = CanonicalEs2020Parser
            .parse(
                "let C = class Inner { \
                     constructor(){ this.ctor = Inner; } \
                     method(){ return Inner; } \
                 };",
                ParseGoal::Script,
            )
            .expect("bd-va13y named class source should parse");
        let module = lower_ir0_to_ir1(&Ir0Module::from_syntax_tree(tree, "bd_va13y_named.js"))
            .expect("bd-va13y named class source should lower")
            .module;
        let capture_names: Vec<&str> = module
            .ops
            .iter()
            .filter_map(|op| match op {
                Ir1Op::CreateFunction { free_vars, .. } => Some(free_vars.as_slice()),
                _ => None,
            })
            .flatten()
            .map(String::as_str)
            .collect();

        assert!(
            capture_names
                .iter()
                .any(|name| { name.starts_with(CLASS_EXPRESSION_CONSTRUCTOR_SELF_CAPTURE_PREFIX) })
        );
        assert!(
            capture_names
                .iter()
                .any(|name| name.starts_with(CLASS_EXPRESSION_METHOD_SELF_CAPTURE_PREFIX))
        );
        assert!(!capture_names.contains(&"Inner"));
        assert!(
            module
                .scopes
                .iter()
                .flat_map(|scope| &scope.bindings)
                .all(|binding| binding.name != "Inner"),
            "class self name must not become an enclosing lexical binding"
        );
    }

    #[test]
    fn anonymous_class_unresolved_name_is_not_promoted_to_outer_capture_bd_va13y() {
        let tree = CanonicalEs2020Parser
            .parse(
                "let C = class { method(){ try { anonymous; } catch (error) {} } };",
                ParseGoal::Script,
            )
            .expect("bd-va13y anonymous class source should parse");
        let module = lower_ir0_to_ir1(&Ir0Module::from_syntax_tree(tree, "bd_va13y_anonymous.js"))
            .expect("bd-va13y anonymous class source should lower")
            .module;

        assert!(
            module
                .scopes
                .iter()
                .flat_map(|scope| &scope.bindings)
                .all(|binding| binding.name != "anonymous")
        );
        let functions: Vec<(&[String], &[Ir1Op])> = module
            .ops
            .iter()
            .filter_map(|op| match op {
                Ir1Op::CreateFunction {
                    free_vars,
                    body_ops,
                    ..
                } => Some((free_vars.as_slice(), body_ops.as_slice())),
                _ => None,
            })
            .collect();
        assert!(
            functions
                .iter()
                .all(|(free_vars, _)| { !free_vars.iter().any(|name| name == "anonymous") })
        );
        assert!(functions.iter().any(|(_, body_ops)| {
            body_ops.iter().any(|op| {
                matches!(
                    op,
                    Ir1Op::HostCall { capability, .. }
                        if capability == "builtin:ReferenceError"
                )
            })
        }));
    }

    #[test]
    fn class_expression_in_assignment_rhs_lowers() {
        assert_class_expression_lowers(Expression::Assignment {
            operator: AssignmentOperator::Assign,
            left: Box::new(Expression::Identifier("target".to_string())),
            right: Box::new(basic_class_expression(Some("AssignedClass"))),
        });
    }

    #[test]
    fn class_expression_in_call_argument_lowers() {
        assert_class_expression_lowers(Expression::Call {
            callee: Box::new(Expression::Identifier("consume".to_string())),
            arguments: vec![basic_class_expression(None)],
        });
    }

    #[test]
    fn class_expression_with_extends_and_methods_lowers_super_metadata() {
        let module = assert_class_expression_lowers(complex_class_expression());
        assert!(
            module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::RegisterDerivedConstructor { .. })),
            "derived class expression should record parent constructor metadata"
        );
        assert!(
            module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::SetProperty {
                    key: Ir1PropertyKey::Static(key)
                } if key == IR_SUPER_PROTOTYPE_PROPERTY
            )),
            "derived class expression should record parent prototype metadata"
        );
    }

    #[test]
    fn lower_unary_expression() {
        let ir0 = expr_ir0(Expression::Unary {
            operator: UnaryOperator::Typeof,
            argument: Box::new(Expression::Identifier("x".into())),
        });
        let result = lower_ir0_to_ir1(&ir0).expect("unary should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::UnaryOp {
                operator: UnaryOperator::Typeof
            }
        )));
    }

    #[test]
    fn lower_assignment_to_identifier() {
        let ir0 = expr_ir0(Expression::Assignment {
            operator: AssignmentOperator::Assign,
            left: Box::new(Expression::Identifier("x".into())),
            right: Box::new(Expression::NumericLiteral(42)),
        });
        let result = lower_ir0_to_ir1(&ir0).expect("assignment should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::AssignOp { .. }))
        );
    }

    #[test]
    fn lower_assignment_to_member_emits_set_property() {
        let ir0 = expr_ir0(Expression::Assignment {
            operator: AssignmentOperator::Assign,
            left: Box::new(Expression::Member {
                object: Box::new(Expression::Identifier("obj".into())),
                property: Box::new(Expression::Identifier("prop".into())),
                computed: false,
            }),
            right: Box::new(Expression::NumericLiteral(1)),
        });
        let result = lower_ir0_to_ir1(&ir0).expect("member assignment should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::SetProperty {
                key: Ir1PropertyKey::Static(key)
            } if key == "prop"
        )));
    }

    #[test]
    fn lower_conditional_expression() {
        let ir0 = expr_ir0(Expression::Conditional {
            test: Box::new(Expression::BooleanLiteral(true)),
            consequent: Box::new(Expression::NumericLiteral(1)),
            alternate: Box::new(Expression::NumericLiteral(2)),
        });
        let result = lower_ir0_to_ir1(&ir0).expect("conditional should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfFalsy { .. }))
        );
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Jump { .. }))
        );
        // Four Pops expected:
        // 1. After JumpIfFalsy - pops the test value from the stack
        // 2-3. After storing each branch into the shared result binding
        // 4. From the expression-statement wrapper - pops the result value
        let pop_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::Pop))
            .count();
        assert_eq!(
            pop_count, 4,
            "test-value Pop + branch-store Pops + expression-statement Pop expected"
        );
        let label_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::Label { .. }))
            .count();
        assert_eq!(label_count, 2);
        let lit_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::LoadLiteral { .. }))
            .count();
        assert!(lit_count >= 3); // true, 1, 2
    }

    #[test]
    fn lower_call_expression() {
        let ir0 = expr_ir0(Expression::Call {
            callee: Box::new(Expression::Identifier("fn".into())),
            arguments: vec![
                Expression::NumericLiteral(1),
                Expression::StringLiteral("a".into()),
            ],
        });
        let result = lower_ir0_to_ir1(&ir0).expect("call should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Call { arg_count: 2 }))
        );
    }

    #[test]
    fn lower_member_expression() {
        let ir0 = expr_ir0(Expression::Member {
            object: Box::new(Expression::Identifier("obj".into())),
            property: Box::new(Expression::Identifier("key".into())),
            computed: false,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("member should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Static(key)
            } if key == "key"
        )));
    }

    #[test]
    fn lower_computed_member_expression_uses_dynamic_key() {
        let ir0 = expr_ir0(Expression::Member {
            object: Box::new(Expression::Identifier("obj".into())),
            property: Box::new(Expression::Identifier("key".into())),
            computed: true,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("computed member should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Dynamic
            }
        )));
    }

    #[test]
    fn lower_optional_member_expression_uses_nullish_short_circuit() {
        let ir0 = expr_ir0(Expression::OptionalMember {
            object: Box::new(Expression::Identifier("obj".into())),
            property: Box::new(Expression::Identifier("key".into())),
            computed: false,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("optional member should lower");

        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfNullish { .. })),
            "optional member should branch on nullish bases"
        );
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Static(key)
            } if key == "key"
        )));
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined
            }
        )));
    }

    #[test]
    fn lower_optional_member_base_expression_is_evaluated_once() {
        let ir0 = expr_ir0(Expression::OptionalMember {
            object: Box::new(Expression::Call {
                callee: Box::new(Expression::Identifier("make_obj".into())),
                arguments: vec![],
            }),
            property: Box::new(Expression::Identifier("value".into())),
            computed: false,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("optional member should lower");

        let call_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::Call { arg_count: 0 }))
            .count();
        assert_eq!(
            call_count, 1,
            "optional member lowering must evaluate the base expression exactly once"
        );
    }

    #[test]
    fn lower_optional_computed_member_checks_nullish_before_key_evaluation() {
        let ir0 = expr_ir0(Expression::OptionalMember {
            object: Box::new(Expression::Identifier("obj".into())),
            property: Box::new(Expression::NumericLiteral(7)),
            computed: true,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("computed optional member should lower");

        let jump_index = result
            .module
            .ops
            .iter()
            .position(|op| matches!(op, Ir1Op::JumpIfNullish { .. }))
            .expect("optional member should emit JumpIfNullish");
        let key_eval_index = result
            .module
            .ops
            .iter()
            .position(|op| {
                matches!(
                    op,
                    Ir1Op::LoadLiteral {
                        value: Ir1Literal::Integer(7)
                    }
                )
            })
            .expect("computed key should still be lowered");
        let get_property_index = result
            .module
            .ops
            .iter()
            .position(|op| {
                matches!(
                    op,
                    Ir1Op::GetProperty {
                        key: Ir1PropertyKey::Dynamic
                    }
                )
            })
            .expect("computed optional member should use dynamic key access");

        assert!(
            jump_index < key_eval_index,
            "computed key evaluation must happen after the nullish short-circuit guard"
        );
        assert!(
            key_eval_index < get_property_index,
            "computed key must still feed the property read on the non-nullish path"
        );
    }

    #[test]
    fn lower_nested_optional_member_expression_emits_two_nullish_checks() {
        let ir0 = expr_ir0(Expression::OptionalMember {
            object: Box::new(Expression::OptionalMember {
                object: Box::new(Expression::Identifier("obj".into())),
                property: Box::new(Expression::Identifier("nested".into())),
                computed: false,
            }),
            property: Box::new(Expression::Identifier("value".into())),
            computed: false,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("nested optional member should lower");

        let jump_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::JumpIfNullish { .. }))
            .count();
        assert_eq!(
            jump_count, 2,
            "nested optional member should guard each optional segment"
        );
    }

    #[test]
    fn lower_grouped_optional_member_only_guards_the_grouped_segment() {
        let ir0 = expr_ir0(Expression::Member {
            object: Box::new(Expression::OptionalMember {
                object: Box::new(Expression::Identifier("obj".into())),
                property: Box::new(Expression::Identifier("nested".into())),
                computed: false,
            }),
            property: Box::new(Expression::Identifier("value".into())),
            computed: false,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("grouped optional member should lower");

        let jump_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::JumpIfNullish { .. }))
            .count();
        assert_eq!(
            jump_count, 1,
            "grouped follow-on member access should not widen the optional short-circuit scope"
        );
        assert_eq!(
            result
                .module
                .ops
                .iter()
                .filter(|op| matches!(op, Ir1Op::GetProperty { .. }))
                .count(),
            2,
            "grouped optional member lowering should preserve both the inner and follow-on property reads"
        );
    }

    #[test]
    fn lower_this_expression() {
        let ir0 = expr_ir0(Expression::This);
        let result = lower_ir0_to_ir1(&ir0).expect("this should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::LoadThis))
        );
    }

    #[test]
    fn lower_array_literal() {
        let ir0 = expr_ir0(Expression::ArrayLiteral(vec![
            Some(Expression::NumericLiteral(1)),
            None,
            Some(Expression::NumericLiteral(3)),
        ]));
        let result = lower_ir0_to_ir1(&ir0).expect("array should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::NewArray { count: 0 }))
        );
        assert!(
            !result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined
                }
            )),
            "an elision must not become an explicit undefined element",
        );
    }

    #[test]
    fn lower_object_literal() {
        let ir0 = expr_ir0(Expression::ObjectLiteral(vec![ObjectProperty {
            key: Expression::Identifier("a".into()),
            value: Expression::NumericLiteral(1),
            computed: false,
            shorthand: false,
            kind: ObjectPropertyKind::Data,
        }]));
        let result = lower_ir0_to_ir1(&ir0).expect("object should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::NewObject { count: 1 }))
        );
    }

    #[test]
    fn lower_object_method_shorthand_defines_methods_in_source_order_bd_gqaa4() {
        let tree = CanonicalEs2020Parser
            .parse(
                "({ next() { return 1; }, [Symbol.iterator]() { return this; } })",
                ParseGoal::Script,
            )
            .expect("object method shorthand should parse");
        let result = lower_ir0_to_ir1(&Ir0Module::from_syntax_tree(
            tree,
            "bd_vjmy7_object_methods.js",
        ))
        .expect("object method shorthand should lower");
        let ops = &result.module.ops;
        let create_indices = ops
            .iter()
            .enumerate()
            .filter_map(|(index, op)| matches!(op, Ir1Op::CreateFunction { .. }).then_some(index))
            .collect::<Vec<_>>();
        assert_eq!(create_indices.len(), 2);
        let define_methods = ops
            .iter()
            .enumerate()
            .filter_map(|(index, op)| match op {
                Ir1Op::DefineMethod { key } => Some((index, key)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            define_methods.as_slice(),
            [
                (_, Ir1PropertyKey::Static(key)),
                (_, Ir1PropertyKey::Dynamic)
            ] if key == "next"
        ));
        let symbol_index = ops
            .iter()
            .position(|op| {
                matches!(
                    op,
                    Ir1Op::HostCall {
                        capability,
                        arg_count: 0,
                    } if capability == "builtin:SymbolIterator"
                )
            })
            .expect("computed Symbol.iterator key must materialize exactly");
        assert_eq!(
            ops.iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::HostCall {
                        capability,
                        arg_count: 0,
                    } if capability == "builtin:SymbolIterator"
                ))
                .count(),
            1,
            "computed method key must be evaluated exactly once"
        );
        let object_index = ops
            .iter()
            .position(|op| matches!(op, Ir1Op::NewObject { count: 0 }))
            .expect("method literal must start with one retained empty object");
        assert!(object_index < create_indices[0]);
        assert!(create_indices[0] < define_methods[0].0);
        assert!(define_methods[0].0 < symbol_index);
        assert!(symbol_index < create_indices[1]);
        assert!(create_indices[1] < define_methods[1].0);

        let ir2 = lower_ir1_to_ir2(&result.module)
            .expect("object method IR1 should lower to IR2")
            .module;
        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("object method IR2 should lower to IR3")
            .module;
        let object_reg = ir3
            .instructions
            .iter()
            .find_map(|instruction| match instruction {
                Ir3Instruction::NewObject { dst } => Some(*dst),
                _ => None,
            })
            .expect("incremental method lowering must allocate the target object");
        let ir3_methods = ir3
            .instructions
            .iter()
            .filter_map(|instruction| match instruction {
                Ir3Instruction::DefineMethod { obj, key, func } => Some((*obj, *key, *func)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(ir3_methods.len(), 2);
        assert!(ir3_methods.iter().all(|(obj, _, _)| *obj == object_reg));
        assert_ne!(ir3_methods[0].1, ir3_methods[1].1);
        assert_ne!(ir3_methods[0].2, ir3_methods[1].2);
    }

    #[test]
    fn static_object_literal_keys_fail_closed_without_canonical_ast_bd_y74cd() {
        for with_spread in [false, true] {
            let mut properties = vec![ObjectProperty {
                key: Expression::BooleanLiteral(true),
                value: Expression::NumericLiteral(1),
                computed: false,
                shorthand: false,
                kind: ObjectPropertyKind::Data,
            }];
            if with_spread {
                let spread =
                    Expression::SpreadElement(Box::new(Expression::Identifier("source".into())));
                properties.push(ObjectProperty {
                    key: spread.clone(),
                    value: spread,
                    computed: false,
                    shorthand: true,
                    kind: ObjectPropertyKind::Data,
                });
            }

            let error = lower_ir0_to_ir1(&expr_ir0(Expression::ObjectLiteral(properties)))
                .expect_err("noncanonical static keys must not use debug formatting");
            let LoweringPipelineError::UnsupportedSyntax(diagnostic) = error else {
                panic!("expected unsupported static object-key diagnostic");
            };
            assert_eq!(
                diagnostic.diagnostic_code,
                "FE-LOWER-UNSUPPORTED-STATIC-OBJECT-KEY-0001"
            );
            assert_eq!(
                diagnostic.site_id,
                "core.object_literal_static_property_key"
            );
        }
    }

    #[test]
    fn exact_property_keys_preserve_static_and_computed_lowering_bd_b12xs_6() {
        let expected = JsString::from_code_units(&[0xD800]);
        let exact_key = || Expression::StringLiteral(JsString::from_code_units(&[0xD800]));

        let static_member = lower_ir0_to_ir1(&expr_ir0(Expression::Member {
            object: Box::new(Expression::Identifier("object".into())),
            property: Box::new(exact_key()),
            computed: false,
        }))
        .expect("exact non-computed member key should lower");
        assert!(static_member.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Static(key)
            } if key == &expected
        )));
        let static_member_ir3 = lower_ir0_to_ir3(
            &expr_ir0(Expression::Member {
                object: Box::new(Expression::Identifier("object".into())),
                property: Box::new(exact_key()),
                computed: false,
            }),
            &LoweringContext::new(
                "trace-bd-b12xs-6-static-key",
                "decision-bd-b12xs-6-static-key",
                "policy-bd-b12xs-6-static-key",
            ),
        )
        .expect("exact static member key should lower through IR3")
        .ir3;
        assert!(static_member_ir3.constant_pool.contains(&expected));

        let computed_member = lower_ir0_to_ir1(&expr_ir0(Expression::Member {
            object: Box::new(Expression::Identifier("object".into())),
            property: Box::new(exact_key()),
            computed: true,
        }))
        .expect("exact computed member key should lower dynamically");
        assert!(computed_member.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::String(key)
            } if key == &expected
        )));
        assert!(computed_member.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Dynamic
            }
        )));

        let computed_object =
            lower_ir0_to_ir1(&expr_ir0(Expression::ObjectLiteral(vec![ObjectProperty {
                key: exact_key(),
                value: Expression::NumericLiteral(1),
                computed: true,
                shorthand: false,
                kind: ObjectPropertyKind::Data,
            }])))
            .expect("exact computed object key should lower");
        assert!(computed_object.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::String(key)
            } if key == &expected
        )));

        let static_object =
            lower_ir0_to_ir1(&expr_ir0(Expression::ObjectLiteral(vec![ObjectProperty {
                key: exact_key(),
                value: Expression::NumericLiteral(1),
                computed: false,
                shorthand: false,
                kind: ObjectPropertyKind::Data,
            }])))
            .expect("exact static object key should lower");
        assert!(static_object.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::String(key)
            } if key == &expected
        )));
    }

    #[test]
    fn class_property_keys_preserve_exact_units_and_typed_accessors_bd_b12xs_6() {
        let tree = CanonicalEs2020Parser
            .parse(
                r#"class Exact { "\uD800"() {} get "\uD801"() {} }"#,
                ParseGoal::Script,
            )
            .expect("exact class keys should parse");
        let module = lower_ir0_to_ir1(&Ir0Module::from_syntax_tree(
            tree,
            "bd_b12xs_6_exact_class.js",
        ))
        .expect("exact class keys should lower")
        .module;

        let method_key = JsString::from_code_units(&[0xD800]);
        let getter_key = JsString::from_code_units(&[0xD801]);
        assert!(module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::CreateFunction {
                name: Some(name), ..
            } if name == "[property:D800]"
        )));
        assert!(module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::DefineOwnProperty {
                key: Ir1PropertyKey::Static(key),
                accessor_kind: None,
                enumerable: false,
                ..
            } if key == &method_key
        )));
        assert!(module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::DefineOwnProperty {
                key: Ir1PropertyKey::Static(key),
                accessor_kind: Some(AccessorKind::Get),
                enumerable: false,
                ..
            } if key == &getter_key
        )));
        assert_ne!(
            property_key_function_display_name(&method_key),
            property_key_function_display_name(&JsString::from_code_units(&[0xD801]))
        );
    }

    #[test]
    fn float_object_literal_ast_key_uses_javascript_number_spelling_bd_y74cd() {
        for (value, expected) in [
            (1e20f64, "100000000000000000000"),
            (667_082_108_456_853.2, "667082108456853.2"),
        ] {
            let ir0 = expr_ir0(Expression::ObjectLiteral(vec![ObjectProperty {
                key: Expression::FloatLiteral(value.to_bits()),
                value: Expression::NumericLiteral(1),
                computed: false,
                shorthand: false,
                kind: ObjectPropertyKind::Data,
            }]));
            let result = lower_ir0_to_ir1(&ir0).expect("canonical float property key should lower");
            assert!(result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::String(key)
                } if key == expected
            )));
        }
    }

    #[test]
    fn lower_arrow_function_expression_body() {
        let ir0 = expr_ir0(Expression::ArrowFunction {
            params: vec![FunctionParam {
                pattern: BindingPattern::Identifier("x".into()),
                span: span(),
            }],
            body: ArrowBody::Expression(Box::new(Expression::Identifier("x".into()))),
            is_async: false,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("arrow should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Return))
        );
    }

    #[test]
    fn lower_arrow_function_block_body() {
        let ir0 = expr_ir0(Expression::ArrowFunction {
            params: vec![],
            body: ArrowBody::Block(BlockStatement {
                body: vec![Statement::Return(ReturnStatement {
                    argument: Some(Expression::NumericLiteral(99)),
                    span: span(),
                })],
                span: span(),
            }),
            is_async: false,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("arrow block should lower");
        let function_body = result
            .module
            .ops
            .iter()
            .find_map(|op| match op {
                Ir1Op::CreateFunction { body_ops, .. } => Some(body_ops),
                _ => None,
            })
            .expect("arrow function should lower into CreateFunction");
        assert!(
            function_body.iter().any(|op| matches!(op, Ir1Op::Return)),
            "block-bodied arrow function should retain its body return"
        );
    }

    #[test]
    fn lower_arrow_function_block_reuses_outer_label_counter() {
        let ir0 = stmt_ir0(vec![
            Statement::If(IfStatement {
                condition: Expression::BooleanLiteral(true),
                consequent: Box::new(Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(1),
                    span: span(),
                })),
                alternate: None,
                span: span(),
            }),
            Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::ArrowFunction {
                    params: vec![],
                    body: ArrowBody::Block(BlockStatement {
                        body: vec![Statement::If(IfStatement {
                            condition: Expression::BooleanLiteral(false),
                            consequent: Box::new(Statement::Return(ReturnStatement {
                                argument: Some(Expression::NumericLiteral(2)),
                                span: span(),
                            })),
                            alternate: None,
                            span: span(),
                        })],
                        span: span(),
                    }),
                    is_async: false,
                },
                span: span(),
            }),
        ]);
        let result = lower_ir0_to_ir1(&ir0).expect("arrow block labels should stay unique");
        let label_ids: Vec<u32> = result
            .module
            .ops
            .iter()
            .filter_map(|op| match op {
                Ir1Op::Label { id } => Some(*id),
                _ => None,
            })
            .collect();
        let unique_label_count = label_ids.iter().copied().collect::<BTreeSet<_>>().len();
        assert_eq!(label_ids.len(), unique_label_count);
    }

    #[test]
    fn lower_new_expression_emits_construct() {
        let ir0 = expr_ir0(Expression::New {
            callee: Box::new(Expression::Identifier("Foo".into())),
            arguments: vec![Expression::NumericLiteral(1)],
        });
        let result = lower_ir0_to_ir1(&ir0).expect("new expression should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Construct { .. }))
        );
    }

    #[test]
    fn lower_template_literal_emits_template_op() {
        let ir0 = expr_ir0(Expression::TemplateLiteral {
            quasis: vec!["hello ".into(), " world".into()],
            expressions: vec![Expression::Identifier("name".into())],
        });
        let result = lower_ir0_to_ir1(&ir0).expect("template literal should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::TemplateLiteral { .. }))
        );
    }

    #[test]
    fn lower_computed_member_assignment_uses_dynamic_key_without_nop() {
        let ir0 = expr_ir0(Expression::Assignment {
            operator: AssignmentOperator::Assign,
            left: Box::new(Expression::Member {
                object: Box::new(Expression::Identifier("obj".into())),
                property: Box::new(Expression::Identifier("field".into())),
                computed: true,
            }),
            right: Box::new(Expression::NumericLiteral(7)),
        });
        let result = lower_ir0_to_ir1(&ir0).expect("computed member assignment should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::SetProperty {
                key: Ir1PropertyKey::Dynamic
            }
        )));
        assert!(!result.module.ops.iter().any(|op| matches!(op, Ir1Op::Nop)));
    }

    #[test]
    fn lower_non_arithmetic_binary_emits_typed_instruction() {
        let ir0 = expr_ir0(Expression::Binary {
            operator: BinaryOperator::LessThan,
            left: Box::new(Expression::NumericLiteral(1)),
            right: Box::new(Expression::NumericLiteral(2)),
        });
        let ctx = LoweringContext::new("trace-gap", "decision-gap", "policy-gap");
        let output = lower_ir0_to_ir3(&ir0, &ctx).expect("comparison currently lowers");
        assert!(output.ir3.instructions.iter().any(|instruction| matches!(
            instruction,
            crate::ir_contract::Ir3Instruction::Lt { .. }
        )));
    }

    // ================================================================
    // Statement lowering enrichment
    // ================================================================

    #[test]
    fn lower_block_statement() {
        let ir0 = stmt_ir0(vec![Statement::Block(BlockStatement {
            body: vec![Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(1),
                span: span(),
            })],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("block should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::LoadLiteral { .. }))
        );
    }

    #[test]
    fn lower_if_statement_with_else() {
        let ir0 = stmt_ir0(vec![Statement::If(IfStatement {
            condition: Expression::BooleanLiteral(true),
            consequent: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(1),
                span: span(),
            })),
            alternate: Some(Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(2),
                span: span(),
            }))),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("if-else should lower");
        let label_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::Label { .. }))
            .count();
        assert_eq!(label_count, 2); // else label + end label
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfFalsy { .. }))
        );
    }

    #[test]
    fn lower_if_statement_without_else() {
        let ir0 = stmt_ir0(vec![Statement::If(IfStatement {
            condition: Expression::BooleanLiteral(false),
            consequent: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(1),
                span: span(),
            })),
            alternate: None,
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("if-only should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfFalsy { .. }))
        );
    }

    #[test]
    fn lower_for_statement() {
        let ir0 = stmt_ir0(vec![Statement::For(ForStatement {
            init: Some(Box::new(Statement::VariableDeclaration(
                VariableDeclaration {
                    kind: VariableDeclarationKind::Let,
                    declarations: vec![VariableDeclarator {
                        pattern: BindingPattern::Identifier("i".into()),
                        initializer: Some(Expression::NumericLiteral(0)),
                        span: span(),
                    }],
                    span: span(),
                },
            ))),
            condition: Some(Expression::BooleanLiteral(true)),
            update: Some(Expression::NumericLiteral(1)),
            body: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(99),
                span: span(),
            })),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("for should lower");
        let jump_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::Jump { .. }))
            .count();
        assert!(jump_count >= 1); // back-edge
    }

    #[test]
    fn lower_for_in_statement_produces_ir1_ops() {
        let ir0 = stmt_ir0(vec![Statement::ForIn(ForInStatement {
            binding: BindingPattern::Identifier("k".into()),
            binding_kind: Some(VariableDeclarationKind::Let),
            pre_loop_initializer: None,
            object: Expression::Identifier("obj".into()),
            body: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::Identifier("k".into()),
                span: span(),
            })),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("for-in lowering should succeed");
        let ops = &result.module.ops;
        // Must contain ForInInit and ForInNext opcodes.
        assert!(
            ops.iter().any(|op| matches!(op, Ir1Op::ForInInit)),
            "missing ForInInit"
        );
        assert!(
            ops.iter().any(|op| matches!(op, Ir1Op::ForInNext { .. })),
            "missing ForInNext"
        );
    }

    #[test]
    fn legacy_var_for_in_initializer_precedes_rhs_and_reuses_binding_bd_1tafi() {
        let call = |name: &str| Expression::Call {
            callee: Box::new(Expression::Identifier(name.into())),
            arguments: Vec::new(),
        };
        let statement = Statement::ForIn(ForInStatement {
            binding: BindingPattern::Identifier("key".into()),
            binding_kind: Some(VariableDeclarationKind::Var),
            pre_loop_initializer: Some(call("init")),
            object: call("rhs"),
            body: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::Identifier("key".into()),
                span: span(),
            })),
            span: span(),
        });
        assert!(path_statement_contains_usage(&statement, &|expression| {
            matches!(expression, Expression::Call { callee, .. }
                if callee.as_ref() == &Expression::Identifier("init".into()))
        }));

        let result = lower_ir0_to_ir1(&stmt_ir0(vec![statement]))
            .expect("legacy var for-in initializer should lower");
        let ops = &result.module.ops;
        let binding_id = |name: &str| {
            result.module.scopes[0]
                .bindings
                .iter()
                .find(|binding| binding.name == name)
                .unwrap_or_else(|| panic!("missing binding for {name}"))
                .binding_id
        };
        let key_id = binding_id("key");
        let init_id = binding_id("init");
        let rhs_id = binding_id("rhs");
        let position = |predicate: &dyn Fn(&Ir1Op) -> bool| {
            ops.iter()
                .position(predicate)
                .expect("expected ordered IR1 operation")
        };
        let init_load = position(
            &|op| matches!(op, Ir1Op::LoadBinding { binding_id } if *binding_id == init_id),
        );
        let rhs_load = position(
            &|op| matches!(op, Ir1Op::LoadBinding { binding_id } if *binding_id == rhs_id),
        );
        let for_in_init = position(&|op| matches!(op, Ir1Op::ForInInit));
        let for_in_next = position(&|op| matches!(op, Ir1Op::ForInNext { .. }));
        let key_stores = ops
            .iter()
            .enumerate()
            .filter_map(|(index, op)| {
                matches!(op, Ir1Op::StoreBinding { binding_id } if *binding_id == key_id)
                    .then_some(index)
            })
            .collect::<Vec<_>>();
        assert_eq!(key_stores.len(), 2);
        assert!(
            init_load < key_stores[0]
                && key_stores[0] < rhs_load
                && rhs_load < for_in_init
                && for_in_init < for_in_next
                && for_in_next < key_stores[1],
            "expected initializer/store before RHS/enumeration and the same key binding afterward: {ops:?}"
        );
    }

    #[test]
    fn forged_for_in_pre_loop_initializer_fails_closed_bd_1tafi() {
        let ir0 = stmt_ir0(vec![Statement::ForIn(ForInStatement {
            binding: BindingPattern::Identifier("key".into()),
            binding_kind: Some(VariableDeclarationKind::Let),
            pre_loop_initializer: Some(Expression::NumericLiteral(1)),
            object: Expression::ObjectLiteral(Vec::new()),
            body: Box::new(Statement::Block(BlockStatement {
                body: Vec::new(),
                span: span(),
            })),
            span: span(),
        })]);
        assert!(matches!(
            lower_ir0_to_ir1(&ir0),
            Err(LoweringPipelineError::InvariantViolation {
                detail: "for-in pre-loop initializer requires a var identifier binding"
            })
        ));
    }

    #[test]
    fn lower_for_of_statement_produces_ir1_ops() {
        let ir0 = stmt_ir0(vec![Statement::ForOf(ForOfStatement {
            binding: BindingPattern::Identifier("v".into()),
            binding_kind: Some(VariableDeclarationKind::Const),
            iterable: Expression::Identifier("arr".into()),
            body: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::Identifier("v".into()),
                span: span(),
            })),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("for-of lowering should succeed");
        let ops = &result.module.ops;
        // Must contain ForOfInit, ForOfNext, and IteratorClose opcodes.
        assert!(
            ops.iter().any(|op| matches!(op, Ir1Op::ForOfInit)),
            "missing ForOfInit"
        );
        assert!(
            ops.iter().any(|op| matches!(op, Ir1Op::ForOfNext { .. })),
            "missing ForOfNext"
        );
        assert!(
            ops.iter()
                .any(|op| matches!(op, Ir1Op::IteratorClose { .. })),
            "missing IteratorClose"
        );
    }

    #[test]
    fn lower_for_of_head_and_body_have_distinct_close_handlers_bd_t9n3s() {
        let ir0 = stmt_ir0(vec![Statement::ForOf(ForOfStatement {
            binding: BindingPattern::Identifier("v".into()),
            binding_kind: None,
            iterable: Expression::Identifier("arr".into()),
            body: Box::new(Statement::Block(BlockStatement {
                body: Vec::new(),
                span: span(),
            })),
            span: span(),
        })]);
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("for-of lowering should succeed")
            .module;
        let ops = &ir1.ops;
        let init_pos = ops
            .iter()
            .position(|op| matches!(op, Ir1Op::ForOfInit))
            .expect("missing ForOfInit");
        let iterator_binding = match ops.get(init_pos + 1) {
            Some(Ir1Op::StoreBinding { binding_id }) => *binding_id,
            other => panic!("ForOfInit must retain its iterator, got {other:?}"),
        };
        let begin_tries = ops
            .iter()
            .filter_map(|op| match op {
                Ir1Op::BeginTry {
                    catch_label,
                    finally_label,
                } => Some((*catch_label, *finally_label)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(begin_tries.len(), 2, "head and body guards");
        assert_eq!(begin_tries[0], begin_tries[1]);
        assert_ne!(begin_tries[0].1, Some(begin_tries[0].0));
        assert!(ops.windows(2).any(|pair| matches!(
            pair,
            [
                Ir1Op::BeginTry { .. },
                Ir1Op::AssignOp {
                    operator: AssignmentOperator::Assign,
                    ..
                }
            ]
        )));

        let closes = ops
            .iter()
            .filter_map(|op| match op {
                Ir1Op::IteratorClose { reason } => Some(*reason),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            closes,
            vec![
                IteratorCloseReason::Break,
                IteratorCloseReason::Return,
                IteratorCloseReason::Throw,
            ]
        );
        assert!(ops.windows(2).any(|pair| matches!(
            pair,
            [
                Ir1Op::LoadBinding { binding_id },
                Ir1Op::IteratorClose {
                    reason: IteratorCloseReason::Throw
                }
            ] if *binding_id == iterator_binding
        )));
        assert!(
            ops.windows(3).any(|triple| matches!(
                triple,
                [
                    Ir1Op::EnterFinally,
                    Ir1Op::LoadBinding { binding_id },
                    Ir1Op::IteratorClose {
                        reason: IteratorCloseReason::Return
                    }
                ] if *binding_id == iterator_binding
            )),
            "return completion must be owned before iterator close"
        );
    }

    #[test]
    fn lower_for_of_return_handler_survives_ir3_without_enter_catch_bd_t9n3s() {
        let ir0 = stmt_ir0(vec![Statement::ForOf(ForOfStatement {
            binding: BindingPattern::Identifier("value".into()),
            binding_kind: Some(VariableDeclarationKind::Const),
            iterable: Expression::Identifier("values".into()),
            body: Box::new(Statement::Return(ReturnStatement {
                argument: Some(Expression::Identifier("value".into())),
                span: span(),
            })),
            span: span(),
        })]);
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("for-of return lowering")
            .module;
        let ir2 = lower_ir1_to_ir2(&ir1).expect("IR1 to IR2").module;
        let ir3 = lower_ir2_to_ir3(&ir2).expect("IR2 to IR3").module;
        assert_eq!(
            ir3.instructions
                .iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::EnterCatch { .. }))
                .count(),
            0,
            "synthetic throw-close entries must retain their pending exception"
        );
        assert!(ir3.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::IteratorClose {
                reason: IteratorCloseReason::Return,
                ..
            }
        )));
    }

    #[test]
    fn lower_captured_const_for_of_head_as_guarded_scoped_assignment_bd_dp12f() {
        let tree = CanonicalEs2020Parser
            .parse(
                "const fixed = 0; function run() { for (fixed of [1]) {} } run();",
                ParseGoal::Script,
            )
            .expect("captured const for-of source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd_dp12f.js");
        let output = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-bd-dp12f", "decision-bd-dp12f", "policy"),
        )
        .expect("captured const for-of source should lower");
        let fixed = output
            .ir1
            .scopes
            .iter()
            .flat_map(|scope| &scope.bindings)
            .find(|binding| binding.name == "fixed")
            .expect("fixed binding metadata");
        assert_eq!(fixed.kind, BindingKind::Const);
        let cell_name = lexical_capture_cell_name("fixed", fixed.binding_id);
        let cell_pool_indices = output
            .ir3
            .constant_pool
            .iter()
            .enumerate()
            .filter_map(|(index, value)| (value == cell_name.as_str()).then_some(index as u32))
            .collect::<BTreeSet<_>>();
        assert!(
            !cell_pool_indices.is_empty(),
            "captured cell must be pooled"
        );
        assert!(output.ir3.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::DeclareBinding {
                name_pool_index,
                kind: 2
            } if cell_pool_indices.contains(name_pool_index)
        )));
        assert!(output.ir3.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::InitBinding {
                name_pool_index,
                ..
            } if cell_pool_indices.contains(name_pool_index)
        )));

        let (head_guard, throw_close_target, return_close_target) = output
            .ir3
            .instructions
            .iter()
            .enumerate()
            .find_map(|(index, instruction)| match instruction {
                Ir3Instruction::BeginTry {
                    catch_target,
                    finally_target: Some(finally_target),
                } if catch_target != finally_target
                    && matches!(
                        output.ir3.instructions.get(index + 1),
                        Some(Ir3Instruction::StoreScoped {
                            name_pool_index,
                            ..
                        }) if cell_pool_indices.contains(name_pool_index)
                    ) =>
                {
                    Some((index, *catch_target as usize, *finally_target as usize))
                }
                _ => None,
            })
            .expect("loop-head StoreScoped must be inside its throw/return close guard");
        assert!(matches!(
            output.ir3.instructions.get(head_guard + 2),
            Some(Ir3Instruction::EndTry)
        ));
        assert!(matches!(
            output.ir3.instructions.get(throw_close_target),
            Some(Ir3Instruction::EnterFinally)
        ));
        assert!(matches!(
            output.ir3.instructions.get(throw_close_target + 2),
            Some(Ir3Instruction::IteratorClose {
                reason: IteratorCloseReason::Throw,
                ..
            })
        ));
        assert!(matches!(
            output.ir3.instructions.get(return_close_target),
            Some(Ir3Instruction::EnterFinally)
        ));
        assert!(matches!(
            output.ir3.instructions.get(return_close_target + 2),
            Some(Ir3Instruction::IteratorClose {
                reason: IteratorCloseReason::Return,
                ..
            })
        ));
    }

    #[test]
    fn lower_function_local_captured_const_keeps_kind_init_and_checked_store_bd_uhf1m() {
        let tree = CanonicalEs2020Parser
            .parse(
                concat!(
                    "function make() {",
                    "  const fixed = 1;",
                    "  function read() { return fixed; }",
                    "  fixed = 2;",
                    "  return read();",
                    "}",
                    "make();",
                ),
                ParseGoal::Script,
            )
            .expect("captured local const source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd_uhf1m_const.js");
        let output = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-bd-uhf1m", "decision-bd-uhf1m", "policy"),
        )
        .expect("captured local const source should lower");
        let (body_ops, fixed) = output
            .ir1
            .ops
            .iter()
            .find_map(|op| match op {
                Ir1Op::DeclareFunction {
                    name,
                    body_ops,
                    local_lexical_bindings,
                    ..
                } if name == "make" => local_lexical_bindings.as_deref().and_then(|bindings| {
                    bindings
                        .iter()
                        .find(|binding| binding.name == "fixed")
                        .map(|binding| (body_ops, binding))
                }),
                _ => None,
            })
            .expect("make must retain exact metadata for captured local fixed");
        assert_eq!(fixed.kind, BindingKind::Const);
        assert_eq!(
            body_ops
                .iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::StoreBinding { binding_id } if *binding_id == fixed.binding_id
                ))
                .count(),
            1,
            "the declaration must have one initialization store"
        );
        assert_eq!(
            body_ops
                .iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::AssignOp { binding_id, .. } if *binding_id == fixed.binding_id
                ))
                .count(),
            1,
            "the later assignment must remain distinguishable from initialization"
        );

        let cell_name = lexical_capture_cell_name("fixed", fixed.binding_id);
        let cell_pool_index = u32::try_from(
            output
                .ir3
                .constant_pool
                .iter()
                .position(|value| value == cell_name.as_str())
                .expect("exact captured-local cell name must be pooled"),
        )
        .expect("constant-pool index must fit u32");
        let make_body = deferred_ir3_body_bd_6pvhn(&output.ir3, "make");
        let declarations = make_body
            .iter()
            .enumerate()
            .filter_map(|(index, instruction)| match instruction {
                Ir3Instruction::DeclareBinding {
                    name_pool_index,
                    kind,
                } if *name_pool_index == cell_pool_index => Some((index, *kind)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(declarations.len(), 1);
        assert_eq!(
            declarations[0].1, 2,
            "captured const must retain const kind"
        );
        let init_indices = make_body
            .iter()
            .enumerate()
            .filter_map(|(index, instruction)| {
                matches!(
                    instruction,
                    Ir3Instruction::InitBinding { name_pool_index, .. }
                        if *name_pool_index == cell_pool_index
                )
                .then_some(index)
            })
            .collect::<Vec<_>>();
        let store_indices = make_body
            .iter()
            .enumerate()
            .filter_map(|(index, instruction)| {
                matches!(
                    instruction,
                    Ir3Instruction::StoreScoped { name_pool_index, .. }
                        if *name_pool_index == cell_pool_index
                )
                .then_some(index)
            })
            .collect::<Vec<_>>();
        assert_eq!(init_indices.len(), 1, "declaration must initialize once");
        assert_eq!(store_indices.len(), 1, "assignment must stay checked");
        assert!(declarations[0].0 < init_indices[0]);
        assert!(init_indices[0] < store_indices[0]);
    }

    #[test]
    fn lower_captured_local_class_initializes_its_lexical_cell_bd_uhf1m() {
        let tree = CanonicalEs2020Parser
            .parse(
                concat!(
                    "function make() {",
                    "  class Local {}",
                    "  function read() { return Local; }",
                    "  return read;",
                    "}",
                    "make();",
                ),
                ParseGoal::Script,
            )
            .expect("captured local class source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd_uhf1m_class.js");
        let output = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-bd-uhf1m", "decision-bd-uhf1m", "policy"),
        )
        .expect("captured local class source should lower");
        let local = output
            .ir1
            .ops
            .iter()
            .find_map(|op| match op {
                Ir1Op::DeclareFunction {
                    name,
                    local_lexical_bindings,
                    ..
                } if name == "make" => local_lexical_bindings
                    .as_deref()
                    .and_then(|bindings| bindings.iter().find(|binding| binding.name == "Local")),
                _ => None,
            })
            .expect("make must retain exact metadata for captured class Local");
        assert_eq!(local.kind, BindingKind::Let);
        let cell_name = lexical_capture_cell_name("Local", local.binding_id);
        let cell_pool_index = u32::try_from(
            output
                .ir3
                .constant_pool
                .iter()
                .position(|value| value == cell_name.as_str())
                .expect("exact captured-class cell name must be pooled"),
        )
        .expect("constant-pool index must fit u32");
        let make_body = deferred_ir3_body_bd_6pvhn(&output.ir3, "make");
        let local_function_index = u32::try_from(
            output
                .ir3
                .function_table
                .iter()
                .position(|descriptor| descriptor.name.as_deref() == Some("Local"))
                .expect("captured class constructor must have a deferred descriptor"),
        )
        .expect("function-table index must fit u32");
        let create_index = make_body
            .iter()
            .position(|instruction| {
                matches!(
                    instruction,
                    Ir3Instruction::CreateClosure { function_index, .. }
                        if *function_index == local_function_index
                )
            })
            .expect("make must create the Local constructor closure");
        assert_eq!(
            make_body
                .iter()
                .filter(|instruction| matches!(
                    instruction,
                    Ir3Instruction::DeclareBinding {
                        name_pool_index,
                        kind: 1,
                    } if *name_pool_index == cell_pool_index
                ))
                .count(),
            1,
            "captured class must retain lexical let posture"
        );
        let init_indices = make_body
            .iter()
            .enumerate()
            .filter_map(|(index, instruction)| {
                matches!(
                    instruction,
                    Ir3Instruction::InitBinding {
                        name_pool_index,
                        ..
                    } if *name_pool_index == cell_pool_index
                )
                .then_some(index)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            init_indices.len(),
            1,
            "class declaration must initialize its captured lexical cell"
        );
        assert!(
            create_index < init_indices[0],
            "class closure must be created before it initializes the lexical cell"
        );
        assert!(!make_body.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::StoreScoped { name_pool_index, .. }
                if *name_pool_index == cell_pool_index
        )));
    }

    #[test]
    fn lower_outer_labelled_continue_closes_only_crossed_iterator_bd_t9n3s() {
        let inner = Statement::ForOf(ForOfStatement {
            binding: BindingPattern::Identifier("value".into()),
            binding_kind: Some(VariableDeclarationKind::Const),
            iterable: Expression::Identifier("values".into()),
            body: Box::new(Statement::Continue(ContinueStatement {
                label: Some("outer".into()),
                span: span(),
            })),
            span: span(),
        });
        let ir0 = stmt_ir0(vec![Statement::Labeled(LabeledStatement {
            label: "outer".into(),
            body: Box::new(Statement::While(WhileStatement {
                condition: Expression::BooleanLiteral(true),
                body: Box::new(Statement::Block(BlockStatement {
                    body: vec![inner],
                    span: span(),
                })),
                span: span(),
            })),
            span: span(),
        })]);
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("outer labelled continue lowering")
            .module;
        assert_eq!(
            ir1.ops
                .iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::IteratorClose {
                        reason: IteratorCloseReason::Continue
                    }
                ))
                .count(),
            1
        );
        let ir2 = lower_ir1_to_ir2(&ir1).expect("IR1 to IR2").module;
        let ir3 = lower_ir2_to_ir3(&ir2).expect("IR2 to IR3").module;
        assert!(ir3.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::IteratorClose {
                reason: IteratorCloseReason::Continue,
                ..
            }
        )));
    }

    #[test]
    fn lower_nested_duplicate_label_is_semantic_error_bd_t9n3s() {
        let inner = Statement::Labeled(LabeledStatement {
            label: "duplicate".into(),
            body: Box::new(Statement::While(WhileStatement {
                condition: Expression::BooleanLiteral(false),
                body: Box::new(Statement::Block(BlockStatement {
                    body: Vec::new(),
                    span: span(),
                })),
                span: span(),
            })),
            span: span(),
        });
        let ir0 = stmt_ir0(vec![Statement::Labeled(LabeledStatement {
            label: "duplicate".into(),
            body: Box::new(inner),
            span: span(),
        })]);

        let err = lower_ir0_to_ir1(&ir0).expect_err("nested duplicate label must fail");
        assert!(matches!(
            err,
            LoweringPipelineError::SemanticViolation(SemanticError {
                code: SemanticErrorCode::DuplicateLabel,
                binding_name: Some(name),
                ..
            }) if name == "duplicate"
        ));
    }

    #[test]
    fn lower_sequential_label_name_reuse_is_allowed_bd_t9n3s() {
        let labeled_expression = |value| {
            Statement::Labeled(LabeledStatement {
                label: "reusable".into(),
                body: Box::new(Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(value),
                    span: span(),
                })),
                span: span(),
            })
        };
        let ir0 = stmt_ir0(vec![labeled_expression(1), labeled_expression(2)]);

        lower_ir0_to_ir1(&ir0).expect("sequential label scopes must not overlap");
    }

    #[test]
    fn lower_while_statement() {
        let ir0 = stmt_ir0(vec![Statement::While(WhileStatement {
            condition: Expression::BooleanLiteral(true),
            body: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(1),
                span: span(),
            })),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("while should lower");
        let labels = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::Label { .. }))
            .count();
        assert_eq!(labels, 2); // loop + end
    }

    #[test]
    fn lower_do_while_statement() {
        let ir0 = stmt_ir0(vec![Statement::DoWhile(DoWhileStatement {
            condition: Expression::BooleanLiteral(false),
            body: Box::new(Statement::Continue(ContinueStatement {
                label: None,
                span: span(),
            })),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("do-while should lower");
        let labels: Vec<u32> = result
            .module
            .ops
            .iter()
            .filter_map(|op| match op {
                Ir1Op::Label { id } => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(labels.len(), 3); // loop + continue-to-condition + end

        let jumps: Vec<u32> = result
            .module
            .ops
            .iter()
            .filter_map(|op| match op {
                Ir1Op::Jump { label_id } => Some(*label_id),
                _ => None,
            })
            .collect();
        assert!(
            jumps.contains(&labels[1]),
            "continue in do-while must jump to the condition-check label"
        );
        assert!(
            jumps.contains(&labels[0]),
            "do-while must retain a back-edge jump to the loop label"
        );
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::JumpIfFalsy { label_id } if *label_id == labels[2]
        )));
    }

    #[test]
    fn lower_return_with_argument() {
        let ir0 = stmt_ir0(vec![Statement::Return(ReturnStatement {
            argument: Some(Expression::NumericLiteral(42)),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("return should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Return))
        );
    }

    #[test]
    fn lower_return_without_argument() {
        let ir0 = stmt_ir0(vec![Statement::Return(ReturnStatement {
            argument: None,
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("bare return should lower");
        // Should push undefined then return.
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined
            }
        )));
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Return))
        );
    }

    #[test]
    fn lower_throw_statement() {
        let ir0 = stmt_ir0(vec![Statement::Throw(ThrowStatement {
            argument: Expression::StringLiteral("err".into()),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("throw should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Throw))
        );
    }

    #[test]
    fn lower_try_catch_with_param() {
        let ir0 = stmt_ir0(vec![Statement::TryCatch(TryCatchStatement {
            block: BlockStatement {
                body: vec![Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(1),
                    span: span(),
                })],
                span: span(),
            },
            handler: Some(CatchClause {
                parameter: Some("e".into()),
                body: BlockStatement {
                    body: vec![Statement::Expression(ExpressionStatement {
                        raw_directive: None,
                        expression: Expression::Identifier("e".into()),
                        span: span(),
                    })],
                    span: span(),
                },
                span: span(),
            }),
            finalizer: None,
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("try-catch should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::BeginTry { .. }))
        );
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::EndTry))
        );
        let binding = result
            .module
            .scopes
            .first()
            .expect("scope")
            .bindings
            .iter()
            .find(|b| b.name == "e");
        assert!(binding.is_some());
    }

    #[test]
    fn lower_try_catch_with_finalizer() {
        let ir0 = stmt_ir0(vec![Statement::TryCatch(TryCatchStatement {
            block: BlockStatement {
                body: vec![Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(1),
                    span: span(),
                })],
                span: span(),
            },
            handler: None,
            finalizer: Some(BlockStatement {
                body: vec![Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(99),
                    span: span(),
                })],
                span: span(),
            }),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("try-finally should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::BeginTry { .. }))
        );
        // Finally block must have EnterFinally/EndFinally markers
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::EnterFinally)),
            "try/finally must emit EnterFinally IR1 op"
        );
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::EndFinally)),
            "try/finally must emit EndFinally IR1 op"
        );
        // BeginTry must carry a finally_label
        let begin_try = result
            .module
            .ops
            .iter()
            .find(|op| matches!(op, Ir1Op::BeginTry { .. }));
        assert!(
            matches!(
                begin_try,
                Some(Ir1Op::BeginTry {
                    finally_label: Some(_),
                    ..
                })
            ),
            "BeginTry must include finally_label when finalizer is present"
        );
    }

    #[test]
    fn try_finally_emits_ir3_finally_instructions() {
        let ir0 = stmt_ir0(vec![Statement::TryCatch(TryCatchStatement {
            block: BlockStatement {
                body: vec![Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(1),
                    span: span(),
                })],
                span: span(),
            },
            handler: None,
            finalizer: Some(BlockStatement {
                body: vec![Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(99),
                    span: span(),
                })],
                span: span(),
            }),
            span: span(),
        })]);
        let ir1 = lower_ir0_to_ir1(&ir0).expect("try-finally IR0->IR1").module;
        let ir2 = lower_ir1_to_ir2(&ir1).expect("IR1->IR2").module;
        let ir3 = lower_ir2_to_ir3(&ir2).expect("IR2->IR3").module;
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::BeginTry { .. })),
            "IR3 must contain BeginTry"
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EnterFinally)),
            "IR3 must contain EnterFinally"
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EndFinally)),
            "IR3 must contain EndFinally"
        );
        // BeginTry must have a non-None finally_target
        let begin_try = ir3
            .instructions
            .iter()
            .find(|i| matches!(i, Ir3Instruction::BeginTry { .. }));
        assert!(
            matches!(
                begin_try,
                Some(Ir3Instruction::BeginTry {
                    finally_target: Some(_),
                    ..
                })
            ),
            "IR3 BeginTry must have finally_target set when finalizer is present"
        );
    }

    #[test]
    fn try_catch_finally_emits_all_ir3_exception_instructions() {
        let ir0 = stmt_ir0(vec![Statement::TryCatch(TryCatchStatement {
            block: BlockStatement {
                body: vec![Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(1),
                    span: span(),
                })],
                span: span(),
            },
            handler: Some(CatchClause {
                parameter: Some("e".into()),
                body: BlockStatement {
                    body: vec![Statement::Expression(ExpressionStatement {
                        raw_directive: None,
                        expression: Expression::Identifier("e".into()),
                        span: span(),
                    })],
                    span: span(),
                },
                span: span(),
            }),
            finalizer: Some(BlockStatement {
                body: vec![Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(42),
                    span: span(),
                })],
                span: span(),
            }),
            span: span(),
        })]);
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("try-catch-finally IR0->IR1")
            .module;
        let ir2 = lower_ir1_to_ir2(&ir1).expect("IR1->IR2").module;
        let ir3 = lower_ir2_to_ir3(&ir2).expect("IR2->IR3").module;
        // All exception IR3 instructions must be present
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::BeginTry { .. }))
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EndTry))
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EnterCatch { .. }))
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EnterFinally))
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EndFinally))
        );
        // BeginTry must have both catch_target and finally_target
        let begin_try = ir3
            .instructions
            .iter()
            .find(|i| matches!(i, Ir3Instruction::BeginTry { .. }));
        if let Some(Ir3Instruction::BeginTry {
            catch_target,
            finally_target,
        }) = begin_try
        {
            assert!(*catch_target > 0, "catch_target must be resolved");
            assert!(
                finally_target.is_some(),
                "finally_target must be set for try/catch/finally"
            );
        } else {
            panic!("BeginTry not found in IR3 output");
        }
    }

    #[test]
    fn nested_try_catch_lowers_to_ir3() {
        // try { try { throw 1; } catch (inner) { } } catch (outer) { }
        let inner_try = Statement::TryCatch(TryCatchStatement {
            block: BlockStatement {
                body: vec![Statement::Throw(ThrowStatement {
                    argument: Expression::NumericLiteral(1),
                    span: span(),
                })],
                span: span(),
            },
            handler: Some(CatchClause {
                parameter: Some("inner".into()),
                body: BlockStatement {
                    body: vec![],
                    span: span(),
                },
                span: span(),
            }),
            finalizer: None,
            span: span(),
        });
        let ir0 = stmt_ir0(vec![Statement::TryCatch(TryCatchStatement {
            block: BlockStatement {
                body: vec![inner_try],
                span: span(),
            },
            handler: Some(CatchClause {
                parameter: Some("outer".into()),
                body: BlockStatement {
                    body: vec![],
                    span: span(),
                },
                span: span(),
            }),
            finalizer: None,
            span: span(),
        })]);
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("nested try-catch IR0->IR1")
            .module;
        let ir2 = lower_ir1_to_ir2(&ir1).expect("IR1->IR2").module;
        let ir3 = lower_ir2_to_ir3(&ir2).expect("IR2->IR3").module;
        // Must have two BeginTry instructions for nested try blocks
        let begin_try_count = ir3
            .instructions
            .iter()
            .filter(|i| matches!(i, Ir3Instruction::BeginTry { .. }))
            .count();
        assert_eq!(begin_try_count, 2, "nested try must produce 2 BeginTry");
        // Must have a Throw instruction
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::Throw { .. }))
        );
    }

    #[test]
    fn throw_statement_emits_ir3_throw() {
        let ir0 = stmt_ir0(vec![Statement::Throw(ThrowStatement {
            argument: Expression::StringLiteral("err".into()),
            span: span(),
        })]);
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("throw should lower to IR1")
            .module;
        let ir2 = lower_ir1_to_ir2(&ir1).expect("IR1->IR2").module;
        let ir3 = lower_ir2_to_ir3(&ir2).expect("IR2->IR3").module;
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::Throw { .. }))
        );
    }

    #[test]
    fn try_catch_emits_ir3_exception_instructions() {
        let ir0 = stmt_ir0(vec![Statement::TryCatch(TryCatchStatement {
            block: BlockStatement {
                body: vec![Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(1),
                    span: span(),
                })],
                span: span(),
            },
            handler: Some(CatchClause {
                parameter: Some("e".into()),
                body: BlockStatement {
                    body: vec![Statement::Expression(ExpressionStatement {
                        raw_directive: None,
                        expression: Expression::Identifier("e".into()),
                        span: span(),
                    })],
                    span: span(),
                },
                span: span(),
            }),
            finalizer: None,
            span: span(),
        })]);
        let ir1 = lower_ir0_to_ir1(&ir0).expect("try-catch IR0->IR1").module;
        let ir2 = lower_ir1_to_ir2(&ir1).expect("IR1->IR2").module;
        let ir3 = lower_ir2_to_ir3(&ir2).expect("IR2->IR3").module;
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::BeginTry { .. }))
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EndTry))
        );
        assert!(
            ir3.instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::EnterCatch { .. }))
        );
    }

    #[test]
    fn lower_switch_statement() {
        let ir0 = stmt_ir0(vec![Statement::Switch(SwitchStatement {
            discriminant: Expression::Identifier("x".into()),
            cases: vec![
                SwitchCase {
                    test: Some(Expression::NumericLiteral(1)),
                    consequent: vec![Statement::Expression(ExpressionStatement {
                        raw_directive: None,
                        expression: Expression::StringLiteral("one".into()),
                        span: span(),
                    })],
                    span: span(),
                },
                SwitchCase {
                    test: None,
                    consequent: vec![Statement::Expression(ExpressionStatement {
                        raw_directive: None,
                        expression: Expression::StringLiteral("default".into()),
                        span: span(),
                    })],
                    span: span(),
                },
            ],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("switch should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::BinaryOp {
                operator: BinaryOperator::StrictEqual
            }
        )));
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::LoadBinding { .. }))
        );
    }

    #[test]
    fn lower_break_outside_control_flow_is_error() {
        let ir0 = stmt_ir0(vec![Statement::Break(BreakStatement {
            label: None,
            span: span(),
        })]);
        let err = lower_ir0_to_ir1(&ir0).expect_err("top-level break should fail");
        assert!(matches!(
            err,
            LoweringPipelineError::SemanticViolation(SemanticError {
                code: SemanticErrorCode::IllegalBreak,
                ..
            })
        ));
    }

    #[test]
    fn lower_continue_outside_loop_is_error() {
        let ir0 = stmt_ir0(vec![Statement::Continue(ContinueStatement {
            label: None,
            span: span(),
        })]);
        let err = lower_ir0_to_ir1(&ir0).expect_err("top-level continue should fail");
        assert!(matches!(
            err,
            LoweringPipelineError::SemanticViolation(SemanticError {
                code: SemanticErrorCode::IllegalContinue,
                ..
            })
        ));
    }

    #[test]
    fn lower_break_inside_switch_emits_jump() {
        let ir0 = stmt_ir0(vec![Statement::Switch(SwitchStatement {
            discriminant: Expression::Identifier("x".into()),
            cases: vec![SwitchCase {
                test: Some(Expression::NumericLiteral(1)),
                consequent: vec![Statement::Break(BreakStatement {
                    label: None,
                    span: span(),
                })],
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("break in switch should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Jump { .. }))
        );
        assert!(!result.module.ops.iter().any(|op| matches!(op, Ir1Op::Nop)));
    }

    #[test]
    fn lower_continue_inside_for_emits_jump() {
        let ir0 = stmt_ir0(vec![Statement::For(ForStatement {
            init: None,
            condition: Some(Expression::BooleanLiteral(true)),
            update: Some(Expression::NumericLiteral(1)),
            body: Box::new(Statement::Continue(ContinueStatement {
                label: None,
                span: span(),
            })),
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("continue in for should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Jump { .. }))
        );
        assert!(!result.module.ops.iter().any(|op| matches!(op, Ir1Op::Nop)));
    }

    #[test]
    fn lower_block_destructuring_allocates_all_bindings() {
        let ir0 = stmt_ir0(vec![Statement::Block(BlockStatement {
            body: vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Let,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::ObjectPattern(vec![
                        ObjectPatternProperty {
                            key: Expression::Identifier("a".into()),
                            value: BindingPattern::Identifier("a".into()),
                            computed: false,
                            shorthand: true,
                        },
                        ObjectPatternProperty {
                            key: Expression::Identifier("b".into()),
                            value: BindingPattern::Identifier("renamed".into()),
                            computed: false,
                            shorthand: false,
                        },
                    ]),
                    initializer: Some(Expression::Identifier("source".into())),
                    span: span(),
                }],
                span: span(),
            })],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("destructuring block should lower");
        let scope = result.module.scopes.first().expect("root scope");
        assert!(scope.bindings.iter().any(|binding| binding.name == "a"));
        assert!(
            scope
                .bindings
                .iter()
                .any(|binding| binding.name == "renamed")
        );
    }

    #[test]
    fn lower_function_declaration() {
        let ir0 = stmt_ir0(vec![Statement::FunctionDeclaration(FunctionDeclaration {
            name: Some("myFunc".into()),
            params: vec![FunctionParam {
                pattern: BindingPattern::Identifier("a".into()),
                span: span(),
            }],
            body: BlockStatement {
                body: vec![],
                span: span(),
            },
            is_async: false,
            is_generator: false,
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("function should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::DeclareFunction { name, .. } if name == "myFunc"
        )));
    }

    #[test]
    fn rest_parameter_metadata_reaches_ir3_for_function_shapes_bd_ur3tk_9() {
        let ir3 = lower_rest_source_to_ir3(
            "let arrow = (head, ...arrowTail) => arrowTail.length;\
             function outer(head, ...outerTail) {\
               function inner(head, ...innerTail) { return innerTail.length; }\
               return inner(head);\
             }\
             class Bucket {\
               constructor(head, ...ctorTail) {}\
               collect(head, ...methodTail) { return methodTail.length; }\
             }",
        )
        .expect("supported identifier rest parameters should lower");

        for name in ["outer", "inner", "Bucket", "collect"] {
            let desc = ir3
                .function_table
                .iter()
                .find(|desc| desc.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("missing IR3 descriptor for {name}"));
            assert_eq!(desc.arity, 2, "{name} positional arity");
            assert_eq!(desc.rest_param_index, Some(1), "{name} rest slot");
        }

        let arrow = ir3
            .function_table
            .iter()
            .find(|desc| desc.name.is_none())
            .expect("anonymous arrow descriptor");
        assert_eq!(arrow.arity, 2);
        assert_eq!(arrow.rest_param_index, Some(1));
        let main = ir3
            .function_table
            .iter()
            .find(|desc| desc.name.as_deref() == Some("main"))
            .expect("main descriptor");
        assert_eq!(main.rest_param_index, None);
    }

    #[test]
    fn patterned_formals_keep_positional_slots_for_every_function_shape_bd_ur3tk_10() {
        let ir3 = lower_rest_source_to_ir3(
            "function mixed({ value }, ...tail) { return value; }\
             function outer([head], ...outerTail) {\
               function inner({ nested }, ...innerTail) { return nested; }\
               return inner({ nested: head });\
             }\
             let arrow = ({ left }, ...arrowTail) => left;\
             let expressed = function expressed({ right }, ...expressionTail) { return right; };\
             class Bucket {\
               constructor({ item }, ...ctorTail) {}\
               collect([entry], ...methodTail) { return entry; }\
             }\
             let Crate = class Crate {\
               constructor([item], ...exprCtorTail) {}\
               collectExpr({ entry }, ...exprMethodTail) { return entry; }\
             };",
        )
        .expect("patterned prefixes must retain their positional slots before rest");

        for name in [
            "mixed",
            "outer",
            "inner",
            "expressed",
            "Bucket",
            "collect",
            "Crate",
            "collectExpr",
        ] {
            let desc = ir3
                .function_table
                .iter()
                .find(|desc| desc.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("missing IR3 descriptor for {name}"));
            assert_eq!(desc.arity, 2, "{name} must retain both formal slots");
            assert_eq!(desc.rest_param_index, Some(1), "{name} rest slot");
        }

        let arrow = ir3
            .function_table
            .iter()
            .find(|desc| desc.name.is_none())
            .expect("anonymous patterned arrow descriptor");
        assert_eq!(arrow.arity, 2);
        assert_eq!(arrow.rest_param_index, Some(1));
    }

    #[test]
    fn patterned_default_and_rest_formals_execute_bd_ur3tk_10() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function mixed({ value }, scale = 4, ...tail) {\
                 return value * 10 + scale + tail.length;\
             }\
             mixed({ value: 3 }, undefined, 1, 2);",
        );
        let Ir1Op::DeclareFunction {
            param_names,
            rest_param_index,
            ..
        } = ir1
            .ops
            .iter()
            .find(|op| matches!(op, Ir1Op::DeclareFunction { name, .. } if name == "mixed"))
            .expect("mixed declaration")
        else {
            unreachable!("filtered declaration shape")
        };
        assert_eq!(param_names.len(), 3);
        assert!(param_names[0].starts_with("@@franken_internal_param_"));
        assert!(param_names[1].starts_with("@@franken_internal_param_"));
        assert_eq!(param_names[2], "tail");
        assert_eq!(*rest_param_index, Some(2));
        assert!(
            deferred_ir1_body_bd_6pvhn(&ir1, "mixed")
                .iter()
                .any(|op| matches!(op, Ir1Op::GetProperty { .. })),
            "the object and default parameters must run their entry prologue"
        );
        assert!(
            deferred_ir3_body_bd_6pvhn(&module, "mixed")
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::GetProperty { .. }))
        );
        assert_eq!(value, Value::Int(36));
    }

    #[test]
    fn whole_pattern_defaults_execute_bd_laab3() {
        let source_prefix = "function objectDefault({ a = 5 } = {}) { return a; }\
             let arrayDefault = ([a = 7] = []) => a;";

        let (_, _, supplied) = lower_and_execute_deferred_source_bd_6pvhn(&format!(
            "{source_prefix} objectDefault({{ a: 2 }}) + arrayDefault([3]);"
        ));
        assert_eq!(supplied, Value::Int(5));

        let (_, _, explicit_undefined) = lower_and_execute_deferred_source_bd_6pvhn(&format!(
            "{source_prefix} objectDefault(undefined) + arrayDefault(undefined);"
        ));
        assert_eq!(explicit_undefined, Value::Int(12));

        let (_, _, omitted) = lower_and_execute_deferred_source_bd_6pvhn(&format!(
            "{source_prefix} objectDefault() + arrayDefault();"
        ));
        assert_eq!(omitted, Value::Int(12));

        let (_, _, empty_containers) = lower_and_execute_deferred_source_bd_6pvhn(&format!(
            "{source_prefix} objectDefault({{}}) + arrayDefault([]);"
        ));
        assert_eq!(empty_containers, Value::Int(12));
    }

    #[test]
    fn patterned_prologues_execute_for_expression_and_class_shapes_bd_ur3tk_10() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let expressed = function expressed({ value }, add = 1, ...tail) {\
                 return value + add + tail.length;\
             };\
             class Declared {\
                 constructor({ value }, add = 1, ...tail) {\
                     this.total = value + add + tail.length;\
                 }\
                 collect([value], add = 1, ...tail) {\
                     return value + add + tail.length;\
                 }\
             }\
             let Expressed = class Expressed {\
                 constructor([value], add = 1, ...tail) {\
                     this.total = value + add + tail.length;\
                 }\
                 collect({ value }, add = 1, ...tail) {\
                     return value + add + tail.length;\
                 }\
             };\
             let declared = new Declared({ value: 2 }, undefined, 0);\
             let classExpression = new Expressed([4], undefined, 0);\
             expressed({ value: 1 }, undefined, 0)\
                 + declared.total\
                 + declared.collect([3], undefined, 0)\
                 + classExpression.total\
                 + classExpression.collect({ value: 5 }, undefined, 0);",
        );
        assert_eq!(value, Value::Int(25));
    }

    #[test]
    fn earlier_parameter_defaults_execute_across_function_shapes_bd_1e0tp() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function declared(a = 1, b = a) { return b; }\
             let arrow = (a = 1, b = a) => b;\
             let expressed = function(a = 1, b = a) { return b; };\
             class Declared {\
                 constructor(a = 1, b = a) { this.value = b; }\
                 method(a = 1, b = a) { return b; }\
             }\
             let Expressed = class {\
                 constructor(a = 1, b = a) { this.value = b; }\
                 method(a = 1, b = a) { return b; }\
             };\
             function outer() {\
                 return function nested(a = 1, b = a) { return b; };\
             }\
             function captured(a = 1, b = a) { return () => b; }\
             let declaredInstance = new Declared();\
             let expressedInstance = new Expressed();\
             declared() + arrow() + expressed()\
                 + declaredInstance.value + declaredInstance.method()\
                 + expressedInstance.value + expressedInstance.method()\
                 + outer()() + captured()();",
        );
        assert_eq!(value, Value::Int(9));
    }

    #[test]
    fn self_and_later_parameter_reads_throw_reference_error_bd_1e0tp() {
        let cases = [
            (
                "declaration self",
                "function target(a = a) {} try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "ReferenceError:Cannot access 'a' before initialization",
            ),
            (
                "declaration later even when supplied",
                "function target(a = b, b = 2) {} try { target(undefined, 9); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "ReferenceError:Cannot access 'b' before initialization",
            ),
            (
                "arrow",
                "let target = (a = b, b = 2) => a; try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "ReferenceError:Cannot access 'b' before initialization",
            ),
            (
                "function expression",
                "let target = function(a = b, b = 2) { return a; }; try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "ReferenceError:Cannot access 'b' before initialization",
            ),
            (
                "constructor",
                "class Target { constructor(a = b, b = 2) {} } try { new Target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "ReferenceError:Cannot access 'b' before initialization",
            ),
            (
                "method",
                "let target = class { method(a = b, b = 2) {} }; try { new target().method(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "ReferenceError:Cannot access 'b' before initialization",
            ),
            (
                "nested function",
                "function outer() { return function inner(a = b, b = 2) {}; } try { outer()(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "ReferenceError:Cannot access 'b' before initialization",
            ),
        ];

        for (shape, source, expected) in cases {
            let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(source);
            assert_eq!(value, Value::str(expected), "{shape}");
        }
    }

    #[test]
    fn parameter_tdz_tracks_pattern_order_and_rest_bd_1e0tp() {
        let (_, _, earlier) = lower_and_execute_deferred_source_bd_6pvhn(
            "function target({ a = 1, b = a } = {}, [c = 2, d = c] = []) {\
                 return a * 1000 + b * 100 + c * 10 + d;\
             }\
             target();",
        );
        assert_eq!(earlier, Value::Int(1_122));

        for (shape, source, expected_name) in [
            (
                "object self",
                "function target({ a = a } = {}) {} try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "a",
            ),
            (
                "object later",
                "function target({ a = b, b = 2 } = {}) {} try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "b",
            ),
            (
                "array later",
                "function target([a = b, b = 2] = []) {} try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "b",
            ),
            (
                "later rest",
                "function target(a = rest, ...rest) {} try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "rest",
            ),
        ] {
            let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(source);
            assert_eq!(
                value,
                Value::str(format!(
                    "ReferenceError:Cannot access '{expected_name}' before initialization"
                )),
                "{shape}"
            );
        }

        let (_, _, compound_effects) = lower_and_execute_deferred_source_bd_6pvhn(
            "let effects = { count: 0 };\
             function sideEffect() { effects.count = effects.count + 1; return 1; }\
             function target(a = (b += sideEffect()), b = 0) {}\
             try { target(); } catch (error) {}\
             effects.count;",
        );
        assert_eq!(
            compound_effects,
            Value::Int(0),
            "compound assignment must read the TDZ binding before its RHS"
        );

        let (_, _, compound_snapshot) = lower_and_execute_deferred_source_bd_6pvhn(
            "let value = 1;\
             let result = (value += (value = 10));\
             result * 100 + value;",
        );
        assert_eq!(
            compound_snapshot,
            Value::Int(1_111),
            "compound assignment must combine the pre-RHS binding value"
        );
    }

    #[test]
    fn parameter_tdz_checks_are_branch_sensitive_and_cover_writes_bd_1e0tp() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function deadLater(a = true ? 1 : b, b = 2) { return a; }\
             function deadSelf(a = false ? a : 1) { return a; }\
             function supplied(a = b, b = 2) { return a; }\
             function earlierWrite(a = 1, b = (a = 3)) { return a + b; }\
             deadLater() + deadSelf() + supplied(7, 9) + earlierWrite();",
        );
        assert_eq!(value, Value::Int(15));

        for (shape, source, expected_name) in [
            (
                "write later",
                "function target(a = (b = 3), b) {} try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "b",
            ),
            (
                "write self",
                "function target(a = (a = 3)) {} try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "a",
            ),
            (
                "typeof later",
                "function target(a = typeof b, b = 2) {} try { target(); 'missed'; } catch (error) { error.name + ':' + error.message; }",
                "b",
            ),
        ] {
            let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(source);
            assert_eq!(
                value,
                Value::str(format!(
                    "ReferenceError:Cannot access '{expected_name}' before initialization"
                )),
                "{shape}"
            );
        }
    }

    #[test]
    fn nested_and_empty_pattern_formals_execute_bd_ur3tk_10() {
        let (_, _, nested) = lower_and_execute_deferred_source_bd_6pvhn(
            "let combine = ([head, [nested]], scale = 2, ...tail) =>\
                 head + nested * scale + tail.length;\
             combine([1, [3]], undefined, 8, 9);",
        );
        assert_eq!(nested, Value::Int(9));

        let (_, _, empty_rest) = lower_and_execute_deferred_source_bd_6pvhn(
            "function count({}, ...tail) { return tail.length; } count({});",
        );
        assert_eq!(empty_rest, Value::Int(0));

        let (_, _, canonical_numeric_key) = lower_and_execute_deferred_source_bd_6pvhn(
            "function read({ 1: value }, ...tail) { return value + tail.length; }\
             read({ 1: 3 });",
        );
        assert_eq!(canonical_numeric_key, Value::Int(3));

        let (_, _, canonical_decimal_keys) = lower_and_execute_deferred_source_bd_6pvhn(
            "function decimal({ 1.5: value }, ...tail) { return value; }\
             function wide({ 9007199254740992: value }, ...tail) { return value; }\
             decimal({ '1.5': 3 }) + wide({ '9007199254740992': 4 });",
        );
        assert_eq!(canonical_decimal_keys, Value::Int(7));
    }

    #[test]
    fn captureless_default_closure_executes_bd_ur3tk_10() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let Math = 11;\
             function invoke(callback = () => 4, ...tail) {\
                 return callback() + tail.length;\
             }\
             invoke(undefined, 9);",
        );
        assert_eq!(value, Value::Int(5));

        let (_, _, ordinary_function_this) = lower_and_execute_deferred_source_bd_6pvhn(
            "function invoke(callback = function () { return this; }, ...tail) {\
                 return tail.length;\
             }\
             invoke(undefined, 9);",
        );
        assert_eq!(ordinary_function_this, Value::Int(1));

        let (_, _, arrow_with_ordinary_child) = lower_and_execute_deferred_source_bd_6pvhn(
            "function invoke(callback = () => function () { return this; }, ...tail) {\
                 return tail.length;\
             }\
             invoke(undefined, 9);",
        );
        assert_eq!(arrow_with_ordinary_child, Value::Int(1));
    }

    #[test]
    fn unused_static_spelled_self_name_is_not_a_capture_bd_ur3tk_10() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function Math(callback = () => 4, { value }, ...tail) {\
                 return callback() + value + tail.length;\
             }\
             Math(undefined, { value: 3 });",
        );
        assert_eq!(value, Value::Int(7));
    }

    #[test]
    fn synthetic_parameter_slots_cannot_collide_with_source_names_bd_ur3tk_10() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function add(__param_1, { value }) { return __param_1 + value; }\
             add(2, { value: 3 });",
        );
        assert_eq!(value, Value::Int(5));
    }

    #[test]
    fn default_parameter_environment_survives_body_shadowing_bd_ur3tk_10() {
        let (_, _, ordinary) = lower_and_execute_deferred_source_bd_6pvhn(
            "let fallback = 7;\
             function read(value = fallback) {\
                 let fallback = 99;\
                 return value;\
             }\
             read();",
        );
        assert_eq!(ordinary, Value::Int(7));

        let (_, _, static_name) = lower_and_execute_deferred_source_bd_6pvhn(
            "let Math = 11;\
             function readStatic(value = Math) {\
                 let Math = 88;\
                 return value;\
             }\
             readStatic();",
        );
        assert_eq!(static_name, Value::Int(11));

        let (_, _, nested_var) = lower_and_execute_deferred_source_bd_6pvhn(
            "let fallback = 5;\
             function readNested(value = fallback) {\
                 if (true) { var fallback = 77; }\
                 return value;\
             }\
             readNested();",
        );
        assert_eq!(nested_var, Value::Int(5));
    }

    #[test]
    fn object_rest_parameter_patterns_execute_bd_vkf78() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function project({ kept, 1.5: decimal, ...rest }) {\
                 rest.extra = rest.extra + 1;\
                 return kept * 1000 + decimal * 100 + rest.extra * 10\
                     + (rest.kept === undefined ? 1 : 0)\
                     + (rest['1.5'] === undefined ? 2 : 0);\
             }\
             let source = { kept: 2, '1.5': 3, extra: 4 };\
             let result = project(source);\
             result * 100 + source.extra;",
        );

        let body_ir1 = deferred_ir1_body_bd_6pvhn(&ir1, "project");
        assert!(
            body_ir1
                .iter()
                .any(|op| matches!(op, Ir1Op::CopyDataProperties { excluded_count: 2 })),
            "object-rest parameter prologue must carry both exclusions into the copy"
        );
        assert_eq!(
            body_ir1
                .iter()
                .filter(|op| matches!(op, Ir1Op::DeleteProperty { .. }))
                .count(),
            0,
            "object rest must filter exclusions before copying, not delete afterward"
        );
        let body_ir3 = deferred_ir3_body_bd_6pvhn(&module, "project");
        assert!(body_ir3.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::CopyDataProperties {
                excluded: RegRange { count: 2, .. },
                ..
            }
        )));
        assert_eq!(
            body_ir3
                .iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::DeleteProperty { .. }))
                .count(),
            0
        );
        assert_eq!(value, Value::Int(235_304));
    }

    #[test]
    fn nested_and_empty_exclusion_object_rest_parameters_execute_bd_vkf78() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function nested({ box: { kept, ...inside }, ...outside }) {\
                 return kept * 100 + inside.left * 10 + outside.tail;\
             }\
             function copy({ ...rest }) { return rest.a + rest.b; }\
             nested({ box: { kept: 5, left: 6 }, tail: 7 }) * 100\
                 + copy({ a: 8, b: 9 });",
        );
        let nested_counts = deferred_ir1_body_bd_6pvhn(&ir1, "nested")
            .iter()
            .filter_map(|op| match op {
                Ir1Op::CopyDataProperties { excluded_count } => Some(*excluded_count),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(nested_counts, vec![1, 1]);
        assert!(
            deferred_ir3_body_bd_6pvhn(&module, "copy")
                .iter()
                .any(|instruction| matches!(
                    instruction,
                    Ir3Instruction::CopyDataProperties {
                        excluded: RegRange { count: 0, .. },
                        ..
                    }
                ))
        );
        assert_eq!(value, Value::Int(56_717));
    }

    #[test]
    fn nested_rest_parameter_targets_recursively_destructure_slices_bd_cjtvr() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function unpack([...[head, ...tail]]) {\
                 return head * 100 + tail[0] * 10 + tail[1];\
             }\
             unpack([2, 3, 4]);",
        );

        let ir1_body = deferred_ir1_body_bd_6pvhn(&ir1, "unpack");
        assert_eq!(
            ir1_body
                .iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::HostCall { capability, .. } if capability == "builtin:DestructureIteratorInit"
                ))
                .count(),
            2,
            "the outer and nested array patterns each acquire an iterator"
        );
        assert_eq!(
            ir1_body
                .iter()
                .filter(|op| matches!(op, Ir1Op::ArrayPush))
                .count(),
            2,
            "the outer and nested rest loops each collect remaining elements via ArrayPush"
        );
        assert_eq!(
            ir1_body
                .iter()
                .filter(|op| matches!(op, Ir1Op::ArraySlice))
                .count(),
            0,
            "iterator rest destructuring must not eagerly slice"
        );
        assert_eq!(
            deferred_ir3_body_bd_6pvhn(&module, "unpack")
                .iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::ArrayPush { .. }))
                .count(),
            2
        );
        assert_eq!(value, Value::Int(234));
    }

    #[test]
    fn computed_parameter_keys_evaluate_once_and_preserve_tdz_bd_cjtvr() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let state = { calls: 0 };\
             function key() { state.calls = state.calls + 1; return 'picked'; }\
             function project({ [key()]: picked, ...rest }) {\
                 return picked * 100 + rest.left * 10\
                     + (rest.picked === undefined ? 1 : 0);\
             }\
             function earlier(name, { [name]: picked }) { return picked; }\
             function samePattern({ name = 'x', [name]: picked }) { return picked; }\
             project({ picked: 2, left: 3 }) * 100\
                 + earlier('x', { x: 4 }) * 10 + state.calls\
                 + samePattern({ x: 5 });",
        );

        let project_ir1 = deferred_ir1_body_bd_6pvhn(&ir1, "project");
        assert!(project_ir1.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Dynamic
            }
        )));
        assert!(
            project_ir1
                .iter()
                .any(|op| matches!(op, Ir1Op::CopyDataProperties { excluded_count: 1 }))
        );
        assert!(
            deferred_ir3_body_bd_6pvhn(&module, "project")
                .iter()
                .any(|instruction| matches!(
                    instruction,
                    Ir3Instruction::CopyDataProperties {
                        excluded: RegRange { count: 1, .. },
                        ..
                    }
                ))
        );
        assert_eq!(value, Value::Int(23_146));

        let (_, _, tdz) = lower_and_execute_deferred_source_bd_6pvhn(
            "function target({ [later]: picked }, later) { return picked; }\
             try { target({ x: 1 }, 'x'); 'missed'; }\
             catch (error) { error.name + ':' + error.message; }",
        );
        assert_eq!(
            tdz,
            Value::str("ReferenceError:Cannot access 'later' before initialization")
        );

        let (_, _, same_pattern_forward_tdz) = lower_and_execute_deferred_source_bd_6pvhn(
            "function target({ [later]: picked, later }) { return picked; }\
             try { target({ x: 1, later: 'x' }); 'missed'; }\
             catch (error) { error.name + ':' + error.message; }",
        );
        assert_eq!(
            same_pattern_forward_tdz,
            Value::str("ReferenceError:Cannot access 'later' before initialization")
        );
    }

    #[test]
    fn computed_object_rest_declarations_reuse_exact_saved_keys_bd_cjtvr() {
        let (ir1, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let state = { calls: 0 };\
             function key(name) { state.calls = state.calls + 1; return name; }\
             let source = { box: { left: 4 }, tail: 5 };\
             let { [key('box')]: { [key('picked')]: picked = 3, ...inside },\
                   ...outside } = source;\
             state.calls * 10000 + picked * 1000 + inside.left * 100\
                 + outside.tail * 10\
                 + (inside.picked === undefined ? 1 : 0)\
                 + (outside.box === undefined ? 1 : 0);",
        );

        assert_eq!(
            ir1.ops
                .iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::GetProperty {
                        key: Ir1PropertyKey::Dynamic
                    }
                ))
                .count(),
            2
        );
        assert_eq!(
            ir1.ops
                .iter()
                .filter_map(|op| match op {
                    Ir1Op::CopyDataProperties { excluded_count } => Some(*excluded_count),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            vec![1, 1]
        );
        assert_eq!(value, Value::Int(23_452));
    }

    #[test]
    fn same_level_computed_exclusions_evaluate_once_in_order_bd_cjtvr() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let state = { calls: 0, trace: 0 };\
             function key(name, digit) {\
                 state.calls = state.calls + 1;\
                 state.trace = state.trace * 10 + digit;\
                 return name;\
             }\
             let { [key('first', 1)]: first, [key('second', 2)]: second,\
                   ...rest } = { first: 1, second: 2, left: 3 };\
             state.trace * 100000 + state.calls * 10000\
                 + first * 1000 + second * 100 + rest.left * 10\
                 + (rest.first === undefined ? 1 : 0)\
                 + (rest.second === undefined ? 1 : 0);",
        );

        assert_eq!(
            ir1.ops
                .iter()
                .filter(|op| matches!(op, Ir1Op::CopyDataProperties { excluded_count: 2 }))
                .count(),
            1
        );
        assert_eq!(
            module
                .instructions
                .iter()
                .filter(|instruction| matches!(
                    instruction,
                    Ir3Instruction::CopyDataProperties {
                        excluded: RegRange { count: 2, .. },
                        ..
                    }
                ))
                .count(),
            1
        );
        assert_eq!(value, Value::Int(1_221_232));
    }

    #[test]
    fn nested_rest_variable_declaration_recursively_destructures_slice_bd_cjtvr() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let [prefix, ...[head, ...tail]] = [1, 2, 3, 4];\
             prefix * 1000 + head * 100 + tail[0] * 10 + tail[1];",
        );
        assert_eq!(value, Value::Int(1_234));
    }

    #[test]
    fn bare_for_of_head_recomputes_dynamic_exclusion_each_iteration_bd_cjtvr() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let state = { calls: 0 };\
             function key() { state.calls = state.calls + 1; return 'picked'; }\
             let picked = 0;\
             let rest = {};\
             let total = 0;\
             let rows = [{ picked: 1, left: 2 }, { picked: 3, left: 4 }];\
             for ({ [key()]: picked, ...rest } of rows) {\
                 total = total + picked * 10 + rest.left\
                     + (rest.picked === undefined ? 100 : 0);\
             }\
             state.calls * 1000 + total;",
        );

        assert!(ir1.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Dynamic
            }
        )));
        assert!(module.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::CopyDataProperties {
                excluded: RegRange { count: 1, .. },
                ..
            }
        )));
        assert_eq!(value, Value::Int(2_246));
    }

    #[test]
    fn bare_for_in_head_recomputes_dynamic_exclusion_each_iteration_bd_cjtvr() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let state = { calls: 0 };\
             function key() { state.calls = state.calls + 1; return '0'; }\
             let picked = '';\
             let rest = {};\
             let seen = '';\
             for ({ [key()]: picked, ...rest } in { ab: 1, cd: 2 }) {\
                 seen = seen + picked + rest[1];\
             }\
             state.calls + ':' + seen;",
        );

        assert_eq!(value, Value::str("2:abcd"));
    }

    #[test]
    fn nullish_object_bindings_throw_before_computed_keys_bd_sbv6g() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let state = { calls: 0, caught: 0 };\
             function key() { state.calls = state.calls + 1; return 'picked'; }\
             try { let { [key()]: picked } = null; }\
             catch (error) {\
                 state.caught = state.caught + (error.name === 'TypeError' ? 1 : 100);\
             }\
             try { let { [key()]: picked } = undefined; }\
             catch (error) {\
                 state.caught = state.caught + (error.name === 'TypeError' ? 1 : 100);\
             }\
             function project({ [key()]: picked }) { return picked; }\
             try { project(); }\
             catch (error) {\
                 state.caught = state.caught + (error.name === 'TypeError' ? 1 : 100);\
             }\
             try { project(null); }\
             catch (error) {\
                 state.caught = state.caught + (error.name === 'TypeError' ? 1 : 100);\
             }\
             state.calls * 1000 + state.caught;",
        );

        let first_guard = ir1
            .ops
            .iter()
            .position(|op| matches!(op, Ir1Op::JumpIfNullish { .. }))
            .expect("object binding must emit a nullish guard");
        let first_dynamic_key_call = ir1
            .ops
            .iter()
            .position(|op| matches!(op, Ir1Op::Call { .. }))
            .expect("computed binding key must call key()");
        let first_dynamic_get = ir1
            .ops
            .iter()
            .position(|op| {
                matches!(
                    op,
                    Ir1Op::GetProperty {
                        key: Ir1PropertyKey::Dynamic
                    }
                )
            })
            .expect("computed binding key must drive dynamic GetProperty");
        assert!(first_guard < first_dynamic_key_call);
        assert!(first_dynamic_key_call < first_dynamic_get);
        assert!(ir1.ops.iter().any(|op| matches!(
            op,
            Ir1Op::HostCall { capability, .. } if capability == "builtin:TypeError"
        )));
        assert!(
            module
                .instructions
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::JumpIfNullish { .. }))
        );
        assert_eq!(value, Value::Int(4));
    }

    #[test]
    fn object_coercibility_precedes_empty_rest_nested_and_loop_patterns_bd_sbv6g() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let state = { calls: 0, caught: 0 };\
             function key() { state.calls = state.calls + 1; return 'picked'; }\
             try { let {} = null; }\
             catch (error) { state.caught = state.caught + (error.name === 'TypeError'); }\
             try { let { ...rest } = undefined; }\
             catch (error) { state.caught = state.caught + (error.name === 'TypeError'); }\
             try { let { box: { [key()]: picked } } = { box: null }; }\
             catch (error) { state.caught = state.caught + (error.name === 'TypeError'); }\
             let picked = 0;\
             try { for ({ [key()]: picked } of [null]) {} }\
             catch (error) { state.caught = state.caught + (error.name === 'TypeError'); }\
             let {} = 1;\
             let {} = false;\
             let {} = '';\
             let {} = 'ordinary';\
             state.calls * 1000 + state.caught;",
        );

        assert_eq!(value, Value::Int(4));
    }

    fn static_property_key_cases_bd_h4esx() -> Vec<(&'static str, &'static str)> {
        vec![
            (r#""value""#, "value"),
            (r"'v\x61lue'", "value"),
            (r"'v\u0061lue'", "value"),
            (r"'\uD83D\uDE00'", "😀"),
            (r"'\u{1F600}'", "😀"),
            ("'a\\\nb'", "ab"),
            ("'a\\\r\nb'", "ab"),
            ("'a\\\rb'", "ab"),
            ("'a\\\u{2028}b'", "ab"),
            ("'a\\\u{2029}b'", "ab"),
            (r"\u0076alue", "value"),
            ("π", "π"),
            (r"\u03C0", "π"),
            (r"\u037A", "ͺ"),
            (r"a\u037A", "aͺ"),
            ("0x10", "16"),
            ("0b10", "2"),
            ("0o10", "8"),
            ("1_000", "1000"),
            ("1e3", "1000"),
            ("1.5", "1.5"),
            (".5", "0.5"),
            ("1e-6", "0.000001"),
            ("1e-7", "1e-7"),
            ("1e20", "100000000000000000000"),
            ("1e21", "1e+21"),
            ("667082108456853.2", "667082108456853.2"),
            ("9007199254740993", "9007199254740992"),
            ("18446744073709551615", "18446744073709552000"),
            ("0x10n", "16"),
            ("1_000n", "1000"),
            (
                "123456789012345678901234567890n",
                "123456789012345678901234567890",
            ),
        ]
    }

    #[test]
    fn static_object_binding_keys_execute_with_canonical_property_names_bd_h4esx() {
        for (binding_key, canonical_key) in static_property_key_cases_bd_h4esx() {
            let source = format!(
                "function pick({{{binding_key}: parameter}}) {{ return parameter; }}\
                 let {{{binding_key}: variable}} = {{'{canonical_key}': 7}};\
                 pick({{'{canonical_key}': 5}}) * 10 + variable;"
            );
            let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(&source);
            assert_eq!(
                value,
                Value::Int(57),
                "binding key `{binding_key}` must resolve canonical property `{canonical_key}`"
            );
        }
    }

    #[test]
    fn binding_pattern_comment_and_bom_trivia_execute_bd_rcnxf() {
        let (_, _, static_keys) = lower_and_execute_deferred_source_bd_6pvhn(
            "let/* declaration */\u{FEFF}{/* lead */ value /* : , = } ] */: x, \
             'quoted' /* : , = */: y, 1 /* : , = */: z, \
             shorthand /* = , */ = 5} = {value: 7, quoted: 3, 1: 2}; \
             x * 1000 + y * 100 + z * 10 + shorthand;",
        );
        assert_eq!(static_keys, Value::Int(7_325));

        let (_, _, parameters) = lower_and_execute_deferred_source_bd_6pvhn(
            "function pick({value // : , = ] }\n: x}, [/* hole */, y = 2]) { \
                 return x * 10 + y; \
             } \
             pick({value: 7}, [, 3]);",
        );
        assert_eq!(parameters, Value::Int(73));

        let (_, _, tight_defaults) = lower_and_execute_deferred_source_bd_6pvhn(
            "let [x/* tight */=4] = []; \
             let {y/* tight */=3} = {}; \
             x * 10 + y;",
        );
        assert_eq!(tight_defaults, Value::Int(43));

        let (_, _, declaration_lines) = lower_and_execute_deferred_source_bd_6pvhn(
            "let/* closed block trivia */\nlineValue = 4; \
             const\u{FEFF}\nbomValue = 3; \
             lineValue * 10 + bomValue;",
        );
        assert_eq!(declaration_lines, Value::Int(43));

        let (_, _, comment_segments) = lower_and_execute_deferred_source_bd_6pvhn(
            "let/* ; } ] ) */x = 4; \
             let y/* ; ' \" ` { [ */=3; \
             x * 10 + y;",
        );
        assert_eq!(comment_segments, Value::Int(43));

        let (_, _, sloppy_let_asi) = lower_and_execute_deferred_source_bd_6pvhn(
            "var let = 5; var counter = 1; let\n++counter; counter;",
        );
        assert_eq!(sloppy_let_asi, Value::Int(2));

        let (_, _, continued_declarations) = lower_and_execute_deferred_source_bd_6pvhn(
            "const first // before initializer\n= 2; \
             let second // before initializer\n= 3; \
             const [third] // before initializer\n= [4]; \
             let fourth // before comma\n, fifth = 5; \
             first * 1000 + second * 100 + third * 10 + fifth;",
        );
        assert_eq!(continued_declarations, Value::Int(2_345));

        let (_, _, trailing_declarations) = lower_and_execute_deferred_source_bd_6pvhn(
            "let a = 1; const // before binding\n b = 2; \
             let d = 1; const e // before equals\n = 2; \
             let f = 1; let g // before comma\n , h = 2; \
             a + b + d + e + f + h;",
        );
        assert_eq!(trailing_declarations, Value::Int(9));

        let (_, _, sloppy_let_trivia) = lower_and_execute_deferred_source_bd_6pvhn(
            "var let = value => value + 1; \
             var first = let/**/(4); \
             var second = let\u{FEFF}(4); \
             let/**/x = 9; \
             first * 100 + second * 10 + x;",
        );
        assert_eq!(sloppy_let_trivia, Value::Int(559));

        let (_, _, sloppy_let_assignment) =
            lower_and_execute_deferred_source_bd_6pvhn("var let = 0; let\n= 1; let;");
        assert_eq!(sloppy_let_assignment, Value::Int(1));

        let (_, _, sloppy_let_in) = lower_and_execute_deferred_source_bd_6pvhn(
            "var let = 'x'; var object = {x: 1}; let\nin object;",
        );
        assert_eq!(sloppy_let_in, Value::Bool(true));

        for source in [
            "var let = value => value + 1; let\n(4);",
            "var let = value => value + 1; let// call trivia\n(4);",
            "var let = value => value + 1; let\u{FEFF}\n(4);",
        ] {
            let (_, _, sloppy_let_call) = lower_and_execute_deferred_source_bd_6pvhn(source);
            assert_eq!(sloppy_let_call, Value::Int(5), "source: {source:?}");
        }

        let (_, _, sloppy_let_reserved_words) =
            lower_and_execute_deferred_source_bd_6pvhn("var let = 1; let\ntrue; let\nnull; let;");
        assert_eq!(sloppy_let_reserved_words, Value::Int(1));

        let (_, _, leading_statement_trivia) = lower_and_execute_deferred_source_bd_6pvhn(
            "/* leading */ let a = 1; \
             /* before declaration */ const b = 2; \
             a + b;",
        );
        assert_eq!(leading_statement_trivia, Value::Int(3));

        let (_, _, comment_only_segments) = lower_and_execute_deferred_source_bd_6pvhn(
            "let x = 1; /* block only */ ; // line only\n x;",
        );
        assert_eq!(comment_only_segments, Value::Int(1));

        let (_, _, clause_trivia) = lower_and_execute_deferred_source_bd_6pvhn(
            "let x = 0; if (false) { x = 1; }/* clause */else { x = 2; } x;",
        );
        assert_eq!(clause_trivia, Value::Int(2));

        let (_, _, standalone_else) =
            lower_and_execute_deferred_source_bd_6pvhn("let x = 0; if (false) {} else\nx = 2; x;");
        assert_eq!(standalone_else, Value::Int(2));

        let (_, _, clause_identifier_prefix) = lower_and_execute_deferred_source_bd_6pvhn(
            "var else$foo = 7; var x = 0; \
             if (false) { x = 1; } else$foo; x + else$foo;",
        );
        assert_eq!(clause_identifier_prefix, Value::Int(7));

        let (_, _, contextual_for_of) = lower_and_execute_deferred_source_bd_6pvhn(
            "let seen = 0; for (let of of [7]) { seen = of; } seen;",
        );
        assert_eq!(contextual_for_of, Value::Int(7));
    }

    #[test]
    fn postfix_operand_comment_trivia_lowers_and_executes_bd_56geo() {
        let (ir1, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let obj = { \
                 value: 40, \
                 add: function (amount) { return this.value + amount; } \
             }; \
             let read = obj. /* read . */ value; \
             obj. /* call . */ add /* callee */ \
                 (/* argument ) , */ read - 38 /* trailing argument */);",
        );
        assert!(ir1.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Static(key)
            } if key == "value"
        )));
        assert!(ir1.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Static(key)
            } if key == "add"
        )));
        assert!(
            ir1.ops
                .iter()
                .any(|op| matches!(op, Ir1Op::CallMethod { arg_count: 1 }))
        );
        assert_eq!(value, Value::Int(42));
    }

    #[test]
    fn legacy_var_for_in_initializer_executes_once_before_rhs_bd_1tafi() {
        let (_, _, empty_object) = lower_and_execute_deferred_source_bd_6pvhn(
            "var order = 0; \
             function init() { order = order * 10 + 1; return 7; } \
             function rhs() { order = order * 10 + 2; return {}; } \
             for (var key = init() in rhs()) { order = 999; } \
             order * 10 + key;",
        );
        assert_eq!(
            empty_object,
            Value::Int(127),
            "initializer and RHS must run in source order even with no keys"
        );

        let (_, _, multiple_keys) = lower_and_execute_deferred_source_bd_6pvhn(
            "var count = 0; \
             function init() { count = count + 1; return 'seed'; } \
             for (var key = init() in {alpha: 1, beta: 2}) {} \
             count * 10 + (key === 'beta' ? 2 : 0);",
        );
        assert_eq!(
            multiple_keys,
            Value::Int(12),
            "initializer must run once before yielded keys overwrite the var binding"
        );

        let (_, _, deferred_function) = lower_and_execute_deferred_source_bd_6pvhn(
            "function retained() { \
                 for (var key = 7 in {}) {} \
                 return key; \
             } \
             retained();",
        );
        assert_eq!(deferred_function, Value::Int(7));
    }

    #[test]
    fn unicode_and_escaped_binding_names_execute_canonically_bd_t4947() {
        let (_, _, direct) = lower_and_execute_deferred_source_bd_6pvhn(
            r"let π = 7;
              let \u0076alue = 3;
              π * 10 + \u0076alue;",
        );
        assert_eq!(direct, Value::Int(73));

        let (_, _, destructured) = lower_and_execute_deferred_source_bd_6pvhn(
            r"let {π, \u0076alue, a\u037A} = {'π': 7, value: 3, 'aͺ': 2};
              π * 100 + \u0076alue * 10 + a\u037A;",
        );
        assert_eq!(destructured, Value::Int(732));

        let (_, _, arrows) = lower_and_execute_deferred_source_bd_6pvhn(
            r"let make = \u03C0 => π + 1;
              let take = ([\u0076alue]) => value;
              make(9) * 10 + take([4]);",
        );
        assert_eq!(arrows, Value::Int(104));

        let (_, _, escaped_call) = lower_and_execute_deferred_source_bd_6pvhn(
            r"let \u0066n = value => value + 1; \u0066n(4);",
        );
        assert_eq!(escaped_call, Value::Int(5));

        let (_, _, rest_bindings) = lower_and_execute_deferred_source_bd_6pvhn(
            r"let [head, ...\u0074ail] = [1, 2, 3];
              function pair(...\u0076alues) { return values[0] * 10 + values[1]; }
              head * 1000 + tail[0] * 100 + tail[1] * 10 + pair(4, 5);",
        );
        assert_eq!(rest_bindings, Value::Int(1_275));
    }

    #[test]
    fn declaration_and_catch_names_execute_canonically_bd_7vm4l() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            r"function v\u0061lue() { return 7; }
              let result = 0;
              try { throw value(); } catch (e\u0072r) { result = err + 1; }
              result;",
        );
        assert_eq!(value, Value::Int(8));
    }

    #[test]
    fn escaped_import_bindings_collide_after_canonicalization_bd_7vm4l() {
        let tree = CanonicalEs2020Parser
            .parse(
                r"import {first as v\u0061lue} from 'one';
                   import {second as value} from 'two';",
                ParseGoal::Module,
            )
            .expect("each import declaration is locally well-formed");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd_7vm4l.mjs");
        let result = validate_ir0_static_semantics(&ir0);
        assert_eq!(result.error_count(), 1);
        assert!(matches!(
            result.errors.as_slice(),
            [SemanticError {
                code: SemanticErrorCode::DuplicateImportBinding,
                binding_name: Some(name),
                ..
            }] if name == "value"
        ));
    }

    #[test]
    fn sloppy_script_await_and_yield_bindings_execute_as_identifiers_bd_4d60a() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "var await = value => value + 1; var yield = 3; await(yield);",
        );
        assert_eq!(value, Value::Int(4));
    }

    #[test]
    fn static_object_literal_keys_execute_with_canonical_property_names_bd_y74cd() {
        for (object_key, canonical_key) in static_property_key_cases_bd_h4esx() {
            let source = format!("let {{'{canonical_key}': value}} = {{{object_key}: 7}}; value;");
            let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(&source);
            assert_eq!(
                value,
                Value::Int(7),
                "object key `{object_key}` must produce canonical property `{canonical_key}`"
            );
        }
    }

    #[test]
    fn object_literal_shorthand_uses_canonical_identifier_bd_y74cd() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            r"let value = 7;
              let {'value': escaped} = {\u0076alue};
              var await = 3;
              let {'await': contextual} = {await};
              escaped * 10 + contextual;",
        );
        assert_eq!(value, Value::Int(73));
    }

    #[test]
    fn computed_object_literal_keys_evaluate_inner_expression_once_bd_y74cd() {
        let (_, _, primitive_keys) = lower_and_execute_deferred_source_bd_6pvhn(
            "let {'null': null_value} = {[null]: 3};\
             let {'undefined': undefined_value} = {[undefined]: 4};\
             null_value * 10 + undefined_value;",
        );
        assert_eq!(primitive_keys, Value::Int(34));

        let (_, _, order) = lower_and_execute_deferred_source_bd_6pvhn(
            "let order = 0;\
             function key() { order = order * 10 + 1; return 'value'; }\
             function value() { order = order * 10 + 2; return 7; }\
             let {'value': picked} = {[key()]: value()};\
             picked * 100 + order;",
        );
        assert_eq!(order, Value::Int(712));
    }

    #[test]
    fn regexp_computed_object_keys_lower_bd_egjks() {
        let tree = CanonicalEs2020Parser
            .parse(
                "let object = { [/]/]: 7, [/[/]/]: 8 }; \
                 object[/]/] * 10 + object[/[/]/];",
                ParseGoal::Script,
            )
            .expect("RegExp computed-key source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd_egjks.js");
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("RegExp computed keys should lower to IR1")
            .module;
        assert_eq!(
            ir1.ops
                .iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::HostCall { capability, arg_count: 2 }
                        if capability == "regexp:create"
                ))
                .count(),
            4
        );
        assert_eq!(
            ir1.ops
                .iter()
                .filter(|op| matches!(op, Ir1Op::NewObject { count: 2 }))
                .count(),
            1
        );
        assert_eq!(
            ir1.ops
                .iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::GetProperty {
                        key: Ir1PropertyKey::Dynamic
                    }
                ))
                .count(),
            2
        );
    }

    #[test]
    fn mixed_object_spread_preserves_target_and_override_order_bd_ibsn4() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let {a, b, c} = {...{a: 1, b: 2}, b: 9, c: 3};\
             let {'a': after} = {...{a: 1}, a: 9};\
             let {'a': before} = {a: 9, ...{a: 1}};\
             a * 10000 + b * 1000 + c * 100 + after * 10 + before;",
        );
        assert_eq!(value, Value::Int(19_391));
    }

    #[test]
    fn mixed_object_spread_preserves_computed_keys_and_evaluation_order_bd_ibsn4() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let order = 0;\
             function key() { order = order * 10 + 1; return 'a'; }\
             function value() { order = order * 10 + 2; return 9; }\
             let {'a': after} = {...{a: 1}, [key()]: value()};\
             let name = 'a';\
             let {'a': before} = {[name]: 9, ...{a: 1}};\
             after * 1000 + before * 100 + order;",
        );
        assert_eq!(value, Value::Int(9_112));
    }

    #[test]
    fn mixed_object_spread_uses_canonical_static_property_names_bd_ibsn4() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let {'16': radix, '1.5': decimal} = {...{}, 0x10: 7, 1.5: 8};\
             radix * 10 + decimal;",
        );
        assert_eq!(value, Value::Int(78));
    }

    #[test]
    fn mixed_object_spread_executes_in_deferred_function_body_bd_ibsn4() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let order = 0;\
             function source() { order = order * 10 + 1; return {a: 1}; }\
             function key() { order = order * 10 + 2; return 'b'; }\
             function propertyValue() { order = order * 10 + 3; return 9; }\
             function build() { return {...source(), [key()]: propertyValue()}; }\
             let {a, b} = build();\
             a * 10000 + b * 1000 + order;",
        );
        assert_eq!(value, Value::Int(19_123));
    }

    #[test]
    fn parameter_default_closures_share_source_ordered_live_cells_bd_wqbac() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function build(callback = () => later, { later } = { later: 3 }) {\
                 later = later + 1;\
                 return callback;\
             }\
             let first = build(undefined, { later: 10 });\
             let second = build(undefined, { later: 20 });\
             first() * 100 + second();",
        );
        assert_eq!(value, Value::Int(1_121));
    }

    #[test]
    fn immediate_default_closure_read_preserves_later_parameter_tdz_bd_wqbac() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function target(value = (() => later)(), later = 3) { return value; }\
             try { target(undefined, 9); 'missed'; }\
             catch (error) { error.name + ':' + error.message; }",
        );
        assert_eq!(
            value,
            Value::str("ReferenceError:Cannot access 'later' before initialization")
        );
    }

    #[test]
    fn default_arrows_capture_defining_this_across_escape_and_nesting_bd_wqbac() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function make(callback = () => () => this.value) { return callback(); }\
             let holder = { value: 7, make };\
             let arrow = holder.make();\
             let other = { value: 99, arrow };\
             other.arrow();",
        );
        assert_eq!(value, Value::Int(7));
    }

    #[test]
    fn default_arrows_capture_new_target_bd_wqbac() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function Box(read = () => new.target) { this.read = read; }\
             let box = new Box();\
             box.read() === Box;",
        );
        assert_eq!(value, Value::Bool(true));
    }

    #[test]
    fn default_arrows_capture_super_and_defining_this_bd_wqbac() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "class Parent { value() { return this.number; } }\
             class Child extends Parent {\
                 make(callback = () => super.value()) { return callback; }\
             }\
             let child = new Child();\
             child.number = 7;\
             let callback = child.make();\
             let other = { number: 99, callback };\
             other.callback();",
        );
        assert_eq!(value, Value::Int(7));
    }

    #[test]
    fn declaration_and_expression_self_defaults_use_live_cells_bd_wqbac() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function declared(value = declared) { return value; }\
             let original = declared;\
             declared = 7;\
             let self = 9;\
             let wrapped = function self(value = self) { return value === self; };\
             original() * 10 + (wrapped() ? 1 : 0) + self;",
        );
        assert_eq!(value, Value::Int(80));
    }

    #[test]
    fn named_class_constructor_and_method_defaults_use_private_self_bd_wqbac() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let Self = 9;\
             let Wrapped = class Self {\
                 constructor(value = Self) { this.ctor = value === Self; }\
                 method(value = Self) { return value === Self; }\
             };\
             let wrapped = new Wrapped();\
             (wrapped.ctor ? 100 : 0) + (wrapped.method() ? 10 : 0) + Self;",
        );
        assert_eq!(value, Value::Int(119));
    }

    #[test]
    fn named_generator_expression_self_default_gets_private_const_marker_bd_wqbac() {
        let module = lower_rest_source_to_ir3(
            "let outer = 9;\
             let generator = function* outer(value = outer) { yield value; };",
        )
        .expect("named generator expression self default should lower");
        let marker_index = module
            .constant_pool
            .iter()
            .position(|name| name.starts_with(FUNCTION_EXPRESSION_SELF_CAPTURE_PREFIX))
            .expect("named generator expression must use a private self marker");
        assert!(module.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::DeclareBinding {
                name_pool_index,
                kind,
            } if *name_pool_index as usize == marker_index
                && *kind == runtime_binding_kind_code(BindingKind::Const)
        )));
        assert!(
            module
                .instructions
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::CreateGenerator { .. }))
        );
    }

    #[test]
    fn generator_defaults_run_at_invocation_before_body_bd_093id() {
        let (ir1, ir3, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let n = 0;\
             function mark() { n = n * 10 + 1; return 7; }\
             function* g(x = mark()) { n = n * 10 + 2; yield x; }\
             let iterator = g();\
             let atCall = n;\
             let first = iterator.next();\
             atCall + ':' + n + ':' + first.value + ':' + first.done;",
        );
        assert_eq!(value, Value::str("1:12:7:false"));

        let ir1_body = deferred_ir1_body_bd_6pvhn(&ir1, "g");
        assert_eq!(
            ir1_body
                .iter()
                .filter(|op| matches!(op, Ir1Op::GeneratorBodyStart))
                .count(),
            1
        );
        let ir3_body = deferred_ir3_body_bd_6pvhn(&ir3, "g");
        assert_eq!(
            ir3_body
                .iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::GeneratorBodyStart))
                .count(),
            1
        );
    }

    #[test]
    fn named_generator_self_default_is_private_bd_093id() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let inner = 9;\
             let g = function* inner(x = inner) {\
                 yield (x === g ? 100 : 0) + (inner === g ? 10 : 0);\
             };\
             let first = g().next();\
             first.value + inner;",
        );
        assert_eq!(value, Value::Int(119));
    }

    #[test]
    fn generator_next_injects_resume_value_and_completes_bd_093id() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function* g(seed) {\
                 const received = yield seed;\
                 return received + 1;\
             }\
             let iterator = g(10);\
             let first = iterator.next(99);\
             let second = iterator.next(20);\
             let third = iterator.next(30);\
             first.value === 10 && first.done === false\
                 && second.value === 21 && second.done === true\
                 && third.value === undefined && third.done === true;",
        );
        assert_eq!(value, Value::Bool(true));
    }

    #[test]
    fn generator_next_property_requires_receiver_bd_093id() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function* g() { yield 4; }\
             let iterator = g();\
             let nextType = typeof iterator.next;\
             let next = iterator.next;\
             let detachedError = '';\
             try { next(); } catch (error) { detachedError = error.name; }\
             let direct = iterator.next();\
             nextType + ':' + detachedError + ':' + direct.value + ':' + direct.done;",
        );
        assert_eq!(value, Value::str("function:TypeError:4:false"));
    }

    #[test]
    fn generator_method_invocation_preserves_receiver_for_defaults_and_body_bd_093id() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function* g(x = this.n) { yield this.n + x; }\
             let holder = { n: 4, g };\
             holder.g().next().value;",
        );
        assert_eq!(value, Value::Int(8));
    }

    #[test]
    fn nested_plain_generator_call_does_not_inherit_callers_receiver_bd_093id() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function* g() { yield this === holder; }\
             function make() { return g(); }\
             let holder = { make };\
             holder.make().next().value;",
        );
        assert_eq!(value, Value::Bool(false));
    }

    #[test]
    fn generator_default_throw_is_synchronous_bd_093id() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let effects = 0;\
             function fail() { effects += 1; throw 7; }\
             function* defaultThrow(x = fail()) { effects += 100; yield x; }\
             let callCaught = 0;\
             try { defaultThrow(); } catch (error) { callCaught = error; }\
             function* bodyThrow() { effects += 10; throw 8; }\
             let iterator = bodyThrow();\
             let beforeNext = effects;\
             let nextCaught = 0;\
             try { iterator.next(); } catch (error) { nextCaught = error; }\
             callCaught + ':' + beforeNext + ':' + nextCaught + ':' + effects;",
        );
        assert_eq!(value, Value::str("7:1:8:11"));
    }

    #[test]
    fn failed_generator_invocation_does_not_poison_next_activation_bd_093id() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let calls = 0;\
             function init() { calls += 1; if (calls === 1) throw 5; return calls; }\
             function* g(x = init()) { yield x; }\
             let firstCaught = 0;\
             try { g(); } catch (error) { firstCaught = error; }\
             let second = g().next();\
             firstCaught + ':' + calls + ':' + second.value + ':' + second.done;",
        );
        assert_eq!(value, Value::str("5:2:2:false"));
    }

    #[test]
    fn generator_activations_isolate_live_parameter_closures_bd_093id() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let serial = 0;\
             function* g(x = ++serial, read = () => x) {\
                 x += 10;\
                 yield read();\
                 x += 10;\
                 return read();\
             }\
             let a = g();\
             let b = g();\
             let afterCalls = serial;\
             let a1 = a.next();\
             let b1 = b.next();\
             let a2 = a.next();\
             let b2 = b.next();\
             afterCalls + ':' + a1.value + ':' + b1.value + ':'\
                 + a2.value + ':' + b2.value + ':' + serial;",
        );
        assert_eq!(value, Value::str("2:11:12:21:22:2"));
    }

    #[test]
    fn generator_rest_arguments_survive_invocation_and_resume_bd_ur3tk_5() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function* empty(...tail) {\
                 yield tail.length;\
                 return tail.length;\
             }\
             function* fixed(head, ...tail) {\
                 yield head + ':' + tail.length + ':' + tail[0] + ':' + tail[1];\
                 return tail[0] + tail[1];\
             }\
             let emptyIterator = empty();\
             let fixedIterator = fixed('h', 20, 22);\
             let emptyFirst = emptyIterator.next();\
             let fixedFirst = fixedIterator.next();\
             let fixedDone = fixedIterator.next();\
             emptyFirst.value + ':' + emptyFirst.done + ':'\
                 + fixedFirst.value + ':' + fixedFirst.done + ':'\
                 + fixedDone.value + ':' + fixedDone.done;",
        );
        assert_eq!(value, Value::str("0:false:h:2:20:22:false:42:true"));
    }

    #[test]
    fn legacy_markerless_generator_keeps_schema_through_ir1_ir2_ir3_bd_093id() {
        let tree = CanonicalEs2020Parser
            .parse(
                "function* g(x) { yield x; } g(7).next().value;",
                ParseGoal::Script,
            )
            .expect("legacy generator compatibility source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "legacy_generator_bd_093id.js");
        let mut ir1 = lower_ir0_to_ir1(&ir0)
            .expect("current source should lower to IR1")
            .module;
        let body = ir1
            .ops
            .iter_mut()
            .find_map(|op| match op {
                Ir1Op::DeclareFunction {
                    name,
                    body_ops,
                    is_generator: true,
                    ..
                } if name == "g" => Some(body_ops),
                _ => None,
            })
            .expect("lowered generator body should exist");
        body.retain(|op| !matches!(op, Ir1Op::GeneratorBodyStart));

        let current_error = lower_ir1_to_ir2(&ir1)
            .expect_err("current markerless generator IR1 must fail structurally");
        assert!(matches!(
            current_error,
            LoweringPipelineError::IrContractValidation { ref code, .. }
                if code == "IR_INVALID_GENERATOR_BOUNDARY"
        ));

        let legacy_version = crate::ir_contract::IrSchemaVersion {
            major: 0,
            minor: 9,
            patch: 0,
        };
        ir1.header.schema_version = legacy_version;
        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("legacy markerless IR1 should lower")
            .module;
        assert_eq!(ir2.header.schema_version, legacy_version);
        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("legacy markerless IR2 should lower")
            .module;
        assert_eq!(ir3.header.schema_version, legacy_version);
        assert!(
            !ir3.instructions
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::GeneratorBodyStart))
        );

        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        let value = QuickJsLane::with_config(config)
            .execute(&ir3, "trace-legacy-generator-bd-093id")
            .expect("legacy markerless generator should retain first-next start timing")
            .value;
        assert_eq!(value, Value::Int(7));
    }

    #[test]
    fn private_self_defaults_survive_body_shadowing_and_remain_immutable_bd_wqbac() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let functionOuter = 9;\
             let wrapped = function functionOuter(value = functionOuter) {\
                 let functionOuter = 1;\
                 return value === wrapped && functionOuter === 1;\
             };\
             let classOuter = 8;\
             let Wrapped = class classOuter {\
                 constructor(value = classOuter) {\
                     let classOuter = 2;\
                     this.ctor = value === Wrapped && classOuter === 2;\
                 }\
                 method(value = classOuter) {\
                     let classOuter = 3;\
                     return value === Wrapped && classOuter === 3;\
                 }\
             };\
             let immutable = function self() {\
                 'use strict';\
                 try { self = 7; return false; }\
                 catch (error) { return error.name === 'TypeError' && self === immutable; }\
             };\
             let instance = new Wrapped();\
             (wrapped() ? 100 : 0) + (instance.ctor ? 10 : 0)\
                 + (instance.method() ? 1 : 0) + (immutable() ? 1000 : 0)\
                 + functionOuter + classOuter;",
        );
        assert_eq!(value, Value::Int(1_128));
    }

    #[test]
    fn generator_rest_metadata_reaches_suspended_runtime_bd_ur3tk_5() {
        let module = lower_rest_source_to_ir3("function* generated(...tail) { yield tail; }")
            .expect("generator rest arguments should lower once the frame persists its tail");
        let function = module
            .function_table
            .iter()
            .find(|function| function.name.as_deref() == Some("generated"))
            .expect("lowered generator descriptor");
        assert_eq!(function.rest_param_index, Some(0));
        assert_eq!(
            module
                .instructions
                .iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::GeneratorBodyStart))
                .count(),
            1
        );
    }

    #[test]
    fn malformed_ir1_rest_metadata_fails_ir3_lowering_bd_ur3tk_9() {
        let mut ir1 = Ir1Module::new(ContentHash::compute(b"malformed-rest-ir0"), "rest_ir1.js");
        ir1.ops.push(Ir1Op::DeclareFunction {
            name: "malformedRest".to_string(),
            binding_id: 0,
            param_names: vec!["head".to_string(), "tail".to_string()],
            body_ops: vec![
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined,
                },
                Ir1Op::Return,
            ],
            free_vars: Vec::new(),
            free_var_ids: Vec::new(),
            free_var_outer_ids: Vec::new(),
            local_lexical_bindings: None,
            is_generator: false,
            rest_param_index: Some(0),
        });
        ir1.ops.push(Ir1Op::Pop);
        ir1.ops.push(Ir1Op::Return);
        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("IR1->IR2 should preserve hand-built metadata for validation")
            .module;

        assert_eq!(
            lower_ir2_to_ir3(&ir2).expect_err("non-final rest metadata must fail closed"),
            LoweringPipelineError::InvariantViolation {
                detail: "Function rest metadata must identify the final positional parameter",
            }
        );
    }

    #[test]
    fn rest_only_function_and_class_expressions_reach_ir3_bd_ur3tk_9() {
        let ir3 = lower_rest_source_to_ir3(
            "let expressed = function expressed(...expressionTail) { return expressionTail; };\
             let BucketExpression = class BucketExpression {\
               constructor(...ctorTail) {}\
               collectExpression(...methodTail) { return methodTail; }\
             };",
        )
        .expect("rest-only expression forms should lower");

        for name in ["expressed", "BucketExpression", "collectExpression"] {
            let desc = ir3
                .function_table
                .iter()
                .find(|desc| desc.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("missing IR3 descriptor for {name}"));
            assert_eq!(desc.arity, 1, "{name} positional arity");
            assert_eq!(desc.rest_param_index, Some(0), "{name} rest slot");
        }
    }

    #[test]
    fn lower_anonymous_function_declaration() {
        let ir0 = stmt_ir0(vec![Statement::FunctionDeclaration(FunctionDeclaration {
            name: None,
            params: vec![],
            body: BlockStatement {
                body: vec![],
                span: span(),
            },
            is_async: false,
            is_generator: false,
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("anon function should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::DeclareFunction { name, .. } if name == "anonymous"
        )));
    }

    #[test]
    fn function_declaration_with_body_emits_create_closure() {
        let ir0 = stmt_ir0(vec![Statement::FunctionDeclaration(FunctionDeclaration {
            name: Some("answer".into()),
            params: vec![FunctionParam {
                pattern: BindingPattern::Identifier("x".into()),
                span: span(),
            }],
            body: BlockStatement {
                body: vec![Statement::Return(ReturnStatement {
                    argument: Some(Expression::Identifier("x".into())),
                    span: span(),
                })],
                span: span(),
            },
            is_async: false,
            is_generator: false,
            span: span(),
        })]);

        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("function declaration should lower to IR1")
            .module;
        let (param_names, body_ops, free_vars, is_generator) = ir1
            .ops
            .iter()
            .find_map(|op| match op {
                Ir1Op::DeclareFunction {
                    name,
                    param_names,
                    body_ops,
                    free_vars,
                    is_generator,
                    ..
                } if name == "answer" => Some((param_names, body_ops, free_vars, is_generator)),
                _ => None,
            })
            .expect("IR1 should retain the lowered function body");
        assert_eq!(param_names, &vec!["x".to_string()]);
        assert!(
            body_ops
                .iter()
                .any(|op| matches!(op, Ir1Op::LoadBinding { .. })),
            "function body should load its parameter"
        );
        assert!(
            body_ops.iter().any(|op| matches!(op, Ir1Op::Return)),
            "function body should retain an explicit return"
        );
        assert!(free_vars.is_empty());
        assert!(!*is_generator);

        let ir2 = lower_ir1_to_ir2(&ir1)
            .expect("function declaration should lower to IR2")
            .module;
        let ir3 = lower_ir2_to_ir3(&ir2)
            .expect("function declaration should lower to IR3")
            .module;

        let (function_index, capture_count) = ir3
            .instructions
            .iter()
            .find_map(|instruction| match instruction {
                Ir3Instruction::CreateClosure {
                    function_index,
                    capture_count,
                    ..
                } => Some((*function_index, *capture_count)),
                _ => None,
            })
            .expect("IR3 should create a closure for the function declaration");
        assert_eq!(function_index, 1);
        assert_eq!(capture_count, 0);

        let main_halt_index = ir3
            .instructions
            .iter()
            .position(|instruction| matches!(instruction, Ir3Instruction::Halt))
            .expect("main instruction stream should terminate with Halt");
        let function_desc = ir3
            .function_table
            .get(function_index as usize)
            .expect("function table should include the deferred body");
        assert_eq!(function_desc.name.as_deref(), Some("answer"));
        assert_eq!(function_desc.arity, 1);
        assert!(
            function_desc.entry as usize > main_halt_index,
            "function body should be appended after the main instruction stream"
        );
        assert!(
            ir3.instructions[function_desc.entry as usize..]
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::Return { .. })),
            "deferred function body should lower to executable IR3"
        );
    }

    #[test]
    fn deferred_nullish_jump_lowers_and_executes_bd_6pvhn() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function fallback(value) { return value ?? 7; } fallback(null) * 10 + fallback(3);",
        );
        assert!(
            deferred_ir1_body_bd_6pvhn(&ir1, "fallback")
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfNullish { .. })),
            "the source must reach the affected deferred IR1 operation"
        );
        assert!(
            deferred_ir3_body_bd_6pvhn(&module, "fallback")
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::JumpIfNullish { .. })),
            "the deferred body must retain its nullish branch"
        );
        assert_eq!(value, Value::Int(73));
    }

    #[test]
    fn deferred_delete_property_lowers_and_executes_bd_6pvhn() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function remove(key) {\
                 let object = { fixed: 1, dynamic: 2 };\
                 let fixed = delete object.fixed;\
                 let dynamic = delete object[key];\
                 return fixed && dynamic;\
             }\
             remove('dynamic');",
        );
        assert_eq!(
            deferred_ir1_body_bd_6pvhn(&ir1, "remove")
                .iter()
                .filter(|op| matches!(op, Ir1Op::DeleteProperty { .. }))
                .count(),
            2,
            "the source must reach static and dynamic deferred delete operations"
        );
        assert_eq!(
            deferred_ir3_body_bd_6pvhn(&module, "remove")
                .iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::DeleteProperty { .. }))
                .count(),
            2,
            "the deferred body must retain both delete operations"
        );
        assert_eq!(value, Value::Bool(true));
    }

    #[test]
    fn postfix_member_and_call_on_new_result_execute_bd_7rj0t() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function Constructor(value) {\
                 this.value = value;\
                 this.method = function() { return 9; };\
             }\
             new Constructor(5).value + new Constructor().method() + new Constructor(4)['value'];",
        );
        assert_eq!(value, Value::Int(18));
    }

    #[test]
    fn parenthesized_callee_postfix_executes_bd_7rj0t() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function Constructor(value) { this.value = value; }\
             new (Constructor)(6).value;",
        );
        assert_eq!(value, Value::Int(6));
    }

    #[test]
    fn deferred_construct_lowers_and_executes_bd_6pvhn() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function Empty() { this.value = 1; }\
             function Pair(left, right) { this.value = left + right; }\
             function make(EmptyConstructor, PairConstructor) {\
                 return (new EmptyConstructor()).value * 10\
                     + (new PairConstructor(3, 4)).value;\
             }\
             make(Empty, Pair);",
        );
        assert_eq!(
            deferred_ir1_body_bd_6pvhn(&ir1, "make")
                .iter()
                .filter(|op| matches!(op, Ir1Op::Construct { .. }))
                .count(),
            2,
            "the source must reach zero- and multi-argument deferred construction"
        );
        let construct_arg_counts = deferred_ir3_body_bd_6pvhn(&module, "make")
            .iter()
            .filter_map(|instruction| match instruction {
                Ir3Instruction::Construct { args, .. } => Some(args.count),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(construct_arg_counts, vec![0, 2]);
        assert_eq!(value, Value::Int(17));
    }

    #[test]
    fn deferred_template_literal_lowers_and_executes_bd_6pvhn() {
        let (ir1, module, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function render(left, right) { return `${left}:${right}` + ``; } render('a', 7);",
        );
        assert_eq!(
            deferred_ir1_body_bd_6pvhn(&ir1, "render")
                .iter()
                .filter(|op| matches!(op, Ir1Op::TemplateLiteral { .. }))
                .count(),
            2,
            "the source must reach interpolated and empty deferred templates"
        );
        assert_eq!(
            deferred_ir3_body_bd_6pvhn(&module, "render")
                .iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::TemplateLiteral { .. }))
                .count(),
            2,
            "the deferred body must retain both template concatenations"
        );
        assert_eq!(value, Value::Str("a:7".into()));
    }

    #[test]
    fn malformed_module_ops_in_deferred_body_fail_closed_bd_6pvhn() {
        for (body_op, expected_detail) in [
            (
                Ir1Op::ImportModule {
                    specifier: "./dependency.js".into(),
                },
                "ImportModule is not valid in a deferred function body",
            ),
            (
                Ir1Op::ExportBinding {
                    name: "value".to_string(),
                    binding_id: 0,
                },
                "ExportBinding is not valid in a deferred function body",
            ),
        ] {
            let ir2 = malformed_deferred_ir2_bd_6pvhn(vec![body_op]);
            assert_eq!(
                lower_ir2_to_ir3(&ir2)
                    .expect_err("module-only operations in deferred bodies must fail closed"),
                LoweringPipelineError::InvariantViolation {
                    detail: expected_detail,
                }
            );
        }
    }

    #[test]
    fn malformed_empty_nested_declaration_fails_closed_bd_6pvhn() {
        let ir2 = malformed_deferred_ir2_bd_6pvhn(vec![Ir1Op::DeclareFunction {
            name: "empty".to_string(),
            binding_id: 1,
            param_names: Vec::new(),
            body_ops: Vec::new(),
            free_vars: Vec::new(),
            free_var_ids: Vec::new(),
            free_var_outer_ids: Vec::new(),
            local_lexical_bindings: None,
            is_generator: false,
            rest_param_index: None,
        }]);

        assert_eq!(
            lower_ir2_to_ir3(&ir2)
                .expect_err("empty nested deferred declarations must fail closed"),
            LoweringPipelineError::InvariantViolation {
                detail: "Deferred function declaration has an empty body",
            }
        );
    }

    #[test]
    fn valid_empty_nested_source_function_still_lowers_bd_6pvhn() {
        let (ir1, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "function outer() { function inner() {} return inner(); } outer();",
        );
        let inner_body = deferred_ir1_body_bd_6pvhn(&ir1, "outer")
            .iter()
            .find_map(|op| match op {
                Ir1Op::DeclareFunction { name, body_ops, .. } if name == "inner" => Some(body_ops),
                _ => None,
            })
            .expect("source nested declaration should reach the deferred matcher");
        assert!(
            !inner_body.is_empty(),
            "source lowering must synthesize the empty function's return body"
        );
        assert_eq!(value, Value::Undefined);
    }

    #[test]
    fn malformed_deferred_hostcall_underflow_fails_closed_bd_6pvhn() {
        let ir2 = malformed_deferred_ir2_bd_6pvhn(vec![Ir1Op::HostCall {
            capability: "hostcall.invoke".to_string(),
            arg_count: 1,
        }]);

        assert_eq!(
            lower_ir2_to_ir3(&ir2)
                .expect_err("hostcalls must pass through checked capability lowering"),
            LoweringPipelineError::InvariantViolation {
                detail: "Value stack underflow in function-body HostCall",
            }
        );
    }

    #[test]
    fn malformed_deferred_operation_underflows_fail_closed_bd_6pvhn() {
        for (body_op, expected_detail) in [
            (
                Ir1Op::JumpIfNullish { label_id: 0 },
                "JumpIfNullish requires a condition register in a function body",
            ),
            (
                Ir1Op::DeleteProperty {
                    key: Ir1PropertyKey::Static("value".into()),
                },
                "DeleteProperty requires an object register in a function body",
            ),
            (
                Ir1Op::Construct { arg_count: 0 },
                "Value stack underflow in function-body Construct",
            ),
            (
                Ir1Op::TemplateLiteral { quasi_count: 1 },
                "Value stack underflow in function-body TemplateLiteral",
            ),
        ] {
            let ir2 = malformed_deferred_ir2_bd_6pvhn(vec![body_op]);
            assert_eq!(
                lower_ir2_to_ir3(&ir2)
                    .expect_err("malformed deferred stack consumers must fail closed"),
                LoweringPipelineError::InvariantViolation {
                    detail: expected_detail,
                }
            );
        }
    }

    #[test]
    fn malformed_deferred_jump_target_fails_closed_bd_6pvhn() {
        let ir2 = malformed_deferred_ir2_bd_6pvhn(vec![
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Null,
            },
            Ir1Op::JumpIfNullish { label_id: 99 },
        ]);

        assert_eq!(
            lower_ir2_to_ir3(&ir2)
                .expect_err("an unresolved deferred jump must not retain target zero"),
            LoweringPipelineError::InvariantViolation {
                detail: "function-body control-flow references missing label",
            }
        );
    }

    #[test]
    fn malformed_duplicate_deferred_labels_fail_closed_bd_6pvhn() {
        let ir2 =
            malformed_deferred_ir2_bd_6pvhn(vec![Ir1Op::Label { id: 7 }, Ir1Op::Label { id: 7 }]);

        assert_eq!(
            lower_ir2_to_ir3(&ir2)
                .expect_err("duplicate labels must not overwrite deferred jump targets"),
            LoweringPipelineError::InvariantViolation {
                detail: "Deferred function body contains duplicate label ids",
            }
        );
    }

    #[test]
    fn zero_quasi_deferred_template_loads_real_empty_string_bd_6pvhn() {
        let ir2 = malformed_deferred_ir2_bd_6pvhn(vec![
            Ir1Op::TemplateLiteral { quasi_count: 0 },
            Ir1Op::Return,
        ]);
        let module = lower_ir2_to_ir3(&ir2)
            .expect("zero-quasi compatibility artifact should lower deterministically")
            .module;
        let entry = module
            .function_table
            .iter()
            .find(|desc| desc.name.as_deref() == Some("outer"))
            .expect("deferred function descriptor should exist")
            .entry as usize;

        let Ir3Instruction::LoadStr { pool_index, .. } = module.instructions[entry] else {
            panic!("zero-quasi template must materialize an empty string")
        };
        assert_eq!(module.constant_pool[pool_index as usize], "");
    }

    #[test]
    fn deferred_function_try_catch_relocates_and_executes_bd_47p8z() {
        let module = lower_exception_source_to_ir3_bd_47p8z(
            "function f(){ try { throw 7; } catch(e){ return e; } } f();",
        );
        let entry = module
            .function_table
            .iter()
            .find(|desc| desc.name.as_deref() == Some("f"))
            .expect("deferred function descriptor should exist")
            .entry as usize;

        assert!(matches!(
            module.instructions[entry],
            Ir3Instruction::BeginTry {
                catch_target,
                finally_target: None,
            } if catch_target == (entry + 5) as u32
        ));
        assert!(matches!(
            module.instructions[entry + 3],
            Ir3Instruction::EndTry
        ));
        assert!(matches!(
            module.instructions[entry + 5],
            Ir3Instruction::EnterCatch { .. }
        ));
        assert_eq!(execute_exception_module_bd_47p8z(&module), Value::Int(7));
    }

    #[test]
    fn deferred_function_finally_overrides_pending_return_bd_47p8z() {
        let module = lower_exception_source_to_ir3_bd_47p8z(
            "function f(){ try { return 1; } finally { return 2; } } f();",
        );
        let function = module
            .function_table
            .iter()
            .find(|desc| desc.name.as_deref() == Some("f"))
            .expect("deferred function descriptor should exist");
        let entry = function.entry as usize;
        let body = &module.instructions[entry..];

        assert!(matches!(
            module.instructions[entry],
            Ir3Instruction::BeginTry {
                catch_target,
                finally_target: Some(finally_target),
            } if catch_target == (entry + 5) as u32
                && finally_target == (entry + 5) as u32
        ));
        assert!(matches!(
            module.instructions[entry + 5],
            Ir3Instruction::EnterFinally
        ));
        assert!(
            !body
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::EnterCatch { .. })),
            "a finally-only handler must not consume the pending abrupt completion"
        );
        assert_eq!(execute_exception_module_bd_47p8z(&module), Value::Int(2));
    }

    #[test]
    fn deferred_nested_catch_finally_targets_stay_in_function_bd_47p8z() {
        let module = lower_exception_source_to_ir3_bd_47p8z(
            "function f(){ try { try { throw 1; } catch(inner){ throw 2; } finally {} } catch(outer){ return outer; } } f();",
        );
        let entry = module
            .function_table
            .iter()
            .find(|desc| desc.name.as_deref() == Some("f"))
            .expect("deferred function descriptor should exist")
            .entry as usize;
        let body = &module.instructions[entry..];

        assert!(matches!(
            module.instructions[entry],
            Ir3Instruction::BeginTry {
                catch_target,
                finally_target: None,
            } if catch_target == (entry + 18) as u32
        ));
        assert!(matches!(
            module.instructions[entry + 1],
            Ir3Instruction::BeginTry {
                catch_target,
                finally_target: Some(finally_target),
            } if catch_target == (entry + 6) as u32
                && finally_target == (entry + 13) as u32
        ));
        assert!(matches!(
            module.instructions[entry + 7],
            Ir3Instruction::BeginTry {
                catch_target,
                finally_target: Some(finally_target),
            } if catch_target == (entry + 13) as u32
                && finally_target == (entry + 13) as u32
        ));
        assert!(matches!(
            module.instructions[entry + 6],
            Ir3Instruction::EnterCatch { .. }
        ));
        assert!(matches!(
            module.instructions[entry + 13],
            Ir3Instruction::EnterFinally
        ));
        assert!(matches!(
            module.instructions[entry + 18],
            Ir3Instruction::EnterCatch { .. }
        ));
        assert_eq!(
            body.iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::BeginTry { .. }))
                .count(),
            3
        );
        assert_eq!(
            body.iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::EndTry))
                .count(),
            3
        );
        assert_eq!(
            body.iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::EnterCatch { .. }))
                .count(),
            2
        );
        assert_eq!(
            body.iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::EnterFinally))
                .count(),
            1
        );
        assert_eq!(
            body.iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::EndFinally))
                .count(),
            1
        );
        assert_eq!(execute_exception_module_bd_47p8z(&module), Value::Int(2));
    }

    fn execute_exception_source_bd_kfxwe(source: &str) -> Value {
        let module = lower_exception_source_to_ir3_bd_47p8z(source);
        execute_exception_module_bd_47p8z(&module)
    }

    #[test]
    fn break_through_finally_pops_handler_before_later_throw_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "let hits=0; try { while(true) { try { break; } finally { hits=hits+1; } } throw 0; } catch(e) {} hits;",
            ),
            Value::Int(1)
        );
    }

    #[test]
    fn continue_through_finally_does_not_accumulate_handlers_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "let hits=0; let i=0; try { while(i<2) { i=i+1; try { continue; } finally { hits=hits+1; } } throw 0; } catch(e) {} hits;",
            ),
            Value::Int(2)
        );
    }

    #[test]
    fn break_through_try_catch_without_finally_pops_handler_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "let caught=0; try { while(true) { try { break; } catch(e) { caught=99; } } throw 1; } catch(e) { caught=caught+1; } caught;",
            ),
            Value::Int(1)
        );
    }

    #[test]
    fn break_from_catch_pops_finally_guard_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "let hits=0; try { while(true) { try { throw 1; } catch(e) { break; } finally { hits=hits+1; } } throw 2; } catch(e) { hits=hits+10; } hits;",
            ),
            Value::Int(11)
        );
    }

    #[test]
    fn return_from_break_forwarder_does_not_replay_finalizer_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "function f(){ let hits=0; while(true) { try { break; } finally { hits=hits+1; return hits*10+7; } } return 0; } f();",
            ),
            Value::Int(17)
        );
    }

    #[test]
    fn throw_from_break_forwarder_does_not_replay_finalizer_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "let hits=0; try { while(true) { try { break; } finally { hits=hits+1; throw \"new\"; } } } catch(e) { hits=hits+10; } hits;",
            ),
            Value::Int(11)
        );
    }

    #[test]
    fn continue_inside_finally_discards_overridden_exception_bd_kfxwe() {
        let module = lower_exception_source_to_ir3_bd_47p8z(
            "let log=\"\"; let i=0; while(i<1) { i=i+1; try { throw \"old\"; } finally { log=log+\"f\"; continue; } } try { log=log+\"n\"; } finally { log=log+\"g\"; } log;",
        );
        assert!(
            module
                .instructions
                .iter()
                .any(|instruction| matches!(instruction, Ir3Instruction::DiscardAbruptCompletion))
        );
        assert_eq!(
            execute_exception_module_bd_47p8z(&module),
            Value::str("fng")
        );
    }

    #[test]
    fn local_finally_break_restores_suspended_outer_throw_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "let log=\"\"; try { try { throw \"outer\"; } finally { while(true) { try { throw \"inner\"; } finally { break; } } log=log+\"after;\"; } } catch(e) { log=log+\"caught:\"+e; } log;",
            ),
            Value::str("after;caught:outer")
        );
    }

    #[test]
    fn local_finally_continue_restores_suspended_outer_return_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "function f(){ try { return \"outer\"; } finally { let i=0; while(i<1) { i=i+1; try { throw \"inner\"; } finally { continue; } } } } f();",
            ),
            Value::str("outer")
        );
    }

    #[test]
    fn normal_nested_finally_break_preserves_outer_throw_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "let log=\"\"; try { try { throw \"outer\"; } finally { while(true) { try {} finally { break; } } log=log+\"after;\"; } } catch(e) { log=log+\"caught:\"+e; } log;",
            ),
            Value::str("after;caught:outer")
        );
    }

    #[test]
    fn normal_nested_finally_break_preserves_outer_return_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "function f(){ try { return \"outer\"; } finally { while(true) { try {} finally { break; } } } } f();",
            ),
            Value::str("outer")
        );
    }

    #[test]
    fn escaping_throw_discards_inner_return_but_preserves_outer_return_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "function f(){ try { return \"outer\"; } finally { try { try { return \"inner\"; } finally { throw \"new\"; } } catch(e) {} } } f();",
            ),
            Value::str("outer")
        );
    }

    #[test]
    fn throw_caught_inside_same_finally_resumes_owned_return_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "function f(){ try { return \"outer\"; } finally { try { throw \"new\"; } catch(e) {} } } f();",
            ),
            Value::str("outer")
        );
    }

    #[test]
    fn throw_caught_inside_same_finally_resumes_owned_exception_bd_kfxwe() {
        assert_eq!(
            execute_exception_source_bd_kfxwe(
                "let log=\"\"; try { try { throw \"outer\"; } finally { try { throw \"new\"; } catch(e) { log=e+\";\"; } log=log+\"after;\"; } } catch(e) { log=log+e; } log;",
            ),
            Value::str("new;after;outer")
        );
    }

    // ================================================================
    // Additional edge cases
    // ================================================================

    #[test]
    fn lower_nested_binary_expressions() {
        let ir0 = expr_ir0(Expression::Binary {
            operator: BinaryOperator::Multiply,
            left: Box::new(Expression::Binary {
                operator: BinaryOperator::Add,
                left: Box::new(Expression::NumericLiteral(1)),
                right: Box::new(Expression::NumericLiteral(2)),
            }),
            right: Box::new(Expression::NumericLiteral(3)),
        });
        let result = lower_ir0_to_ir1(&ir0).expect("nested binary should lower");
        let op_count = result
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::BinaryOp { .. }))
            .count();
        assert_eq!(op_count, 2);
    }

    #[test]
    fn lower_call_with_no_args() {
        let ir0 = expr_ir0(Expression::Call {
            callee: Box::new(Expression::Identifier("f".into())),
            arguments: vec![],
        });
        let result = lower_ir0_to_ir1(&ir0).expect("0-arg call should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Call { arg_count: 0 }))
        );
    }

    #[test]
    fn lower_empty_array_literal() {
        let ir0 = expr_ir0(Expression::ArrayLiteral(vec![]));
        let result = lower_ir0_to_ir1(&ir0).expect("empty array should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::NewArray { count: 0 }))
        );
    }

    #[test]
    fn lower_empty_object_literal() {
        let ir0 = expr_ir0(Expression::ObjectLiteral(vec![]));
        let result = lower_ir0_to_ir1(&ir0).expect("empty object should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::NewObject { count: 0 }))
        );
    }

    #[test]
    fn lower_null_literal_expression() {
        let ir0 = expr_ir0(Expression::NullLiteral);
        let result = lower_ir0_to_ir1(&ir0).expect("null should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Null
            }
        )));
    }

    #[test]
    fn lower_undefined_literal_expression() {
        let ir0 = expr_ir0(Expression::UndefinedLiteral);
        let result = lower_ir0_to_ir1(&ir0).expect("undefined should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined
            }
        )));
    }

    #[test]
    fn lower_boolean_true_expression() {
        let ir0 = expr_ir0(Expression::BooleanLiteral(true));
        let result = lower_ir0_to_ir1(&ir0).expect("true should lower");
        assert!(result.module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Boolean(true)
            }
        )));
    }

    #[test]
    fn lower_identifier_creates_binding() {
        let ir0 = expr_ir0(Expression::Identifier("myVar".into()));
        let result = lower_ir0_to_ir1(&ir0).expect("identifier should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::LoadBinding { .. }))
        );
        let binding = result
            .module
            .scopes
            .first()
            .expect("scope")
            .bindings
            .iter()
            .find(|b| b.name == "myVar");
        assert!(binding.is_some());
    }

    #[test]
    fn lower_const_without_init_errors() {
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::Identifier("x".into()),
                initializer: None,
                span: span(),
            }],
            span: span(),
        })]);
        let err = lower_ir0_to_ir1(&ir0).expect_err("const without init should fail");
        assert!(matches!(err, LoweringPipelineError::SemanticViolation(_)));
    }

    #[test]
    fn validate_static_semantics_for_in_for_of_noop() {
        let ir0 = stmt_ir0(vec![
            Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("k".into()),
                binding_kind: Some(VariableDeclarationKind::Let),
                pre_loop_initializer: None,
                object: Expression::Identifier("obj".into()),
                body: Box::new(Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(1),
                    span: span(),
                })),
                span: span(),
            }),
            Statement::ForOf(ForOfStatement {
                binding: BindingPattern::Identifier("v".into()),
                binding_kind: Some(VariableDeclarationKind::Const),
                iterable: Expression::Identifier("arr".into()),
                body: Box::new(Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(2),
                    span: span(),
                })),
                span: span(),
            }),
        ]);
        let result = validate_ir0_static_semantics(&ir0);
        assert!(result.is_valid());
    }

    #[test]
    fn full_pipeline_binary_expression() {
        let ir0 = expr_ir0(Expression::Binary {
            operator: BinaryOperator::Subtract,
            left: Box::new(Expression::NumericLiteral(10)),
            right: Box::new(Expression::NumericLiteral(3)),
        });
        let ctx = LoweringContext::new("t", "d", "p");
        let output = lower_ir0_to_ir3(&ir0, &ctx).expect("full pipeline should succeed");
        assert!(!output.ir3.instructions.is_empty());
        assert_eq!(output.witnesses.len(), 3);
        assert_eq!(output.events.len(), 4);
    }

    #[test]
    fn full_pipeline_if_statement() {
        let ir0 = stmt_ir0(vec![Statement::If(IfStatement {
            condition: Expression::BooleanLiteral(true),
            consequent: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(1),
                span: span(),
            })),
            alternate: None,
            span: span(),
        })]);
        let ctx = LoweringContext::new("t", "d", "p");
        let output = lower_ir0_to_ir3(&ir0, &ctx).expect("if pipeline should succeed");
        assert!(!output.ir1.ops.is_empty());
        assert!(!output.ir3.instructions.is_empty());
    }

    #[test]
    fn full_pipeline_while_statement() {
        let ir0 = stmt_ir0(vec![Statement::While(WhileStatement {
            condition: Expression::BooleanLiteral(false),
            body: Box::new(Statement::Expression(ExpressionStatement {
                raw_directive: None,
                expression: Expression::NumericLiteral(1),
                span: span(),
            })),
            span: span(),
        })]);
        let ctx = LoweringContext::new("t", "d", "p");
        let output = lower_ir0_to_ir3(&ir0, &ctx).expect("while pipeline should succeed");
        assert!(!output.ir3.instructions.is_empty());
    }

    #[test]
    fn for_in_without_binding_kind_reuses_existing_assignment_target() {
        let ir0 = stmt_ir0(vec![
            Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Let,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::Identifier("k".into()),
                    initializer: Some(Expression::StringLiteral(String::new().into())),
                    span: span(),
                }],
                span: span(),
            }),
            Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("k".into()),
                binding_kind: None,
                pre_loop_initializer: None,
                object: Expression::Identifier("obj".into()),
                body: Box::new(Statement::Expression(ExpressionStatement {
                    raw_directive: None,
                    expression: Expression::NumericLiteral(1),
                    span: span(),
                })),
                span: span(),
            }),
        ]);
        let result =
            lower_ir0_to_ir1(&ir0).expect("a bare for-in target should assign an existing binding");
        let k_bindings = result.module.scopes[0]
            .bindings
            .iter()
            .filter(|binding| binding.name == "k")
            .collect::<Vec<_>>();
        assert_eq!(k_bindings.len(), 1);
        let k_id = k_bindings[0].binding_id;
        assert_eq!(
            result
                .module
                .ops
                .iter()
                .filter(
                    |op| matches!(op, Ir1Op::StoreBinding { binding_id } if *binding_id == k_id)
                )
                .count(),
            1,
            "the declaration initializer must initialize the existing binding"
        );
        assert_eq!(
            result
                .module
                .ops
                .iter()
                .filter(|op| matches!(
                    op,
                    Ir1Op::AssignOp {
                        binding_id,
                        operator: AssignmentOperator::Assign
                    } if *binding_id == k_id
                ))
                .count(),
            1,
            "the bare loop head must assign that same existing binding"
        );
    }

    #[test]
    fn classify_ir1_op_await_is_read_effect() {
        let (boundary, cap, _flow) = classify_ir1_op(&Ir1Op::Await);
        assert_eq!(boundary, EffectBoundary::ReadEffect);
        assert!(cap.is_none());
    }

    #[test]
    fn classify_ir1_op_throw_is_read_effect() {
        let (boundary, cap, _flow) = classify_ir1_op(&Ir1Op::Throw);
        assert_eq!(boundary, EffectBoundary::ReadEffect);
        assert!(cap.is_none());
    }

    #[test]
    fn classify_ir1_op_call_is_pure() {
        let (boundary, cap, flow) = classify_ir1_op(&Ir1Op::Call { arg_count: 1 });
        assert_eq!(boundary, EffectBoundary::Pure);
        assert!(cap.is_none());
        assert!(flow.is_none());
    }

    #[test]
    fn classify_ir1_op_load_literal_is_pure() {
        let (boundary, cap, _flow) = classify_ir1_op(&Ir1Op::LoadLiteral {
            value: Ir1Literal::Integer(42),
        });
        assert_eq!(boundary, EffectBoundary::Pure);
        assert!(cap.is_none());
    }

    // -- Enrichment: PearlTower 2026-03-02 --

    #[test]
    fn sink_label_to_clearance_public_is_never_sink() {
        assert_eq!(
            sink_label_to_clearance(&Label::Public),
            Clearance::NeverSink
        );
    }

    #[test]
    fn sink_label_to_clearance_internal_is_restricted() {
        assert_eq!(
            sink_label_to_clearance(&Label::Internal),
            Clearance::RestrictedSink
        );
    }

    #[test]
    fn sink_label_to_clearance_confidential_is_audited() {
        assert_eq!(
            sink_label_to_clearance(&Label::Confidential),
            Clearance::AuditedSink
        );
    }

    #[test]
    fn sink_label_to_clearance_secret_is_sealed() {
        assert_eq!(
            sink_label_to_clearance(&Label::Secret),
            Clearance::SealedSink
        );
    }

    #[test]
    fn sink_label_to_clearance_top_secret_is_open() {
        assert_eq!(
            sink_label_to_clearance(&Label::TopSecret),
            Clearance::OpenSink
        );
    }

    #[test]
    fn sink_label_to_clearance_custom_level_0_is_never() {
        let label = Label::Custom {
            name: "low".to_string(),
            level: 0,
        };
        assert_eq!(sink_label_to_clearance(&label), Clearance::NeverSink);
    }

    #[test]
    fn sink_label_to_clearance_custom_level_1_is_restricted() {
        let label = Label::Custom {
            name: "mid".to_string(),
            level: 1,
        };
        assert_eq!(sink_label_to_clearance(&label), Clearance::RestrictedSink);
    }

    #[test]
    fn sink_label_to_clearance_custom_level_2_is_audited() {
        let label = Label::Custom {
            name: "high".to_string(),
            level: 2,
        };
        assert_eq!(sink_label_to_clearance(&label), Clearance::AuditedSink);
    }

    #[test]
    fn sink_label_to_clearance_custom_level_3_is_sealed() {
        let label = Label::Custom {
            name: "critical".to_string(),
            level: 3,
        };
        assert_eq!(sink_label_to_clearance(&label), Clearance::SealedSink);
    }

    #[test]
    fn sink_label_to_clearance_custom_level_4_plus_is_open() {
        for level in [4, 5, 100, u32::MAX] {
            let label = Label::Custom {
                name: format!("lvl{level}"),
                level,
            };
            assert_eq!(sink_label_to_clearance(&label), Clearance::OpenSink);
        }
    }

    #[test]
    fn flow_capability_supports_declassification_true_cases() {
        let cases = [
            CapabilityTag("ifc.declassify".to_string()),
            CapabilityTag("ifc.declassification.route".to_string()),
            CapabilityTag("DECLASSIFY".to_string()),
            CapabilityTag("auto_declassification".to_string()),
        ];
        for cap in &cases {
            assert!(
                flow_capability_supports_declassification(cap),
                "expected true for {:?}",
                cap
            );
        }
    }

    #[test]
    fn flow_capability_supports_declassification_false_cases() {
        let cases = [
            CapabilityTag("hostcall.invoke".to_string()),
            CapabilityTag("module.import".to_string()),
            CapabilityTag("ifc.check_flow".to_string()),
            CapabilityTag("network.write".to_string()),
        ];
        for cap in &cases {
            assert!(
                !flow_capability_supports_declassification(cap),
                "expected false for {:?}",
                cap
            );
        }
    }

    #[test]
    fn runtime_checkpoint_reason_dynamic_capability() {
        let flow = FlowAnnotation {
            data_label: Label::Public,
            sink_clearance: Label::Public,
            declassification_required: false,
        };
        let cap = CapabilityTag("hostcall.invoke".to_string());
        assert_eq!(runtime_checkpoint_reason(&flow, &cap), "dynamic_capability");
    }

    #[test]
    fn runtime_checkpoint_reason_ambiguous_data_label() {
        let flow = FlowAnnotation {
            data_label: Label::Custom {
                name: "pii".to_string(),
                level: 2,
            },
            sink_clearance: Label::Public,
            declassification_required: false,
        };
        let cap = CapabilityTag("ifc.check_flow".to_string());
        assert_eq!(
            runtime_checkpoint_reason(&flow, &cap),
            "ambiguous_data_label"
        );
    }

    #[test]
    fn runtime_checkpoint_reason_ambiguous_sink_clearance() {
        let flow = FlowAnnotation {
            data_label: Label::Public,
            sink_clearance: Label::Custom {
                name: "audit_sink".to_string(),
                level: 1,
            },
            declassification_required: false,
        };
        let cap = CapabilityTag("ifc.check_flow".to_string());
        assert_eq!(
            runtime_checkpoint_reason(&flow, &cap),
            "ambiguous_sink_clearance"
        );
    }

    #[test]
    fn runtime_checkpoint_reason_fallback() {
        let flow = FlowAnnotation {
            data_label: Label::Internal,
            sink_clearance: Label::Internal,
            declassification_required: false,
        };
        let cap = CapabilityTag("ifc.check_flow".to_string());
        assert_eq!(
            runtime_checkpoint_reason(&flow, &cap),
            "runtime_checkpoint_required"
        );
    }

    #[test]
    fn flow_proof_artifact_entry_serde_roundtrip() {
        let entry = FlowProofArtifactEntry {
            op_index: 7,
            body_path: vec![2, 4],
            source_label: Label::Confidential,
            sink_clearance: Label::Internal,
            capability: Some("hostcall.invoke".to_string()),
            proof_method: ProofMethod::StaticAnalysis,
        };
        let json = serde_json::to_string(&entry).unwrap();
        let back: FlowProofArtifactEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(entry, back);
    }

    #[test]
    fn denied_flow_artifact_entry_serde_roundtrip() {
        let entry = DeniedFlowArtifactEntry {
            op_index: 3,
            body_path: vec![1],
            source_label: Label::Secret,
            sink_clearance: Label::Public,
            capability: None,
            reason: "lattice violation".to_string(),
            error_code: "FE-LOWER-IFC-0001".to_string(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let back: DeniedFlowArtifactEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(entry, back);
    }

    #[test]
    fn required_declassification_artifact_entry_serde_roundtrip() {
        let entry = RequiredDeclassificationArtifactEntry {
            op_index: 5,
            body_path: vec![0, 3],
            source_label: Label::Confidential,
            sink_clearance: Label::Public,
            capability: Some("ifc.declassify".to_string()),
            obligation_id: "obl-42".to_string(),
            decision_contract_id: "decision-42".to_string(),
            declassification_route_ref: Some("route-42".to_string()),
            requires_operator_approval: true,
            receipt_linkage_required: true,
            replay_command_hint: REQUIRED_DECLASSIFICATION_REPLAY_COMMAND_HINT.to_string(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let back: RequiredDeclassificationArtifactEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(entry, back);
    }

    #[test]
    fn runtime_checkpoint_artifact_entry_serde_roundtrip() {
        let entry = RuntimeCheckpointArtifactEntry {
            op_index: 9,
            body_path: vec![6],
            source_label: Label::Internal,
            sink_clearance: Label::Custom {
                name: "audit".to_string(),
                level: 2,
            },
            capability: Some("hostcall.invoke".to_string()),
            reason: "dynamic_capability".to_string(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let back: RuntimeCheckpointArtifactEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(entry, back);
    }

    #[test]
    fn lowering_pipeline_error_display_flow_lattice_failure() {
        let err = LoweringPipelineError::FlowLatticeFailure {
            detail: "lattice merge diverged".to_string(),
        };
        let display = err.to_string();
        assert!(
            display.contains("lattice merge diverged"),
            "FlowLatticeFailure display should contain detail: {display}"
        );
    }

    #[test]
    fn runtime_checkpoint_artifact_entry_confidential_roundtrip() {
        let entry = RuntimeCheckpointArtifactEntry {
            op_index: 7,
            body_path: Vec::new(),
            source_label: Label::Confidential,
            sink_clearance: Label::Public,
            capability: Some("ifc.check_flow".to_string()),
            reason: "checkpoint serde roundtrip test".to_string(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let back: RuntimeCheckpointArtifactEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(entry, back);
    }

    #[test]
    fn flow_requires_runtime_checkpoint_confidential() {
        let flow = FlowAnnotation {
            data_label: Label::Confidential,
            sink_clearance: Label::Custom {
                name: "log".to_string(),
                level: 0,
            },
            declassification_required: false,
        };
        let cap = CapabilityTag("ifc.check_flow".to_string());
        assert!(flow_requires_runtime_checkpoint(Some(&flow), &cap));
    }

    #[test]
    fn flow_requires_runtime_checkpoint_static_safe() {
        let flow = FlowAnnotation {
            data_label: Label::Public,
            sink_clearance: Label::Public,
            declassification_required: false,
        };
        let cap = CapabilityTag("ifc.check_flow".to_string());
        assert!(!flow_requires_runtime_checkpoint(Some(&flow), &cap));
    }

    // -- Optional chaining lowering tests (bd-1lsy.2.10.1) ------------------

    #[test]
    fn optional_member_static_property_lowers_to_ir1() {
        // obj?.prop
        let ir0 = expr_ir0(Expression::OptionalMember {
            object: Box::new(Expression::Identifier("obj".to_string())),
            property: Box::new(Expression::Identifier("prop".to_string())),
            computed: false,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("optional member should lower");
        // Must contain JumpIfNullish for the short-circuit path.
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfNullish { .. })),
            "optional member must emit JumpIfNullish"
        );
        // Must contain GetProperty for the non-nullish path.
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::GetProperty { .. })),
            "optional member must emit GetProperty"
        );
        // Must contain LoadLiteral Undefined for the nullish path.
        assert!(
            result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined
                }
            )),
            "optional member must emit LoadLiteral Undefined"
        );
    }

    #[test]
    fn optional_member_computed_property_lowers_to_ir1() {
        // arr?.[0]
        let ir0 = expr_ir0(Expression::OptionalMember {
            object: Box::new(Expression::Identifier("arr".to_string())),
            property: Box::new(Expression::NumericLiteral(0)),
            computed: true,
        });
        let result = lower_ir0_to_ir1(&ir0).expect("optional computed member should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfNullish { .. })),
            "computed optional member must emit JumpIfNullish"
        );
        assert!(
            result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Dynamic
                }
            )),
            "computed optional member must emit dynamic GetProperty"
        );
    }

    #[test]
    fn optional_call_lowers_to_ir1() {
        // fn?.()
        let ir0 = expr_ir0(Expression::OptionalCall {
            callee: Box::new(Expression::Identifier("fn_val".to_string())),
            arguments: vec![],
        });
        let result = lower_ir0_to_ir1(&ir0).expect("optional call should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfNullish { .. })),
            "optional call must emit JumpIfNullish"
        );
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Call { arg_count: 0 })),
            "optional call must emit Call with 0 args"
        );
        assert!(
            result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::UnaryOp {
                    operator: UnaryOperator::Void
                }
            )),
            "optional call must produce undefined via UnaryOp::Void to preserve guard IFC provenance"
        );
    }

    #[test]
    fn optional_call_with_args_lowers_to_ir1() {
        // maybe?.(1, 2)
        let ir0 = expr_ir0(Expression::OptionalCall {
            callee: Box::new(Expression::Identifier("maybe".to_string())),
            arguments: vec![Expression::NumericLiteral(1), Expression::NumericLiteral(2)],
        });
        let result = lower_ir0_to_ir1(&ir0).expect("optional call with args should lower");
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::Call { arg_count: 2 })),
            "optional call must emit Call with 2 args"
        );
    }

    #[test]
    fn optional_member_lowers_through_full_pipeline() {
        // obj?.prop — full IR0 → IR3 pipeline
        let ir0 = expr_ir0(Expression::OptionalMember {
            object: Box::new(Expression::Identifier("obj".to_string())),
            property: Box::new(Expression::Identifier("prop".to_string())),
            computed: false,
        });
        let ir1 = lower_ir0_to_ir1(&ir0).expect("IR0→IR1");
        let ir2 = lower_ir1_to_ir2(&ir1.module).expect("IR1→IR2");
        let ir3 = lower_ir2_to_ir3(&ir2.module).expect("IR2→IR3");
        // IR3 should contain JumpIfNullish.
        assert!(
            ir3.module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::JumpIfNullish { .. })),
            "IR3 must contain JumpIfNullish for optional member"
        );
        // IR3 should contain GetProperty.
        assert!(
            ir3.module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::GetProperty { .. })),
            "IR3 must contain GetProperty for optional member"
        );
        // IR3 should contain LoadUndefined.
        assert!(
            ir3.module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::LoadUndefined { .. })),
            "IR3 must contain LoadUndefined for nullish short-circuit"
        );
    }

    #[test]
    fn optional_call_lowers_through_full_pipeline() {
        // fn?.() — full IR0 → IR3 pipeline
        let ir0 = expr_ir0(Expression::OptionalCall {
            callee: Box::new(Expression::Identifier("fn_val".to_string())),
            arguments: vec![Expression::NumericLiteral(42)],
        });
        let ir1 = lower_ir0_to_ir1(&ir0).expect("IR0→IR1");
        let ir2 = lower_ir1_to_ir2(&ir1.module).expect("IR1→IR2");
        let ir3 = lower_ir2_to_ir3(&ir2.module).expect("IR2→IR3");
        assert!(
            ir3.module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::JumpIfNullish { .. })),
            "IR3 must contain JumpIfNullish for optional call"
        );
        // Optional calls must lower to a real call instruction at IR3.
        assert!(
            ir3.module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::Call { .. })),
            "IR3 must contain Call for optional call"
        );
    }

    #[test]
    fn nested_optional_member_chain_lowers() {
        // a?.b?.c — nested optional members
        let inner = Expression::OptionalMember {
            object: Box::new(Expression::Identifier("a".to_string())),
            property: Box::new(Expression::Identifier("b".to_string())),
            computed: false,
        };
        let ir0 = expr_ir0(Expression::OptionalMember {
            object: Box::new(inner),
            property: Box::new(Expression::Identifier("c".to_string())),
            computed: false,
        });
        let ir1 = lower_ir0_to_ir1(&ir0).expect("nested optional chain should lower");
        // Should emit two JumpIfNullish ops (one per ?. in the chain).
        let nullish_count = ir1
            .module
            .ops
            .iter()
            .filter(|op| matches!(op, Ir1Op::JumpIfNullish { .. }))
            .count();
        assert_eq!(
            nullish_count, 2,
            "nested chain a?.b?.c must emit 2 JumpIfNullish ops"
        );
    }

    // -----------------------------------------------------------------------
    // Destructuring completeness tests (bd-6a61n.1.5)
    // -----------------------------------------------------------------------

    #[test]
    fn object_destructuring_emits_get_property() {
        // const { a, b } = source
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ObjectPattern(vec![
                    ObjectPatternProperty {
                        key: Expression::Identifier("a".into()),
                        value: BindingPattern::Identifier("a".into()),
                        computed: false,
                        shorthand: true,
                    },
                    ObjectPatternProperty {
                        key: Expression::Identifier("b".into()),
                        value: BindingPattern::Identifier("b".into()),
                        computed: false,
                        shorthand: true,
                    },
                ]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        let get_props: Vec<_> = result
            .module
            .ops
            .iter()
            .filter_map(|op| {
                if let Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static(k),
                } = op
                {
                    k.as_str()
                } else {
                    None
                }
            })
            .collect();
        assert!(
            get_props.contains(&"a"),
            "should emit GetProperty for 'a', got: {get_props:?}"
        );
        assert!(
            get_props.contains(&"b"),
            "should emit GetProperty for 'b', got: {get_props:?}"
        );
    }

    #[test]
    fn object_destructuring_lone_surrogate_key_stays_static_bd_b12xs_6() {
        let expected = JsString::from_code_units(&[0xD800]);
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ObjectPattern(vec![ObjectPatternProperty {
                    key: Expression::StringLiteral(expected.clone()),
                    value: BindingPattern::Identifier("value".into()),
                    computed: false,
                    shorthand: false,
                }]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);

        let module = lower_ir0_to_ir1(&ir0)
            .expect("exact object-pattern key should lower")
            .module;
        assert!(module.ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Static(key)
            } if key == &expected
        )));
    }

    #[test]
    fn object_destructuring_rename_emits_correct_key() {
        // const { a: x } = source — key is "a", binding is "x"
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ObjectPattern(vec![ObjectPatternProperty {
                    key: Expression::Identifier("a".into()),
                    value: BindingPattern::Identifier("x".into()),
                    computed: false,
                    shorthand: false,
                }]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        let get_props: Vec<_> = result
            .module
            .ops
            .iter()
            .filter_map(|op| {
                if let Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static(k),
                } = op
                {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        assert!(
            get_props.contains(&JsString::from("a")),
            "should emit GetProperty for key 'a', got: {get_props:?}"
        );
        // Verify binding "x" exists.
        let scope = result.module.scopes.first().expect("root scope");
        assert!(scope.bindings.iter().any(|b| b.name == "x"));
    }

    #[test]
    fn object_rest_declaration_clones_and_excludes_static_keys_bd_vkf78() {
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ObjectPattern(vec![
                    ObjectPatternProperty {
                        key: Expression::Identifier("kept".into()),
                        value: BindingPattern::Identifier("kept".into()),
                        computed: false,
                        shorthand: true,
                    },
                    ObjectPatternProperty {
                        key: Expression::FloatLiteral(1.5_f64.to_bits()),
                        value: BindingPattern::Identifier("decimal".into()),
                        computed: false,
                        shorthand: false,
                    },
                    ObjectPatternProperty {
                        key: Expression::Identifier("rest".into()),
                        value: BindingPattern::Rest(Box::new(BindingPattern::Identifier(
                            "rest".into(),
                        ))),
                        computed: false,
                        shorthand: false,
                    },
                ]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);

        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("object-rest declaration should lower to IR1")
            .module;
        assert_eq!(
            ir1.ops
                .iter()
                .filter(|op| matches!(op, Ir1Op::CopyDataProperties { excluded_count: 2 }))
                .count(),
            1
        );
        assert_eq!(
            ir1.ops
                .iter()
                .filter(|op| matches!(op, Ir1Op::DeleteProperty { .. }))
                .count(),
            0
        );
        let exclusion_literals = ir1.ops.windows(3).find_map(|window| match window {
            [
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::String(first),
                },
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::String(second),
                },
                Ir1Op::CopyDataProperties { excluded_count: 2 },
            ] => Some((first.to_string(), second.to_string())),
            _ => None,
        });
        assert_eq!(
            exclusion_literals,
            Some(("kept".to_string(), "1.5".to_string()))
        );
        let scope = ir1.scopes.first().expect("root scope");
        assert!(scope.bindings.iter().any(|binding| binding.name == "rest"));

        let ir3 = lower_ir0_to_ir3(
            &ir0,
            &LoweringContext::new("trace-object-rest", "decision-object-rest", "policy"),
        )
        .expect("object-rest declaration should lower through IR3")
        .ir3;
        assert!(ir3.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::CopyDataProperties {
                excluded: RegRange { count: 2, .. },
                ..
            }
        )));
        assert_eq!(
            ir3.instructions
                .iter()
                .filter(|instruction| matches!(instruction, Ir3Instruction::DeleteProperty { .. }))
                .count(),
            0
        );
    }

    #[test]
    fn object_rest_declaration_executes_without_aliasing_source_bd_vkf78() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let source = { kept: 1, left: 2 };\
             let { kept, ...rest } = source;\
             rest.left = 9;\
             let { ...copy } = { a: 3, b: 4 };\
             source.left * 100 + rest.left * 10 + copy.a + copy.b;",
        );
        assert_eq!(value, Value::Int(297));
    }

    #[test]
    fn object_rest_filters_exclusions_before_accessor_reads_bd_f1ixz() {
        let (_, _, value) = lower_and_execute_deferred_source_bd_6pvhn(
            "let source = { marker: 7, excludedReads: 0, includedReads: 0,\
             get excluded() {\
                 this.excludedReads = this.excludedReads + 1; return 2;\
             },\
             get included() {\
                 this.includedReads = this.includedReads + 1; return this.marker;\
             } };\
             let { excluded, ...rest } = source;\
             source.excludedReads * 1000 + source.includedReads * 100\
                 + excluded * 10 + rest.included;",
        );
        assert_eq!(
            value,
            Value::Int(1_127),
            "the consumed getter runs once, the included getter runs once, and its receiver is source"
        );
    }

    fn assert_destructure_iterator_protocol(operations: &[Ir1Op], expected_protocol: &[&str]) {
        let protocol: Vec<_> = operations
            .iter()
            .filter_map(|op| match op {
                Ir1Op::HostCall { capability, .. }
                    if capability.starts_with("builtin:DestructureIterator") =>
                {
                    Some(capability.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(protocol, expected_protocol);
        assert!(
            !operations
                .iter()
                .any(|op| matches!(op, Ir1Op::GetProperty { .. } | Ir1Op::ArraySlice)),
            "array patterns must never fall back to indexed Get or eager slicing"
        );
        let acquisitions = protocol
            .iter()
            .filter(|cap| **cap == "builtin:DestructureIteratorInit")
            .count();
        for reason in [
            IteratorCloseReason::Break,
            IteratorCloseReason::Throw,
            IteratorCloseReason::Return,
        ] {
            assert_eq!(
                operations
                    .iter()
                    .filter(|op| matches!(op, Ir1Op::IteratorClose { reason: r } if *r == reason))
                    .count(),
                acquisitions,
                "every array pattern owns a normal, throw and return close path"
            );
        }
    }

    #[test]
    fn array_destructuring_emits_indexed_get_property() {
        // const [a, b] = source
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ArrayPattern(vec![
                    Some(BindingPattern::Identifier("a".into())),
                    Some(BindingPattern::Identifier("b".into())),
                ]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        assert_destructure_iterator_protocol(
            &result.module.ops,
            &[
                "builtin:DestructureIteratorInit",
                "builtin:DestructureIteratorNext",
                "builtin:DestructureIteratorDone",
                "builtin:DestructureIteratorNext",
                "builtin:DestructureIteratorDone",
            ],
        );
    }

    #[test]
    fn array_destructuring_with_hole() {
        // const [, b] = source — first element is a hole
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ArrayPattern(vec![
                    None, // hole
                    Some(BindingPattern::Identifier("b".into())),
                ]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        assert_destructure_iterator_protocol(
            &result.module.ops,
            &[
                "builtin:DestructureIteratorInit",
                "builtin:DestructureIteratorElide",
                "builtin:DestructureIteratorDone",
                "builtin:DestructureIteratorNext",
                "builtin:DestructureIteratorDone",
            ],
        );
    }

    #[test]
    fn array_destructuring_rest_lowers_to_runtime_slice() {
        // const [head, ...tail] = source
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ArrayPattern(vec![
                    Some(BindingPattern::Identifier("head".into())),
                    Some(BindingPattern::Rest(Box::new(BindingPattern::Identifier(
                        "tail".into(),
                    )))),
                ]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);

        let ir1 = lower_ir0_to_ir1(&ir0).expect("array rest should lower to IR1");
        assert_destructure_iterator_protocol(
            &ir1.module.ops,
            &[
                "builtin:DestructureIteratorInit",
                "builtin:DestructureIteratorNext",
                "builtin:DestructureIteratorDone",
                "builtin:DestructureIteratorNext",
                "builtin:DestructureIteratorDone",
            ],
        );
        assert!(
            ir1.module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::ArrayPush)),
            "array rest must collect remaining iterator values via ArrayPush"
        );
        assert!(
            ir1.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::HostCall { capability, .. } if capability == "builtin:DestructureValue"
            )),
            "array rest must retain final done provenance via builtin:DestructureValue"
        );
        assert!(
            !ir1.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::Undefined
                }
            )),
            "array rest must not preserve the old Undefined placeholder"
        );

        let ctx = LoweringContext::new("trace-array-rest", "decision-array-rest", "policy");
        let ir3 = lower_ir0_to_ir3(&ir0, &ctx)
            .expect("array rest should lower through IR3")
            .ir3;
        assert!(
            ir3.instructions
                .iter()
                .any(|instr| matches!(instr, Ir3Instruction::ArrayPush { .. })),
            "array rest must lower to an executable IR3 ArrayPush"
        );
    }

    #[test]
    fn nested_object_destructuring_emits_nested_get_property() {
        // const { a: { b } } = source
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ObjectPattern(vec![ObjectPatternProperty {
                    key: Expression::Identifier("a".into()),
                    value: BindingPattern::ObjectPattern(vec![ObjectPatternProperty {
                        key: Expression::Identifier("b".into()),
                        value: BindingPattern::Identifier("b".into()),
                        computed: false,
                        shorthand: true,
                    }]),
                    computed: false,
                    shorthand: false,
                }]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        let get_props: Vec<_> = result
            .module
            .ops
            .iter()
            .filter_map(|op| {
                if let Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static(k),
                } = op
                {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        assert!(
            get_props.contains(&JsString::from("a")),
            "should emit GetProperty for outer key 'a'"
        );
        assert!(
            get_props.contains(&JsString::from("b")),
            "should emit GetProperty for nested key 'b'"
        );
    }

    #[test]
    fn nested_array_destructuring_emits_nested_get_property() {
        // const [, [b]] = source — nested array destructuring
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ArrayPattern(vec![
                    None,
                    Some(BindingPattern::ArrayPattern(vec![Some(
                        BindingPattern::Identifier("b".into()),
                    )])),
                ]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        assert_destructure_iterator_protocol(
            &result.module.ops,
            &[
                "builtin:DestructureIteratorInit",
                "builtin:DestructureIteratorElide",
                "builtin:DestructureIteratorDone",
                "builtin:DestructureIteratorNext",
                "builtin:DestructureIteratorDone",
                "builtin:DestructureIteratorInit",
                "builtin:DestructureIteratorNext",
                "builtin:DestructureIteratorDone",
            ],
        );
    }

    #[test]
    fn destructuring_assignment_pattern_emits_default_check() {
        // const { a = 1 } = source
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ObjectPattern(vec![ObjectPatternProperty {
                    key: Expression::Identifier("a".into()),
                    value: BindingPattern::AssignmentPattern {
                        left: Box::new(BindingPattern::Identifier("a".into())),
                        right: Expression::NumericLiteral(1),
                    },
                    computed: false,
                    shorthand: true,
                }]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        assert!(
            result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::BinaryOp {
                    operator: BinaryOperator::StrictEqual
                }
            )),
            "should emit strict-equal check against undefined"
        );
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfTruthy { .. })),
            "should emit JumpIfTruthy for default branch"
        );
        assert!(
            result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::Integer(1)
                }
            )),
            "should load the default literal"
        );
    }

    #[test]
    fn array_destructuring_assignment_pattern_emits_default_check() {
        // const [a = 2] = source
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ArrayPattern(vec![Some(
                    BindingPattern::AssignmentPattern {
                        left: Box::new(BindingPattern::Identifier("a".into())),
                        right: Expression::NumericLiteral(2),
                    },
                )]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        assert!(
            result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::BinaryOp {
                    operator: BinaryOperator::StrictEqual
                }
            )),
            "should emit strict-equal check against undefined"
        );
        assert!(
            result
                .module
                .ops
                .iter()
                .any(|op| matches!(op, Ir1Op::JumpIfTruthy { .. })),
            "should emit JumpIfTruthy for default branch"
        );
        assert!(
            result.module.ops.iter().any(|op| matches!(
                op,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::Integer(2)
                }
            )),
            "should load the default literal"
        );
    }

    #[test]
    fn destructuring_allocates_all_named_bindings() {
        // const { a, b: c } = source — should allocate both "a" and "c"
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ObjectPattern(vec![
                    ObjectPatternProperty {
                        key: Expression::Identifier("a".into()),
                        value: BindingPattern::Identifier("a".into()),
                        computed: false,
                        shorthand: true,
                    },
                    ObjectPatternProperty {
                        key: Expression::Identifier("b".into()),
                        value: BindingPattern::Identifier("c".into()),
                        computed: false,
                        shorthand: false,
                    },
                ]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        let scope = result.module.scopes.first().expect("root scope");
        let names: Vec<&str> = scope.bindings.iter().map(|b| b.name.as_str()).collect();
        assert!(names.contains(&"a"), "binding 'a' should exist");
        assert!(names.contains(&"c"), "binding 'c' should exist");
    }

    #[test]
    fn destructuring_uses_internal_source_binding() {
        let ir0 = stmt_ir0(vec![Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::ObjectPattern(vec![
                    ObjectPatternProperty {
                        key: Expression::Identifier("a".into()),
                        value: BindingPattern::Identifier("a".into()),
                        computed: false,
                        shorthand: true,
                    },
                    ObjectPatternProperty {
                        key: Expression::Identifier("b".into()),
                        value: BindingPattern::Identifier("b".into()),
                        computed: false,
                        shorthand: true,
                    },
                ]),
                initializer: Some(Expression::Identifier("source".into())),
                span: span(),
            }],
            span: span(),
        })]);
        let result = lower_ir0_to_ir1(&ir0).expect("should lower");
        let scope = result.module.scopes.first().expect("root scope");
        let internal_source = scope
            .bindings
            .iter()
            .find(|binding| binding.name.contains("destructure_source"))
            .expect("destructuring should allocate an internal source binding");
        let a_binding = scope
            .bindings
            .iter()
            .find(|binding| binding.name == "a")
            .expect("binding a should exist");
        assert_ne!(
            internal_source.binding_id, a_binding.binding_id,
            "source binding must not alias the first user binding"
        );
        let first_store = result
            .module
            .ops
            .iter()
            .find_map(|op| match op {
                Ir1Op::StoreBinding { binding_id } => Some(*binding_id),
                _ => None,
            })
            .expect("destructuring should store the initializer");
        assert_eq!(
            first_store, internal_source.binding_id,
            "initializer should land in the internal source binding"
        );
    }

    #[test]
    fn deeply_nested_deferred_functions_lower_deterministically_with_exact_captures_bd_qzf31() {
        use crate::ast::ParseGoal;
        use crate::baseline_interpreter::{InterpreterConfig, QuickJsLane, V8Lane, Value};
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};

        let depth = 16usize;
        let mut source = String::from("let acc = 1;\n");
        for level in 0..depth {
            source.push_str(&format!(
                "function f{level}(p{level}) {{ let l{level} = p{level} + {level};\n"
            ));
        }
        source.push_str("const leaf = (x) => acc");
        for level in 0..depth {
            source.push_str(&format!(" + l{level}"));
        }
        source.push_str(" + x;\nreturn leaf(2);\n");
        for level in (0..depth).rev() {
            source.push_str(&format!("}}\nreturn f{level}({});\n", level + 1));
        }
        // Replace final top-level `return f0(1);` with an expression statement.
        let source = source.trim_end_matches("return f0(1);\n").to_string() + "f0(1);\n";

        let tree = CanonicalEs2020Parser
            .parse(source.as_str(), ParseGoal::Script)
            .expect("nested function script should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "nested-deferred-bd-qzf31");
        let ctx = LoweringContext::new("trace-qzf31", "decision-qzf31", "policy-qzf31");
        let first = lower_ir0_to_ir3(&ir0, &ctx).expect("first lowering should succeed");
        let second = lower_ir0_to_ir3(&ir0, &ctx).expect("second lowering should succeed");

        assert_eq!(first.ir3.content_hash(), second.ir3.content_hash());
        // main + `depth` named functions + 1 arrow leaf
        assert_eq!(first.ir3.function_table.len(), depth + 2);
        assert_eq!(first.ir3.function_table[0].name.as_deref(), Some("main"));
        assert_eq!(first.ir3.function_table[1].name.as_deref(), Some("f0"));

        // Expected value: acc(1) + sum_{i=0..depth}((i+1) + i) + 2
        let expected: i64 = 1 + (0..depth as i64).map(|i| 2 * i + 1).sum::<i64>() + 2;
        let grants = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        let mut qjs = InterpreterConfig::quickjs_defaults();
        qjs.granted_capabilities = grants.clone();
        let mut v8 = InterpreterConfig::v8_defaults();
        v8.granted_capabilities = grants;

        let qjs_val = QuickJsLane::with_config(qjs)
            .execute(&first.ir3, "trace-qzf31")
            .expect("QuickJsLane execution should succeed")
            .value;
        let v8_val = V8Lane::with_config(v8)
            .execute(&first.ir3, "trace-qzf31")
            .expect("V8Lane execution should succeed")
            .value;
        assert_eq!(qjs_val, Value::Int(expected));
        assert_eq!(v8_val, Value::Int(expected));
    }

    #[test]
    fn full_pipeline_reused_hashes_and_nested_sites_match_standalone_passes_bd_qzf31() {
        use crate::ast::ParseGoal;
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};

        let source = r#"
function outer(a) {
    function mid(b) {
        function inner(c) {
            return a + b + c;
        }
        return inner(3);
    }
    return mid(2);
}
outer(1);
"#;
        let tree = CanonicalEs2020Parser
            .parse(source, ParseGoal::Script)
            .expect("nested script should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "reused-hash-nested-sites-bd-qzf31");
        let ctx = LoweringContext::new("trace-hash-reuse", "decision-hash-reuse", "policy-reuse");

        let pipeline = lower_ir0_to_ir3(&ir0, &ctx).expect("pipeline lowering should succeed");

        let standalone_ir1 = lower_ir0_to_ir1(&ir0).expect("standalone IR1 should succeed");
        let standalone_ir2 =
            lower_ir1_to_ir2(&standalone_ir1.module).expect("standalone IR2 should succeed");
        let standalone_proof = build_ir2_flow_proof_artifact(&standalone_ir2.module, &ctx)
            .expect("standalone flow proof should succeed");
        let standalone_ir3 =
            lower_ir2_to_ir3(&standalone_ir2.module).expect("standalone IR3 should succeed");

        assert_eq!(pipeline.ir1, standalone_ir1.module);
        assert_eq!(pipeline.ir2, standalone_ir2.module);
        assert_eq!(pipeline.ir3, standalone_ir3.module);
        assert_eq!(pipeline.ir2_flow_proof_artifact, standalone_proof);
        assert_eq!(
            pipeline.witnesses,
            vec![
                standalone_ir1.witness,
                standalone_ir2.witness,
                standalone_ir3.witness,
            ]
        );
        assert_eq!(
            pipeline.isomorphism_ledger,
            vec![
                standalone_ir1.ledger_entry,
                standalone_ir2.ledger_entry,
                standalone_ir3.ledger_entry,
            ]
        );

        // Also verify nested hostcall + declassification sites match between
        // precomputed `lower_ir1_to_ir2_internal` sites and standalone
        // `build_ir2_flow_proof_artifact`.
        let mut ir1 = Ir1Module::new(
            ContentHash::compute(b"nested-sites-equiv-ir0"),
            "nested_sites_equiv.js",
        );
        ir1.ops.push(Ir1Op::DeclareFunction {
            name: "outerHost".to_string(),
            binding_id: 0,
            param_names: Vec::new(),
            body_ops: vec![
                Ir1Op::DeclareFunction {
                    name: "innerHost".to_string(),
                    binding_id: 1,
                    param_names: Vec::new(),
                    body_ops: vec![
                        Ir1Op::LoadLiteral {
                            value: Ir1Literal::String("secret_token".into()),
                        },
                        Ir1Op::HostCall {
                            capability: "declassify.audit".to_string(),
                            arg_count: 1,
                        },
                        Ir1Op::Pop,
                        Ir1Op::LoadLiteral {
                            value: Ir1Literal::String("payload".into()),
                        },
                        Ir1Op::HostCall {
                            capability: "hostcall.invoke".to_string(),
                            arg_count: 1,
                        },
                        Ir1Op::Pop,
                        Ir1Op::Return,
                    ],
                    free_vars: Vec::new(),
                    free_var_ids: Vec::new(),
                    free_var_outer_ids: Vec::new(),
                    local_lexical_bindings: None,
                    is_generator: false,
                    rest_param_index: None,
                },
                Ir1Op::Pop,
                Ir1Op::Return,
            ],
            free_vars: Vec::new(),
            free_var_ids: Vec::new(),
            free_var_outer_ids: Vec::new(),
            local_lexical_bindings: None,
            is_generator: false,
            rest_param_index: None,
        });
        ir1.ops.push(Ir1Op::Pop);
        ir1.ops.push(Ir1Op::Return);

        let ir1_hash = ir1.content_hash();
        let (ir2_res, ir2_hash, precomputed_sites) =
            lower_ir1_to_ir2_internal(&ir1, Some(ir1_hash))
                .expect("nested hostcall IR2 lowering should succeed");
        assert_eq!(ir2_hash, ir2_res.module.content_hash());
        assert!(
            !precomputed_sites.is_empty(),
            "nested hostcalls must populate precomputed analysis sites"
        );
        let proof_reused = build_ir2_flow_proof_artifact_with_nested_sites(
            &ir2_res.module,
            Some(&precomputed_sites),
            &ctx,
        )
        .expect("reused nested sites flow proof should succeed");
        let proof_standalone = build_ir2_flow_proof_artifact(&ir2_res.module, &ctx)
            .expect("standalone flow proof should succeed");
        assert_eq!(proof_reused, proof_standalone);
        assert!(
            proof_reused
                .required_declassifications
                .iter()
                .any(|e| e.body_path == vec![0, 1]
                    && e.capability.as_deref() == Some("declassify.audit")),
            "deeply nested declassification path must be preserved"
        );
        assert!(
            proof_reused
                .runtime_checkpoints
                .iter()
                .any(|e| e.body_path == vec![0, 4]
                    && e.capability.as_deref() == Some("hostcall.invoke")),
            "deeply nested runtime checkpoint path must be preserved"
        );
    }
}
