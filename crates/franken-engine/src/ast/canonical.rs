//! Borrow the syntax tree while emitting exactly the ordered fields of
//! canonical_value(). Scratch space scales with nesting depth. Even very long
//! binary and postfix chains do not recurse on the native stack.

use super::{
    ArrowBody, BindingPattern, BlockStatement, CatchClause, ExportKind, Expression, FunctionParam,
    ImportAttributes, ImportClause, ImportSpecifier, JsString, MethodDefinition, NamedExportClause,
    ObjectPatternProperty, ObjectProperty, SourceSpan, Statement, SwitchCase, SyntaxTree,
    VariableDeclarator,
};
use crate::deterministic_serde::{CanonicalSink, CanonicalWriter};

enum Part<'a> {
    Omit,
    Null,
    Bool(bool),
    Int(i64),
    Bits(u64),
    Text(&'a str),
    Js(&'a JsString),
    Span(&'a SourceSpan),
    Attributes(&'a ImportAttributes),
    Imports(&'a ImportClause),
    Exports(&'a ExportKind),
    NamedExport(&'a NamedExportClause),
    Pattern(&'a BindingPattern),
    Block(&'a BlockStatement),
    Stmt(&'a Statement),
    Catch(&'a CatchClause),
    Expr(&'a Expression),
    Arrow(&'a ArrowBody),
    Statements(&'a [Statement]),
    Specifiers(&'a [ImportSpecifier]),
    Declarations(&'a [VariableDeclarator]),
    PatternProperties(&'a [ObjectPatternProperty]),
    Patterns(&'a [Option<BindingPattern>]),
    Cases(&'a [SwitchCase]),
    Params(&'a [FunctionParam]),
    Methods(&'a [MethodDefinition]),
    Properties(&'a [ObjectProperty]),
    Expressions(&'a [Expression]),
    Elements(&'a [Option<Expression>]),
    Strings(&'a [String]),
}

use Part::*;

fn optional_text(value: Option<&str>) -> Part<'_> {
    value.map_or(Null, Text)
}

fn attributes(value: &ImportAttributes) -> Part<'_> {
    if value.is_empty() {
        Omit
    } else {
        Attributes(value)
    }
}

// Each pending field has a static key. A slice without a key resumes an
// array after its previous element, with the length already emitted.
struct Encoder<'a, 's, S> {
    out: &'s mut CanonicalWriter<S>,
    pending: Vec<(Option<&'static str>, Part<'a>)>,
}

impl SyntaxTree {
    pub(crate) fn write_canonical<S: CanonicalSink>(&self, out: &mut CanonicalWriter<S>) {
        let mut encoder = Encoder {
            out,
            pending: Vec::new(),
        };
        encoder.map([
            ("body", Statements(&self.body)),
            ("goal", Text(self.goal.as_str())),
            ("span", Span(&self.span)),
        ]);
        while let Some((key, part)) = encoder.pending.pop() {
            if let Some(key) = key {
                encoder.out.key(key);
            }
            encoder.write(part, key.is_some());
        }
    }
}

impl<'a, S: CanonicalSink> Encoder<'a, '_, S> {
    fn map<const N: usize>(&mut self, fields: [(&'static str, Part<'a>); N]) {
        debug_assert!(fields.windows(2).all(|pair| pair[0].0 < pair[1].0));
        let before = self.pending.len();
        for (key, part) in fields.into_iter().rev() {
            if !matches!(part, Omit) {
                self.pending.push((Some(key), part));
            }
        }
        self.out.map_header(self.pending.len() - before);
    }

    fn write(&mut self, part: Part<'a>, initial: bool) {
        macro_rules! array {
            ($values:ident, $tail:ident, $item:ident => $emit:expr) => {{
                let values = if initial {
                    &$values[..self.out.array_header($values.len())]
                } else {
                    $values
                };
                if let Some(($item, rest)) = values.split_first() {
                    if !rest.is_empty() {
                        self.pending.push((None, $tail(rest)));
                    }
                    $emit
                }
            }};
        }

        match part {
            Omit => unreachable!("omitted fields never enter the work list"),
            Null => self.out.null(),
            Bool(v) => self.out.boolean(v),
            Int(v) => self.out.i64(v),
            Bits(v) => self.out.u64(v),
            Text(v) => self.out.string(v),
            Js(v) => {
                if let Some(s) = v.as_str() {
                    self.out.string(s);
                } else {
                    self.out.map_header(1);
                    self.out.key("$wtf16");
                    let n = self.out.array_header(v.utf16_len());
                    for unit in v.encode_utf16().take(n) {
                        self.out.u64(u64::from(unit));
                    }
                }
            }
            Span(v) => {
                self.out.map_header(6);
                for (key, number) in [
                    ("end_column", v.end_column),
                    ("end_line", v.end_line),
                    ("end_offset", v.end_offset),
                    ("start_column", v.start_column),
                    ("start_line", v.start_line),
                    ("start_offset", v.start_offset),
                ] {
                    self.out.key(key);
                    self.out.u64(number);
                }
            }
            Attributes(v) => {
                let n = self.out.map_header(v.len());
                for (key, value) in v.iter().take(n) {
                    self.out.key(key);
                    self.out.string(value);
                }
            }
            Imports(v) => self.imports(v),
            Exports(ExportKind::Default(expr)) => {
                self.map([("kind", Text("default")), ("value", Expr(expr))])
            }
            Exports(ExportKind::NamedClause(clause)) => {
                self.map([("kind", Text("named")), ("value", NamedExport(clause))])
            }
            NamedExport(clause) => {
                if let Some(text) = clause.historical_wire() {
                    self.out.string(text);
                } else {
                    self.out.map_header(1);
                    self.out.key("$module_source");
                    self.map([
                        ("canonical_head", Text(clause.canonical_head())),
                        ("import_attributes", attributes(clause.import_attributes())),
                        (
                            "source",
                            Js(clause.source().expect("structured export has a source")),
                        ),
                    ]);
                }
            }
            Pattern(v) => self.pattern(v),
            Block(v) => self.map([("body", Statements(&v.body)), ("span", Span(&v.span))]),
            Stmt(v) => self.statement(v),
            Catch(v) => self.map([
                ("body", Block(&v.body)),
                ("parameter", optional_text(v.parameter.as_deref())),
                ("span", Span(&v.span)),
            ]),
            Expr(v) => self.expression(v),
            Arrow(ArrowBody::Block(v)) => self.map([("kind", Text("block")), ("value", Block(v))]),
            Arrow(ArrowBody::Expression(v)) => {
                self.map([("kind", Text("expression")), ("value", Expr(v))])
            }
            Statements(items) => array!(items, Statements, v => self.statement(v)),
            Specifiers(items) => array!(items, Specifiers, v => self.map([
                ("import_name", Text(&v.import_name)),
                ("local_name", Text(&v.local_name)),
            ])),
            Declarations(items) => array!(items, Declarations, v => self.map([
                ("initializer", v.initializer.as_ref().map_or(Null, Expr)),
                ("pattern", Pattern(&v.pattern)),
                ("span", Span(&v.span)),
            ])),
            PatternProperties(items) => array!(items, PatternProperties, v => self.map([
                ("computed", Bool(v.computed)),
                ("key", Expr(&v.key)),
                ("shorthand", Bool(v.shorthand)),
                ("value", Pattern(&v.value)),
            ])),
            Patterns(items) => array!(items, Patterns, v => match v {
                Some(pattern) => self.pattern(pattern),
                None => self.out.null(),
            }),
            Cases(items) => array!(items, Cases, v => self.map([
                ("consequent", Statements(&v.consequent)),
                ("span", Span(&v.span)),
                ("test", v.test.as_ref().map_or(Null, Expr)),
            ])),
            Params(items) => array!(items, Params, v => self.map([
                ("pattern", Pattern(&v.pattern)), ("span", Span(&v.span)),
            ])),
            Methods(items) => array!(items, Methods, v => self.map([
                ("body", Block(&v.body)),
                ("computed", Bool(v.computed)),
                ("is_async", Bool(v.is_async)),
                ("is_generator", Bool(v.is_generator)),
                ("is_static", Bool(v.is_static)),
                ("key", Expr(&v.key)),
                ("kind", Text(v.canonical_kind())),
                ("params", Params(&v.params)),
                ("span", Span(&v.span)),
            ])),
            Properties(items) => array!(items, Properties, v => self.map([
                ("computed", Bool(v.computed)),
                ("key", Expr(&v.key)),
                ("kind", Text(v.kind.as_str())),
                ("shorthand", Bool(v.shorthand)),
                ("value", Expr(&v.value)),
            ])),
            Expressions(items) => array!(items, Expressions, v => self.expression(v)),
            Elements(items) => array!(items, Elements, v => match v {
                Some(expr) => self.expression(expr),
                None => self.out.null(),
            }),
            Strings(items) => array!(items, Strings, v => self.out.string(v)),
        }
    }

    fn imports(&mut self, clause: &'a ImportClause) {
        match clause {
            ImportClause::SideEffect => self.map([("kind", Text("side_effect"))]),
            ImportClause::Default { local } => {
                self.map([("kind", Text("default")), ("local", Text(local))])
            }
            ImportClause::Namespace { local } => {
                self.map([("kind", Text("namespace")), ("local", Text(local))])
            }
            ImportClause::Named { specifiers } => self.map([
                ("kind", Text("named")),
                ("specifiers", Specifiers(specifiers)),
            ]),
            ImportClause::DefaultAndNamed {
                default,
                specifiers,
            } => self.map([
                ("default", Text(default)),
                ("kind", Text("default_named")),
                ("specifiers", Specifiers(specifiers)),
            ]),
            ImportClause::DefaultAndNamespace { default, namespace } => self.map([
                ("default", Text(default)),
                ("kind", Text("default_namespace")),
                ("namespace", Text(namespace)),
            ]),
        }
    }

    fn pattern(&mut self, pattern: &'a BindingPattern) {
        match pattern {
            BindingPattern::Identifier(v) => {
                self.map([("kind", Text("identifier")), ("name", Text(v))])
            }
            BindingPattern::ObjectPattern(v) => self.map([
                ("kind", Text("object_pattern")),
                ("properties", PatternProperties(v)),
            ]),
            BindingPattern::ArrayPattern(v) => {
                self.map([("elements", Patterns(v)), ("kind", Text("array_pattern"))])
            }
            BindingPattern::Rest(v) => {
                self.map([("argument", Pattern(v)), ("kind", Text("rest_element"))])
            }
            BindingPattern::AssignmentPattern { left, right } => self.map([
                ("kind", Text("assignment_pattern")),
                ("left", Pattern(left)),
                ("right", Expr(right)),
            ]),
        }
    }

    fn statement(&mut self, stmt: &'a Statement) {
        let span = stmt.span();
        self.out.map_header(3);
        self.out.key("kind");
        self.pending.push((Some("span"), Span(span)));
        macro_rules! payload {
            ($kind:literal, $($field:expr),+ $(,)?) => {{
                self.out.string($kind);
                self.out.key("payload");
                self.map([$($field,)+ ("span", Span(span))]);
            }};
        }

        // Every payload also carries its own span. Fields after "span" in
        // byte order are written explicitly by the cases below.
        match stmt {
            Statement::Import(v) => payload!(
                "import",
                ("binding", optional_text(v.binding.as_deref())),
                ("clause", Imports(&v.clause)),
                ("import_attributes", attributes(&v.import_attributes)),
                ("source", Js(&v.source))
            ),
            Statement::Export(v) => payload!("export", ("kind", Exports(&v.kind))),
            Statement::VariableDeclaration(v) => payload!(
                "variable_declaration",
                ("declarations", Declarations(&v.declarations)),
                ("kind", Text(v.kind.as_str()))
            ),
            Statement::Expression(v) => payload!("expression", ("expression", Expr(&v.expression))),
            Statement::Block(v) => payload!("block", ("body", Statements(&v.body))),
            Statement::If(v) => payload!(
                "if",
                ("alternate", v.alternate.as_deref().map_or(Null, Stmt)),
                ("condition", Expr(&v.condition)),
                ("consequent", Stmt(&v.consequent))
            ),
            Statement::For(v) => {
                self.out.string("for");
                self.out.key("payload");
                self.map([
                    ("body", Stmt(&v.body)),
                    ("condition", v.condition.as_ref().map_or(Null, Expr)),
                    ("init", v.init.as_deref().map_or(Null, Stmt)),
                    ("span", Span(span)),
                    ("update", v.update.as_ref().map_or(Null, Expr)),
                ]);
            }
            Statement::While(v) => payload!(
                "while",
                ("body", Stmt(&v.body)),
                ("condition", Expr(&v.condition))
            ),
            Statement::With(v) => {
                payload!("with", ("body", Stmt(&v.body)), ("object", Expr(&v.object)))
            }
            Statement::DoWhile(v) => payload!(
                "do_while",
                ("body", Stmt(&v.body)),
                ("condition", Expr(&v.condition))
            ),
            Statement::Return(v) => payload!(
                "return",
                ("argument", v.argument.as_ref().map_or(Null, Expr))
            ),
            Statement::Throw(v) => payload!("throw", ("argument", Expr(&v.argument))),
            Statement::TryCatch(v) => payload!(
                "try_catch",
                ("block", Block(&v.block)),
                ("finalizer", v.finalizer.as_ref().map_or(Null, Block)),
                ("handler", v.handler.as_ref().map_or(Null, Catch))
            ),
            Statement::Switch(v) => payload!(
                "switch",
                ("cases", Cases(&v.cases)),
                ("discriminant", Expr(&v.discriminant))
            ),
            Statement::Break(v) => payload!("break", ("label", optional_text(v.label.as_deref()))),
            Statement::Continue(v) => {
                payload!("continue", ("label", optional_text(v.label.as_deref())))
            }
            Statement::FunctionDeclaration(v) => payload!(
                "function_declaration",
                ("body", Block(&v.body)),
                ("is_async", Bool(v.is_async)),
                ("is_generator", Bool(v.is_generator)),
                ("name", optional_text(v.name.as_deref())),
                ("params", Params(&v.params))
            ),
            Statement::ClassDeclaration(v) => {
                self.out.string("class_declaration");
                self.out.key("payload");
                self.map([
                    ("body", Methods(&v.body)),
                    ("kind", Text("class_declaration")),
                    ("name", v.name.as_deref().map_or(Omit, Text)),
                    ("span", Span(span)),
                    ("super_class", v.super_class.as_deref().map_or(Null, Expr)),
                ]);
            }
            Statement::ForIn(v) => payload!(
                "for_in",
                (
                    "assignment_strictness",
                    Text(v.assignment_strictness.as_str())
                ),
                ("binding", Pattern(&v.binding)),
                (
                    "binding_kind",
                    v.binding_kind.map_or(Null, |k| Text(k.as_str()))
                ),
                ("body", Stmt(&v.body)),
                ("object", Expr(&v.object))
            ),
            Statement::ForOf(v) => payload!(
                "for_of",
                (
                    "assignment_strictness",
                    Text(v.assignment_strictness.as_str())
                ),
                ("binding", Pattern(&v.binding)),
                (
                    "binding_kind",
                    v.binding_kind.map_or(Null, |k| Text(k.as_str()))
                ),
                ("body", Stmt(&v.body)),
                ("iterable", Expr(&v.iterable))
            ),
            Statement::Labeled(v) => payload!(
                "labeled",
                ("body", Stmt(&v.body)),
                ("label", Text(&v.label))
            ),
        }
    }

    fn expression(&mut self, expr: &'a Expression) {
        use Expression as E;
        match expr {
            E::Identifier(v) => self.map([("kind", Text("identifier")), ("value", Text(v))]),
            E::StringLiteral(v) => self.map([("kind", Text("string")), ("value", Js(v))]),
            E::NumericLiteral(v) => self.map([("kind", Text("numeric")), ("value", Int(*v))]),
            E::BigIntLiteral(v) => self.map([("kind", Text("bigint")), ("value", Text(v))]),
            E::FloatLiteral(v) => self.map([("bits", Bits(*v)), ("kind", Text("float"))]),
            E::BooleanLiteral(v) => self.map([("kind", Text("boolean")), ("value", Bool(*v))]),
            E::NullLiteral => self.map([("kind", Text("null")), ("value", Null)]),
            E::UndefinedLiteral => self.map([("kind", Text("undefined")), ("value", Null)]),
            E::Await(v) => self.map([("kind", Text("await")), ("value", Expr(v))]),
            E::Yield { argument, delegate } => self.map([
                ("argument", argument.as_deref().map_or(Null, Expr)),
                ("delegate", Bool(*delegate)),
                ("kind", Text("yield")),
            ]),
            E::Binary {
                operator,
                left,
                right,
            } => self.map([
                ("kind", Text("binary")),
                ("left", Expr(left)),
                ("operator", Text(operator.as_str())),
                ("right", Expr(right)),
            ]),
            E::Unary { operator, argument } => self.map([
                ("argument", Expr(argument)),
                ("kind", Text("unary")),
                ("operator", Text(operator.as_str())),
            ]),
            E::Assignment {
                operator,
                left,
                right,
                assignment_strictness,
            } => self.map([
                (
                    "assignment_strictness",
                    Text(assignment_strictness.as_str()),
                ),
                ("kind", Text("assignment")),
                ("left", Expr(left)),
                ("operator", Text(operator.as_str())),
                ("right", Expr(right)),
            ]),
            E::Conditional {
                test,
                consequent,
                alternate,
            } => self.map([
                ("alternate", Expr(alternate)),
                ("consequent", Expr(consequent)),
                ("kind", Text("conditional")),
                ("test", Expr(test)),
            ]),
            E::Call {
                callee, arguments, ..
            }
            | E::OptionalCall {
                callee, arguments, ..
            }
            | E::New {
                callee, arguments, ..
            } => {
                let kind = match expr {
                    E::Call { .. } => "call",
                    E::OptionalCall { .. } => "optional_call",
                    _ => "new",
                };
                self.map([
                    ("arguments", Expressions(arguments)),
                    ("callee", Expr(callee)),
                    ("kind", Text(kind)),
                ]);
            }
            E::Member {
                object,
                property,
                computed,
                ..
            }
            | E::OptionalMember {
                object,
                property,
                computed,
                ..
            } => {
                let kind = if matches!(expr, E::Member { .. }) {
                    "member"
                } else {
                    "optional_member"
                };
                self.map([
                    ("computed", Bool(*computed)),
                    ("kind", Text(kind)),
                    ("object", Expr(object)),
                    ("property", Expr(property)),
                ]);
            }
            E::This => self.map([("kind", Text("this")), ("value", Null)]),
            E::SloppyThis => self.map([
                ("kind", Text("this")),
                ("sloppy", Bool(true)),
                ("value", Null),
            ]),
            E::NewTarget => self.map([("kind", Text("new_target"))]),
            E::ImportMeta => self.map([("kind", Text("import_meta"))]),
            E::Super => self.map([("kind", Text("super"))]),
            E::ArrayLiteral(elements) => {
                self.map([("elements", Elements(elements)), ("kind", Text("array"))])
            }
            E::ObjectLiteral(props) => {
                self.map([("kind", Text("object")), ("properties", Properties(props))])
            }
            E::ArrowFunction {
                params,
                body,
                is_async,
                ..
            } => self.map([
                ("body", Arrow(body)),
                ("is_async", Bool(*is_async)),
                ("kind", Text("arrow_function")),
                ("params", Params(params)),
            ]),
            E::TemplateLiteral {
                quasis,
                expressions,
            } => self.map([
                ("expressions", Expressions(expressions)),
                ("kind", Text("template_literal")),
                ("quasis", Strings(quasis)),
            ]),
            E::Function {
                name,
                params,
                body,
                is_async,
                is_generator,
                ..
            } => self.map([
                ("body", Block(body)),
                ("is_async", Bool(*is_async)),
                ("is_generator", Bool(*is_generator)),
                ("kind", Text("function_expression")),
                ("name", name.as_deref().map_or(Omit, Text)),
                ("params", Params(params)),
            ]),
            E::Raw(v) => self.map([("kind", Text("raw")), ("value", Text(v))]),
            E::SpreadElement(v) => self.map([("argument", Expr(v)), ("kind", Text("spread"))]),
            E::RegExpLiteral { pattern, flags } => self.map([
                ("flags", Text(flags)),
                ("kind", Text("regexp")),
                ("pattern", Text(pattern)),
            ]),
            E::ClassExpression {
                name,
                super_class,
                body,
                ..
            } => self.map([
                ("body", Methods(body)),
                ("kind", Text("class_expression")),
                ("name", name.as_deref().map_or(Omit, Text)),
                ("super_class", super_class.as_deref().map_or(Null, Expr)),
            ]),
        }
    }
}
