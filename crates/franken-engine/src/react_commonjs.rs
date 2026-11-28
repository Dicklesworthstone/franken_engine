//! Bounded CommonJS adapters for the offline React client graph.
//!
//! Factories are separate from ESM facades: importing a factory never runs
//! its CommonJS body. This keeps conditional requires lazy and lets cycles
//! observe the partially initialized exports object. Only explicitly strict
//! CommonJS is accepted; embedding sloppy code in an ESM factory would change
//! its semantics. No eval, Function constructor, host environment, or runtime
//! filesystem resolver is introduced. The browser module record has a null
//! prototype and no Node loader. Metadata feature probes can observe missing
//! properties and take their original JavaScript fallback paths.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::Value;

use crate::ast::{ParseGoal, Statement};
use crate::parser::{CanonicalEs2020Parser, ParserBudget, ParserOptions};

const HELPER_PREFIX: &str = "__franken_cjs_";
/// Original CommonJS source follows this unique generated line contiguously.
/// Client source maps use the first marker's following line as their offset.
pub const COMMONJS_SOURCE_MARKER: &str = "    // __franken_cjs_source_start__\n";

/// Offline package capture has bounded, explicit limits separate from the
/// smaller interactive parser defaults. The graph also enforces its aggregate
/// input/output budgets. The parser's recursion limit is unchanged.
pub fn commonjs_parser_options() -> ParserOptions {
    ParserOptions {
        budget: ParserBudget {
            max_source_bytes: 4 * 1_024 * 1_024,
            max_token_count: 1_048_576,
            max_recursion_depth: ParserBudget::default().max_recursion_depth,
        },
        ..ParserOptions::default()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommonJsAnalysis {
    pub requires: BTreeSet<String>,
    pub named_exports: BTreeSet<String>,
    /// Direct `module.exports = require(...)` and Object.assign reexports.
    /// The graph owner computes their transitive export-name union.
    pub reexports: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonJsError {
    pub code: &'static str,
    pub message: String,
}

impl CommonJsError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for CommonJsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CommonJsError {}

type Result<T> = std::result::Result<T, CommonJsError>;

fn unsupported(name: &str, detail: &str) -> CommonJsError {
    CommonJsError::new("FE-REACT-BUILD-COMMONJS", format!("{name}: {detail}"))
}

fn json(value: &str) -> Result<String> {
    serde_json::to_string(value)
        .map_err(|error| CommonJsError::new("FE-REACT-BUILD-COMMONJS", error.to_string()))
}

/// A hashbang remains a comment inside the standard CommonJS wrapper.
fn body_source(source: &str) -> String {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    match source.strip_prefix("#!") {
        Some(body) => format!("//{body}"),
        None => source.to_string(),
    }
}

/// Parse the actual function body, so CommonJS top-level return and strict
/// directives have their function semantics. A source that escapes the
/// synthetic function is rejected before any emitted code is produced.
pub fn analyze_commonjs(source: &str, name: &str, node_env: &str) -> Result<CommonJsAnalysis> {
    if !matches!(node_env, "production" | "development") {
        return Err(unsupported(
            name,
            "NODE_ENV must be the selected production or development build mode",
        ));
    }
    let source = body_source(source);
    let wrapped = format!(
        "function __franken_cjs_parse__(exports, require, module, __filename, __dirname) {{\n{source}\n}}"
    );
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            wrapped.as_str(),
            ParseGoal::Script,
            &commonjs_parser_options(),
        )
        .map_err(|error| unsupported(name, &format!("invalid CommonJS body: {error}")))?;
    let [Statement::FunctionDeclaration(function)] = tree.body.as_slice() else {
        return Err(unsupported(name, "source escapes its CommonJS wrapper"));
    };
    if function.name.as_deref() != Some("__franken_cjs_parse__") {
        return Err(unsupported(name, "source escapes its CommonJS wrapper"));
    }
    if !function.strict {
        return Err(unsupported(
            name,
            "client factories require an explicit 'use strict' directive; sloppy CommonJS cannot be embedded in an ES module without changing its semantics",
        ));
    }
    let body = serde_json::to_value(&function.body)
        .map_err(|error| unsupported(name, &error.to_string()))?;
    // Even an unreachable var/function declaration can shadow the process
    // binding for reachable code. Check the entire tree before choosing any
    // environment branch; code-generation and helper-name checks likewise
    // never disappear with a branch.
    validate_environment_integrity(&body, name)?;
    let mut analysis = CommonJsAnalysis::default();
    inspect(&body, name, node_env, &mut analysis)?;
    Ok(analysis)
}

fn identifier(value: &Value) -> Option<&str> {
    value.get("Identifier").and_then(Value::as_str)
}

fn string_literal(value: &Value) -> Option<&str> {
    value.get("StringLiteral").and_then(Value::as_str)
}

fn member(value: &Value) -> Option<(&Value, &str)> {
    let value = value.get("Member")?;
    let property = value.get("property")?;
    let key = if value.get("computed") == Some(&Value::Bool(true)) {
        string_literal(property)?
    } else {
        identifier(property)?
    };
    Some((value.get("object")?, key))
}

fn browser_module_access(value: &Value) -> Option<&Value> {
    let access = value
        .get("Member")
        .or_else(|| value.get("OptionalMember"))?;
    (identifier(access.get("object")?) == Some("module")).then_some(access)
}

fn supported_module_property(value: &Value) -> bool {
    member(value).is_some_and(|(object, key)| {
        identifier(object) == Some("module")
            && matches!(key, "exports" | "id" | "filename" | "loaded")
    })
}

/// A .call receiver is admitted only for a function read from this same
/// browser record, optionally guarded by its known truthiness.
fn browser_module_method(value: &Value) -> bool {
    if browser_module_access(value).is_some() {
        return true;
    }
    value.get("Binary").is_some_and(|binary| {
        binary.get("operator").and_then(Value::as_str) == Some("LogicalAnd")
            && binary.get("left").and_then(identifier) == Some("module")
            && binary
                .get("right")
                .is_some_and(|right| browser_module_access(right).is_some())
    })
}

fn module_exports(value: &Value) -> bool {
    member(value)
        .is_some_and(|(object, key)| identifier(object) == Some("module") && key == "exports")
}

fn exports_object(value: &Value) -> bool {
    identifier(value) == Some("exports") || module_exports(value)
}

fn fixed_environment(value: &Value) -> bool {
    member(value).is_some_and(|(object, key)| {
        key == "NODE_ENV"
            && member(object)
                .is_some_and(|(object, key)| key == "env" && identifier(object) == Some("process"))
    })
}

fn direct_require(value: &Value) -> Option<&Value> {
    let call = value.get("Call")?;
    (identifier(call.get("callee")?) == Some("require")).then_some(call)
}

fn require_specifier<'a>(call: &'a Value, name: &str) -> Result<&'a str> {
    let Some(arguments) = call.get("arguments").and_then(Value::as_array) else {
        return Err(unsupported(name, "malformed require call"));
    };
    let [argument] = arguments.as_slice() else {
        return Err(unsupported(
            name,
            "require must have exactly one string-literal argument",
        ));
    };
    let specifier = string_literal(argument).ok_or_else(|| {
        unsupported(
            name,
            "computed require is outside the captured client graph",
        )
    })?;
    if specifier.is_empty() || specifier.chars().any(char::is_control) {
        return Err(unsupported(
            name,
            "require specifier is empty or contains a control character",
        ));
    }
    Ok(specifier)
}

// The ES2020 facade emits identifier-named exports. Other property names
// remain available on its exact default module.exports object.
fn export_name(name: &str) -> bool {
    let mut chars = name.chars();
    name != "default"
        && chars
            .next()
            .is_some_and(|c| c == '$' || c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '$' || c == '_' || c.is_ascii_alphanumeric())
}

fn record_export(analysis: &mut CommonJsAnalysis, name: &str) {
    if export_name(name) {
        analysis.named_exports.insert(name.to_string());
    }
}

fn record_reexport(
    value: &Value,
    name: &str,
    node_env: &str,
    analysis: &mut CommonJsAnalysis,
) -> Result<()> {
    if let Some(call) = direct_require(value) {
        analysis
            .reexports
            .insert(require_specifier(call, name)?.to_string());
    } else if let Some(conditional) = value.get("Conditional") {
        if let Some(condition) = conditional
            .get("test")
            .and_then(|test| known_condition(test, node_env))
        {
            if let Some(branch) =
                conditional.get(if condition { "consequent" } else { "alternate" })
            {
                return record_reexport(branch, name, node_env, analysis);
            }
        }
        for key in ["consequent", "alternate"] {
            if let Some(branch) = conditional.get(key) {
                record_reexport(branch, name, node_env, analysis)?;
            }
        }
    }
    Ok(())
}

fn reserved_binding_name(name: &str) -> bool {
    matches!(name, "require" | "module" | "exports" | "process")
        || name.starts_with(HELPER_PREFIX)
        || name == "__require"
}

fn reserved_binding(value: &Value) -> bool {
    match value {
        Value::Object(fields) => {
            if let Some(name) = fields.get("Identifier").and_then(Value::as_str) {
                return reserved_binding_name(name);
            }
            fields.iter().any(|(key, child)| {
                // Property keys and default expressions are not bound names.
                !matches!(key.as_str(), "key" | "right") && reserved_binding(child)
            })
        }
        Value::Array(values) => values.iter().any(reserved_binding),
        _ => false,
    }
}

/// Every recognized expression is pure and reads only the fixed shim. Nothing
/// is inferred from the build host or from arbitrary guest globals.
fn known_string<'a>(value: &'a Value, node_env: &'a str) -> Option<&'a str> {
    if fixed_environment(value) {
        return Some(node_env);
    }
    if let Some(unary) = value.get("Unary")
        && unary.get("operator").and_then(Value::as_str) == Some("Typeof")
        && let Some(argument) = unary.get("argument")
    {
        if identifier(argument) == Some("process") {
            return Some("object");
        }
        if member(argument)
            .is_some_and(|(object, key)| identifier(object) == Some("process") && key == "emit")
        {
            return Some("undefined");
        }
    }
    string_literal(value)
}

fn known_condition(value: &Value, node_env: &str) -> Option<bool> {
    // Every factory supplies this object. The full-tree integrity pass rejects
    // shadowing/reassignment before any condition can use this fact.
    if identifier(value) == Some("module") {
        return Some(true);
    }
    if let Some(unary) = value.get("Unary")
        && unary.get("operator").and_then(Value::as_str) == Some("LogicalNot")
    {
        return known_condition(unary.get("argument")?, node_env).map(|value| !value);
    }
    let binary = value.get("Binary")?;
    let left = binary.get("left")?;
    let right = binary.get("right")?;
    match binary.get("operator")?.as_str()? {
        "Equal" | "StrictEqual" => {
            Some(known_string(left, node_env)? == known_string(right, node_env)?)
        }
        "NotEqual" | "StrictNotEqual" => {
            Some(known_string(left, node_env)? != known_string(right, node_env)?)
        }
        "LogicalAnd" => Some(known_condition(left, node_env)? && known_condition(right, node_env)?),
        "LogicalOr" => Some(known_condition(left, node_env)? || known_condition(right, node_env)?),
        _ => None,
    }
}

fn process_target(value: &Value) -> bool {
    if identifier(value) == Some("process") {
        return true;
    }
    value
        .get("Member")
        .or_else(|| value.get("OptionalMember"))
        .and_then(|member| member.get("object"))
        .is_some_and(process_target)
}

/// Assignment patterns can contain member targets, unlike binding patterns.
/// Visit only the assigned leaves: computed keys and default values are reads.
fn protected_assignment_target(value: &Value) -> bool {
    if process_target(value)
        || identifier(value).is_some_and(|id| matches!(id, "require" | "module"))
        || (browser_module_access(value).is_some() && !supported_module_property(value))
    {
        return true;
    }
    if let Some(elements) = value.get("ArrayLiteral").and_then(Value::as_array) {
        return elements.iter().any(protected_assignment_target);
    }
    if let Some(properties) = value.get("ObjectLiteral").and_then(Value::as_array) {
        return properties.iter().any(|property| {
            property
                .get("value")
                .is_some_and(protected_assignment_target)
        });
    }
    if let Some(target) = value.get("SpreadElement") {
        return protected_assignment_target(target);
    }
    value
        .get("Assignment")
        .and_then(|assignment| assignment.get("left"))
        .is_some_and(protected_assignment_target)
}

fn validate_environment_integrity(value: &Value, name: &str) -> Result<()> {
    match value {
        Value::Object(fields) => {
            if fields.contains_key("Raw")
                || fields.contains_key("Import")
                || fields.contains_key("Export")
                || fields.contains_key("ImportMeta")
                || fields.contains_key("With")
            {
                return Err(unsupported(
                    name,
                    "unparsed syntax, ESM syntax, and with statements are not CommonJS client bodies",
                ));
            }
            if ["pattern", "binding"]
                .iter()
                .any(|key| fields.get(*key).is_some_and(reserved_binding))
                || fields
                    .get("parameter")
                    .and_then(Value::as_str)
                    .is_some_and(reserved_binding_name)
            {
                return Err(unsupported(
                    name,
                    "shadowing CommonJS wrapper bindings invalidates static capture",
                ));
            }
            if let Some(binding) = fields.get("name").and_then(Value::as_str)
                && fields.contains_key("body")
                && (binding.starts_with(HELPER_PREFIX)
                    || binding == "__require"
                    || matches!(binding, "require" | "module" | "exports" | "process"))
            {
                return Err(unsupported(
                    name,
                    "a declaration shadows a reserved CommonJS binding",
                ));
            }
            if let Some(id) = identifier(value)
                && (id.starts_with(HELPER_PREFIX)
                    || matches!(id, "__require" | "eval" | "Function"))
            {
                return Err(unsupported(
                    name,
                    "source references code generation or a reserved client factory identifier",
                ));
            }
            if let Some(left) = fields
                .get("Assignment")
                .and_then(|assignment| assignment.get("left"))
                && protected_assignment_target(left)
            {
                return Err(unsupported(
                    name,
                    "loader bindings, the build environment, and unsupported module properties cannot be assigned",
                ));
            }
            if let Some(unary) = fields.get("Unary")
                && matches!(
                    unary.get("operator").and_then(Value::as_str),
                    Some("Delete" | "StrictDelete")
                )
                && unary
                    .get("argument")
                    .is_some_and(protected_assignment_target)
            {
                return Err(unsupported(
                    name,
                    "loader bindings, the build environment, and unsupported module properties cannot be deleted",
                ));
            }
            for (key, child) in fields {
                if matches!(key.as_str(), "span" | "source_text")
                    || (matches!(key.as_str(), "property" | "key")
                        && fields.get("computed") == Some(&Value::Bool(false)))
                {
                    continue;
                }
                validate_environment_integrity(child, name)?;
            }
        }
        Value::Array(values) => {
            for child in values {
                validate_environment_integrity(child, name)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn inspect(
    value: &Value,
    name: &str,
    node_env: &str,
    analysis: &mut CommonJsAnalysis,
) -> Result<()> {
    match value {
        Value::Object(fields) => {
            if let Some(branch) = fields.get("If")
                && let Some(condition) = branch
                    .get("condition")
                    .and_then(|test| known_condition(test, node_env))
            {
                if let Some(selected) =
                    branch.get(if condition { "consequent" } else { "alternate" })
                {
                    inspect(selected, name, node_env, analysis)?;
                }
                return Ok(());
            }
            if let Some(branch) = fields.get("Conditional")
                && let Some(condition) = branch
                    .get("test")
                    .and_then(|test| known_condition(test, node_env))
            {
                if let Some(selected) =
                    branch.get(if condition { "consequent" } else { "alternate" })
                {
                    inspect(selected, name, node_env, analysis)?;
                }
                return Ok(());
            }
            if let Some(binary) = fields.get("Binary")
                && let Some(operator @ ("LogicalAnd" | "LogicalOr")) =
                    binary.get("operator").and_then(Value::as_str)
                && let Some(left) = binary
                    .get("left")
                    .and_then(|left| known_condition(left, node_env))
            {
                if (operator == "LogicalAnd" && left) || (operator == "LogicalOr" && !left) {
                    if let Some(right) = binary.get("right") {
                        inspect(right, name, node_env, analysis)?;
                    }
                }
                return Ok(());
            }
            if fields.contains_key("Raw")
                || fields.contains_key("Import")
                || fields.contains_key("Export")
                || fields.contains_key("ImportMeta")
                || fields.contains_key("With")
            {
                return Err(unsupported(
                    name,
                    "unparsed syntax, ESM syntax, and with statements are not CommonJS client bodies",
                ));
            }
            if let Some(binding) = fields.get("pattern")
                && reserved_binding(binding)
            {
                return Err(unsupported(
                    name,
                    "shadowing CommonJS wrapper bindings is not supported by static capture",
                ));
            }
            if let Some(binding) = fields.get("name").and_then(Value::as_str)
                && (binding.starts_with(HELPER_PREFIX)
                    || binding == "__require"
                    || matches!(binding, "require" | "module" | "exports" | "process"))
                && fields.contains_key("body")
            {
                return Err(unsupported(
                    name,
                    "a declaration shadows a reserved CommonJS binding",
                ));
            }
            if let Some(assignment) = fields.get("Assignment") {
                if let Some(left) = assignment.get("left") {
                    if fixed_environment(left)
                        || identifier(left)
                            .is_some_and(|id| matches!(id, "require" | "module" | "process"))
                    {
                        return Err(unsupported(
                            name,
                            "the captured require binding and build environment cannot be reassigned",
                        ));
                    }
                    if let Some((object, key)) = member(left)
                        && exports_object(object)
                    {
                        record_export(analysis, key);
                    }
                    if module_exports(left)
                        && assignment.get("operator").and_then(Value::as_str) == Some("Assign")
                        && let Some(right) = assignment.get("right")
                    {
                        record_reexport(right, name, node_env, analysis)?;
                        if let Some(properties) =
                            right.get("ObjectLiteral").and_then(Value::as_array)
                        {
                            for property in properties {
                                if let Some(key) = property.get("key").and_then(|key| {
                                    if property.get("computed") == Some(&Value::Bool(true)) {
                                        string_literal(key)
                                    } else {
                                        identifier(key).or_else(|| string_literal(key))
                                    }
                                }) {
                                    record_export(analysis, key);
                                }
                            }
                        }
                    }
                }
            }
            if let Some(unary) = fields.get("Unary")
                && unary.get("operator").and_then(Value::as_str) == Some("Delete")
                && unary.get("argument").is_some_and(fixed_environment)
            {
                return Err(unsupported(name, "the build environment cannot be deleted"));
            }
            if fixed_environment(value) {
                return Ok(());
            }
            if let Some(call) = direct_require(value) {
                analysis
                    .requires
                    .insert(require_specifier(call, name)?.to_string());
                return Ok(());
            }
            if let Some(call) = fields.get("Call") {
                if let Some((object, "call")) = call.get("callee").and_then(member)
                    && browser_module_method(object)
                    && let Some(arguments) = call.get("arguments").and_then(Value::as_array)
                    && arguments.first().and_then(identifier) == Some("module")
                {
                    // Evaluate/capture the member's computed key and every
                    // actual argument. Only the exact wrapper-object receiver
                    // is exempt from the ordinary module-alias prohibition.
                    inspect(object, name, node_env, analysis)?;
                    for argument in arguments.iter().skip(1) {
                        inspect(argument, name, node_env, analysis)?;
                    }
                    return Ok(());
                }
                if let Some((object, method)) = call.get("callee").and_then(member)
                    && identifier(object) == Some("Object")
                    && let Some(arguments) = call.get("arguments").and_then(Value::as_array)
                    && arguments.first().is_some_and(exports_object)
                {
                    if method == "defineProperty"
                        && let Some(key) = arguments.get(1).and_then(string_literal)
                    {
                        record_export(analysis, key);
                    }
                    if method == "assign" {
                        for argument in arguments.iter().skip(1) {
                            record_reexport(argument, name, node_env, analysis)?;
                        }
                    }
                }
            }
            if let Some(access) = browser_module_access(value) {
                // The record has no prototype or Node host methods. Reading
                // an absent property is an ordinary undefined result; source
                // try/catch and browser fallbacks remain untouched.
                if access.get("computed") == Some(&Value::Bool(true))
                    && let Some(property) = access.get("property")
                {
                    inspect(property, name, node_env, analysis)?;
                }
                return Ok(());
            }
            if let Some(id) = identifier(value) {
                if id.starts_with(HELPER_PREFIX) || id == "__require" {
                    return Err(unsupported(
                        name,
                        "source references a reserved client factory identifier",
                    ));
                }
                if matches!(
                    id,
                    "require"
                        | "module"
                        | "process"
                        | "import"
                        | "eval"
                        | "Function"
                        | "Buffer"
                        | "global"
                ) {
                    return Err(unsupported(
                        name,
                        &format!(
                            "unsupported ambient or aliased CommonJS binding '{id}'; only literal require and process.env.NODE_ENV are captured"
                        ),
                    ));
                }
            }
            for (key, child) in fields {
                if matches!(key.as_str(), "span" | "source_text") {
                    continue;
                }
                // Noncomputed property names are not reads of wrapper/global bindings.
                if matches!(key.as_str(), "property" | "key")
                    && fields.get("computed") == Some(&Value::Bool(false))
                {
                    continue;
                }
                inspect(child, name, node_env, analysis)?;
            }
        }
        Value::Array(values) => {
            for child in values {
                inspect(child, name, node_env, analysis)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Emit an inert ESM factory. Dependency URLs must name other factory assets,
/// never eagerly executing facade assets. The graph owner resolves/authorizes
/// every request and refuses CJS-to-ESM or external synchronous requires.
pub fn emit_commonjs_factory(
    source: &str,
    name: &str,
    dependencies: &BTreeMap<String, String>,
    node_env: &str,
) -> Result<String> {
    let analysis = analyze_commonjs(source, name, node_env)?;
    if analysis.requires != dependencies.keys().cloned().collect() {
        return Err(unsupported(
            name,
            "factory dependencies do not match its captured literal requires",
        ));
    }
    if !matches!(node_env, "production" | "development") {
        return Err(unsupported(
            name,
            "NODE_ENV must be the selected production or development build mode",
        ));
    }
    let mut code = String::new();
    for (index, target) in dependencies.values().enumerate() {
        code.push_str(&format!(
            "import {{ __require as {HELPER_PREFIX}dep_{index} }} from {};\n",
            json(target)?
        ));
    }
    let filename = format!("/{}", name.trim_start_matches('/'));
    let dirname =
        filename.rsplit_once('/').map_or(
            "/",
            |(directory, _)| {
                if directory.is_empty() { "/" } else { directory }
            },
        );
    code.push_str(&format!(
        "var {HELPER_PREFIX}cache;\nexport function __require() {{\n  if ({HELPER_PREFIX}cache !== undefined) return {HELPER_PREFIX}cache.exports;\n  var {HELPER_PREFIX}module = {{ __proto__: null, exports: {{}}, id: {}, filename: {}, loaded: false }};\n  {HELPER_PREFIX}cache = {HELPER_PREFIX}module;\n  function {HELPER_PREFIX}require(specifier) {{\n    switch (specifier) {{\n",
        json(&filename)?, json(&filename)?
    ));
    for (index, specifier) in dependencies.keys().enumerate() {
        code.push_str(&format!(
            "      case {}: return {HELPER_PREFIX}dep_{index}();\n",
            json(specifier)?
        ));
    }
    code.push_str(&format!(
        "      default: throw new Error('CommonJS request is outside the captured client graph: ' + specifier);\n    }}\n  }}\n  try {{\n    const {HELPER_PREFIX}env = {{ __proto__: null, get NODE_ENV() {{ return {}; }} }};\n    const process = {{ __proto__: null, get env() {{ return {HELPER_PREFIX}env; }} }};\n    (function (exports, require, module, __filename, __dirname) {{\n",
        json(node_env)?
    ));
    code.push_str(COMMONJS_SOURCE_MARKER);
    code.push_str(&body_source(source));
    code.push_str(&format!(
        "\n    }}).call({HELPER_PREFIX}module.exports, {HELPER_PREFIX}module.exports, {HELPER_PREFIX}require, {HELPER_PREFIX}module, {}, {});\n    {HELPER_PREFIX}module.loaded = true;\n    return {HELPER_PREFIX}module.exports;\n  }} catch ({HELPER_PREFIX}error) {{\n    {HELPER_PREFIX}cache = undefined;\n    throw {HELPER_PREFIX}error;\n  }}\n}}\n",
        json(&filename)?, json(dirname)?
    ));
    Ok(code)
}

/// Named exports are snapshots, as in Node's ESM/CommonJS interop. The default
/// value is the actual module.exports object/function/value, including when
/// that object has its own `default` property or an __esModule marker.
pub fn emit_commonjs_facade(factory_url: &str, names: &BTreeSet<String>) -> Result<String> {
    let mut code = format!(
        "import {{ __require as {HELPER_PREFIX}require }} from {};\nconst {HELPER_PREFIX}descriptor = Object.getOwnPropertyDescriptor;\nconst {HELPER_PREFIX}own = Object.prototype.hasOwnProperty.call.bind(Object.prototype.hasOwnProperty);\nconst {HELPER_PREFIX}exports = {HELPER_PREFIX}require();\nexport default {HELPER_PREFIX}exports;\n",
        json(factory_url)?
    );
    for (index, name) in names
        .iter()
        .filter(|name| name.as_str() != "default")
        .enumerate()
    {
        if !export_name(name) {
            return Err(unsupported(
                name,
                "named CommonJS exports must be ES2020 identifier names",
            ));
        }
        code.push_str(&format!(
            "const {HELPER_PREFIX}descriptor_{index} = {HELPER_PREFIX}descriptor({HELPER_PREFIX}exports, {});\nconst {HELPER_PREFIX}export_{index} = {HELPER_PREFIX}descriptor_{index} !== undefined && {HELPER_PREFIX}own({HELPER_PREFIX}descriptor_{index}, 'value') ? {HELPER_PREFIX}descriptor_{index}.value : undefined;\nexport {{ {HELPER_PREFIX}export_{index} as {name} }};\n", json(name)?
        ));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Es2020Parser;

    #[test]
    fn captures_react_entry_branches_and_static_export_shapes() {
        let source = "'use strict'; if (process.env.NODE_ENV === 'production') module.exports = require('./production.js'); else module.exports = require('./development.js');";
        let entry = analyze_commonjs(source, "react/index.js", "production").unwrap();
        assert_eq!(entry.requires, BTreeSet::from(["./production.js".into()]));
        assert_eq!(entry.requires, entry.reexports);
        let development = analyze_commonjs(source, "react/index.js", "development").unwrap();
        assert_eq!(
            development.requires,
            BTreeSet::from(["./development.js".into()])
        );
        assert_eq!(development.requires, development.reexports);
        let implementation = analyze_commonjs("'use strict'; exports.jsx = make; module.exports.jsxs = make; Object.defineProperty(exports, 'Fragment', { value: symbol });", "runtime.js", "production").unwrap();
        assert_eq!(
            implementation.named_exports,
            BTreeSet::from(["Fragment".into(), "jsx".into(), "jsxs".into()])
        );
    }

    #[test]
    fn discovers_literal_objects_and_forwarded_exports_without_running_code() {
        let analysis = analyze_commonjs("'use strict'; module.exports = { alpha: 1, ['beta']: 2, 'x-y': 3 }; Object.assign(exports, require('./other.cjs'));", "entry.cjs", "production").unwrap();
        assert_eq!(
            analysis.named_exports,
            BTreeSet::from(["alpha".into(), "beta".into()])
        );
        assert_eq!(analysis.reexports, BTreeSet::from(["./other.cjs".into()]));
    }

    #[test]
    fn refuses_unbounded_loading_and_environment_reads() {
        for source in [
            "require(name);",
            "const load = require; load('./x');",
            "require.resolve('./x');",
            "Object.defineProperty(module, 'require', {value: load});",
            "require = other;",
            "process.env.SECRET;",
            "process.env;",
            "process.env.NODE_ENV = 'other';",
            "delete process.env.NODE_ENV;",
            "process.env.NODE_ENV++;",
            "--process.env.NODE_ENV;",
            "eval('x');",
            "new Function('return 1');",
            "Buffer.from('x');",
            "global.process;",
            "function x(require) { return require('./x'); }",
            "const {require: load} = module;",
            "__franken_cjs_cache = 1;",
            "__require();",
            "import('./x');",
            "exports.meta = import.meta;",
        ] {
            assert!(
                analyze_commonjs(
                    &format!("'use strict'; {source}"),
                    "negative.cjs",
                    "production"
                )
                .is_err(),
                "accepted {source}"
            );
        }
    }

    #[test]
    fn preserves_comments_properties_and_standard_wrapper_semantics() {
        let source = "#!/usr/bin/env node\n/* require(dynamic) */ 'use strict'; const value = { require: 'process.env.SECRET', process: 1 }; exports.value = value.require; exports.args = arguments.length; exports.file = __filename; if (false) return require('./lazy.cjs');";
        let analysis = analyze_commonjs(source, "entry.cjs", "production").unwrap();
        assert_eq!(analysis.requires, BTreeSet::from(["./lazy.cjs".into()]));
        assert_eq!(
            analysis.named_exports,
            BTreeSet::from(["args".into(), "file".into(), "value".into()])
        );
    }

    #[test]
    fn refuses_sloppy_bodies_and_wrapper_escape() {
        assert!(analyze_commonjs("exports.value = this;", "sloppy.cjs", "production").is_err());
        assert!(
            analyze_commonjs(
                "'use strict'; } attack(); function other() {",
                "escape.cjs",
                "production"
            )
            .is_err()
        );
        assert!(
            analyze_commonjs("'use strict'; export const x = 1;", "esm.cjs", "production").is_err()
        );
    }

    #[test]
    fn captures_environment_branches_but_validates_every_binding() {
        let source = "'use strict'; module.exports = 'production' == process['env']['NODE_ENV'] ? require('./prod') : require('./dev'); if ('object' === typeof process && 'function' === typeof process.emit) { process.emit('uncaughtException', new Error()); } if ('production' !== process.env.NODE_ENV) require(dynamic);";
        let analysis = analyze_commonjs(source, "index.cjs", "production").unwrap();
        assert_eq!(analysis.requires, BTreeSet::from(["./prod".into()]));
        assert_eq!(analysis.requires, analysis.reexports);
        assert!(analyze_commonjs(source, "index.cjs", "development").is_err());
        let short_circuit = "'use strict'; 'production' !== process.env.NODE_ENV && require(dynamic); 'production' === process.env.NODE_ENV && require('./prod');";
        assert_eq!(
            analyze_commonjs(short_circuit, "index.cjs", "production")
                .unwrap()
                .requires,
            BTreeSet::from(["./prod".into()])
        );
        for body in [
            "var process;",
            "process.env.NODE_ENV = 'development';",
            "var require;",
            "function __franken_cjs_cache() {}",
            "eval('process')",
        ] {
            let source =
                format!("'use strict'; if (process.env.NODE_ENV !== 'production') {{ {body} }}");
            assert!(
                analyze_commonjs(&source, "hoisted.cjs", "production").is_err(),
                "accepted unreachable integrity violation {body}"
            );
        }
        assert!(
            analyze_commonjs(
                "'use strict'; process.emit('message');",
                "ambient.cjs",
                "production"
            )
            .is_err()
        );
    }

    #[test]
    fn validates_catch_loop_and_destructuring_targets_before_pruning() {
        for body in [
            "try { throw {env:{NODE_ENV:'development'}}; } catch (process) { if (process.env.NODE_ENV === 'production') require('./prod'); else require('./dev'); }",
            "try { throw null; } catch (require) { require('./hidden'); }",
            "try { throw null; } catch (module) { module.exports = 1; }",
            "try { throw null; } catch (exports) { exports.value = 1; }",
            "try { throw null; } catch (__franken_cjs_cache) {}",
            "if (process.env.NODE_ENV !== 'production') { for (var process of []) {} }",
            "if (process.env.NODE_ENV !== 'production') { for (var require in {}) {} }",
            "for (const process of []) {}",
            "[process.env.NODE_ENV] = ['development'];",
            "({nested: {mode: process.env.NODE_ENV}} = {nested: {mode:'development'}});",
            "[...process.env.NODE_ENV] = [];",
            "[process.env.NODE_ENV = 'development'] = [];",
            "if (process.env.NODE_ENV !== 'production') { [require] = []; }",
        ] {
            let source = format!("'use strict'; {body}");
            let wrapped = format!("function fixture() {{ {source} }}");
            CanonicalEs2020Parser
                .parse_with_options(
                    wrapped.as_str(),
                    ParseGoal::Script,
                    &commonjs_parser_options(),
                )
                .unwrap_or_else(|error| panic!("invalid regression source {body}: {error}"));
            assert!(
                analyze_commonjs(&source, "bindings.cjs", "production").is_err(),
                "accepted reserved binding or assignment target: {body}",
            );
        }
        let source = "'use strict'; const target = {}; target[process.env.NODE_ENV] = 1; [target.value = process.env.NODE_ENV] = []; ({[process.env.NODE_ENV]: target.other = process.env.NODE_ENV} = {}); exports.target = target;";
        let analysis = analyze_commonjs(source, "reads.cjs", "production")
            .expect("computed keys and default expressions only read the fixed environment");
        assert_eq!(analysis.named_exports, BTreeSet::from(["target".into()]));
    }

    #[test]
    fn captures_browser_module_probes_without_inventing_require_edges() {
        let source = r#"'use strict';
var method = ("require" + Math.random()).slice(0, 7);
try {
  require('./before.cjs');
  exports.task = (module && module[method]).call(module, 'timers').setImmediate;
} catch (error) {
  exports.task = function () { return require('./fallback.cjs'); };
}
try { module.require('timers'); } catch (error) { exports.directFallback = true; }
exports.filename = module['filename'];
exports.prototype = Object.getPrototypeOf(arguments[2]);
"#;
        let analysis = analyze_commonjs(source, "probes.cjs", "development").unwrap();
        assert_eq!(
            analysis.requires,
            BTreeSet::from(["./before.cjs".into(), "./fallback.cjs".into()])
        );
        assert_eq!(
            analysis.named_exports,
            BTreeSet::from([
                "directFallback".into(),
                "filename".into(),
                "prototype".into(),
                "task".into()
            ])
        );
        let dependencies = BTreeMap::from([
            ("./before.cjs".into(), "./before.factory.mjs".into()),
            ("./fallback.cjs".into(), "./fallback.factory.mjs".into()),
        ]);
        let factory = emit_commonjs_factory(source, "probes.cjs", &dependencies, "development")
            .expect("the absent browser loader has no timers dependency");
        assert!(
            factory
                .split_once(COMMONJS_SOURCE_MARKER)
                .unwrap()
                .1
                .starts_with(source),
            "try/catch, computed keys, calls, and fallback code must remain unchanged"
        );
        CanonicalEs2020Parser
            .parse(factory.as_str(), ParseGoal::Module)
            .unwrap();
    }

    #[test]
    fn inspects_keys_and_non_receiver_arguments_in_module_probes() {
        let source = "'use strict'; (module && module[require('./key.cjs')]).call(module, require('./argument.cjs'));";
        let analysis = analyze_commonjs(source, "arguments.cjs", "development").unwrap();
        assert_eq!(
            analysis.requires,
            BTreeSet::from(["./argument.cjs".into(), "./key.cjs".into()])
        );
        for body in [
            "module[require(name)];",
            "module[require];",
            "(module && module[require(name)]).call(module, 'timers');",
            "(module && module[method]).call(module, require(name));",
            "(module && module[method]).call(module, require);",
            "(module && other[method]).call(module, 'timers');",
            "(module && module[method]).call((sideEffect(), module), 'timers');",
            "(module && module[method]).call(module, module);",
            "const alias = module;",
        ] {
            let source = format!("'use strict'; {body}");
            let wrapped = format!("function fixture() {{ {source} }}");
            CanonicalEs2020Parser
                .parse(wrapped.as_str(), ParseGoal::Script)
                .unwrap_or_else(|error| panic!("invalid probe regression {body}: {error}"));
            assert!(
                analyze_commonjs(&source, "unsafe-probe.cjs", "development").is_err(),
                "accepted uncaptured key/argument or escaped receiver: {body}",
            );
        }
    }

    #[test]
    fn refuses_mutating_browser_loader_metadata_in_every_branch() {
        for body in [
            "module.require = load;",
            "module['require'] = load;",
            "module[method] = load;",
            "module.require++;",
            "delete module.require;",
            "delete module[method];",
            "({value: module[method]} = source);",
            "module['__proto__'] = prototype;",
            "Object.setPrototypeOf(module, prototype);",
            "Object.defineProperty(module, 'require', {value: load});",
            "if (process.env.NODE_ENV !== 'production') { module[method] = load; }",
            "if (module) {} else { module = null; }",
        ] {
            let source = format!("'use strict'; {body}");
            let wrapped = format!("function fixture() {{ {source} }}");
            CanonicalEs2020Parser
                .parse(wrapped.as_str(), ParseGoal::Script)
                .unwrap_or_else(|error| panic!("invalid write regression {body}: {error}"));
            assert!(
                analyze_commonjs(&source, "module-write.cjs", "production").is_err(),
                "accepted unsupported browser module mutation: {body}",
            );
        }
        let source = "'use strict'; module['exports'] = {answer: 42}; module.id = 'custom'; module.filename = 'custom.cjs'; module.loaded = false;";
        let analysis = analyze_commonjs(source, "metadata.cjs", "production").unwrap();
        assert_eq!(analysis.named_exports, BTreeSet::from(["answer".into()]));
        let truthy = "'use strict'; if (module) require('./present.cjs'); else require(dynamic);";
        assert_eq!(
            analyze_commonjs(truthy, "truthy.cjs", "production")
                .unwrap()
                .requires,
            BTreeSet::from(["./present.cjs".into()])
        );
    }

    #[test]
    fn emitted_factories_and_facades_are_real_esm_and_require_exact_edges() {
        let source = "'use strict'; exports.answer = require('./dep.cjs').answer;";
        assert!(
            emit_commonjs_factory(source, "pkg/index.cjs", &BTreeMap::new(), "production").is_err()
        );
        let dependencies = BTreeMap::from([("./dep.cjs".into(), "./dep.factory.js".into())]);
        let factory =
            emit_commonjs_factory(source, "pkg/index.cjs", &dependencies, "production").unwrap();
        CanonicalEs2020Parser
            .parse(factory.as_str(), ParseGoal::Module)
            .unwrap();
        let facade =
            emit_commonjs_facade("./index.factory.js", &BTreeSet::from(["answer".into()])).unwrap();
        CanonicalEs2020Parser
            .parse(facade.as_str(), ParseGoal::Module)
            .unwrap();
        assert!(
            emit_commonjs_facade(
                "./index.factory.js",
                &BTreeSet::from(["x; attack()".into()])
            )
            .is_err()
        );
    }
}
