//! ES module imports of Node core modules (bd-9vouw.181).
//!
//! Standalone programs can use the engine's built-in facades without loading
//! an external module. Import declarations run before the module body. Each
//! default binding reads the CommonJS value, while a namespace captures the
//! provider's named exports and retains the CommonJS value under `default`.
//! Captured graphs keep their own resolver, link and authorization path.
//!
//! ```text
//! import path from 'node:path'          -> const path = require('node:path');
//! import * as p from 'node:path'        -> const p = %CoreNamespace('path', require('node:path/posix'));
//! import { join, sep as s } from 'path' -> const { join } = require('path');
//!                                          const { sep: s } = require('path');
//! import 'node:path'                    -> (nothing; a builtin has no side effect)
//! import { URL } from 'node:url'        -> (nothing; `URL` reads the global)
//! import { Buffer as B } from 'buffer'  -> const B = globalThis.Buffer;
//! import { createHash } from 'crypto'   -> const %core_import_0 = require('crypto');
//!                                          and each `createHash` the module
//!                                          names becomes %core_import_0.createHash
//! export { default as p } from 'path'   -> const %core_reexport_0 = require('node:path/posix');
//!                                          export { %core_reexport_0 as p };
//! export * as ns from 'node:path'       -> const %core_reexport_1 = %CoreNamespace('path', require('node:path/posix'));
//!                                          export { %core_reexport_1 as ns };
//! ```
//!
//! A re-export (bd-9vouw.221) is the import of each name under a hidden
//! local, exported by a local clause, so it lowers like `import { name as
//! hidden } from '<module>'; export { hidden as exported };`.
//!
//! The last form is for the modules whose facade recognizes member calls on
//! an alias but no destructured binding (crypto, os, querystring,
//! timers/promises). A named export that is a realm global (Buffer,
//! URL, performance, the timers) is that global. A binding the program never
//! names is dropped, so an unused import does not keep a facade from
//! recognizing the others. When the program uses a default or named import of
//! crypto, os, perf_hooks or url in a form lowering does not recognize, the
//! module is the realm's module object (bd-9vouw.540), as for a namespace
//! import: `const url = %CoreFacade('url')`, and a named import is a snapshot
//! of its property.

use std::collections::{BTreeMap, BTreeSet};

use super::util_module::scoped_walk;
use super::with_statement::{
    FunctionBody, FunctionParts, Outcome, Search, Walk, lexical_names, var_names, walk_expression,
    walk_function, walk_statement, walk_switch_cases,
};
use crate::ast::{
    BindingPattern, CatchClause, ExportDeclaration, ExportKind, Expression, ImportClause,
    ImportDeclaration, ImportSpecifier, NamedExportClause, ObjectPatternProperty, Statement,
    SwitchCase, SyntaxTree, VariableDeclaration, VariableDeclarationKind, VariableDeclarator,
};

/// Core modules whose `require` aliases lowering recognizes (and path's
/// module object, `path_module.rs`). Loading one needs no authority;
/// members with effects carry their own capabilities.
const FACADE_MODULES: [&str; 27] = [
    "assert",
    "assert/strict",
    "async_hooks",
    "crypto",
    "diagnostics_channel",
    "events",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tty",
    "url",
    "util",
    "util/types",
    "zlib",
];

/// Named exports that are realm globals, by module.
const GLOBAL_EXPORTS: [(&str, &[&str]); 3] = [
    ("buffer", &["Buffer", "atob", "btoa"]),
    ("perf_hooks", &["performance"]),
    ("url", &["URL", "URLSearchParams"]),
];

/// Modules whose facade lowers member calls on an alias but recognizes no
/// destructured binding. Zlib uses ordinary import bindings: replacing a
/// public namespace property must not redirect a previously imported function.
const MEMBER_MODULES: [&str; 3] = ["crypto", "os", "querystring"];

/// Aliases the member rewrite declares. No source text can spell a `%` name.
const ALIAS_PREFIX: &str = "%core_import_";

/// The hidden locals a re-export declares.
const REEXPORT_PREFIX: &str = "%core_reexport_";

fn is_fs_or_promises_module(module: &str) -> bool {
    matches!(module, "fs" | "fs/promises")
}

/// Which core modules the rewrite handles in one program.
struct Handled {
    fs: bool,
    /// The modules that some import leaves to the linker. The linker has a
    /// copy of its own, so all imports of such a module stay with it, and the
    /// program sees one module and not two.
    linked: BTreeSet<String>,
}

impl Handled {
    fn of(body: &[Statement], fs: bool) -> Self {
        let mut handled = Self {
            fs,
            linked: BTreeSet::new(),
        };
        let linked = body
            .iter()
            .filter_map(|statement| handled.left_to_linker(statement))
            .map(str::to_string)
            .collect();
        handled.linked = linked;
        handled
    }

    /// The module a core module specifier names, without `node:`, when the
    /// rewrite handles it.
    fn module<'a>(&self, specifier: &'a str) -> Option<&'a str> {
        let module = specifier.strip_prefix("node:").unwrap_or(specifier);
        ((FACADE_MODULES.contains(&module)
            || GLOBAL_EXPORTS.iter().any(|(name, _)| *name == module)
            || (self.fs && is_fs_or_promises_module(module)))
            && !self.linked.contains(module))
        .then_some(module)
    }

    /// The module from which `statement` takes a name that only the linker
    /// can judge.
    fn left_to_linker<'a>(&self, statement: &'a Statement) -> Option<&'a str> {
        let (source, names) = match statement {
            Statement::Import(import) => {
                let names = match &import.clause {
                    ImportClause::Named { specifiers }
                    | ImportClause::DefaultAndNamed { specifiers, .. } => specifiers
                        .iter()
                        .map(|specifier| specifier.import_name.clone())
                        .collect(),
                    _ => Vec::new(),
                };
                (import.source.as_str()?, names)
            }
            Statement::Export(export) => {
                let ExportKind::NamedClause(clause) = &export.kind else {
                    return None;
                };
                let head = clause.canonical_head();
                if !head.starts_with('{') {
                    return None;
                }
                let names = super::parse_named_export_clause_bindings(head)
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect();
                (clause.source()?.as_str()?, names)
            }
            _ => return None,
        };
        let module = self.module(source)?;
        names
            .iter()
            .any(|name| !is_published_export(module, name))
            .then_some(module)
    }
}

fn import_has_referenced_binding(
    import: &ImportDeclaration,
    referenced: &BTreeSet<String>,
) -> bool {
    import
        .clause
        .binding_names()
        .into_iter()
        .any(|name| referenced.contains(name))
}

fn has_fs_require_call(body: &[Statement]) -> bool {
    const FS_REQUIRE_SEARCH: Search = Search {
        statement: |_| false,
        expression: |expression| {
            let Expression::Call {
                callee, arguments, ..
            } = expression
            else {
                return false;
            };
            matches!(callee.as_ref(), Expression::Identifier(name) if name == "require")
                && matches!(
                    arguments.as_slice(),
                    [Expression::StringLiteral(specifier)]
                        if specifier.as_str().is_some_and(|spec| {
                            super::is_fs_module_specifier(spec)
                                || super::is_fs_promises_module_specifier(spec)
                        })
                )
        },
    };
    body.iter()
        .any(|statement| FS_REQUIRE_SEARCH.in_statement(statement))
}

/// The module an import of a core module names, when the rewrite handles it.
fn rewritten_module<'a>(
    statement: &'a Statement,
    handled: &Handled,
    referenced: Option<&BTreeSet<String>>,
) -> Option<&'a str> {
    let Statement::Import(import) = statement else {
        return None;
    };
    // Attribute validation depends on the resolved format. A facade rewrite
    // must not erase the request before the runtime can reject it.
    if !import.import_attributes.is_empty() {
        return None;
    }
    let module = handled.module(import.source.as_str()?)?;
    if is_fs_or_promises_module(module) {
        if matches!(import.clause, ImportClause::SideEffect) {
            return None;
        }
        if let Some(referenced) = referenced
            && !import_has_referenced_binding(import, referenced)
        {
            return None;
        }
    }
    Some(module)
}

/// `export { ... } from '<module>'` or `export * as ns from '<module>'` of a
/// core module the rewrite handles, with that module. `export * from` is
/// left as it is.
fn reexported_module<'a>(
    statement: &'a Statement,
    handled: &Handled,
) -> Option<(&'a ExportDeclaration, &'a NamedExportClause, &'a str)> {
    let Statement::Export(export) = statement else {
        return None;
    };
    let ExportKind::NamedClause(clause) = &export.kind else {
        return None;
    };
    if !clause.import_attributes().is_empty() {
        return None;
    }
    let head = clause.canonical_head();
    if !(head.starts_with('{') || head.starts_with("* as ")) {
        return None;
    }
    let module = handled.module(clause.source()?.as_str()?)?;
    Some((export, clause, module))
}

fn should_rewrite_fs_imports(
    body: &[Statement],
    handled: &Handled,
    referenced: &BTreeSet<String>,
) -> bool {
    let mut candidate_imports = Vec::new();
    let mut has_fs_reexport = false;
    for statement in body {
        if let Statement::Import(import) = statement
            && rewritten_module(statement, handled, Some(referenced))
                .is_some_and(is_fs_or_promises_module)
        {
            candidate_imports.push(import);
        } else if reexported_module(statement, handled)
            .is_some_and(|(_, _, module)| is_fs_or_promises_module(module))
        {
            has_fs_reexport = true;
        }
    }
    if has_fs_reexport {
        return true;
    }
    if candidate_imports.is_empty() {
        return false;
    }
    if has_fs_require_call(body) {
        return true;
    }
    candidate_imports
        .iter()
        .any(|import| !super::fs_import_handled_by_legacy_oneshot(body, import))
}

fn is_global_export(module: &str, name: &str) -> bool {
    GLOBAL_EXPORTS
        .iter()
        .any(|(owner, names)| *owner == module && names.contains(&name))
}

/// Whether every supported release of Node exports `name`. The release is not
/// known here, so an import of a newer name stays for the linker, which knows
/// it and refuses the program as Node does.
fn is_published_export(module: &str, name: &str) -> bool {
    use crate::baseline_interpreter::InterpreterCore;
    use crate::runtime_config::NodeBuiltinTarget::{Node22, Node24, Node26};

    if name == "default" || is_global_export(module, name) {
        return true;
    }
    crate::module_resolver::NativeBuiltinModule::from_specifier(module).is_some_and(|native| {
        InterpreterCore::native_builtin_export_names(native).contains(&name)
            && [Node22, Node24, Node26]
                .into_iter()
                .all(|release| InterpreterCore::release_exports(release, native, name))
    })
}

fn has_private_package_import(statement: &Statement) -> bool {
    match statement {
        Statement::Import(import) => import
            .source
            .as_str()
            .is_some_and(|source| source.starts_with('#')),
        Statement::Export(export) => match &export.kind {
            ExportKind::NamedClause(clause) => clause
                .source()
                .and_then(|source| source.as_str())
                .is_some_and(|source| source.starts_with('#')),
            ExportKind::Default(_) => false,
        },
        _ => false,
    }
}

/// `tree` with its imports of core modules rewritten, or `None` when it has
/// none, uses `#...` package-imports (which may alias native core modules and
/// must share their runtime namespace/default identity), or binds `require`
/// itself.
#[cfg(test)]
pub(super) fn rewrite_core_module_imports(tree: &SyntaxTree) -> Option<SyntaxTree> {
    rewrite_core_module_imports_with_fs(tree, false)
}

/// Same as [`rewrite_core_module_imports`], and when `allow_fs_module_object`
/// is true also routes used standalone `'fs'` / `'node:fs'` / `'fs/promises'` /
/// `'node:fs/promises'` ESM imports and re-exports that exceed the lightweight
/// one-shot recognizer (or share the module with `require('fs')`) through the
/// shared `%fs_module` lowering path.
pub(super) fn rewrite_core_module_imports_with_fs(
    tree: &SyntaxTree,
    allow_fs_module_object: bool,
) -> Option<SyntaxTree> {
    if tree.body.iter().any(has_private_package_import) {
        return None;
    }
    let mut handled = Handled::of(&tree.body, allow_fs_module_object);
    if !tree.body.iter().any(|statement| {
        rewritten_module(statement, &handled, None).is_some()
            || reexported_module(statement, &handled).is_some()
    }) {
        return None;
    }
    let mut root = BTreeSet::new();
    var_names(&tree.body, &mut root);
    lexical_names(&tree.body, &mut root);
    for statement in &tree.body {
        if let Statement::Import(import) = statement {
            root.extend(
                import
                    .clause
                    .binding_names()
                    .into_iter()
                    .map(str::to_string),
            );
        }
    }
    if root.contains("require") {
        return None;
    }
    let (referenced, exported) = referenced_names(&tree.body);
    handled.fs = allow_fs_module_object
        && !super::util_module::mutates_global_require(tree)
        && should_rewrite_fs_imports(&tree.body, &handled, &referenced);
    if !tree.body.iter().any(|statement| {
        rewritten_module(statement, &handled, Some(&referenced)).is_some()
            || reexported_module(statement, &handled).is_some()
    }) {
        return None;
    }
    let (aliased_modules, mut module_objects) = imported_modules(&tree.body, &handled, &referenced);
    module_objects.extend(imports_used_as_objects(&tree.body, &handled, &exported));
    let direct_call_only = direct_call_only_locals(&tree.body, &referenced);
    let mut rewrite = Rewrite {
        referenced,
        exported,
        aliased_modules,
        module_objects,
        direct_call_only,
        declarations: Vec::new(),
        renames: BTreeMap::new(),
        aliases: 0,
        reexports: 0,
    };
    let mut rest = Vec::with_capacity(tree.body.len());
    for statement in &tree.body {
        let matched = rewritten_module(statement, &handled, Some(&rewrite.referenced));
        if let (Statement::Import(import), Some(module)) = (statement, matched) {
            rewrite.import(import, module);
        } else if let Some((export, clause, module)) = reexported_module(statement, &handled) {
            rest.push(rewrite.reexport(export, clause, module));
        } else {
            rest.push(statement.clone());
        }
    }
    if !rewrite.renames.is_empty() {
        let mut renamer = Renamer {
            scopes: Vec::new(),
            renames: &rewrite.renames,
        };
        // The walk visits every statement kind and never fails.
        let _ = renamer.statements(&mut rest);
    }
    let mut body = rewrite.declarations;
    body.append(&mut rest);
    Some(SyntaxTree {
        goal: tree.goal,
        body,
        span: tree.span,
    })
}

/// Every identifier the program's code names, in any scope; and the words
/// of its local export clauses (`export { join }`).
fn referenced_names(statements: &[Statement]) -> (BTreeSet<String>, BTreeSet<String>) {
    struct Names(BTreeSet<String>);

    impl Walk for Names {
        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            if let Expression::Identifier(name) = expression {
                self.0.insert(name.clone());
            }
            walk_expression(self, expression)
        }
    }

    let mut names = Names(BTreeSet::new());
    let mut body = statements.to_vec();
    // The walk visits every statement kind and never fails.
    let _ = names.statements(&mut body);
    let mut exported = BTreeSet::new();
    for statement in statements {
        if let Statement::Export(export) = statement
            && let ExportKind::NamedClause(clause) = &export.kind
            && clause.source().is_none()
        {
            exported.extend(
                clause
                    .canonical_head()
                    .split(|c: char| !(c == '$' || c == '_' || c.is_alphanumeric()))
                    .filter(|word| !word.is_empty())
                    .map(str::to_string),
            );
        }
    }
    let mut referenced = names.0;
    referenced.extend(exported.iter().cloned());
    (referenced, exported)
}

fn imported_modules(
    statements: &[Statement],
    handled: &Handled,
    referenced: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut modules = BTreeSet::new();
    let mut namespaces = BTreeSet::new();
    for statement in statements {
        if let (Statement::Import(import), Some(module)) = (
            statement,
            rewritten_module(statement, handled, Some(referenced)),
        ) {
            if let ImportClause::Namespace { local }
            | ImportClause::DefaultAndNamespace {
                namespace: local, ..
            } = &import.clause
                && referenced.contains(local)
            {
                namespaces.insert(module.to_string());
            }
            match &import.clause {
                ImportClause::Default { .. }
                | ImportClause::Namespace { .. }
                | ImportClause::DefaultAndNamed { .. }
                | ImportClause::DefaultAndNamespace { .. } => {
                    modules.insert(module.to_string());
                }
                ImportClause::Named { specifiers }
                    if specifiers
                        .iter()
                        .any(|specifier| specifier.import_name == "default") =>
                {
                    modules.insert(module.to_string());
                }
                _ => {}
            }
        } else if let Some((_, clause, module)) = reexported_module(statement, handled) {
            let head = clause.canonical_head();
            if head.starts_with("* as ") {
                modules.insert(module.to_string());
                namespaces.insert(module.to_string());
            } else if super::parse_named_export_clause_bindings(head)
                .iter()
                .any(|(name, _)| {
                    name == "default"
                        || (has_core_facade(module) && !is_global_export(module, name))
                })
            {
                namespaces.insert(module.to_string());
            }
        }
    }
    (modules, namespaces)
}

/// Finds the names used in a way that `handled` does not name.
struct ImportUses<'a> {
    scopes: Vec<BTreeSet<String>>,
    escaped: BTreeSet<String>,
    /// The import an expression uses in a form that needs no value of it.
    handled: &'a dyn for<'e> Fn(&'e Expression) -> Option<&'e str>,
}

impl ImportUses<'_> {
    fn scoped(
        &mut self,
        names: BTreeSet<String>,
        walk: impl FnOnce(&mut Self) -> Outcome,
    ) -> Outcome {
        self.scopes.push(names);
        let outcome = walk(self);
        self.scopes.pop();
        outcome
    }

    fn shadowed(&self, name: &str) -> bool {
        self.scopes.iter().any(|scope| scope.contains(name))
    }
}

impl Walk for ImportUses<'_> {
    scoped_walk!();

    fn statement(&mut self, statement: &mut Statement) -> Outcome {
        let names = |pattern: &BindingPattern| {
            pattern
                .binding_names()
                .into_iter()
                .map(str::to_string)
                .collect::<BTreeSet<_>>()
        };
        let head = match &*statement {
            Statement::For(statement) => match statement.init.as_deref() {
                Some(Statement::VariableDeclaration(declaration)) => declaration
                    .declarations
                    .iter()
                    .flat_map(|declarator| names(&declarator.pattern))
                    .collect(),
                _ => BTreeSet::new(),
            },
            Statement::ForIn(statement) if statement.binding_kind.is_some() => {
                names(&statement.binding)
            }
            Statement::ForOf(statement) if statement.binding_kind.is_some() => {
                names(&statement.binding)
            }
            _ => BTreeSet::new(),
        };
        if head.is_empty() {
            return walk_statement(self, statement);
        }
        self.scoped(head, |walker| walk_statement(walker, statement))
    }

    fn expression(&mut self, expression: &mut Expression) -> Outcome {
        if (self.handled)(expression).is_some_and(|name| !self.shadowed(name)) {
            if let Expression::Call { arguments, .. } = expression {
                for argument in arguments {
                    self.expression(argument)?;
                }
            }
            return Ok(());
        }
        if let Expression::Identifier(name) = expression
            && !self.shadowed(name)
        {
            self.escaped.insert(name.clone());
        }
        walk_expression(self, expression)
    }
}

fn escaped_names(
    statements: &[Statement],
    handled: &dyn for<'e> Fn(&'e Expression) -> Option<&'e str>,
) -> BTreeSet<String> {
    let mut uses = ImportUses {
        scopes: Vec::new(),
        escaped: BTreeSet::new(),
        handled,
    };
    let mut body = statements.to_vec();
    // The walk visits every statement kind and never fails.
    let _ = uses.statements(&mut body);
    uses.escaped
}

fn direct_call_only_locals(
    statements: &[Statement],
    referenced: &BTreeSet<String>,
) -> BTreeSet<String> {
    let escaped = escaped_names(statements, &|expression| match expression {
        Expression::Call { callee, .. } => match callee.as_ref() {
            Expression::Identifier(name) => Some(name),
            _ => None,
        },
        _ => None,
    });
    referenced.difference(&escaped).cloned().collect()
}

/// Modules with a `%CoreFacade` object, whose `require` alias lowering
/// recognizes only in single uses.
fn has_core_facade(module: &str) -> bool {
    matches!(module, "crypto" | "os" | "perf_hooks" | "url")
}

/// Whether lowering recognizes this use of a named import of `module`: a
/// call (`createHash('md5')`, with its arguments) or a read (`EOL`).
fn recognizes_named_use(module: &str, name: &str, call: Option<&[Expression]>) -> bool {
    match (module, call) {
        ("crypto", Some(arguments)) => {
            super::crypto_method_call_capability(name, arguments).is_some()
        }
        ("crypto", None) => name == "constants",
        ("os", Some(_)) => super::os_method_capability(name).is_some(),
        ("os", None) => super::os_property_read_lowering(name).is_some(),
        // The only destructured binding of the url facade.
        ("url", Some(_)) => name == "fileURLToPath",
        _ => false,
    }
}

/// The modules with an import that is used in some form that lowering does
/// not recognize: as a value (`sign(crypto)`, `typeof createHash`), for a
/// member that is not called (`const f = url.parse`), or for a member it does
/// not know (`new url.URL(...)`).
fn imports_used_as_objects(
    statements: &[Statement],
    handled: &Handled,
    exported: &BTreeSet<String>,
) -> BTreeSet<String> {
    // Each import: its module, and the export it names unless that is the
    // module itself.
    let mut locals = BTreeMap::<String, (&str, Option<&str>)>::new();
    for statement in statements {
        let (Statement::Import(import), Some(module)) =
            (statement, rewritten_module(statement, handled, None))
        else {
            continue;
        };
        if !has_core_facade(module) {
            continue;
        }
        match &import.clause {
            ImportClause::Default { local: default }
            | ImportClause::DefaultAndNamed { default, .. }
            | ImportClause::DefaultAndNamespace { default, .. } => {
                locals.insert(default.clone(), (module, None));
            }
            _ => {}
        }
        if let ImportClause::Named { specifiers }
        | ImportClause::DefaultAndNamed { specifiers, .. } = &import.clause
        {
            for specifier in specifiers {
                let name = specifier.import_name.as_str();
                if !is_global_export(module, name) {
                    let export = (name != "default").then_some(name);
                    locals.insert(specifier.local_name.clone(), (module, export));
                }
            }
        }
    }
    if locals.is_empty() {
        return BTreeSet::new();
    }
    let escaped = escaped_names(statements, &|expression| {
        let (member, call) = match expression {
            Expression::Call {
                callee, arguments, ..
            } => (callee.as_ref(), Some(arguments.as_slice())),
            _ => (expression, None),
        };
        if let Expression::Identifier(local) = member {
            let (module, export) = locals.get(local)?;
            return recognizes_named_use(module, (*export)?, call).then_some(local.as_str());
        }
        let called = call.is_some();
        let Expression::Member { object, .. } = member else {
            return None;
        };
        let Expression::Identifier(local) = object.as_ref() else {
            return None;
        };
        let name = super::module_alias_member_name(member, local)?;
        let (module, export) = locals.get(local)?;
        if let Some(export) = export {
            // `constants.signals`: a read of the import, then of the result.
            return (!called && recognizes_named_use(module, export, None))
                .then_some(local.as_str());
        }
        let recognized = match *module {
            "crypto" => super::is_crypto_alias_usage(expression, local),
            "os" if called => super::os_method_capability(name).is_some(),
            "os" => super::os_property_read_lowering(name).is_some(),
            "url" => called && super::url_method_capability(name).is_some(),
            _ => false,
        };
        recognized.then_some(local.as_str())
    });
    locals
        .into_iter()
        .filter(|(local, _)| escaped.contains(local) || exported.contains(local))
        .map(|(_, (module, _))| module.to_string())
        .collect()
}

struct Rewrite {
    referenced: BTreeSet<String>,
    exported: BTreeSet<String>,
    aliased_modules: BTreeSet<String>,
    /// Modules the program needs as an object.
    module_objects: BTreeSet<String>,
    direct_call_only: BTreeSet<String>,
    declarations: Vec<Statement>,
    /// A named import of a member module: local -> (alias, export name).
    renames: BTreeMap<String, (String, String)>,
    aliases: usize,
    reexports: usize,
}

impl Rewrite {
    /// The import of a re-export's names under hidden locals, and the local
    /// clause that exports them in its place.
    fn reexport(
        &mut self,
        export: &ExportDeclaration,
        clause: &NamedExportClause,
        module: &str,
    ) -> Statement {
        let Some(source) = clause.source().cloned() else {
            return Statement::Export(export.clone());
        };
        let head = clause.canonical_head();
        let names = match head.strip_prefix("* as ") {
            Some(exported) => vec![(
                "*".to_string(),
                crate::parser::decode_module_export_name(exported.trim()),
            )],
            None => super::parse_named_export_clause_bindings(head),
        };
        let mut specifiers = Vec::new();
        let mut namespace = None;
        let mut exports = Vec::with_capacity(names.len());
        for (name, exported) in names {
            let local = format!("{REEXPORT_PREFIX}{}", self.reexports);
            self.reexports += 1;
            self.referenced.insert(local.clone());
            self.exported.insert(local.clone());
            // A string export name goes back into the head encoded
            // (bd-9vouw.429).
            exports.push(format!(
                "{local} as {}",
                crate::parser::encode_module_export_name(&exported)
            ));
            if name == "*" {
                namespace = Some(local);
            } else {
                specifiers.push(ImportSpecifier {
                    import_name: name,
                    local_name: local,
                });
            }
        }
        let import = ImportDeclaration {
            clause: match namespace {
                Some(local) => ImportClause::Namespace { local },
                None => ImportClause::Named { specifiers },
            },
            binding: None,
            source,
            import_attributes: Default::default(),
            span: export.span,
        };
        self.import(&import, module);
        Statement::Export(ExportDeclaration {
            kind: ExportKind::NamedClause(NamedExportClause::new(
                format!("{{ {} }}", exports.join(", ")),
                None,
            )),
            span: export.span,
        })
    }

    fn import(&mut self, import: &ImportDeclaration, module: &str) {
        match &import.clause {
            ImportClause::SideEffect => {}
            ImportClause::Default { local } => {
                self.alias(import, module, local);
            }
            ImportClause::Namespace { local } => self.namespace(import, module, local),
            ImportClause::Named { specifiers } => self.named(import, module, specifiers),
            ImportClause::DefaultAndNamed {
                default,
                specifiers,
            } => {
                self.alias(import, module, default);
                self.named(import, module, specifiers);
            }
            ImportClause::DefaultAndNamespace { default, namespace } => {
                self.alias(import, module, default);
                self.namespace(import, module, namespace);
            }
        }
    }

    /// A path module alias requires `node:path/posix`, which the path module
    /// object (path_module.rs) always serves: the path facade confirms only
    /// an alias used outside functions, and an imported `path` is usually
    /// used inside them. On POSIX `path.posix` is `path` itself.
    fn provider(&self, import: &ImportDeclaration, module: &str) -> Expression {
        // These facades recognize individual calls, but cannot supply an
        // escaping require() value. Use the existing realm objects whenever
        // the program needs the provider as a whole.
        if self.module_objects.contains(module) && has_core_facade(module) {
            return Expression::Call {
                callee: Box::new(Expression::Identifier("%CoreFacade".into())),
                arguments: vec![Expression::StringLiteral(module.into())],
                span: Some(import.span),
                diagnostic_site: Default::default(),
            };
        }
        let source = if module == "path" {
            "node:path/posix".into()
        } else {
            import.source.clone()
        };
        require_call(import, Expression::StringLiteral(source))
    }

    fn alias(&mut self, import: &ImportDeclaration, module: &str, local: &str) {
        if !self.referenced.contains(local) {
            return;
        }
        self.declarations.push(declaration(
            import,
            BindingPattern::Identifier(local.to_string()),
            self.provider(import, module),
        ));
    }

    fn namespace(&mut self, import: &ImportDeclaration, module: &str, local: &str) {
        if !self.referenced.contains(local) {
            return;
        }
        // Keep the request independent of the provider. On POSIX, path and
        // path/posix share their default object but have distinct namespaces.
        self.declarations.push(declaration(
            import,
            BindingPattern::Identifier(local.to_string()),
            Expression::Call {
                callee: Box::new(Expression::Identifier("%CoreNamespace".into())),
                arguments: vec![
                    Expression::StringLiteral(module.into()),
                    self.provider(import, module),
                ],
                span: Some(import.span),
                diagnostic_site: Default::default(),
            },
        ));
    }

    fn named(&mut self, import: &ImportDeclaration, module: &str, specifiers: &[ImportSpecifier]) {
        let mut member_alias = None;
        for specifier in specifiers {
            let (name, local) = (&specifier.import_name, &specifier.local_name);
            if !self.referenced.contains(local) {
                continue;
            }
            if name == "default" {
                self.alias(import, module, local);
            } else if self.module_objects.contains(module)
                && matches!(
                    module,
                    "crypto" | "os" | "perf_hooks" | "url" | "querystring"
                )
            {
                // Snapshot the binding just as the namespace does. A later
                // assignment to the default object's property must not
                // redirect an imported function.
                self.declarations.push(declaration(
                    import,
                    BindingPattern::Identifier(local.clone()),
                    Expression::Member {
                        object: Box::new(self.provider(import, module)),
                        property: Box::new(Expression::StringLiteral(name.as_str().into())),
                        computed: true,
                        span: Some(import.span),
                    },
                ));
            } else if is_global_export(module, name) {
                if local != name {
                    self.declarations.push(declaration(
                        import,
                        BindingPattern::Identifier(local.clone()),
                        Expression::Member {
                            object: Box::new(Expression::Identifier("globalThis".to_string())),
                            property: Box::new(Expression::Identifier(name.clone())),
                            computed: false,
                            span: Some(import.span),
                        },
                    ));
                }
            } else if is_identifier_name(name)
                && !self.exported.contains(local)
                && (MEMBER_MODULES.contains(&module)
                    || (!self.aliased_modules.contains(module)
                        && self.direct_call_only.contains(local)
                        && ((module == "timers/promises"
                            && matches!(
                                name.as_str(),
                                "setTimeout" | "setImmediate" | "setInterval"
                            ))
                            || (module == "zlib"
                                && super::zlib_method_capability(name).is_some()))))
            {
                let alias = member_alias
                    .get_or_insert_with(|| {
                        let alias = format!("{ALIAS_PREFIX}{}", self.aliases);
                        self.aliases += 1;
                        self.declarations.push(require_declaration(
                            import,
                            BindingPattern::Identifier(alias.clone()),
                        ));
                        alias
                    })
                    .clone();
                self.renames.insert(local.clone(), (alias, name.clone()));
            } else {
                let key = if is_identifier_name(name) {
                    Expression::Identifier(name.clone())
                } else {
                    Expression::StringLiteral(name.as_str().into())
                };
                self.declarations.push(require_declaration(
                    import,
                    BindingPattern::ObjectPattern(vec![ObjectPatternProperty {
                        key,
                        value: BindingPattern::Identifier(local.clone()),
                        computed: false,
                        shorthand: name == local,
                    }]),
                ));
            }
        }
    }
}

/// Replaces each unshadowed reference to a renamed import with the member
/// read on its alias.
struct Renamer<'a> {
    /// Names declared in each enclosing scope below the program, innermost
    /// last. The program's own scope cannot redeclare an import binding.
    scopes: Vec<BTreeSet<String>>,
    renames: &'a BTreeMap<String, (String, String)>,
}

impl Renamer<'_> {
    fn scoped(
        &mut self,
        names: BTreeSet<String>,
        walk: impl FnOnce(&mut Self) -> Outcome,
    ) -> Outcome {
        self.scopes.push(names);
        let outcome = walk(self);
        self.scopes.pop();
        outcome
    }
}

impl Walk for Renamer<'_> {
    scoped_walk!();

    /// A loop head's declaration scopes its names over the loop.
    fn statement(&mut self, statement: &mut Statement) -> Outcome {
        let names = |pattern: &BindingPattern| {
            pattern
                .binding_names()
                .into_iter()
                .map(str::to_string)
                .collect::<BTreeSet<_>>()
        };
        let head = match &*statement {
            Statement::For(statement) => match statement.init.as_deref() {
                Some(Statement::VariableDeclaration(declaration)) => declaration
                    .declarations
                    .iter()
                    .flat_map(|declarator| names(&declarator.pattern))
                    .collect(),
                _ => BTreeSet::new(),
            },
            Statement::ForIn(statement) if statement.binding_kind.is_some() => {
                names(&statement.binding)
            }
            Statement::ForOf(statement) if statement.binding_kind.is_some() => {
                names(&statement.binding)
            }
            _ => BTreeSet::new(),
        };
        if head.is_empty() {
            return walk_statement(self, statement);
        }
        self.scoped(head, |walker| walk_statement(walker, statement))
    }

    fn expression(&mut self, expression: &mut Expression) -> Outcome {
        if let Expression::Identifier(name) = expression
            && let Some((alias, member)) = self.renames.get(name.as_str())
            && !self
                .scopes
                .iter()
                .any(|scope| scope.contains(name.as_str()))
        {
            *expression = Expression::Member {
                object: Box::new(Expression::Identifier(alias.clone())),
                property: Box::new(Expression::Identifier(member.clone())),
                computed: false,
                span: None,
            };
            return Ok(());
        }
        walk_expression(self, expression)
    }
}

/// `const <pattern> = require('<source>');` at the import's span.
fn require_declaration(import: &ImportDeclaration, pattern: BindingPattern) -> Statement {
    declaration(
        import,
        pattern,
        require_call(import, Expression::StringLiteral(import.source.clone())),
    )
}

/// `require(<specifier>)` at the import's span.
fn require_call(import: &ImportDeclaration, specifier: Expression) -> Expression {
    Expression::Call {
        callee: Box::new(Expression::Identifier("require".to_string())),
        arguments: vec![specifier],
        span: Some(import.span),
        diagnostic_site: Default::default(),
    }
}

/// `const <pattern> = <initializer>;` at the import's span.
fn declaration(
    import: &ImportDeclaration,
    pattern: BindingPattern,
    initializer: Expression,
) -> Statement {
    Statement::VariableDeclaration(VariableDeclaration {
        kind: VariableDeclarationKind::Const,
        declarations: vec![VariableDeclarator {
            pattern,
            initializer: Some(initializer),
            span: import.span,
        }],
        span: import.span,
    })
}

fn is_identifier_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first == '$' || first == '_' || first.is_alphabetic())
        && chars.all(|c| c == '$' || c == '_' || c.is_alphanumeric())
}

#[cfg(test)]
mod web_stream_tests {
    use super::*;
    use crate::ast::ParseGoal;
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    fn parse(text: &str) -> SyntaxTree {
        CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "web-stream-imports.mjs".into(),
                    text: text.into(),
                },
                ParseGoal::Module,
                &ParserOptions::default(),
            )
            .expect("ESM fixture parses")
    }

    #[test]
    fn web_stream_imports_and_reexports_reach_the_same_private_factory() {
        for source in [
            "import { ReadableStream as R, WritableStream as W } from 'node:stream/web'; new R(); new W();",
            "import web from 'stream/web'; new web.TransformStream();",
            "import * as web from 'node:stream/web'; new web.ReadableStream();",
            "export { ReadableStream as Source, TransformStream } from 'stream/web';",
            "export * as web from 'node:stream/web';",
        ] {
            let original = parse(source);
            let lowered =
                rewrite_core_module_imports(&original).expect("recognized ESM core module");
            assert!(rewrite_core_module_imports(&lowered).is_none(), "{source}");
            let native = super::super::util_module::rewrite_util_requires(&lowered)
                .expect("shared lowering")
                .expect("native web stream factory");
            assert_eq!(
                native
                    .body
                    .iter()
                    .filter(|s| super::super::util_module::is_module_declaration(s))
                    .count(),
                1
            );
            assert!(
                super::super::util_module::rewrite_util_requires(&native)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(original, parse(source), "input AST remains unchanged");
        }
    }

    #[test]
    fn web_stream_imports_do_not_replace_user_loaders_or_relative_modules() {
        let shadowed = parse(
            "import require from './loader.mjs'; import {ReadableStream} from 'stream/web'; new ReadableStream();",
        );
        assert!(rewrite_core_module_imports(&shadowed).is_none());
        for source in [
            "import web from './stream/web.mjs'; web();",
            "import web from 'stream/web/unknown'; web();",
        ] {
            assert!(rewrite_core_module_imports(&parse(source)).is_none());
        }
        let mixed = parse(
            "import {ReadableStream} from 'stream/web'; import {value} from './data.mjs'; new ReadableStream(); value;",
        );
        let rewritten = rewrite_core_module_imports(&mixed).unwrap();
        assert_eq!(
            rewritten
                .body
                .iter()
                .filter(|s| matches!(s, Statement::Import(_)))
                .count(),
            1
        );
    }

    #[test]
    fn node_stream_imports_use_the_shared_module_for_every_binding_shape() {
        for source in [
            "import { Readable } from 'stream'; Readable.from([]);",
            "import { Readable as R, Writable as W } from 'node:stream'; R.from([]); new W();",
            "import stream from 'stream'; stream.Readable.from([]);",
            "import * as stream from 'node:stream'; stream.Readable.from([]);",
            "import stream, { Readable } from 'stream'; stream.Readable === Readable;",
            "import { pipeline } from 'stream/promises'; pipeline();",
            "import promises from 'node:stream/promises'; promises.pipeline();",
            "import { text, json } from 'stream/consumers'; text([]); json([]);",
            "import * as consumers from 'node:stream/consumers'; consumers.text([]);",
            "export { Readable, Writable as Sink } from 'stream';",
            "export * as streams from 'node:stream';",
            "export { pipeline } from 'node:stream/promises';",
        ] {
            let original = parse(source);
            let rewritten = rewrite_core_module_imports(&original)
                .expect("stream imports reach their existing module provider");
            assert!(
                rewrite_core_module_imports(&rewritten).is_none(),
                "{source}"
            );
            assert!(
                !rewritten
                    .body
                    .iter()
                    .any(|statement| matches!(statement, Statement::Import(_))),
                "{source}: no finite named-import facade remains"
            );
            let shared = super::super::util_module::rewrite_util_requires(&rewritten)
                .expect("shared builtin lowering")
                .expect("stream module factory");
            assert!(
                super::super::util_module::rewrite_util_requires(&shared)
                    .unwrap()
                    .is_none(),
                "{source}: module expansion is idempotent"
            );
            assert_eq!(original, parse(source), "input AST remains unchanged");
        }
    }

    #[test]
    fn node_stream_rewrite_preserves_module_authority_boundaries() {
        for source in [
            "import require from './loader.mjs'; import { Readable } from 'stream'; Readable.from([]);",
            "import stream from './stream.mjs'; stream.Readable.from([]);",
            "import stream from 'stream/unknown'; stream.Readable.from([]);",
            "import { Readable } from 'stream' with { type: 'json' }; Readable.from([]);",
        ] {
            assert!(
                rewrite_core_module_imports(&parse(source)).is_none(),
                "{source}"
            );
        }
        let source = parse(
            "import { Readable } from 'stream'; import { value } from './data.mjs'; Readable.from([value]);",
        );
        let rewritten = rewrite_core_module_imports(&source).unwrap();
        let retained: Vec<_> = rewritten
            .body
            .iter()
            .filter_map(|statement| match statement {
                Statement::Import(import) => Some(import.source.as_str().unwrap()),
                _ => None,
            })
            .collect();
        assert_eq!(retained, ["./data.mjs"]);
    }

    #[test]
    fn standalone_fs_esm_imports_route_extended_and_option_calls_to_shared_fs_module() {
        for source in [
            "import { readFileSync } from 'node:fs'; readFileSync('a', 'buffer');",
            "import { readFile } from 'node:fs/promises'; readFile('a', 'invalid');",
            "import fs from 'node:fs'; fs.realpathSync('a', 5);",
            "import * as fsp from 'node:fs/promises'; fsp.readdir('tree', 'hex');",
            "import { truncateSync, statSync, readFileSync } from 'node:fs'; const fs = require('fs'); truncateSync('a', 1); statSync('a'); readFileSync('a'); fs.truncate('b', 0, () => {});",
            "import { writeFileSync, appendFileSync, readFileSync } from 'node:fs'; writeFileSync('a', 'x', { flag: 'wx' }); appendFileSync('a', 'y', { flag: 'ax' }); readFileSync('a', 'utf8');",
            "import { writeFileSync } from 'node:fs'; writeFileSync('a', 'x', { flag: 'wx' });",
            "import { openSync, fstatSync, fstat } from 'node:fs'; const fd = openSync('a', 'r'); fstatSync(fd); fstat(fd, () => {});",
            "import { readdir } from 'node:fs/promises'; readdir('tree', { recursive: true, withFileTypes: true });",
            "import { opendir } from 'node:fs'; import { promisify } from 'node:util'; promisify(opendir)('tree');",
            "export { openSync, fstatSync } from 'node:fs';",
        ] {
            let original = parse(source);
            let rewritten = rewrite_core_module_imports_with_fs(&original, true)
                .unwrap_or_else(|| panic!("expected fs ESM rewrite for: {source}"));
            assert!(
                rewrite_core_module_imports_with_fs(&rewritten, true).is_none(),
                "fs ESM rewrite must be idempotent for: {source}"
            );
            assert!(
                !rewritten
                    .body
                    .iter()
                    .any(|statement| matches!(statement, Statement::Import(_))),
                "no unrewritten fs import should remain for: {source}"
            );
            let shared = super::super::util_module::rewrite_util_requires(&rewritten)
                .expect("shared lowering")
                .expect("shared fs module rewrite");
            assert!(
                super::super::util_module::rewrite_util_requires(&shared)
                    .unwrap()
                    .is_none(),
                "util/fs module expansion must be idempotent for: {source}"
            );
            assert_eq!(original, parse(source), "input AST remains unchanged");
        }
    }

    #[test]
    fn standalone_fs_esm_rewrite_preserves_oneshot_and_fail_closed_boundaries() {
        // Simple one-shot calls keep their zero-builtin direct-call lowering.
        for oneshot in [
            "import { readFileSync } from 'node:fs'; readFileSync('a', '');",
            "import * as fsp from 'node:fs/promises'; fsp.readFile('a', 'base64');",
            "import { writeFileSync, readFileSync } from 'node:fs'; writeFileSync('out.txt', 'bytes'); readFileSync('out.txt');",
            "import { readFile, writeFileSync } from 'node:fs'; writeFileSync('out.txt', 'bytes'); readFile('out.txt', function (err, data) {});",
            "import { writeFile, readFile } from 'node:fs/promises'; writeFile('out.txt', 'bytes'); readFile('out.txt');",
            "import fs from 'node:fs'; fs.writeFileSync('out.txt', 'bytes'); fs.readFileSync('out.txt');",
            "import * as fsp from 'node:fs/promises'; fsp.readFile('out.txt');",
        ] {
            assert!(
                rewrite_core_module_imports_with_fs(&parse(oneshot), true).is_none(),
                "simple one-shot import must stay on the lightweight direct-call path: {oneshot}"
            );
        }

        // Unused, side-effect, unknown-export, attributed, and require-shadowed
        // fs imports must fail closed.
        for refused in [
            "import { readFileSync } from 'node:fs';",
            "import * as fs from 'node:fs';",
            "import 'node:fs';",
            "import { notAnFsExport } from 'node:fs'; notAnFsExport();",
            "import { openSync } from 'node:fs' with { type: 'unsupported' }; openSync('a');",
            "import require from './loader.mjs'; import { openSync } from 'node:fs'; openSync('a');",
            "globalThis.require = () => ({}); import { openSync } from 'node:fs'; openSync('a');",
        ] {
            assert!(
                rewrite_core_module_imports_with_fs(&parse(refused), true).is_none(),
                "fail-closed fs import must not be rewritten: {refused}"
            );
        }
    }

    #[test]
    fn legacy_oneshot_never_partially_elides_or_drops_write_option_objects() {
        for source in [
            "import { writeFileSync, appendFileSync, readFileSync } from 'node:fs'; writeFileSync('a', 'b'); appendFileSync('a', 'c'); readFileSync('a');",
            "import { writeFileSync } from 'node:fs'; writeFileSync('a', 'b', { flag: 'wx' });",
            "import { readFileSync } from 'node:fs'; readFileSync('a', { encoding: 'utf8' });",
            "import { readFile } from 'node:fs/promises'; readFile('a', { encoding: 'utf8' });",
            "import { writeFile } from 'node:fs/promises'; writeFile('a', 'b', { flag: 'wx' });",
        ] {
            let ir0 =
                crate::ir_contract::Ir0Module::from_syntax_tree(parse(source), "oneshot-guard.mjs");
            let ir1 = super::super::lower_ir0_to_ir1(&ir0)
                .expect("IR0->IR1 lowering preserves ImportModule")
                .module;
            assert!(
                ir1.ops
                    .iter()
                    .any(|op| matches!(op, crate::ir_contract::Ir1Op::ImportModule { .. })),
                "standalone IR0->IR1 must keep ImportModule instead of partial elision or option dropping: {source}"
            );
        }
    }
}
