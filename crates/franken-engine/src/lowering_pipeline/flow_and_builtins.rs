use super::*;

/// recognized fs host method (`<name>.readFileSync/writeFileSync(...)`) somewhere
/// in a top-level expression or variable initializer of `body` (bd-1xl17.a
/// usage-lookahead).
///
/// Only such names are aliased, so that the fs *binding* form lowers to fs:
/// HostCalls; a `const fs = require('fs')` that is never used as an fs method is
/// deliberately left to the existing ambient-authority denial (preserving the
/// `require(...)` rejection contract for bare/unused requires without any test
/// changes). The usage scan covers top-level positions and fails closed for
/// deeper nesting is covered by the timers-family deep statement walker.
pub(super) fn confirmed_fs_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                if let (BindingPattern::Identifier(name), Some(init)) = (&d.pattern, &d.initializer)
                    && is_require_fs_module_initializer(init, binding_lookup)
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
            timers_scan_statement_deep(stmt, &|candidate| {
                is_fs_alias_constant_member(candidate, &single)
                    || matches!(candidate,
                        Expression::Call { callee, .. } | Expression::OptionalCall { callee, .. }
                            if is_fs_alias_method_callee(callee, &single))
            })
        }) {
            used.insert(name.clone());
        }
    }
    used
}

/// Recognize an idiomatic synchronous fs read/write call and return its `fs:`
/// hostcall capability so it lowers to a real, capability-gated host effect
/// instead of a `CallMethod` that would fault on the (non-existent) fs module
/// object (bd-1xl17 + bd-1xl17.a). Two receiver shapes are matched, both purely
/// syntactic (there is no real `fs` heap object; `require('fs')` resolves to
/// `ModuleNotFound` at runtime):
///   * inline:  `require('fs').readFileSync(path)` / `.writeFileSync(path, data)`
///   * binding: `fs.readFileSync(path)` where `fs` was aliased via
///     `const fs = require('fs')` — recorded as a NUL-sentinel in
///     `binding_lookup` by the program pre-scan, gated on actual usage so the
///     ambient-authority denial of bare/unused requires is preserved.
///
/// Only the `fs`/`node:fs` specifier and the synchronous `readFileSync` /
/// `writeFileSync` methods are matched (async / ESM / return-shape variants are
/// tracked separately as bd-1xl17.b–.d).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FsBuiltinCall {
    pub(super) capability: &'static str,
    pub(super) operation: FsOperation,
    pub(super) min_args: usize,
    pub(super) max_args: usize,
}

impl FsBuiltinCall {
    pub(super) fn accepts_arity(self, arg_count: usize) -> bool {
        (self.min_args..=self.max_args).contains(&arg_count)
    }

    pub(super) fn carries_operation_discriminator(self) -> bool {
        !matches!(self.operation, FsOperation::Read | FsOperation::Write)
    }

    pub(super) fn discriminator(self) -> String {
        format!("\0fsop:{}", self.operation.as_str())
    }
}

pub(super) fn is_fs_module_object(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expression {
        Expression::Call { .. } => is_require_fs_module_initializer(expression, binding_lookup),
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&fs_module_alias_sentinel(alias))
        }
        _ => false,
    }
}

pub(super) fn fs_constants_member_value(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<i64> {
    if computed {
        return None;
    }
    let constant = well_formed_static_name(property)?;
    let Expression::Member {
        object: fs_object,
        property: constants_property,
        computed: false,
        ..
    } = object
    else {
        return None;
    };
    if !is_fs_module_object(fs_object, binding_lookup)
        || !well_formed_static_name(constants_property).is_some_and(|name| name == "constants")
    {
        return None;
    }
    match constant {
        "F_OK" => Some(0),
        "X_OK" => Some(1),
        "W_OK" => Some(2),
        "R_OK" => Some(4),
        _ => None,
    }
}

pub(super) fn fs_sync_builtin_spec(method: &str) -> Option<FsBuiltinCall> {
    let (capability, operation, min_args, max_args) = match method {
        "readFileSync" => ("fs:read", FsOperation::Read, 1, 2),
        "writeFileSync" => ("fs:write", FsOperation::Write, 2, 3),
        "appendFileSync" => ("fs:write", FsOperation::Append, 2, 3),
        "existsSync" => ("fs:read", FsOperation::Exists, 1, 1),
        "mkdirSync" => ("fs:write", FsOperation::Mkdir, 1, 2),
        "readdirSync" => ("fs:read", FsOperation::ReadDir, 1, 2),
        "statSync" => ("fs:read", FsOperation::Stat, 1, 2),
        "lstatSync" => ("fs:read", FsOperation::Lstat, 1, 2),
        "symlinkSync" => ("fs:write", FsOperation::Symlink, 2, 3),
        "readlinkSync" => ("fs:read", FsOperation::ReadLink, 1, 2),
        "renameSync" => ("fs:write", FsOperation::Rename, 2, 2),
        "copyFileSync" => ("fs:write", FsOperation::CopyFile, 2, 3),
        "unlinkSync" => ("fs:write", FsOperation::Unlink, 1, 1),
        "rmSync" => ("fs:write", FsOperation::Remove, 1, 2),
        "rmdirSync" => ("fs:write", FsOperation::RemoveDir, 1, 2),
        "truncateSync" => ("fs:write", FsOperation::Truncate, 1, 2),
        "accessSync" => ("fs:read", FsOperation::Access, 1, 2),
        "chmodSync" => ("fs:write", FsOperation::Chmod, 2, 2),
        "utimesSync" => ("fs:write", FsOperation::Utimes, 3, 3),
        "realpathSync" => ("fs:read", FsOperation::Realpath, 1, 2),
        "mkdtempSync" => ("fs:write", FsOperation::Mkdtemp, 1, 2),
        // Numeric fd lifecycle (bd-zco6t). openSync keeps the existing
        // `fs:write` capability tag rather than growing an `fs:open` alias
        // (this table deliberately never adds capability aliases): an open
        // may create or truncate depending on its flags, so write authority
        // is the conservative gate. writeSync/readSync carry a NUMERIC fd as
        // their first argument — the interpreter's fd-shaped dispatch reads
        // it from the argument list, never as a path.
        "openSync" => ("fs:write", FsOperation::Open, 1, 3),
        "writeSync" => ("fs:write", FsOperation::WriteFd, 2, 5),
        "readSync" => ("fs:read", FsOperation::ReadFd, 2, 5),
        "fsyncSync" => ("fs:write", FsOperation::Fsync, 1, 1),
        "closeSync" => ("fs:write", FsOperation::CloseFd, 1, 1),
        _ => return None,
    };
    Some(FsBuiltinCall {
        capability,
        operation,
        min_args,
        max_args,
    })
}

pub(super) fn fs_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<FsBuiltinCall> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    if !is_fs_module_object(object, binding_lookup) {
        return None;
    }
    let method = well_formed_static_name(property)?;
    fs_sync_builtin_spec(method)
}

/// bd-tu0c3: true when `specifier` names the Node path module — `path` or
/// `node:path`. Shared by the path require-initializer recognizer and the
/// inline-receiver recognizer so the accepted specifier set stays identical
/// across both idiomatic shapes.
pub(super) fn is_path_module_specifier(specifier: &str) -> bool {
    specifier == "path" || specifier == "node:path"
}

/// bd-tu0c3: sentinel key recording that `name` is bound to the `path`/
/// `node:path` module via `const <name> = require('path')` AND used as a
/// recognized `path` builtin. Mirror of [`fs_module_alias_sentinel`]: stored in
/// the lowering `binding_lookup`; the leading NUL cannot occur in a JS
/// identifier so the sentinel never collides with or shadows a real binding.
pub(super) fn path_module_alias_sentinel(name: &str) -> String {
    format!("\0pathmod\0{name}")
}

/// bd-tu0c3: true when `expr` is exactly `require('path')` /
/// `require('node:path')` with an unshadowed `require` — the initializer shape
/// that aliases the path module in `const path = require('path')`. Mirror of
/// [`is_require_fs_module_initializer`].
pub(super) fn is_require_path_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_path_module_specifier))
}

/// Which Node `path` namespace a recognized receiver selects (bd-tu0c3). The
/// default `path` object on linux IS the posix implementation, so both the bare
/// module receiver and `.posix` map to [`PathModuleNamespace::Posix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathModuleNamespace {
    Posix,
    Win32,
}

/// bd-tu0c3: capability tag for a recognized `path` method in `namespace`.
/// Single source of truth shared by the usage-lookahead scan and the call-site
/// recognizer, so the confirmed-alias gate can never diverge from what the
/// lowering actually rewrites (an alias is confirmed only by a usage the call
/// arm will really intercept). The win32 surface is deliberately the small
/// separator-sensitive subset (join/normalize/basename/isAbsolute). Other
/// Windows methods need the module factory.
pub(super) fn path_method_capability(
    namespace: PathModuleNamespace,
    method: &str,
) -> Option<&'static str> {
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
pub(super) fn path_namespace_property_constant(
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
pub(super) fn path_receiver_namespace_with<F: Fn(&Expression) -> bool>(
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
        ..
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
/// call. Mirror of the receiver check in [`fs_builtin_call_capability`].
pub(super) fn is_path_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&path_module_alias_sentinel(alias))
        }
        Expression::Call {
            callee, arguments, ..
        } => {
            matches!(callee.as_ref(), Expression::Identifier(name)
                if is_builtin_require_callee(binding_lookup, name))
                && matches!(arguments.as_slice(), [spec]
                    if well_formed_string_literal(spec).is_some_and(is_path_module_specifier))
        }
        _ => false,
    }
}

/// bd-tu0c3: recognize a `path` builtin member call and return its
/// `builtin:Path*` capability. Purely syntactic (there is no real path module
/// heap object): the receiver must be a recognized path-module object or one of
/// its `.posix`/`.win32` namespaces, and the method must be in the recognized
/// pure-compute set for that namespace.
pub(super) fn path_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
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
/// `path.delimiter`, `path.posix.sep`, `path.win32.delimiter`, …) and return
/// the string constant it lowers to. Accepts both static and quoted property
/// shapes.
pub(super) fn path_member_constant(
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
pub(super) fn is_path_alias_method_callee(
    callee: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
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
/// recognized constant property read (`<alias>.sep`, `<alias>.posix.delimiter`,
/// …) on one of the candidate alias names.
pub(super) fn is_path_alias_property_read(
    expr: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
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

/// bd-tu0c3: recursively scan `expr` for a member READ satisfying `is_target` —
/// the property-read sibling of [`expr_contains_matching_call`], with the same
/// traversal and the same fail-closed opacity: function/arrow/class bodies and
/// object literals are NOT entered, so a usage buried inside one is
/// conservatively not detected (the alias then keeps the ambient-authority
/// denial — recognition is never widened, only declined).
pub(super) fn expr_contains_matching_member<F: Fn(&Expression) -> bool>(
    expr: &Expression,
    is_target: &F,
) -> bool {
    match expr {
        Expression::Member { .. }
        | Expression::OptionalMember { .. }
        | Expression::Call { .. }
        | Expression::OptionalCall { .. } => {
            let mut side_nodes: Vec<&Expression> = Vec::new();
            let mut current = expr;
            loop {
                match current {
                    Expression::Member {
                        object, property, ..
                    }
                    | Expression::OptionalMember {
                        object, property, ..
                    } => {
                        if is_target(current) {
                            return true;
                        }
                        side_nodes.push(property.as_ref());
                        current = object.as_ref();
                    }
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
                    _ => break,
                }
            }
            expr_contains_matching_member(current, is_target)
                || side_nodes
                    .into_iter()
                    .rev()
                    .any(|node| expr_contains_matching_member(node, is_target))
        }
        Expression::New {
            callee, arguments, ..
        } => {
            expr_contains_matching_member(callee, is_target)
                || arguments
                    .iter()
                    .any(|a| expr_contains_matching_member(a, is_target))
        }
        Expression::Binary { left, right, .. } => {
            let mut right_nodes: Vec<&Expression> = vec![right.as_ref()];
            let mut current = left.as_ref();
            while let Expression::Binary { left, right, .. } = current {
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            expr_contains_matching_member(current, is_target)
                || right_nodes
                    .into_iter()
                    .rev()
                    .any(|node| expr_contains_matching_member(node, is_target))
        }
        Expression::Assignment { left, right, .. } => {
            expr_contains_matching_member(left, is_target)
                || expr_contains_matching_member(right, is_target)
        }
        Expression::Unary { argument, .. }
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
pub(super) fn expr_contains_path_alias_usage(
    expr: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    expr_contains_matching_call(expr, &|callee| {
        is_path_alias_method_callee(callee, alias_names)
    }) || expr_contains_matching_member(expr, &|member| {
        is_path_alias_property_read(member, alias_names)
    })
}

/// bd-tu0c3: statement-level usage scan for the path alias gate. Unlike the fs
/// scan (`body_top_level_expr_matches`, expression statements + variable
/// initializers only), this recurses through CONTROL-FLOW statements (blocks,
/// if/else, loops, switch, try/catch/finally, return/throw) so idiomatic shapes
/// like `try { path.join('a', 1) } catch (e) {}` confirm the alias. Function
/// and class bodies remain opaque — a usage only inside one is conservatively
/// not detected, preserving the fail-closed ambient-denial default.
pub(super) fn path_statement_contains_usage<F: Fn(&Expression) -> bool>(
    stmt: &Statement,
    uses: &F,
) -> bool {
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
            uses(&for_in.object) || path_statement_contains_usage(&for_in.body, uses)
        }
        Statement::ForOf(for_of) => {
            uses(&for_of.iterable) || path_statement_contains_usage(&for_of.body, uses)
        }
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
/// Mirror of [`confirmed_fs_module_aliases`]: only such names are aliased, so
/// a bare/unused `const path = require('path')` deliberately keeps the
/// existing ambient-authority denial.
pub(super) fn confirmed_path_module_aliases(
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
// Legacy Node `url` builtin recognition (bd-4awsz)
//
// This is a finite lowering-only facade over the interpreter's existing
// WHATWG URL implementation. No ambient module object or filesystem authority
// is manufactured: only `fileURLToPath`, `format`, and `parse` calls on a
// closed-use `require('url')` / `require('node:url')` alias are rewritten.
// The idiomatic destructured `fileURLToPath` binding shares the same rule.

pub(super) fn is_url_module_specifier(specifier: &str) -> bool {
    specifier == "url" || specifier == "node:url"
}

pub(super) fn url_module_alias_sentinel(name: &str) -> String {
    format!("\0urlmod\0{name}")
}

pub(super) fn url_named_binding_sentinel(name: &str) -> String {
    format!("\0urlnamed\0{name}")
}

pub(super) fn is_require_url_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
        && matches!(arguments.as_slice(), [specifier]
            if well_formed_string_literal(specifier).is_some_and(is_url_module_specifier))
}

pub(super) fn url_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "fileURLToPath" => Some("builtin:UrlFileUrlToPath"),
        "pathToFileURL" => Some("builtin:UrlPathToFileUrl"),
        "domainToASCII" => Some("builtin:UrlDomainToAscii"),
        "domainToUnicode" => Some("builtin:UrlDomainToUnicode"),
        "urlToHttpOptions" => Some("builtin:UrlToHttpOptions"),
        "format" => Some("builtin:UrlFormat"),
        "parse" => Some("builtin:UrlParse"),
        "resolve" => Some("builtin:UrlResolve"),
        "resolveObject" => Some("builtin:UrlResolveObject"),
        _ => None,
    }
}

pub(super) fn is_url_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&url_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => is_require_url_module_initializer(expr, binding_lookup),
        _ => false,
    }
}

pub(super) fn url_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    match callee {
        Expression::Identifier(local)
            if binding_lookup.contains_key(&url_named_binding_sentinel(local)) =>
        {
            Some("builtin:UrlFileUrlToPath")
        }
        Expression::Member {
            object,
            property,
            computed: false,
            ..
        } if is_url_module_object(object, binding_lookup) => {
            well_formed_static_name(property).and_then(url_method_capability)
        }
        _ => None,
    }
}

pub(super) fn is_url_module_alias_usage(expr: &Expression, alias: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, .. }
            if module_alias_member_name(callee, alias)
                .is_some_and(|method| url_method_capability(method).is_some()))
}

pub(super) fn is_url_named_binding_usage(expr: &Expression, local: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, .. }
            if matches!(callee.as_ref(), Expression::Identifier(name) if name == local))
}

pub(super) fn confirmed_url_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                if let (BindingPattern::Identifier(alias), Some(initializer)) =
                    (&declarator.pattern, &declarator.initializer)
                    && is_require_url_module_initializer(initializer, binding_lookup)
                {
                    candidates.insert(alias.clone(), (statement_index, declarator_index));
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                LoweringOnlyModuleAliasSurface::UrlModule,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::UrlModule,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::UrlModule,
                )
            })
        })
        .map(|(alias, _)| alias)
        .collect()
}

pub(super) fn confirmed_url_file_url_to_path_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        let Statement::VariableDeclaration(declaration) = statement else {
            continue;
        };
        if declaration.kind != VariableDeclarationKind::Const {
            continue;
        }
        for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
            let (BindingPattern::ObjectPattern(properties), Some(initializer)) =
                (&declarator.pattern, &declarator.initializer)
            else {
                continue;
            };
            if !is_require_url_module_initializer(initializer, binding_lookup) {
                continue;
            }
            for property in properties {
                if property.computed
                    || !well_formed_static_name(&property.key)
                        .is_some_and(|name| name == "fileURLToPath")
                {
                    continue;
                }
                if let BindingPattern::Identifier(local) = &property.value {
                    candidates.insert(local.clone(), (statement_index, declarator_index));
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(local, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                local,
                LoweringOnlyModuleAliasSurface::UrlNamed,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    local,
                    LoweringOnlyModuleAliasSurface::UrlNamed,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    local,
                    LoweringOnlyModuleAliasSurface::UrlNamed,
                )
            })
        })
        .map(|(local, _)| local)
        .collect()
}

pub(super) fn confirmed_url_destructure_locals(
    pattern: &BindingPattern,
    init: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<Vec<String>> {
    let BindingPattern::ObjectPattern(properties) = pattern else {
        return None;
    };
    if !is_require_url_module_initializer(init, binding_lookup) {
        return None;
    }
    let mut locals = Vec::new();
    for property in properties {
        if property.computed
            || !well_formed_static_name(&property.key).is_some_and(|name| name == "fileURLToPath")
        {
            return None;
        }
        let BindingPattern::Identifier(local) = &property.value else {
            return None;
        };
        if !binding_lookup.contains_key(&url_named_binding_sentinel(local)) {
            return None;
        }
        locals.push(local.clone());
    }
    (!locals.is_empty()).then_some(locals)
}

pub(super) fn seed_url_module_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(body_lookup, outer_lookup, &["\0urlmod\0", "\0urlnamed\0"]);
}

pub(super) fn suppress_url_module_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
) {
    binding_lookup.remove(&url_module_alias_sentinel(name));
    binding_lookup.remove(&url_named_binding_sentinel(name));
}

pub(super) fn suppress_url_module_sentinels(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    names: &BTreeSet<String>,
) {
    for name in names {
        suppress_url_module_sentinel(binding_lookup, name);
    }
}

// ---------------------------------------------------------------------------
// Node `querystring` + `os` builtin recognition (bd-qmy52)
//
// Two further pure-compute module families following the `path` template
// (bd-tu0c3) exactly: a usage-lookahead pre-scan confirms `const qs =
// require('querystring')` / `const os = require('os')` aliases that are
// actually USED as a recognized builtin, records a NUL-sentinel, and the
// recognized require declaration is elided. Member calls lower to
// `builtin:Querystring*` / `builtin:Os*` HostCalls; the deterministic `os`
// property constants (`EOL`, `devNull`) lower to string literals and
// `os.constants` lowers to a 0-arg `builtin:OsConstants` HostCall. Bare/unused
// aliases keep the ambient-authority denial (fail-closed, test-pinned).
// ---------------------------------------------------------------------------

/// bd-qmy52: true when `specifier` names the Node querystring module —
/// `querystring` or `node:querystring`.
pub(super) fn is_querystring_module_specifier(specifier: &str) -> bool {
    specifier == "querystring" || specifier == "node:querystring"
}

/// bd-qmy52: sentinel key recording that `name` is bound to the querystring
/// module via `const <name> = require('querystring')` AND used as a recognized
/// querystring builtin. Mirror of [`path_module_alias_sentinel`].
pub(super) fn querystring_module_alias_sentinel(name: &str) -> String {
    format!("\0qsmod\0{name}")
}

/// bd-qmy52: true when `expr` is exactly `require('querystring')` /
/// `require('node:querystring')` with an unshadowed `require`.
pub(super) fn is_require_querystring_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if matches!(callee.as_ref(), Expression::Identifier(name) if name == "__franken_querystring_module")
        && arguments.is_empty()
    {
        return true;
    }
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_querystring_module_specifier))
}

/// bd-qmy52: capability tag for a recognized `querystring` method. Single
/// source of truth shared by the usage-lookahead scan and the call-site
/// recognizer (an alias is confirmed only by a usage the call arm will really
/// intercept). `decode`/`encode` are Node's documented aliases of
/// `parse`/`stringify`.
pub(crate) fn querystring_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "parse" | "decode" => Some("builtin:QuerystringParse"),
        "stringify" | "encode" => Some("builtin:QuerystringStringify"),
        "escape" => Some("builtin:QuerystringEscape"),
        "unescape" => Some("builtin:QuerystringUnescape"),
        _ => None,
    }
}

/// Supported querystring exports, in Node's enumeration order. The aliases
/// share their canonical native function values in the realm module (bd-305gi).
pub(crate) const QUERYSTRING_METHOD_NAMES: [&str; 6] = [
    "unescape",
    "escape",
    "stringify",
    "encode",
    "parse",
    "decode",
];

/// bd-qmy52: true when `expr` IS the querystring module object at lowering
/// time — a sentinel-recorded require-binding alias or the inline
/// `require('querystring')` call.
pub(super) fn is_querystring_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    // A CommonJS wrapper owns a real, mutable realm-shared querystring module
    // (bd-305gi). Preserve ordinary property calls so cross-file replacements
    // and their IFC provenance remain observable.
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&querystring_module_alias_sentinel(alias))
        }
        Expression::Call {
            callee, arguments, ..
        } => {
            (matches!(callee.as_ref(), Expression::Identifier(name) if name == "__franken_querystring_module")
                && arguments.is_empty())
                || (matches!(callee.as_ref(), Expression::Identifier(name)
                    if is_builtin_require_callee(binding_lookup, name))
                    && matches!(arguments.as_slice(), [spec]
                        if well_formed_string_literal(spec)
                            .is_some_and(is_querystring_module_specifier)))
        }
        _ => false,
    }
}

/// bd-qmy52: recognize a `querystring` builtin member call and return its
/// `builtin:Querystring*` capability. Purely syntactic (there is no real
/// querystring module heap object); no sub-namespaces (unlike path).
pub(super) fn querystring_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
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
pub(super) fn is_querystring_alias_method_callee(
    callee: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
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
/// statement scan (shared with path: control-flow recursion, opaque
/// function/class bodies).
pub(super) fn confirmed_querystring_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    if require_is_commonjs_wrapper(binding_lookup) {
        return BTreeSet::new();
    }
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

// ---------------------------------------------------------------------------
// Node `zlib` pure-compute builtin recognition (bd-fdqd4)
// ---------------------------------------------------------------------------

pub(super) fn is_zlib_module_specifier(specifier: &str) -> bool {
    specifier == "zlib" || specifier == "node:zlib"
}

pub(super) fn zlib_module_alias_sentinel(name: &str) -> String {
    format!("\0zlibmod\0{name}")
}

pub(super) fn is_require_zlib_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
        && matches!(arguments.as_slice(), [specifier]
            if well_formed_string_literal(specifier).is_some_and(is_zlib_module_specifier))
}

/// The methods backed by the engine's bounded codec implementation. Both the
/// legacy direct-call lowering and ordinary runtime module objects use this
/// inventory; exporting a function never grants its invocation authority.
pub(crate) const ZLIB_METHOD_NAMES: [&str; 19] = [
    "crc32",
    "gzipSync",
    "gunzipSync",
    "deflateSync",
    "inflateSync",
    "deflateRawSync",
    "inflateRawSync",
    "unzipSync",
    "gzip",
    "gunzip",
    "deflate",
    "inflate",
    "brotliCompressSync",
    "brotliDecompressSync",
    "deflateRaw",
    "inflateRaw",
    "unzip",
    "brotliCompress",
    "brotliDecompress",
];

pub(crate) fn zlib_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "crc32" => Some("builtin:ZlibCrc32"),
        "gzipSync" => Some("builtin:ZlibGzipSync"),
        "gunzipSync" => Some("builtin:ZlibGunzipSync"),
        "deflateSync" => Some("builtin:ZlibDeflateSync"),
        "inflateSync" => Some("builtin:ZlibInflateSync"),
        "deflateRawSync" => Some("builtin:ZlibDeflateRawSync"),
        "inflateRawSync" => Some("builtin:ZlibInflateRawSync"),
        "unzipSync" => Some("builtin:ZlibUnzipSync"),
        "gzip" => Some("builtin:ZlibGzip"),
        "gunzip" => Some("builtin:ZlibGunzip"),
        "deflate" => Some("builtin:ZlibDeflate"),
        "inflate" => Some("builtin:ZlibInflate"),
        "deflateRaw" => Some("builtin:ZlibDeflateRaw"),
        "inflateRaw" => Some("builtin:ZlibInflateRaw"),
        "unzip" => Some("builtin:ZlibUnzip"),
        "brotliCompress" => Some("builtin:ZlibBrotliCompress"),
        "brotliDecompress" => Some("builtin:ZlibBrotliDecompress"),
        "brotliCompressSync" => Some("builtin:ZlibBrotliCompressSync"),
        "brotliDecompressSync" => Some("builtin:ZlibBrotliDecompressSync"),
        _ => None,
    }
}

pub(super) fn is_zlib_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    // A CommonJS wrapper has a real, mutable realm module. Preserve ordinary
    // property reads/calls (including aliases and later mutations) rather than
    // replacing its exports with compile-time hostcall sentinels.
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&zlib_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => is_require_zlib_module_initializer(expr, binding_lookup),
        _ => false,
    }
}

pub(super) fn zlib_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    if !is_zlib_module_object(object, binding_lookup) {
        return None;
    }
    zlib_method_capability(well_formed_static_name(property)?)
}

pub(super) fn zlib_constants_member_read(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if !is_zlib_module_object(object, binding_lookup) {
        return false;
    }
    let property = match computed {
        false => well_formed_static_name(property),
        true => well_formed_string_literal(property),
    };
    property == Some("constants")
}

pub(super) fn is_zlib_alias_usage(expr: &Expression, alias: &str) -> bool {
    match expr {
        Expression::Call { callee, .. } => module_alias_member_name(callee, alias)
            .is_some_and(|method| zlib_method_capability(method).is_some()),
        Expression::Member { .. } => module_alias_member_name(expr, alias) == Some("constants"),
        _ => false,
    }
}

pub(super) fn confirmed_zlib_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    if require_is_commonjs_wrapper(binding_lookup) {
        return BTreeSet::new();
    }
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                if let (BindingPattern::Identifier(name), Some(initializer)) =
                    (&declarator.pattern, &declarator.initializer)
                    && is_require_zlib_module_initializer(initializer, binding_lookup)
                {
                    candidates.insert(name.clone(), (statement_index, declarator_index));
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                LoweringOnlyModuleAliasSurface::Zlib,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Zlib,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Zlib,
                )
            })
        })
        .map(|(alias, _)| alias)
        .collect()
}

// ---------------------------------------------------------------------------
// Node `crypto` deterministic builtin recognition (bd-2z157)
// ---------------------------------------------------------------------------

pub(super) fn is_crypto_module_specifier(specifier: &str) -> bool {
    specifier == "crypto" || specifier == "node:crypto"
}

pub(super) fn crypto_module_alias_sentinel(name: &str) -> String {
    format!("\0cryptomod\0{name}")
}

pub(super) fn crypto_hash_object_alias_sentinel(name: &str) -> String {
    format!("\0cryptoobj\0hash\0{name}")
}

pub(super) fn crypto_hmac_object_alias_sentinel(name: &str) -> String {
    format!("\0cryptoobj\0hmac\0{name}")
}

pub(super) fn crypto_cipher_object_alias_sentinel(name: &str) -> String {
    format!("\0cryptoobj\0cipher\0{name}")
}

pub(super) fn crypto_sign_object_alias_sentinel(name: &str) -> String {
    format!("\0cryptoobj\0sign\0{name}")
}

pub(super) fn crypto_verify_object_alias_sentinel(name: &str) -> String {
    format!("\0cryptoobj\0verify\0{name}")
}

pub(super) fn crypto_object_alias_surface(
    name: &str,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<LoweringOnlyModuleAliasSurface> {
    if binding_lookup.contains_key(&crypto_hash_object_alias_sentinel(name)) {
        Some(LoweringOnlyModuleAliasSurface::CryptoHashObject)
    } else if binding_lookup.contains_key(&crypto_hmac_object_alias_sentinel(name)) {
        Some(LoweringOnlyModuleAliasSurface::CryptoHmacObject)
    } else if binding_lookup.contains_key(&crypto_cipher_object_alias_sentinel(name)) {
        Some(LoweringOnlyModuleAliasSurface::CryptoCipherObject)
    } else if binding_lookup.contains_key(&crypto_sign_object_alias_sentinel(name)) {
        Some(LoweringOnlyModuleAliasSurface::CryptoSignObject)
    } else if binding_lookup.contains_key(&crypto_verify_object_alias_sentinel(name)) {
        Some(LoweringOnlyModuleAliasSurface::CryptoVerifyObject)
    } else {
        None
    }
}

pub(super) fn insert_crypto_object_alias_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
    surface: LoweringOnlyModuleAliasSurface,
) {
    let sentinel = match surface {
        LoweringOnlyModuleAliasSurface::CryptoHashObject => crypto_hash_object_alias_sentinel(name),
        LoweringOnlyModuleAliasSurface::CryptoHmacObject => crypto_hmac_object_alias_sentinel(name),
        LoweringOnlyModuleAliasSurface::CryptoCipherObject => {
            crypto_cipher_object_alias_sentinel(name)
        }
        LoweringOnlyModuleAliasSurface::CryptoSignObject => crypto_sign_object_alias_sentinel(name),
        LoweringOnlyModuleAliasSurface::CryptoVerifyObject => {
            crypto_verify_object_alias_sentinel(name)
        }
        _ => unreachable!("only crypto-object surfaces have object sentinels"),
    };
    binding_lookup.insert(sentinel, 0);
}

pub(super) fn is_require_crypto_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
        && matches!(arguments.as_slice(), [specifier]
            if well_formed_string_literal(specifier).is_some_and(is_crypto_module_specifier))
}

/// Supported native crypto exports, shared by lowering and runtime providers.
/// Randomness still requires RandomRead at the invocation boundary; loading
/// the crypto module supplies no entropy or additional authority.
pub(crate) const CRYPTO_METHOD_NAMES: [&str; 28] = [
    "createHash",
    "createHmac",
    "createSign",
    "createVerify",
    "timingSafeEqual",
    "pbkdf2Sync",
    "pbkdf2",
    "scryptSync",
    "scrypt",
    "hkdfSync",
    "hkdf",
    "createSecretKey",
    "createPrivateKey",
    "createPublicKey",
    "createCipheriv",
    "createDecipheriv",
    "getHashes",
    "getCiphers",
    "getCipherInfo",
    "hash",
    "generateKeyPairSync",
    "sign",
    "verify",
    "randomBytes",
    "randomUUID",
    "randomInt",
    "randomFillSync",
    "randomFill",
];

pub(crate) fn crypto_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "createHash" => Some("builtin:CryptoCreateHash"),
        "createHmac" => Some("builtin:CryptoCreateHmac"),
        // bd-53l89: streaming asymmetric Sign/Verify over authenticated
        // P-256 KeyObject handles.
        "createSign" => Some("builtin:CryptoCreateSign"),
        "createVerify" => Some("builtin:CryptoCreateVerify"),
        "timingSafeEqual" => Some("builtin:CryptoTimingSafeEqual"),
        "pbkdf2Sync" => Some("builtin:CryptoPbkdf2Sync"),
        "pbkdf2" => Some("builtin:CryptoPbkdf2"),
        "scryptSync" => Some("builtin:CryptoScryptSync"),
        "scrypt" => Some("builtin:CryptoScrypt"),
        "hkdfSync" => Some("builtin:CryptoHkdfSync"),
        "hkdf" => Some("builtin:CryptoHkdf"),
        // Keys the program supplies; reading one needs no entropy.
        "createSecretKey" => Some("builtin:CryptoCreateSecretKey"),
        "createPrivateKey" => Some("builtin:CryptoCreatePrivateKey"),
        "createPublicKey" => Some("builtin:CryptoCreatePublicKey"),
        "createCipheriv" => Some("builtin:CryptoCreateCipheriv"),
        "createDecipheriv" => Some("builtin:CryptoCreateDecipheriv"),
        "getHashes" => Some("builtin:CryptoGetHashes"),
        "getCiphers" => Some("builtin:CryptoGetCiphers"),
        "getCipherInfo" => Some("builtin:CryptoGetCipherInfo"),
        "hash" => Some("builtin:CryptoHash"),
        // bd-53l89 slice 1: ed25519 generation lowers to the typed
        // RandomRead-authority hostcall; P-256 arrives with the ECDSA slice.
        "generateKeyPairSync" => Some("builtin:CryptoGenerateKeyPairSync"),
        // bd-53l89 slice 2: module-level sign/verify over KeyPairActive
        // handles; Ed25519-only in this slice.
        "sign" => Some("builtin:CryptoSign"),
        "verify" => Some("builtin:CryptoVerify"),
        "randomBytes" => Some("builtin:CryptoRandomBytes"),
        "randomUUID" => Some("builtin:CryptoRandomUUID"),
        "randomInt" => Some("builtin:CryptoRandomInt"),
        "randomFillSync" => Some("builtin:CryptoRandomFillSync"),
        "randomFill" => Some("builtin:CryptoRandomFill"),
        _ => None,
    }
}

/// The methods of what `createCipheriv` and `createDecipheriv` return.
pub(super) fn is_cipher_method(method: &str) -> bool {
    matches!(method, "update" | "final") || is_cipher_setter(method) || method == "getAuthTag"
}

/// Those that return the cipher itself.
pub(super) fn is_cipher_setter(method: &str) -> bool {
    matches!(method, "setAuthTag" | "setAAD" | "setAutoPadding")
}

/// A literal `randomInt` range that is already invalid must throw before drawing
/// entropy. Those calls receive a separate deterministic validation hostcall,
/// which intentionally retains generic Builtin authority rather than RandomRead.
pub(super) fn crypto_random_int_args_are_statically_invalid(arguments: &[Expression]) -> bool {
    match arguments {
        [Expression::NumericLiteral(max)] => *max <= 0,
        [
            Expression::NumericLiteral(min),
            Expression::NumericLiteral(max),
        ] => min >= max,
        _ => false,
    }
}

pub(super) fn crypto_method_call_capability(
    method: &str,
    arguments: &[Expression],
) -> Option<&'static str> {
    if arguments
        .iter()
        .any(|argument| matches!(argument, Expression::SpreadElement(_)))
    {
        return None;
    }
    if method == "randomInt" && crypto_random_int_args_are_statically_invalid(arguments) {
        return Some("builtin:CryptoInvalidRandomInt");
    }
    if method == "randomUUID" && !arguments.is_empty() {
        return None;
    }
    crypto_method_capability(method)
}

pub(super) fn is_crypto_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&crypto_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => is_require_crypto_module_initializer(expr, binding_lookup),
        _ => false,
    }
}

pub(super) fn crypto_builtin_call_capability(
    callee: &Expression,
    arguments: &[Expression],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    if !is_crypto_module_object(object, binding_lookup) {
        return None;
    }
    let capability = crypto_method_call_capability(well_formed_static_name(property)?, arguments)?;
    if matches!(
        capability,
        "builtin:CryptoRandomBytes"
            | "builtin:CryptoRandomUUID"
            | "builtin:CryptoRandomInt"
            | "builtin:CryptoRandomFillSync"
            | "builtin:CryptoRandomFill"
    ) && matches!(object.as_ref(), Expression::Call { .. })
    {
        return None;
    }
    Some(capability)
}

pub(super) fn crypto_object_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "update" => Some("builtin:CryptoObjectUpdate"),
        "digest" => Some("builtin:CryptoObjectDigest"),
        "copy" => Some("builtin:CryptoObjectCopy"),
        "final" => Some("builtin:CryptoObjectFinal"),
        "getAuthTag" => Some("builtin:CryptoObjectGetAuthTag"),
        "setAuthTag" => Some("builtin:CryptoObjectSetAuthTag"),
        "setAAD" => Some("builtin:CryptoObjectSetAAD"),
        "setAutoPadding" => Some("builtin:CryptoObjectSetAutoPadding"),
        "sign" => Some("builtin:CryptoObjectSign"),
        "verify" => Some("builtin:CryptoObjectVerify"),
        "end" => Some("builtin:CryptoObjectEnd"),
        _ => None,
    }
}

pub(super) fn crypto_object_factory_surface(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<LoweringOnlyModuleAliasSurface> {
    let Expression::Call {
        callee, arguments, ..
    } = expression
    else {
        return None;
    };
    match crypto_builtin_call_capability(callee, arguments, binding_lookup) {
        Some("builtin:CryptoCreateHash") => Some(LoweringOnlyModuleAliasSurface::CryptoHashObject),
        Some("builtin:CryptoCreateHmac") => Some(LoweringOnlyModuleAliasSurface::CryptoHmacObject),
        Some("builtin:CryptoCreateSign") => Some(LoweringOnlyModuleAliasSurface::CryptoSignObject),
        Some("builtin:CryptoCreateVerify") => {
            Some(LoweringOnlyModuleAliasSurface::CryptoVerifyObject)
        }
        Some("builtin:CryptoCreateCipheriv" | "builtin:CryptoCreateDecipheriv") => {
            Some(LoweringOnlyModuleAliasSurface::CryptoCipherObject)
        }
        _ => None,
    }
}

/// Recover the authenticated crypto-object surface produced by an expression
/// without consulting guest-visible heap tags. Besides a direct factory call,
/// hash/HMAC methods whose Node contract returns an authenticated object may
/// participate in a finite static chain. Cipher `setAuthTag` is deliberately
/// absent: its fluent return remains outside the accepted surface until that
/// contract is implemented explicitly (bd-2z157).
pub(super) fn crypto_object_expression_surface(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<LoweringOnlyModuleAliasSurface> {
    let mut methods: Vec<&str> = Vec::new();
    let mut current = expression;
    let mut surface = loop {
        if let Some(surface) = crypto_object_factory_surface(current, binding_lookup) {
            break surface;
        }
        if let Expression::Identifier(alias) = current {
            break crypto_object_alias_surface(alias, binding_lookup)?;
        }
        let Expression::Call {
            callee, arguments, ..
        } = current
        else {
            return None;
        };
        if arguments
            .iter()
            .any(|argument| matches!(argument, Expression::SpreadElement(_)))
        {
            return None;
        }
        let Expression::Member {
            object,
            property,
            computed: false,
            ..
        } = callee.as_ref()
        else {
            return None;
        };
        let method = well_formed_static_name(property)?;
        methods.push(method);
        current = object.as_ref();
    };
    for method in methods.into_iter().rev() {
        surface = match (surface, method) {
            (LoweringOnlyModuleAliasSurface::CryptoHashObject, "update" | "copy") => surface,
            (LoweringOnlyModuleAliasSurface::CryptoHmacObject, "update") => surface,
            (
                LoweringOnlyModuleAliasSurface::CryptoSignObject
                | LoweringOnlyModuleAliasSurface::CryptoVerifyObject,
                "update" | "end",
            ) => surface,
            _ => return None,
        };
    }
    Some(surface)
}

pub(super) fn crypto_object_builtin_call_capability(
    callee: &Expression,
    arguments: &[Expression],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    let surface = crypto_object_expression_surface(object, binding_lookup)?;
    if arguments
        .iter()
        .any(|argument| matches!(argument, Expression::SpreadElement(_)))
    {
        return None;
    }
    let method = well_formed_static_name(property)?;
    let capability = crypto_object_method_capability(method)?;
    match surface {
        LoweringOnlyModuleAliasSurface::CryptoHashObject
            if matches!(method, "update" | "digest" | "copy") =>
        {
            Some(capability)
        }
        LoweringOnlyModuleAliasSurface::CryptoHmacObject
            if matches!(method, "update" | "digest") =>
        {
            Some(capability)
        }
        LoweringOnlyModuleAliasSurface::CryptoCipherObject if is_cipher_method(method) => {
            Some(capability)
        }
        LoweringOnlyModuleAliasSurface::CryptoSignObject
            if matches!(method, "update" | "end" | "sign") =>
        {
            Some(capability)
        }
        LoweringOnlyModuleAliasSurface::CryptoVerifyObject
            if matches!(method, "update" | "end" | "verify") =>
        {
            Some(capability)
        }
        _ => None,
    }
}

pub(super) fn crypto_constants_member_read(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if computed || !is_crypto_module_object(object, binding_lookup) {
        return false;
    }
    well_formed_static_name(property) == Some("constants")
}

pub(super) fn is_crypto_alias_usage(expr: &Expression, alias: &str) -> bool {
    match expr {
        Expression::Call {
            callee, arguments, ..
        } => module_alias_member_name(callee, alias)
            .is_some_and(|method| crypto_method_call_capability(method, arguments).is_some()),
        Expression::Member { .. } => module_alias_member_name(expr, alias) == Some("constants"),
        _ => false,
    }
}

pub(super) fn is_crypto_object_alias_usage(
    expr: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    matches!(
        expr,
        Expression::Call {
            callee,
            arguments,
            ..
        } if module_alias_member_name(callee, alias).is_some_and(|method| match surface {
            LoweringOnlyModuleAliasSurface::CryptoHashObject => {
                matches!(method, "update" | "digest" | "copy")
            }
            LoweringOnlyModuleAliasSurface::CryptoHmacObject => {
                matches!(method, "update" | "digest")
            }
            LoweringOnlyModuleAliasSurface::CryptoCipherObject => is_cipher_method(method),
            LoweringOnlyModuleAliasSurface::CryptoSignObject => {
                matches!(method, "update" | "end" | "sign")
            }
            LoweringOnlyModuleAliasSurface::CryptoVerifyObject => {
                matches!(method, "update" | "end" | "verify")
            }
            _ => false,
        })
            && arguments
                .iter()
                .all(|argument| !matches!(argument, Expression::SpreadElement(_)))
    )
}

pub(super) fn is_discarded_crypto_identity_call(
    expr: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    matches!(
        expr,
        Expression::Call {
            callee,
            arguments,
            ..
        } if module_alias_member_name(callee, alias).is_some_and(|method| match surface {
            LoweringOnlyModuleAliasSurface::CryptoHashObject => {
                matches!(method, "update" | "copy")
            }
            LoweringOnlyModuleAliasSurface::CryptoHmacObject => method == "update",
            LoweringOnlyModuleAliasSurface::CryptoCipherObject => is_cipher_setter(method),
            LoweringOnlyModuleAliasSurface::CryptoSignObject
            | LoweringOnlyModuleAliasSurface::CryptoVerifyObject => {
                matches!(method, "update" | "end")
            }
            _ => false,
        })
            && arguments
                .iter()
                .all(|argument| !matches!(argument, Expression::SpreadElement(_)))
    )
}

pub(super) fn crypto_object_alias_identity_chain_rejected_use(
    expr: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> Option<bool> {
    let mut steps: Vec<(&str, &[Expression])> = Vec::new();
    let mut current = expr;
    loop {
        if matches!(current, Expression::Identifier(name) if name == alias) {
            break;
        }
        let Expression::Call {
            callee, arguments, ..
        } = current
        else {
            return None;
        };
        if arguments
            .iter()
            .any(|argument| matches!(argument, Expression::SpreadElement(_)))
        {
            return None;
        }
        let Expression::Member {
            object,
            property,
            computed: false,
            ..
        } = callee.as_ref()
        else {
            return None;
        };
        let method = well_formed_static_name(property)?;
        let returns_authenticated_identity = match surface {
            LoweringOnlyModuleAliasSurface::CryptoHashObject => {
                matches!(method, "update" | "copy")
            }
            LoweringOnlyModuleAliasSurface::CryptoHmacObject => method == "update",
            LoweringOnlyModuleAliasSurface::CryptoSignObject
            | LoweringOnlyModuleAliasSurface::CryptoVerifyObject => {
                matches!(method, "update" | "end")
            }
            _ => false,
        };
        if !returns_authenticated_identity {
            return None;
        }
        steps.push((method, arguments.as_slice()));
        current = object.as_ref();
    }
    let mut rejected = false;
    for (_, arguments) in steps.into_iter().rev() {
        if rejected {
            break;
        }
        rejected = arguments
            .iter()
            .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface));
    }
    Some(rejected)
}

pub(super) fn crypto_object_alias_closed_result_call_rejected_use(
    expr: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> Option<bool> {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return None;
    };
    if arguments
        .iter()
        .any(|argument| matches!(argument, Expression::SpreadElement(_)))
    {
        return None;
    }
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee.as_ref()
    else {
        return None;
    };
    let receiver_rejected =
        crypto_object_alias_identity_chain_rejected_use(object, alias, surface)?;
    let method = well_formed_static_name(property)?;
    let returns_closed_result = matches!(
        (surface, method),
        (
            LoweringOnlyModuleAliasSurface::CryptoHashObject
                | LoweringOnlyModuleAliasSurface::CryptoHmacObject,
            "digest"
        ) | (LoweringOnlyModuleAliasSurface::CryptoSignObject, "sign")
            | (LoweringOnlyModuleAliasSurface::CryptoVerifyObject, "verify")
    );
    returns_closed_result.then(|| {
        receiver_rejected
            || arguments
                .iter()
                .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
    })
}

/// Recognize the one crypto-object identity transfer that is safe to bind to a
/// second name: `Hash::copy`, optionally followed by finite `update` calls.
/// `update` by itself deliberately stays excluded because it aliases the same
/// mutable lifecycle object; `copy` creates an independently tracked hash.
pub(super) fn is_crypto_hash_copy_transfer_initializer(
    expr: &Expression,
    source_alias: &str,
) -> bool {
    let mut current = expr;
    loop {
        let Expression::Call {
            callee, arguments, ..
        } = current
        else {
            return false;
        };
        if arguments
            .iter()
            .any(|argument| matches!(argument, Expression::SpreadElement(_)))
            || arguments.iter().any(|argument| {
                module_alias_expr_has_rejected_use(
                    argument,
                    source_alias,
                    LoweringOnlyModuleAliasSurface::CryptoHashObject,
                )
            })
        {
            return false;
        }
        let Expression::Member {
            object,
            property,
            computed: false,
            ..
        } = callee.as_ref()
        else {
            return false;
        };
        match well_formed_static_name(property) {
            Some("copy") => {
                return matches!(object.as_ref(), Expression::Identifier(name) if name == source_alias);
            }
            Some("update") => current = object.as_ref(),
            _ => return false,
        }
    }
}

pub(super) fn crypto_object_control_flow_statement_has_rejected_use(
    statement: &Statement,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
    binding_lookup: &BTreeMap<String, BindingId>,
    active: &mut BTreeSet<String>,
) -> bool {
    // The caller holds `alias` in `active` as its recursion cycle guard, but
    // recursing into a NESTED lexical scope for the SAME alias is not a cycle --
    // it is the same alias's uses in a child scope. Lift the guard for the
    // duration of this nested validation and restore it after; without this the
    // guard trips on re-entry and every nested Hash.copy chain is spuriously
    // rejected (bd-5l5ye).
    let was_active = active.remove(alias);
    let result = match statement {
        Statement::Block(block) => crypto_object_alias_has_rejected_use(
            &block.body,
            alias,
            surface,
            binding_lookup,
            active,
        ),
        Statement::If(if_statement) => {
            module_alias_expr_has_rejected_use(&if_statement.condition, alias, surface)
                || crypto_object_control_flow_statement_has_rejected_use(
                    &if_statement.consequent,
                    alias,
                    surface,
                    binding_lookup,
                    active,
                )
                || if_statement.alternate.as_deref().is_some_and(|alternate| {
                    crypto_object_control_flow_statement_has_rejected_use(
                        alternate,
                        alias,
                        surface,
                        binding_lookup,
                        active,
                    )
                })
        }
        Statement::TryCatch(try_statement) => {
            crypto_object_alias_has_rejected_use(
                &try_statement.block.body,
                alias,
                surface,
                binding_lookup,
                active,
            ) || try_statement.handler.as_ref().is_some_and(|handler| {
                handler.parameter.as_deref() != Some(alias)
                    && crypto_object_alias_has_rejected_use(
                        &handler.body.body,
                        alias,
                        surface,
                        binding_lookup,
                        active,
                    )
            }) || try_statement.finalizer.as_ref().is_some_and(|finalizer| {
                crypto_object_alias_has_rejected_use(
                    &finalizer.body,
                    alias,
                    surface,
                    binding_lookup,
                    active,
                )
            })
        }
        _ => module_alias_statement_has_rejected_use(statement, alias, surface),
    };
    if was_active {
        active.insert(alias.to_string());
    }
    result
}

pub(super) fn crypto_object_alias_has_rejected_use(
    body: &[Statement],
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
    binding_lookup: &BTreeMap<String, BindingId>,
    active: &mut BTreeSet<String>,
) -> bool {
    if !active.insert(alias.to_string()) {
        return true;
    }

    let rejected = body.iter().enumerate().any(|(statement_index, statement)| {
        let Statement::VariableDeclaration(declaration) = statement else {
            if surface.is_authenticated_object() {
                return crypto_object_control_flow_statement_has_rejected_use(
                    statement,
                    alias,
                    surface,
                    binding_lookup,
                    active,
                );
            }
            return module_alias_statement_has_rejected_use(statement, alias, surface);
        };
        declaration
            .declarations
            .iter()
            .enumerate()
            .any(|(declarator_index, declarator)| {
                if net_pattern_binds_alias(&declarator.pattern, alias) {
                    return declarator.initializer.as_ref().is_some_and(|initializer| {
                        module_alias_expr_has_rejected_use(initializer, alias, surface)
                    });
                }
                if module_alias_binding_pattern_has_rejected_use(
                    &declarator.pattern,
                    alias,
                    surface,
                ) {
                    return true;
                }
                let Some(initializer) = declarator.initializer.as_ref() else {
                    return false;
                };
                if declaration.kind == VariableDeclarationKind::Const
                    && surface == LoweringOnlyModuleAliasSurface::CryptoHashObject
                    && let BindingPattern::Identifier(target_alias) = &declarator.pattern
                    && is_crypto_hash_copy_transfer_initializer(initializer, alias)
                {
                    let target_surface = LoweringOnlyModuleAliasSurface::CryptoHashObject;
                    return module_alias_has_predeclaration_hazard(
                        body,
                        statement_index,
                        declarator_index,
                        target_alias,
                        target_surface,
                        binding_lookup,
                    ) || !body.iter().any(|statement| {
                        module_alias_statement_contains_unshadowed_usage(
                            statement,
                            target_alias,
                            target_surface,
                        )
                    }) || crypto_object_alias_has_rejected_use(
                        body,
                        target_alias,
                        target_surface,
                        binding_lookup,
                        active,
                    );
                }
                module_alias_expr_has_rejected_use(initializer, alias, surface)
            })
    });
    active.remove(alias);
    rejected
}

pub(super) fn confirmed_crypto_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    if require_is_commonjs_wrapper(binding_lookup) {
        return BTreeSet::new();
    }
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                if let (BindingPattern::Identifier(name), Some(initializer)) =
                    (&declarator.pattern, &declarator.initializer)
                    && is_require_crypto_module_initializer(initializer, binding_lookup)
                {
                    candidates.insert(name.clone(), (statement_index, declarator_index));
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                LoweringOnlyModuleAliasSurface::Crypto,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Crypto,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Crypto,
                )
            })
        })
        .map(|(alias, _)| alias)
        .collect()
}

pub(super) fn confirmed_crypto_object_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeMap<String, LoweringOnlyModuleAliasSurface> {
    let mut confirmed: BTreeMap<String, LoweringOnlyModuleAliasSurface> = BTreeMap::new();
    // The first pass has no extra aliases. Most blocks finish there. Only
    // materialize a private lookup if a subsequent pass needs new markers.
    // Confirmed names never change surface once inserted.
    let mut augmented_lookup = std::borrow::Cow::Borrowed(binding_lookup);
    loop {
        for (alias, surface) in &confirmed {
            insert_crypto_object_alias_sentinel(augmented_lookup.to_mut(), alias, *surface);
        }

        let mut discovered = Vec::new();
        for (statement_index, statement) in body.iter().enumerate() {
            if let Statement::VariableDeclaration(declaration) = statement {
                if declaration.kind != VariableDeclarationKind::Const {
                    continue;
                }
                for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                    let (BindingPattern::Identifier(name), Some(initializer)) =
                        (&declarator.pattern, &declarator.initializer)
                    else {
                        continue;
                    };
                    if confirmed.contains_key(name) {
                        continue;
                    }
                    let Some(surface) =
                        crypto_object_expression_surface(initializer, &augmented_lookup)
                    else {
                        continue;
                    };
                    if !module_alias_has_predeclaration_hazard(
                        body,
                        statement_index,
                        declarator_index,
                        name,
                        surface,
                        &augmented_lookup,
                    ) && body.iter().any(|statement| {
                        module_alias_statement_contains_unshadowed_usage(statement, name, surface)
                    }) && !crypto_object_alias_has_rejected_use(
                        body,
                        name,
                        surface,
                        &augmented_lookup,
                        &mut BTreeSet::new(),
                    ) {
                        discovered.push((name.clone(), surface));
                    }
                }
            }
        }

        if discovered.is_empty() {
            return confirmed;
        }
        confirmed.extend(discovered);
    }
}

// ---------------------------------------------------------------------------
// Node `cluster` primary-process facade recognition (bd-9p2v3)
// ---------------------------------------------------------------------------

pub(super) fn is_cluster_module_specifier(specifier: &str) -> bool {
    specifier == "cluster" || specifier == "node:cluster"
}

pub(super) fn cluster_module_alias_sentinel(name: &str) -> String {
    format!("\0clustermod\0{name}")
}

pub(super) fn cluster_singleton_binding_sentinel() -> &'static str {
    "\0cluster-singleton-binding"
}

pub(super) fn is_require_cluster_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
        && matches!(arguments.as_slice(), [specifier]
            if well_formed_string_literal(specifier).is_some_and(is_cluster_module_specifier))
}

/// Closed facade surface. Reads are materialized on one engine-owned object;
/// calls resolve to first-class builtins or the shared EventEmitter table.
/// Keeping a single list for the provenance scan prevents an accepted alias
/// from exposing any property the runtime did not intentionally model.
pub(super) fn cluster_property_is_supported(property: &str) -> bool {
    matches!(
        property,
        "isPrimary"
            | "isMaster"
            | "isWorker"
            | "worker"
            | "workers"
            | "settings"
            | "schedulingPolicy"
            | "SCHED_RR"
            | "SCHED_NONE"
            | "Worker"
            | "fork"
            | "setupPrimary"
            | "setupMaster"
            | "disconnect"
            | "on"
            | "once"
            | "emit"
    )
}

pub(super) fn cluster_method_is_supported(method: &str) -> bool {
    matches!(
        method,
        "setupPrimary" | "setupMaster" | "disconnect" | "fork" | "Worker" | "on" | "once" | "emit"
    )
}

/// `EventEmitter.on`/`once` return their receiver. Keep that fluent receiver
/// inside the lowering-only cluster surface by admitting it only when the
/// entire expression statement discards the returned facade. Every consumed
/// occurrence is handled by the ordinary rejected-use scanner below.
pub(super) fn is_discarded_cluster_listener_registration(expr: &Expression, alias: &str) -> bool {
    matches!(
        expr,
        Expression::Call { callee, .. }
            if matches!(module_alias_member_name(callee, alias), Some("on" | "once"))
    )
}

pub(super) fn is_cluster_alias_usage(expr: &Expression, alias: &str) -> bool {
    match expr {
        Expression::Call { callee, .. } => {
            module_alias_member_name(callee, alias).is_some_and(cluster_method_is_supported)
        }
        Expression::Member { .. } => {
            module_alias_member_name(expr, alias).is_some_and(cluster_property_is_supported)
        }
        Expression::Binary {
            operator: BinaryOperator::Instanceof,
            left,
            ..
        } => matches!(left.as_ref(), Expression::Identifier(name) if name == alias),
        _ => false,
    }
}

pub(super) fn confirmed_cluster_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                if let (BindingPattern::Identifier(name), Some(initializer)) =
                    (&declarator.pattern, &declarator.initializer)
                    && is_require_cluster_module_initializer(initializer, binding_lookup)
                {
                    candidates.insert(name.clone(), (statement_index, declarator_index));
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                LoweringOnlyModuleAliasSurface::Cluster,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Cluster,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Cluster,
                )
            })
        })
        .map(|(alias, _)| alias)
        .collect()
}

// ---------------------------------------------------------------------------
// Node `child_process` authenticated effect facade (bd-x85a7 / bd-at11s)
// ---------------------------------------------------------------------------

pub(super) fn is_child_process_module_specifier(specifier: &str) -> bool {
    specifier == "child_process" || specifier == "node:child_process"
}

pub(super) fn child_process_module_alias_sentinel(name: &str) -> String {
    format!("\0child-process-mod\0{name}")
}

pub(super) fn is_require_child_process_module_initializer(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    // The authenticated CommonJS loader returns a real, mutable module.
    // Preserve its identity, property reads and call sites; only an actual
    // native function invocation may cross the process_spawn authority gate.
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    let Expression::Call {
        callee, arguments, ..
    } = expression
    else {
        return false;
    };
    matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
        && matches!(arguments.as_slice(), [specifier]
            if well_formed_string_literal(specifier)
                .is_some_and(is_child_process_module_specifier))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ChildProcessOperation {
    SpawnSync,
    ExecSync,
    ExecFileSync,
    Spawn,
    Exec,
    ExecFile,
}

impl ChildProcessOperation {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::SpawnSync => "spawn_sync",
            Self::ExecSync => "exec_sync",
            Self::ExecFileSync => "exec_file_sync",
            Self::Spawn => "spawn",
            Self::Exec => "exec",
            Self::ExecFile => "exec_file",
        }
    }

    pub(super) fn from_discriminator(discriminator: &str) -> Option<Self> {
        Some(match discriminator {
            "\0processop:spawn_sync" => Self::SpawnSync,
            "\0processop:exec_sync" => Self::ExecSync,
            "\0processop:exec_file_sync" => Self::ExecFileSync,
            "\0processop:spawn" => Self::Spawn,
            "\0processop:exec" => Self::Exec,
            "\0processop:exec_file" => Self::ExecFile,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ChildProcessBuiltinCall {
    pub(super) operation: ChildProcessOperation,
}

impl ChildProcessBuiltinCall {
    pub(super) fn discriminator(self) -> String {
        format!("\0processop:{}", self.operation.as_str())
    }
}

pub(super) fn child_process_method_spec(method: &str) -> Option<(ChildProcessOperation, usize)> {
    Some(match method {
        "spawnSync" => (ChildProcessOperation::SpawnSync, 1),
        "execSync" => (ChildProcessOperation::ExecSync, 1),
        "execFileSync" => (ChildProcessOperation::ExecFileSync, 1),
        "spawn" => (ChildProcessOperation::Spawn, 1),
        "exec" => (ChildProcessOperation::Exec, 1),
        "execFile" => (ChildProcessOperation::ExecFile, 1),
        _ => return None,
    })
}

pub(super) fn is_child_process_alias_usage(expression: &Expression, alias: &str) -> bool {
    matches!(expression,
    Expression::Call { callee, arguments, .. }
        if module_alias_member_name(callee, alias)
            .and_then(child_process_method_spec)
            .is_some_and(|(_, minimum)| {
                arguments.len() >= minimum
                    && arguments
                        .iter()
                        .all(|argument| !matches!(argument, Expression::SpreadElement(_)))
            }))
}

pub(super) fn confirmed_child_process_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        let Statement::VariableDeclaration(declaration) = statement else {
            continue;
        };
        if declaration.kind != VariableDeclarationKind::Const {
            continue;
        }
        for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
            if let (BindingPattern::Identifier(name), Some(initializer)) =
                (&declarator.pattern, &declarator.initializer)
                && is_require_child_process_module_initializer(initializer, binding_lookup)
            {
                candidates.insert(name.clone(), (statement_index, declarator_index));
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                LoweringOnlyModuleAliasSurface::ChildProcess,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::ChildProcess,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::ChildProcess,
                )
            })
        })
        .map(|(alias, _)| alias)
        .collect()
}

pub(super) fn is_child_process_module_object(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expression {
        Expression::Call { .. } => {
            is_require_child_process_module_initializer(expression, binding_lookup)
        }
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&child_process_module_alias_sentinel(alias))
        }
        _ => false,
    }
}

pub(super) fn child_process_builtin_call(
    callee: &Expression,
    arguments: &[Expression],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<ChildProcessBuiltinCall> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    if !is_child_process_module_object(object, binding_lookup) {
        return None;
    }
    let (operation, minimum) = child_process_method_spec(well_formed_static_name(property)?)?;
    (arguments.len() >= minimum
        && arguments
            .iter()
            .all(|argument| !matches!(argument, Expression::SpreadElement(_))))
    .then_some(ChildProcessBuiltinCall { operation })
}

/// bd-suwvw: true when `specifier` names the Node timers module — `timers`
/// or `node:timers`.
pub(super) fn is_timers_module_specifier(specifier: &str) -> bool {
    specifier == "timers" || specifier == "node:timers"
}

/// bd-suwvw: true when `specifier` names the Node timers/promises module.
pub(super) fn is_timers_promises_module_specifier(specifier: &str) -> bool {
    specifier == "timers/promises" || specifier == "node:timers/promises"
}

/// bd-suwvw: sentinel key recording that `name` is bound to the timers module
/// via `const <name> = require('timers')` AND used as a recognized timers
/// export. Mirror of [`querystring_module_alias_sentinel`].
pub(super) fn timers_module_alias_sentinel(name: &str) -> String {
    format!("\0timersmod\0{name}")
}

/// bd-suwvw: sentinel key for a confirmed `require('timers/promises')` alias.
pub(super) fn timers_promises_module_alias_sentinel(name: &str) -> String {
    format!("\0timerspmod\0{name}")
}

/// bd-suwvw: true when `expr` is exactly `require('timers')` /
/// `require('node:timers')` with an unshadowed `require`.
pub(super) fn is_require_timers_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_timers_module_specifier))
}

/// bd-suwvw: true when `expr` is exactly `require('timers/promises')` /
/// `require('node:timers/promises')` with an unshadowed `require`.
pub(super) fn is_require_timers_promises_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_timers_promises_module_specifier))
}

/// bd-suwvw: true when `expr` IS the timers module object at lowering time —
/// a sentinel-recorded require-binding alias or the inline
/// `require('timers')` call.
pub(super) fn is_timers_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&timers_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => is_require_timers_module_initializer(expr, binding_lookup),
        _ => false,
    }
}

/// bd-suwvw: true when `expr` IS the timers/promises module object at
/// lowering time.
pub(super) fn is_timers_promises_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&timers_promises_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => {
            is_require_timers_promises_module_initializer(expr, binding_lookup)
        }
        _ => false,
    }
}

/// bd-suwvw: capability for a recognized `timers/promises` method call.
pub(super) fn timers_promises_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "setTimeout" => Some("builtin:TimersPromisesSetTimeout"),
        "setInterval" => Some("builtin:TimersPromisesSetInterval"),
        "setImmediate" => Some("builtin:TimersPromisesSetImmediate"),
        _ => None,
    }
}

/// bd-suwvw: recognize a `timers/promises` builtin member call
/// (`tp.setTimeout(ms, value)`) and return its capability. Slot-0 argument
/// convention (no receiver placeholder), like the querystring builtins.
pub(super) fn timers_promises_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    if !is_timers_promises_module_object(object, binding_lookup) {
        return None;
    }
    let method = well_formed_static_name(property)?;
    timers_promises_method_capability(method)
}

/// bd-suwvw: member READ of a recognized timers-module export on a confirmed
/// alias / inline require receiver (`timers.setTimeout` in value position —
/// e.g. `timers.setTimeout === setTimeout`). Returns the like-named GLOBAL to
/// lower the read as, so the module export and the injected runtime global
/// are the same first-class `BuiltinFunction` value and identity holds.
pub(super) fn timers_member_global_read(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    if computed {
        return None;
    }
    if !is_timers_module_object(object, binding_lookup) {
        return None;
    }
    let name = well_formed_static_name(property)?;
    timers_module_export_global(name)
}

/// bd-suwvw: scan-time twin of the timers member recognizers — during the
/// pre-scan the sentinels are not recorded yet, so the module-object
/// predicate is membership in the candidate alias-name set. A member READ
/// counts as usage (identity comparisons never call), so this matches the
/// Member node itself rather than only call callees.
pub(super) fn is_timers_alias_member(expr: &Expression, alias_names: &BTreeSet<String>) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = expr
    else {
        return false;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if alias_names.contains(name)) {
        return false;
    }
    well_formed_static_name(property)
        .is_some_and(|name| timers_module_export_global(name).is_some())
}

/// bd-suwvw: scan-time twin for timers/promises (member CALLS only — the
/// promises API is consumed by calling).
pub(super) fn is_timers_promises_alias_method_callee(
    callee: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return false;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if alias_names.contains(name)) {
        return false;
    }
    well_formed_static_name(property)
        .is_some_and(|method| timers_promises_method_capability(method).is_some())
}

/// bd-suwvw: deep usage-scan walker for the timers module families. Unlike
/// the path/querystring/os scans (which keep function bodies opaque), the
/// timers scans recurse INTO arrow/function bodies: timer APIs are routinely
/// consumed inside callbacks and async IIFEs (`(async () => { for await (…
/// of tp.setInterval(10)) … })()`), and the member-call recognizers DO
/// intercept those sites at lowering (the sentinels are seeded into function
/// body lookups — see `seed_timers_module_alias_sentinels`), so confirming an
/// alias from an in-function usage is sound. Applies `base` at every visited
/// expression node.
pub(super) fn timers_scan_expr_deep<F: Fn(&Expression) -> bool>(
    expr: &Expression,
    base: &F,
) -> bool {
    if base(expr) {
        return true;
    }
    match expr {
        Expression::ArrowFunction { body, .. } => match body {
            ArrowBody::Expression(inner) => timers_scan_expr_deep(inner, base),
            ArrowBody::Block(block) => block
                .body
                .iter()
                .any(|stmt| timers_scan_statement_deep(stmt, base)),
        },
        Expression::Function { body, .. } => body
            .body
            .iter()
            .any(|stmt| timers_scan_statement_deep(stmt, base)),
        Expression::Call { .. }
        | Expression::OptionalCall { .. }
        | Expression::Member { .. }
        | Expression::OptionalMember { .. } => {
            let mut side_nodes: Vec<&Expression> = Vec::new();
            let mut current = expr;
            let mut first = true;
            loop {
                if !first && base(current) {
                    return true;
                }
                first = false;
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
            timers_scan_expr_deep(current, base)
                || side_nodes
                    .into_iter()
                    .rev()
                    .any(|node| timers_scan_expr_deep(node, base))
        }
        Expression::New {
            callee, arguments, ..
        } => {
            timers_scan_expr_deep(callee, base)
                || arguments.iter().any(|a| timers_scan_expr_deep(a, base))
        }
        Expression::Binary { left, right, .. } => {
            let mut right_nodes: Vec<&Expression> = vec![right.as_ref()];
            let mut current = left.as_ref();
            while let Expression::Binary { left, right, .. } = current {
                if base(current) {
                    return true;
                }
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            timers_scan_expr_deep(current, base)
                || right_nodes
                    .into_iter()
                    .rev()
                    .any(|node| timers_scan_expr_deep(node, base))
        }
        Expression::Assignment { left, right, .. } => {
            timers_scan_expr_deep(left, base) || timers_scan_expr_deep(right, base)
        }
        Expression::Unary { argument, .. }
        | Expression::Await(argument)
        | Expression::SpreadElement(argument) => timers_scan_expr_deep(argument, base),
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            timers_scan_expr_deep(test, base)
                || timers_scan_expr_deep(consequent, base)
                || timers_scan_expr_deep(alternate, base)
        }
        Expression::Yield {
            argument: Some(argument),
            ..
        } => timers_scan_expr_deep(argument, base),
        Expression::ArrayLiteral(elements) => elements
            .iter()
            .flatten()
            .any(|e| timers_scan_expr_deep(e, base)),
        Expression::TemplateLiteral { expressions, .. } => {
            expressions.iter().any(|e| timers_scan_expr_deep(e, base))
        }
        _ => false,
    }
}

/// bd-suwvw: statement-level twin of [`timers_scan_expr_deep`] — reuses the
/// shared control-flow statement recursion with the deep expression walker
/// as the predicate, and additionally enters function/class DECLARATION
/// bodies (the shared walker keeps those opaque; the timers scan must see
/// `function go() { tp.setTimeout(...) }`).
pub(super) fn timers_scan_statement_deep<F: Fn(&Expression) -> bool>(
    stmt: &Statement,
    base: &F,
) -> bool {
    match stmt {
        Statement::FunctionDeclaration(func) => func
            .body
            .body
            .iter()
            .any(|inner| timers_scan_statement_deep(inner, base)),
        Statement::ClassDeclaration(cls) => cls.body.iter().any(|method| {
            method
                .body
                .body
                .iter()
                .any(|inner| timers_scan_statement_deep(inner, base))
        }),
        Statement::Labeled(labeled) => timers_scan_statement_deep(&labeled.body, base),
        _ => path_statement_contains_usage(stmt, &|e| timers_scan_expr_deep(e, base)),
    }
}

/// bd-suwvw: copy the timers-family NUL-sentinels from the enclosing lookup
/// into a fresh function-body lookup, so the member call/read recognizers
/// keep working INSIDE function and arrow bodies (`(async () => {
/// tp.setTimeout(10) })()`). Scoped to the timers sentinels only — the other
/// module families keep their existing top-level-only recognition surface.
pub(super) fn seed_timers_module_alias_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(
        body_lookup,
        outer_lookup,
        &["\0timersmod\0", "\0timerspmod\0"],
    );
}

/// bd-fdqd4: retain authenticated zlib provenance in nested callbacks while
/// keeping the module object entirely lowering-only.
pub(super) fn seed_zlib_module_alias_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(body_lookup, outer_lookup, &["\0zlibmod\0"]);
    // Crypto shares the same immutable lowering-only alias lifetime: every
    // function-like scope that carries zlib provenance must also carry crypto
    // provenance, with the same lexical-shadow suppression below.
    seed_crypto_module_alias_sentinels(body_lookup, outer_lookup);
}

pub(super) fn suppress_zlib_module_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
) {
    binding_lookup.remove(&zlib_module_alias_sentinel(name));
    suppress_crypto_module_sentinel(binding_lookup, name);
}

pub(super) fn suppress_zlib_module_sentinels(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    names: &BTreeSet<String>,
) {
    for name in names {
        binding_lookup.remove(&zlib_module_alias_sentinel(name));
    }
    suppress_crypto_module_sentinels(binding_lookup, names);
}

/// Retain authenticated crypto-module provenance in nested callbacks. The
/// runtime values returned by `createHash`/`createCipheriv` are ordinary heap
/// objects, but the module alias itself remains lowering-only.
pub(super) fn seed_crypto_module_alias_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(
        body_lookup,
        outer_lookup,
        &["\0cryptomod\0", "\0cryptoobj\0"],
    );
}

pub(super) fn suppress_crypto_module_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
) {
    binding_lookup.remove(&crypto_module_alias_sentinel(name));
    binding_lookup.remove(&crypto_hash_object_alias_sentinel(name));
    binding_lookup.remove(&crypto_hmac_object_alias_sentinel(name));
    binding_lookup.remove(&crypto_cipher_object_alias_sentinel(name));
    // Buffer object authentication is intentionally not seeded into nested
    // function bodies, but every lexical-shadow path still removes a
    // scope-local sentinel before lowering the shadowed name.
    binding_lookup.remove(&buffer_object_alias_sentinel(name));
}

pub(super) fn suppress_crypto_module_sentinels(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    names: &BTreeSet<String>,
) {
    for name in names {
        suppress_crypto_module_sentinel(binding_lookup, name);
    }
}

/// Carry authenticated cluster provenance into nested functions. The facade
/// itself is a captured runtime binding, but the sentinel is still required so
/// lexical shadows suppress rather than spoof the pre-scan's finite surface.
pub(super) fn seed_cluster_module_alias_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(body_lookup, outer_lookup, &["\0clustermod\0"]);
}

pub(super) fn suppress_cluster_module_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
) {
    binding_lookup.remove(&cluster_module_alias_sentinel(name));
}

pub(super) fn suppress_cluster_module_sentinels(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    names: &BTreeSet<String>,
) {
    for name in names {
        suppress_cluster_module_sentinel(binding_lookup, name);
    }
}

/// Carry authenticated child-process facade provenance into nested functions.
/// The sentinel only authenticates the syntactic module receiver; every actual
/// call still emits and is gated by `RuntimeCapability::ProcessSpawn`.
pub(super) fn seed_child_process_module_alias_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(body_lookup, outer_lookup, &["\0child-process-mod\0"]);
}

pub(super) fn suppress_child_process_module_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
) {
    binding_lookup.remove(&child_process_module_alias_sentinel(name));
}

pub(super) fn suppress_child_process_module_sentinels(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    names: &BTreeSet<String>,
) {
    for name in names {
        suppress_child_process_module_sentinel(binding_lookup, name);
    }
}

/// bd-8u1t5: carry confirmed fs and fs/promises provenance into every fresh
/// function/method lookup. This makes the deep pre-scan actionable inside
/// callbacks, try/catch bodies, and promise arrows without creating a runtime
/// module object or widening the two existing fs capability classes.
pub(super) fn seed_fs_module_alias_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(
        body_lookup,
        outer_lookup,
        &[
            "\0fsmod\0",
            "\0fsnamed\0",
            "\0fsprommod\0",
            "\0fspromnamed\0",
        ],
    );
}

// ---------------------------------------------------------------------------
// Node `net` builtin recognition (bd-7qwej)
//
// The supported net slice is a finite lowering-only surface: exact static
// member calls on an unshadowed `require('net')` / `require('node:net')`
// receiver, or on a usage-confirmed alias of that receiver, lower directly to
// `builtin:Net*`. No module object is materialized. Computed/optional access,
// dynamic specifiers, unsupported exports, and bare possession therefore keep
// the ordinary fail-closed require behavior.

pub(super) fn is_net_module_specifier(specifier: &str) -> bool {
    specifier == "net" || specifier == "node:net"
}

pub(super) fn net_module_alias_sentinel(name: &str) -> String {
    format!("\0netmod\0{name}")
}

pub(super) fn suppress_net_module_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
) {
    binding_lookup.remove(&net_module_alias_sentinel(name));
    // The same lexical declaration shadows a same-named TLS alias sentinel.
    binding_lookup.remove(&tls_module_alias_sentinel(name));
    binding_lookup.remove(&http_module_alias_sentinel(name));
    binding_lookup.remove(&https_module_alias_sentinel(name));
    for capability in [
        "builtin:HttpCreateServer",
        "builtin:HttpGet",
        "builtin:HttpRequest",
        "builtin:HttpsGet",
        "builtin:HttpsRequest",
    ] {
        binding_lookup.remove(&http_named_import_sentinel(name, capability));
    }
}

pub(super) fn suppress_net_module_sentinels(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    names: &BTreeSet<String>,
) {
    for name in names {
        suppress_net_module_sentinel(binding_lookup, name);
    }
}

pub(super) fn seed_net_module_alias_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(
        body_lookup,
        outer_lookup,
        &["\0netmod\0", "\0httpmod\0", "\0httpsmod\0", "\0httpnamed\0"],
    );
}

pub(super) fn is_require_net_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [specifier]
        if well_formed_string_literal(specifier).is_some_and(is_net_module_specifier))
}

pub(super) fn net_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "isIP" => Some("builtin:NetIsIP"),
        "isIPv4" => Some("builtin:NetIsIPv4"),
        "isIPv6" => Some("builtin:NetIsIPv6"),
        "createServer" => Some("builtin:NetCreateServer"),
        "connect" => Some("builtin:NetConnect"),
        "createConnection" => Some("builtin:NetCreateConnection"),
        _ => None,
    }
}

pub(super) fn is_net_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&net_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => is_require_net_module_initializer(expr, binding_lookup),
        _ => false,
    }
}

pub(super) fn net_member_name<'a>(
    callee: &'a Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'a str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    if !is_net_module_object(object, binding_lookup) {
        return None;
    }
    well_formed_static_name(property)
}

pub(super) fn net_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    net_member_name(callee, binding_lookup).and_then(net_method_capability)
}

pub(super) fn net_socket_constructor_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    (net_member_name(callee, binding_lookup) == Some("Socket")).then_some("builtin:NetSocket")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LoweringOnlyModuleAliasSurface {
    Net,
    Http,
    HttpsExternal,
    HttpNamedCreateServer,
    HttpNamedRequest,
    Tls,
    Zlib,
    Crypto,
    CryptoHashObject,
    CryptoHmacObject,
    CryptoCipherObject,
    CryptoSignObject,
    CryptoVerifyObject,
    BufferObject,
    Cluster,
    ChildProcess,
    StreamConstructor,
    StreamPipeline,
    StreamPromises,
    EventEmitter,
    EventsOnce,
    EventsModule,
    UrlModule,
    UrlNamed,
}

impl LoweringOnlyModuleAliasSurface {
    pub(super) fn is_crypto_object(self) -> bool {
        matches!(
            self,
            Self::CryptoHashObject
                | Self::CryptoHmacObject
                | Self::CryptoCipherObject
                | Self::CryptoSignObject
                | Self::CryptoVerifyObject
        )
    }

    pub(super) fn is_authenticated_object(self) -> bool {
        self.is_crypto_object() || self == Self::BufferObject
    }
}

pub(super) fn module_alias_member_name<'a>(callee: &'a Expression, alias: &str) -> Option<&'a str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if name == alias) {
        return None;
    }
    well_formed_static_name(property)
}

pub(super) fn net_alias_member_name<'a>(callee: &'a Expression, alias: &str) -> Option<&'a str> {
    module_alias_member_name(callee, alias)
}

pub(super) fn tls_alias_member_name<'a>(
    expression: &'a Expression,
    alias: &str,
) -> Option<&'a str> {
    module_alias_member_name(expression, alias)
}

pub(super) fn is_tls_alias_call(expr: &Expression, alias: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, .. }
            if tls_alias_member_name(callee, alias)
                .is_some_and(|method| tls_method_capability(method).is_some()))
}

pub(super) fn is_tls_alias_constant_read(expr: &Expression, alias: &str) -> bool {
    tls_alias_member_name(expr, alias)
        .is_some_and(|property| tls_property_read_lowering(property).is_some())
}

pub(super) fn is_net_alias_usage(expr: &Expression, alias: &str) -> bool {
    match expr {
        Expression::Call { callee, .. } => net_alias_member_name(callee, alias)
            .is_some_and(|method| net_method_capability(method).is_some()),
        Expression::New { callee, .. } => net_alias_member_name(callee, alias) == Some("Socket"),
        Expression::Binary {
            operator: BinaryOperator::Instanceof,
            right,
            ..
        } => net_alias_member_name(right, alias) == Some("Socket"),
        _ => false,
    }
}

pub(super) fn is_http_alias_usage(expr: &Expression, alias: &str) -> bool {
    match expr {
        Expression::Call {
            callee, arguments, ..
        } => module_alias_member_name(callee, alias).is_some_and(|method| {
            http_method_capability(method).is_some()
                && (method == "createServer" || !arguments.is_empty())
        }),
        Expression::New { callee, .. } => module_alias_member_name(callee, alias) == Some("Agent"),
        Expression::Member { .. } => module_alias_member_name(expr, alias)
            .is_some_and(|property| http_property_capability(property).is_some()),
        _ => false,
    }
}

pub(super) fn is_https_external_alias_usage(expr: &Expression, alias: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, arguments, .. }
            if module_alias_member_name(callee, alias)
                .is_some_and(|method| https_external_method_capability(method).is_some())
                && !arguments.is_empty())
}

pub(super) fn is_http_named_alias_usage(
    expr: &Expression,
    alias: &str,
    allow_zero_arguments: bool,
) -> bool {
    matches!(expr,
        Expression::Call { callee, arguments, .. }
            if matches!(callee.as_ref(), Expression::Identifier(name) if name == alias)
                && (allow_zero_arguments || !arguments.is_empty()))
}

pub(super) fn is_module_alias_usage(
    expr: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    match surface {
        LoweringOnlyModuleAliasSurface::Net => is_net_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::Http => is_http_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::HttpsExternal => is_https_external_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::HttpNamedCreateServer => {
            is_http_named_alias_usage(expr, alias, true)
        }
        LoweringOnlyModuleAliasSurface::HttpNamedRequest => {
            is_http_named_alias_usage(expr, alias, false)
        }
        LoweringOnlyModuleAliasSurface::Tls => {
            is_tls_alias_call(expr, alias) || is_tls_alias_constant_read(expr, alias)
        }
        LoweringOnlyModuleAliasSurface::Zlib => is_zlib_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::Crypto => is_crypto_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::CryptoHashObject
        | LoweringOnlyModuleAliasSurface::CryptoHmacObject
        | LoweringOnlyModuleAliasSurface::CryptoCipherObject
        | LoweringOnlyModuleAliasSurface::CryptoSignObject
        | LoweringOnlyModuleAliasSurface::CryptoVerifyObject => {
            is_crypto_object_alias_usage(expr, alias, surface)
        }
        LoweringOnlyModuleAliasSurface::BufferObject => is_buffer_object_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::Cluster => is_cluster_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::ChildProcess => is_child_process_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::StreamConstructor => is_stream_constructor_use(expr, alias),
        LoweringOnlyModuleAliasSurface::StreamPipeline => {
            is_stream_pipeline_direct_call(expr, alias)
        }
        LoweringOnlyModuleAliasSurface::StreamPromises => {
            is_stream_promises_pipeline_call(expr, alias)
        }
        LoweringOnlyModuleAliasSurface::EventEmitter => is_event_emitter_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::EventsOnce => is_events_once_direct_call(expr, alias),
        LoweringOnlyModuleAliasSurface::EventsModule => {
            is_events_alias_capture_rejections_read(expr, alias)
                || is_events_alias_once_call(expr, alias)
        }
        LoweringOnlyModuleAliasSurface::UrlModule => is_url_module_alias_usage(expr, alias),
        LoweringOnlyModuleAliasSurface::UrlNamed => is_url_named_binding_usage(expr, alias),
    }
}

pub(super) fn net_pattern_binds_alias(pattern: &BindingPattern, alias: &str) -> bool {
    pattern.binding_names().contains(&alias)
}

pub(super) fn module_alias_binding_pattern_contains_unshadowed_usage(
    pattern: &BindingPattern,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    match pattern {
        BindingPattern::Identifier(_) => false,
        BindingPattern::ObjectPattern(properties) => properties.iter().any(|property| {
            (property.computed
                && module_alias_expr_contains_unshadowed_usage(&property.key, alias, surface))
                || module_alias_binding_pattern_contains_unshadowed_usage(
                    &property.value,
                    alias,
                    surface,
                )
        }),
        BindingPattern::ArrayPattern(elements) => elements.iter().flatten().any(|element| {
            module_alias_binding_pattern_contains_unshadowed_usage(element, alias, surface)
        }),
        BindingPattern::Rest(inner) => {
            module_alias_binding_pattern_contains_unshadowed_usage(inner, alias, surface)
        }
        BindingPattern::AssignmentPattern { left, right } => {
            module_alias_binding_pattern_contains_unshadowed_usage(left, alias, surface)
                || module_alias_expr_contains_unshadowed_usage(right, alias, surface)
        }
    }
}

pub(super) fn module_alias_binding_pattern_has_rejected_use(
    pattern: &BindingPattern,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    match pattern {
        BindingPattern::Identifier(_) => false,
        BindingPattern::ObjectPattern(properties) => properties.iter().any(|property| {
            (property.computed && module_alias_expr_has_rejected_use(&property.key, alias, surface))
                || module_alias_binding_pattern_has_rejected_use(&property.value, alias, surface)
        }),
        BindingPattern::ArrayPattern(elements) => elements
            .iter()
            .flatten()
            .any(|element| module_alias_binding_pattern_has_rejected_use(element, alias, surface)),
        BindingPattern::Rest(inner) => {
            module_alias_binding_pattern_has_rejected_use(inner, alias, surface)
        }
        BindingPattern::AssignmentPattern { left, right } => {
            module_alias_binding_pattern_has_rejected_use(left, alias, surface)
                || module_alias_expr_has_rejected_use(right, alias, surface)
        }
    }
}

pub(super) fn net_statement_hoists_var_alias(statement: &Statement, alias: &str) -> bool {
    match statement {
        Statement::VariableDeclaration(declaration)
            if declaration.kind == VariableDeclarationKind::Var =>
        {
            declaration
                .declarations
                .iter()
                .any(|declarator| net_pattern_binds_alias(&declarator.pattern, alias))
        }
        Statement::Block(block) => block
            .body
            .iter()
            .any(|inner| net_statement_hoists_var_alias(inner, alias)),
        Statement::If(if_statement) => {
            net_statement_hoists_var_alias(&if_statement.consequent, alias)
                || if_statement
                    .alternate
                    .as_deref()
                    .is_some_and(|alternate| net_statement_hoists_var_alias(alternate, alias))
        }
        Statement::For(for_statement) => {
            for_statement
                .init
                .as_deref()
                .is_some_and(|init| net_statement_hoists_var_alias(init, alias))
                || net_statement_hoists_var_alias(&for_statement.body, alias)
        }
        Statement::ForIn(for_statement) => {
            (for_statement.binding_kind == Some(VariableDeclarationKind::Var)
                && net_pattern_binds_alias(&for_statement.binding, alias))
                || net_statement_hoists_var_alias(&for_statement.body, alias)
        }
        Statement::ForOf(for_statement) => {
            (for_statement.binding_kind == Some(VariableDeclarationKind::Var)
                && net_pattern_binds_alias(&for_statement.binding, alias))
                || net_statement_hoists_var_alias(&for_statement.body, alias)
        }
        Statement::While(while_statement) => {
            net_statement_hoists_var_alias(&while_statement.body, alias)
        }
        Statement::DoWhile(do_while_statement) => {
            net_statement_hoists_var_alias(&do_while_statement.body, alias)
        }
        Statement::TryCatch(try_statement) => {
            try_statement
                .block
                .body
                .iter()
                .any(|inner| net_statement_hoists_var_alias(inner, alias))
                || try_statement.handler.as_ref().is_some_and(|handler| {
                    handler
                        .body
                        .body
                        .iter()
                        .any(|inner| net_statement_hoists_var_alias(inner, alias))
                })
                || try_statement.finalizer.as_ref().is_some_and(|finalizer| {
                    finalizer
                        .body
                        .iter()
                        .any(|inner| net_statement_hoists_var_alias(inner, alias))
                })
        }
        Statement::Switch(switch_statement) => switch_statement.cases.iter().any(|case| {
            case.consequent
                .iter()
                .any(|inner| net_statement_hoists_var_alias(inner, alias))
        }),
        Statement::Labeled(labeled) => net_statement_hoists_var_alias(&labeled.body, alias),
        // Nested function/class declarations introduce distinct function
        // scopes, so their `var` declarations do not hoist into this one.
        Statement::FunctionDeclaration(_) | Statement::ClassDeclaration(_) => false,
        _ => false,
    }
}

pub(super) fn net_function_scope_shadows_alias(
    name: Option<&str>,
    params: &[FunctionParam],
    body: &[Statement],
    alias: &str,
) -> bool {
    name == Some(alias)
        || params
            .iter()
            .any(|param| net_pattern_binds_alias(&param.pattern, alias))
        || direct_lexical_binding_names(body).contains(alias)
        || body
            .iter()
            .any(|statement| net_statement_hoists_var_alias(statement, alias))
}

pub(super) fn crypto_object_params_have_outer_alias_use(
    name: Option<&str>,
    params: &[FunctionParam],
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    if name == Some(alias)
        || params
            .iter()
            .any(|param| net_pattern_binds_alias(&param.pattern, alias))
    {
        return false;
    }
    params.iter().any(|param| {
        module_alias_binding_pattern_contains_unshadowed_usage(&param.pattern, alias, surface)
            || module_alias_binding_pattern_has_rejected_use(&param.pattern, alias, surface)
    })
}

pub(super) fn crypto_object_body_has_outer_alias_use(
    name: Option<&str>,
    params: &[FunctionParam],
    body: &[Statement],
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    !net_function_scope_shadows_alias(name, params, body, alias)
        && body.iter().any(|statement| {
            module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
                || module_alias_statement_has_rejected_use(statement, alias, surface)
        })
}

pub(super) fn module_alias_expr_contains_unshadowed_usage(
    expr: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    if is_module_alias_usage(expr, alias, surface) {
        return true;
    }
    match expr {
        Expression::ArrowFunction { params, body, .. } => {
            if params
                .iter()
                .any(|param| net_pattern_binds_alias(&param.pattern, alias))
            {
                return false;
            }
            if surface.is_authenticated_object() {
                return params.iter().any(|param| {
                    module_alias_binding_pattern_contains_unshadowed_usage(
                        &param.pattern,
                        alias,
                        surface,
                    ) || module_alias_binding_pattern_has_rejected_use(
                        &param.pattern,
                        alias,
                        surface,
                    )
                }) || match body {
                    ArrowBody::Expression(inner) => {
                        module_alias_expr_contains_unshadowed_usage(inner, alias, surface)
                            || module_alias_expr_has_rejected_use(inner, alias, surface)
                    }
                    ArrowBody::Block(block) => block.body.iter().any(|statement| {
                        module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
                            || module_alias_statement_has_rejected_use(statement, alias, surface)
                    }),
                };
            }
            params.iter().any(|param| {
                module_alias_binding_pattern_contains_unshadowed_usage(
                    &param.pattern,
                    alias,
                    surface,
                )
            }) || match body {
                ArrowBody::Expression(inner) => {
                    module_alias_expr_contains_unshadowed_usage(inner, alias, surface)
                }
                ArrowBody::Block(block) => {
                    if net_function_scope_shadows_alias(None, params, &block.body, alias) {
                        return false;
                    }
                    block.body.iter().any(|statement| {
                        module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
                    })
                }
            }
        }
        Expression::Function {
            name, params, body, ..
        } => {
            !net_function_scope_shadows_alias(name.as_deref(), params, &body.body, alias)
                && (params.iter().any(|param| {
                    module_alias_binding_pattern_contains_unshadowed_usage(
                        &param.pattern,
                        alias,
                        surface,
                    )
                }) || body.body.iter().any(|statement| {
                    module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
                }))
        }
        Expression::Call { .. }
        | Expression::OptionalCall { .. }
        | Expression::Member { .. }
        | Expression::OptionalMember { .. } => {
            let mut side_nodes: Vec<&Expression> = Vec::new();
            let mut current = expr;
            let mut first = true;
            loop {
                if !first && is_module_alias_usage(current, alias, surface) {
                    return true;
                }
                first = false;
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
            module_alias_expr_contains_unshadowed_usage(current, alias, surface)
                || side_nodes
                    .into_iter()
                    .rev()
                    .any(|node| module_alias_expr_contains_unshadowed_usage(node, alias, surface))
        }
        Expression::New {
            callee, arguments, ..
        } => {
            module_alias_expr_contains_unshadowed_usage(callee, alias, surface)
                || arguments.iter().any(|argument| {
                    module_alias_expr_contains_unshadowed_usage(argument, alias, surface)
                })
        }
        Expression::Binary { left, right, .. } => {
            let mut right_nodes: Vec<&Expression> = vec![right.as_ref()];
            let mut current = left.as_ref();
            while let Expression::Binary { left, right, .. } = current {
                if is_module_alias_usage(current, alias, surface) {
                    return true;
                }
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            module_alias_expr_contains_unshadowed_usage(current, alias, surface)
                || right_nodes
                    .into_iter()
                    .rev()
                    .any(|node| module_alias_expr_contains_unshadowed_usage(node, alias, surface))
        }
        Expression::Assignment { left, right, .. } => {
            module_alias_expr_contains_unshadowed_usage(left, alias, surface)
                || module_alias_expr_contains_unshadowed_usage(right, alias, surface)
        }
        Expression::Unary { argument, .. }
        | Expression::Await(argument)
        | Expression::SpreadElement(argument) => {
            module_alias_expr_contains_unshadowed_usage(argument, alias, surface)
        }
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            module_alias_expr_contains_unshadowed_usage(test, alias, surface)
                || module_alias_expr_contains_unshadowed_usage(consequent, alias, surface)
                || module_alias_expr_contains_unshadowed_usage(alternate, alias, surface)
        }
        Expression::Yield {
            argument: Some(argument),
            ..
        } => module_alias_expr_contains_unshadowed_usage(argument, alias, surface),
        Expression::ArrayLiteral(elements) => elements
            .iter()
            .flatten()
            .any(|element| module_alias_expr_contains_unshadowed_usage(element, alias, surface)),
        Expression::ObjectLiteral(properties) => properties.iter().any(|property| {
            (property.computed
                && module_alias_expr_contains_unshadowed_usage(&property.key, alias, surface))
                || module_alias_expr_contains_unshadowed_usage(&property.value, alias, surface)
        }),
        Expression::TemplateLiteral { expressions, .. } => expressions.iter().any(|expression| {
            module_alias_expr_contains_unshadowed_usage(expression, alias, surface)
        }),
        Expression::ClassExpression {
            name,
            super_class,
            body,
            ..
        } => {
            if surface.is_authenticated_object()
                && name.as_deref() != Some(alias)
                && body.iter().any(|method| {
                    !net_function_scope_shadows_alias(
                        None,
                        &method.params,
                        &method.body.body,
                        alias,
                    ) && (method.params.iter().any(|param| {
                        module_alias_binding_pattern_contains_unshadowed_usage(
                            &param.pattern,
                            alias,
                            surface,
                        ) || module_alias_binding_pattern_has_rejected_use(
                            &param.pattern,
                            alias,
                            surface,
                        )
                    }) || method.body.body.iter().any(|statement| {
                        module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
                            || module_alias_statement_has_rejected_use(statement, alias, surface)
                    }))
                })
            {
                return true;
            }
            super_class.as_deref().is_some_and(|super_class| {
                is_event_emitter_heritage(super_class, alias, surface)
                    || module_alias_expr_contains_unshadowed_usage(super_class, alias, surface)
            }) || (name.as_deref() != Some(alias)
                && body.iter().any(|method| {
                    (method.computed
                        && module_alias_expr_contains_unshadowed_usage(&method.key, alias, surface))
                        || (!net_function_scope_shadows_alias(
                            None,
                            &method.params,
                            &method.body.body,
                            alias,
                        ) && (method.params.iter().any(|param| {
                            module_alias_binding_pattern_contains_unshadowed_usage(
                                &param.pattern,
                                alias,
                                surface,
                            )
                        }) || method.body.body.iter().any(|statement| {
                            module_alias_statement_contains_unshadowed_usage(
                                statement, alias, surface,
                            )
                        })))
                }))
        }
        _ => false,
    }
}

/// True when an assignment/delete/update target mutates the lowering-only
/// module alias itself. Reads from real values returned by an accepted builtin
/// remain ordinary JavaScript (`tls.rootCertificates[0] = value` is not a
/// module-object mutation), but writing `tls.rootCertificates` or `tls.connect`
/// must keep the ambient `require` denial intact.
pub(super) fn module_alias_write_target_has_rejected_use(
    target: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    match target {
        Expression::Identifier(name) => name == alias,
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
            module_alias_member_name(target, alias).is_some()
                || (surface == LoweringOnlyModuleAliasSurface::Zlib
                    && module_alias_expr_contains_unshadowed_usage(target, alias, surface))
                || (surface == LoweringOnlyModuleAliasSurface::Crypto
                    && module_alias_expr_contains_unshadowed_usage(target, alias, surface))
                || (surface.is_authenticated_object()
                    && module_alias_expr_contains_unshadowed_usage(target, alias, surface))
                || (surface == LoweringOnlyModuleAliasSurface::Cluster
                    && module_alias_expr_contains_unshadowed_usage(target, alias, surface))
                || module_alias_expr_has_rejected_use(object, alias, surface)
                || (*computed && module_alias_expr_has_rejected_use(property, alias, surface))
        }
        _ => module_alias_expr_has_rejected_use(target, alias, surface),
    }
}

/// True when an unshadowed alias occurrence is used outside the finite static
/// surface selected by `surface`. An accepted call/read consumes its receiver
/// here (so the module identifier is not mistaken for a bare escape), but call
/// arguments and write targets are still scanned.
pub(super) fn module_alias_expr_has_rejected_use(
    expr: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    if surface.is_crypto_object()
        && let Some(rejected) =
            crypto_object_alias_closed_result_call_rejected_use(expr, alias, surface)
    {
        return rejected;
    }
    match expr {
        Expression::Identifier(name) => name == alias,
        Expression::Call { .. }
            if surface == LoweringOnlyModuleAliasSurface::Cluster
                && is_discarded_cluster_listener_registration(expr, alias) =>
        {
            true
        }
        // bd-zco6t: passing the confirmed Buffer alias into the numeric fd
        // read/write (`fs.readSync(fd, buf, ...)` / `fs.writeSync(fd, buf)`)
        // is an engine-consumed use, not an escape: the fd dispatch mutates
        // or reads the bytes in place and never observes or re-exposes the
        // object. This acceptance is syntactic only — the flow layer remains
        // the enforcement point. BufferObject is preserved through the
        // generic GetProperty/CallMethod invalidation (so intervening
        // `fs.*` / `console.log` keep the engine receiver for
        // `buf.toString`); StoreBinding of a new value still overwrites.
        // A rewritten `builtin:BufferObjectToString` whose receiver is not
        // BufferObject takes the fail-closed TopSecret arm.
        Expression::Call {
            callee, arguments, ..
        } if surface == LoweringOnlyModuleAliasSurface::BufferObject
            && matches!(
                callee.as_ref(),
                Expression::Member {
                    object,
                    property,
                    computed: false,
                    ..
                } if matches!(
                    object.as_ref(),
                    Expression::Identifier(receiver) if receiver != alias
                ) && matches!(
                    well_formed_static_name(property),
                    Some("readSync" | "writeSync")
                )
            ) =>
        {
            arguments.iter().any(|argument| {
                !matches!(argument, Expression::Identifier(name) if name == alias)
                    && module_alias_expr_has_rejected_use(argument, alias, surface)
            })
        }
        Expression::Call {
            callee, arguments, ..
        } if surface == LoweringOnlyModuleAliasSurface::EventEmitter
            && matches!(callee.as_ref(), Expression::Identifier(name) if name == alias) =>
        {
            arguments
                .iter()
                .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Expression::Call {
            callee, arguments, ..
        } if match surface {
            LoweringOnlyModuleAliasSurface::Net => net_alias_member_name(callee, alias)
                .is_some_and(|method| net_method_capability(method).is_some()),
            LoweringOnlyModuleAliasSurface::Http => module_alias_member_name(callee, alias)
                .is_some_and(|method| {
                    http_method_capability(method).is_some()
                        && (method == "createServer" || !arguments.is_empty())
                }),
            LoweringOnlyModuleAliasSurface::HttpsExternal => {
                module_alias_member_name(callee, alias)
                    .is_some_and(|method| https_external_method_capability(method).is_some())
                    && !arguments.is_empty()
            }
            LoweringOnlyModuleAliasSurface::HttpNamedCreateServer => {
                is_http_named_alias_usage(expr, alias, true)
            }
            LoweringOnlyModuleAliasSurface::HttpNamedRequest => {
                is_http_named_alias_usage(expr, alias, false)
            }
            LoweringOnlyModuleAliasSurface::Tls => is_tls_alias_call(expr, alias),
            LoweringOnlyModuleAliasSurface::Zlib => module_alias_member_name(callee, alias)
                .is_some_and(|method| zlib_method_capability(method).is_some()),
            LoweringOnlyModuleAliasSurface::Crypto => module_alias_member_name(callee, alias)
                .is_some_and(|method| crypto_method_call_capability(method, arguments).is_some()),
            LoweringOnlyModuleAliasSurface::CryptoHashObject
            | LoweringOnlyModuleAliasSurface::CryptoHmacObject
            | LoweringOnlyModuleAliasSurface::CryptoCipherObject
            | LoweringOnlyModuleAliasSurface::CryptoSignObject
            | LoweringOnlyModuleAliasSurface::CryptoVerifyObject => {
                is_crypto_object_alias_usage(expr, alias, surface)
            }
            LoweringOnlyModuleAliasSurface::BufferObject => {
                is_buffer_object_alias_usage(expr, alias)
            }
            LoweringOnlyModuleAliasSurface::Cluster => module_alias_member_name(callee, alias)
                .is_some_and(|method| {
                    cluster_method_is_supported(method) && !matches!(method, "on" | "once")
                }),
            LoweringOnlyModuleAliasSurface::ChildProcess => {
                is_child_process_alias_usage(expr, alias)
            }
            LoweringOnlyModuleAliasSurface::StreamConstructor => false,
            LoweringOnlyModuleAliasSurface::StreamPipeline => {
                is_stream_pipeline_direct_call(expr, alias)
            }
            LoweringOnlyModuleAliasSurface::StreamPromises => {
                is_stream_promises_pipeline_call(expr, alias)
            }
            LoweringOnlyModuleAliasSurface::EventEmitter => false,
            LoweringOnlyModuleAliasSurface::EventsOnce => is_events_once_direct_call(expr, alias),
            LoweringOnlyModuleAliasSurface::EventsModule => is_events_alias_once_call(expr, alias),
            LoweringOnlyModuleAliasSurface::UrlModule => is_url_module_alias_usage(expr, alias),
            LoweringOnlyModuleAliasSurface::UrlNamed => is_url_named_binding_usage(expr, alias),
        } =>
        {
            is_discarded_crypto_identity_call(expr, alias, surface)
                || arguments
                    .iter()
                    .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Expression::New {
            callee, arguments, ..
        } if surface == LoweringOnlyModuleAliasSurface::Net
            && net_alias_member_name(callee, alias) == Some("Socket") =>
        {
            arguments
                .iter()
                .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Expression::New {
            callee, arguments, ..
        } if surface == LoweringOnlyModuleAliasSurface::Http
            && module_alias_member_name(callee, alias) == Some("Agent") =>
        {
            arguments
                .iter()
                .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Expression::New {
            callee, arguments, ..
        } if surface == LoweringOnlyModuleAliasSurface::StreamConstructor
            && matches!(callee.as_ref(), Expression::Identifier(name) if name == alias) =>
        {
            arguments
                .iter()
                .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Expression::New { arguments, .. }
            if surface == LoweringOnlyModuleAliasSurface::EventEmitter
                && is_event_emitter_usage(expr, alias) =>
        {
            arguments
                .iter()
                .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Expression::Binary {
            operator: BinaryOperator::Instanceof,
            left,
            right,
        } if surface == LoweringOnlyModuleAliasSurface::Cluster
            && matches!(left.as_ref(), Expression::Identifier(name) if name == alias) =>
        {
            module_alias_expr_has_rejected_use(right, alias, surface)
        }
        Expression::Binary {
            operator: BinaryOperator::Instanceof,
            left,
            right,
        } if surface == LoweringOnlyModuleAliasSurface::EventEmitter
            && matches!(right.as_ref(), Expression::Identifier(name) if name == alias) =>
        {
            module_alias_expr_has_rejected_use(left, alias, surface)
        }
        Expression::Binary {
            operator: BinaryOperator::StrictEqual | BinaryOperator::StrictNotEqual,
            left,
            right,
        } if surface == LoweringOnlyModuleAliasSurface::EventEmitter
            && matches!(left.as_ref(), Expression::Identifier(name) if name == alias) =>
        {
            !matches!(right.as_ref(), Expression::Identifier(name) if name == alias)
                && module_alias_expr_has_rejected_use(right, alias, surface)
        }
        Expression::Binary {
            operator: BinaryOperator::StrictEqual | BinaryOperator::StrictNotEqual,
            left,
            right,
        } if surface == LoweringOnlyModuleAliasSurface::EventEmitter
            && matches!(right.as_ref(), Expression::Identifier(name) if name == alias) =>
        {
            module_alias_expr_has_rejected_use(left, alias, surface)
        }
        Expression::Binary {
            operator: BinaryOperator::Instanceof,
            left,
            right,
        } if surface == LoweringOnlyModuleAliasSurface::Net
            && net_alias_member_name(right, alias) == Some("Socket") =>
        {
            module_alias_expr_has_rejected_use(left, alias, surface)
        }
        Expression::Member { .. }
            if surface == LoweringOnlyModuleAliasSurface::Tls
                && is_tls_alias_constant_read(expr, alias) =>
        {
            false
        }
        Expression::Member { .. }
            if surface == LoweringOnlyModuleAliasSurface::Zlib
                && module_alias_member_name(expr, alias) == Some("constants") =>
        {
            false
        }
        Expression::Member { .. }
            if surface == LoweringOnlyModuleAliasSurface::Crypto
                && module_alias_member_name(expr, alias) == Some("constants") =>
        {
            false
        }
        Expression::Member { .. }
            if surface == LoweringOnlyModuleAliasSurface::Http
                && module_alias_member_name(expr, alias)
                    .is_some_and(|property| http_property_capability(property).is_some()) =>
        {
            false
        }
        Expression::Member { .. }
            if surface == LoweringOnlyModuleAliasSurface::Cluster
                && module_alias_member_name(expr, alias)
                    .is_some_and(cluster_property_is_supported) =>
        {
            false
        }
        Expression::Member { .. }
            if matches!(
                surface,
                LoweringOnlyModuleAliasSurface::EventEmitter
                    | LoweringOnlyModuleAliasSurface::EventsModule
            ) && is_module_alias_usage(expr, alias, surface) =>
        {
            false
        }
        Expression::Unary {
            operator: UnaryOperator::Typeof,
            argument,
        } if surface == LoweringOnlyModuleAliasSurface::EventEmitter
            && matches!(argument.as_ref(), Expression::Identifier(name) if name == alias) =>
        {
            false
        }
        Expression::ArrowFunction { params, body, .. } => {
            if params
                .iter()
                .any(|param| net_pattern_binds_alias(&param.pattern, alias))
            {
                return false;
            }
            if surface.is_authenticated_object() {
                return params.iter().any(|param| {
                    module_alias_binding_pattern_contains_unshadowed_usage(
                        &param.pattern,
                        alias,
                        surface,
                    ) || module_alias_binding_pattern_has_rejected_use(
                        &param.pattern,
                        alias,
                        surface,
                    )
                }) || match body {
                    ArrowBody::Expression(inner) => {
                        module_alias_expr_contains_unshadowed_usage(inner, alias, surface)
                            || module_alias_expr_has_rejected_use(inner, alias, surface)
                    }
                    ArrowBody::Block(block) => {
                        if net_function_scope_shadows_alias(None, params, &block.body, alias) {
                            false
                        } else {
                            block.body.iter().any(|statement| {
                                module_alias_statement_contains_unshadowed_usage(
                                    statement, alias, surface,
                                ) || module_alias_statement_has_rejected_use(
                                    statement, alias, surface,
                                )
                            })
                        }
                    }
                };
            }
            params.iter().any(|param| {
                module_alias_binding_pattern_has_rejected_use(&param.pattern, alias, surface)
            }) || match body {
                ArrowBody::Expression(inner) => {
                    module_alias_expr_has_rejected_use(inner, alias, surface)
                }
                ArrowBody::Block(block) => {
                    if net_function_scope_shadows_alias(None, params, &block.body, alias) {
                        false
                    } else {
                        block.body.iter().any(|statement| {
                            module_alias_statement_has_rejected_use(statement, alias, surface)
                        })
                    }
                }
            }
        }
        Expression::Function {
            name, params, body, ..
        } => {
            let unshadowed =
                !net_function_scope_shadows_alias(name.as_deref(), params, &body.body, alias);
            if surface.is_authenticated_object() {
                return crypto_object_params_have_outer_alias_use(
                    name.as_deref(),
                    params,
                    alias,
                    surface,
                ) || crypto_object_body_has_outer_alias_use(
                    name.as_deref(),
                    params,
                    &body.body,
                    alias,
                    surface,
                );
            }
            unshadowed
                && (params.iter().any(|param| {
                    module_alias_binding_pattern_has_rejected_use(&param.pattern, alias, surface)
                }) || body.body.iter().any(|statement| {
                    module_alias_statement_has_rejected_use(statement, alias, surface)
                }))
        }
        Expression::Call { .. }
        | Expression::OptionalCall { .. }
        | Expression::Member { .. }
        | Expression::OptionalMember { .. } => {
            let mut side_nodes: Vec<&Expression> = Vec::new();
            let mut current = expr;
            let mut first = true;
            loop {
                if !first {
                    let may_match_special_arm = match current {
                        Expression::Call { callee, .. } => {
                            matches!(callee.as_ref(), Expression::Identifier(_))
                                || matches!(
                                    callee.as_ref(),
                                    Expression::Member { object, property, .. }
                                        if matches!(object.as_ref(), Expression::Identifier(_))
                                            || matches!(
                                                object.as_ref(),
                                                Expression::Member { object: inner, .. }
                                                    if matches!(inner.as_ref(), Expression::Identifier(_))
                                            )
                                            || (surface.is_crypto_object()
                                                && well_formed_static_name(property) == Some("digest"))
                                )
                        }
                        Expression::Member { object, .. } => {
                            matches!(object.as_ref(), Expression::Identifier(_))
                                || matches!(
                                    object.as_ref(),
                                    Expression::Member { object: inner, .. }
                                        if matches!(inner.as_ref(), Expression::Identifier(_))
                                )
                        }
                        _ => false,
                    };
                    if may_match_special_arm {
                        break;
                    }
                }
                first = false;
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
            module_alias_expr_has_rejected_use(current, alias, surface)
                || side_nodes
                    .into_iter()
                    .rev()
                    .any(|node| module_alias_expr_has_rejected_use(node, alias, surface))
        }
        Expression::New {
            callee, arguments, ..
        } => {
            module_alias_expr_has_rejected_use(callee, alias, surface)
                || arguments
                    .iter()
                    .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Expression::Binary { left, right, .. } => {
            let mut right_nodes: Vec<&Expression> = vec![right.as_ref()];
            let mut current = left.as_ref();
            while let Expression::Binary {
                operator,
                left,
                right,
            } = current
            {
                if matches!(
                    operator,
                    BinaryOperator::Instanceof
                        | BinaryOperator::StrictEqual
                        | BinaryOperator::StrictNotEqual
                ) {
                    break;
                }
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            module_alias_expr_has_rejected_use(current, alias, surface)
                || right_nodes
                    .into_iter()
                    .rev()
                    .any(|node| module_alias_expr_has_rejected_use(node, alias, surface))
        }
        Expression::Assignment { left, right, .. } => {
            module_alias_write_target_has_rejected_use(left, alias, surface)
                || module_alias_expr_has_rejected_use(right, alias, surface)
        }
        Expression::Unary {
            operator: UnaryOperator::Delete | UnaryOperator::StrictDelete,
            argument,
        } => module_alias_write_target_has_rejected_use(argument, alias, surface),
        Expression::Unary { argument, .. }
        | Expression::Await(argument)
        | Expression::SpreadElement(argument) => {
            module_alias_expr_has_rejected_use(argument, alias, surface)
        }
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            module_alias_expr_has_rejected_use(test, alias, surface)
                || module_alias_expr_has_rejected_use(consequent, alias, surface)
                || module_alias_expr_has_rejected_use(alternate, alias, surface)
        }
        Expression::Yield {
            argument: Some(argument),
            ..
        } => module_alias_expr_has_rejected_use(argument, alias, surface),
        Expression::ArrayLiteral(elements) => elements
            .iter()
            .flatten()
            .any(|element| module_alias_expr_has_rejected_use(element, alias, surface)),
        Expression::ObjectLiteral(properties) => properties.iter().any(|property| {
            (property.computed && module_alias_expr_has_rejected_use(&property.key, alias, surface))
                || module_alias_expr_has_rejected_use(&property.value, alias, surface)
        }),
        Expression::TemplateLiteral { expressions, .. } => expressions
            .iter()
            .any(|expression| module_alias_expr_has_rejected_use(expression, alias, surface)),
        Expression::ClassExpression {
            name,
            super_class,
            body,
            ..
        } => {
            if surface.is_authenticated_object()
                && name.as_deref() != Some(alias)
                && body.iter().any(|method| {
                    crypto_object_params_have_outer_alias_use(None, &method.params, alias, surface)
                        || crypto_object_body_has_outer_alias_use(
                            None,
                            &method.params,
                            &method.body.body,
                            alias,
                            surface,
                        )
                })
            {
                return true;
            }
            super_class.as_deref().is_some_and(|super_class| {
                !is_event_emitter_heritage(super_class, alias, surface)
                    && module_alias_expr_has_rejected_use(super_class, alias, surface)
            }) || (name.as_deref() != Some(alias)
                && body.iter().any(|method| {
                    (method.computed
                        && module_alias_expr_has_rejected_use(&method.key, alias, surface))
                        || (!net_function_scope_shadows_alias(
                            None,
                            &method.params,
                            &method.body.body,
                            alias,
                        ) && (method.params.iter().any(|param| {
                            module_alias_binding_pattern_has_rejected_use(
                                &param.pattern,
                                alias,
                                surface,
                            )
                        }) || method.body.body.iter().any(|statement| {
                            module_alias_statement_has_rejected_use(statement, alias, surface)
                        })))
                }))
        }
        _ => false,
    }
}

pub(super) fn module_alias_statement_contains_unshadowed_usage(
    statement: &Statement,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    match statement {
        Statement::Expression(expression) => {
            module_alias_expr_contains_unshadowed_usage(&expression.expression, alias, surface)
        }
        Statement::VariableDeclaration(declaration) => {
            declaration.declarations.iter().any(|declarator| {
                !net_pattern_binds_alias(&declarator.pattern, alias)
                    && (module_alias_binding_pattern_contains_unshadowed_usage(
                        &declarator.pattern,
                        alias,
                        surface,
                    ) || declarator.initializer.as_ref().is_some_and(|initializer| {
                        module_alias_expr_contains_unshadowed_usage(initializer, alias, surface)
                    }))
            })
        }
        Statement::Block(block) => {
            if direct_lexical_binding_names(&block.body).contains(alias) {
                return false;
            }
            block.body.iter().any(|inner| {
                module_alias_statement_contains_unshadowed_usage(inner, alias, surface)
            })
        }
        Statement::FunctionDeclaration(function) => {
            !net_function_scope_shadows_alias(
                function.name.as_deref(),
                &function.params,
                &function.body.body,
                alias,
            ) && (function.params.iter().any(|param| {
                module_alias_binding_pattern_contains_unshadowed_usage(
                    &param.pattern,
                    alias,
                    surface,
                )
            }) || function.body.body.iter().any(|inner| {
                module_alias_statement_contains_unshadowed_usage(inner, alias, surface)
            }))
        }
        Statement::ClassDeclaration(class) => {
            class.super_class.as_deref().is_some_and(|super_class| {
                is_event_emitter_heritage(super_class, alias, surface)
                    || module_alias_expr_contains_unshadowed_usage(super_class, alias, surface)
            }) || (class.name.as_deref() != Some(alias)
                && class.body.iter().any(|method| {
                    (method.computed
                        && module_alias_expr_contains_unshadowed_usage(&method.key, alias, surface))
                        || (!net_function_scope_shadows_alias(
                            None,
                            &method.params,
                            &method.body.body,
                            alias,
                        ) && (method.params.iter().any(|param| {
                            module_alias_binding_pattern_contains_unshadowed_usage(
                                &param.pattern,
                                alias,
                                surface,
                            )
                        }) || method.body.body.iter().any(|inner| {
                            module_alias_statement_contains_unshadowed_usage(inner, alias, surface)
                        })))
                }))
        }
        Statement::If(if_statement) => {
            module_alias_expr_contains_unshadowed_usage(&if_statement.condition, alias, surface)
                || module_alias_statement_contains_unshadowed_usage(
                    &if_statement.consequent,
                    alias,
                    surface,
                )
                || if_statement.alternate.as_deref().is_some_and(|alternate| {
                    module_alias_statement_contains_unshadowed_usage(alternate, alias, surface)
                })
        }
        Statement::For(for_statement) => {
            let init_shadows = for_statement.init.as_deref().is_some_and(|initializer| {
                direct_lexical_binding_names(std::slice::from_ref(initializer)).contains(alias)
                    || net_statement_hoists_var_alias(initializer, alias)
            });
            if init_shadows {
                return false;
            }
            for_statement.init.as_deref().is_some_and(|initializer| {
                module_alias_statement_contains_unshadowed_usage(initializer, alias, surface)
            }) || for_statement.condition.as_ref().is_some_and(|condition| {
                module_alias_expr_contains_unshadowed_usage(condition, alias, surface)
            }) || for_statement.update.as_ref().is_some_and(|update| {
                module_alias_expr_contains_unshadowed_usage(update, alias, surface)
            }) || module_alias_statement_contains_unshadowed_usage(
                &for_statement.body,
                alias,
                surface,
            )
        }
        Statement::ForIn(for_statement) => {
            if net_pattern_binds_alias(&for_statement.binding, alias) {
                return for_statement.binding_kind.is_none();
            }
            module_alias_binding_pattern_contains_unshadowed_usage(
                &for_statement.binding,
                alias,
                surface,
            ) || module_alias_expr_contains_unshadowed_usage(&for_statement.object, alias, surface)
                || module_alias_statement_contains_unshadowed_usage(
                    &for_statement.body,
                    alias,
                    surface,
                )
        }
        Statement::ForOf(for_statement) => {
            if net_pattern_binds_alias(&for_statement.binding, alias) {
                return for_statement.binding_kind.is_none();
            }
            module_alias_binding_pattern_contains_unshadowed_usage(
                &for_statement.binding,
                alias,
                surface,
            ) || module_alias_expr_contains_unshadowed_usage(
                &for_statement.iterable,
                alias,
                surface,
            ) || module_alias_statement_contains_unshadowed_usage(
                &for_statement.body,
                alias,
                surface,
            )
        }
        Statement::While(while_statement) => {
            module_alias_expr_contains_unshadowed_usage(&while_statement.condition, alias, surface)
                || module_alias_statement_contains_unshadowed_usage(
                    &while_statement.body,
                    alias,
                    surface,
                )
        }
        Statement::DoWhile(do_while_statement) => {
            module_alias_expr_contains_unshadowed_usage(
                &do_while_statement.condition,
                alias,
                surface,
            ) || module_alias_statement_contains_unshadowed_usage(
                &do_while_statement.body,
                alias,
                surface,
            )
        }
        Statement::Return(return_statement) => {
            return_statement.argument.as_ref().is_some_and(|argument| {
                module_alias_expr_contains_unshadowed_usage(argument, alias, surface)
            })
        }
        Statement::Throw(throw_statement) => {
            module_alias_expr_contains_unshadowed_usage(&throw_statement.argument, alias, surface)
        }
        Statement::TryCatch(try_statement) => {
            let try_uses = module_alias_statement_contains_unshadowed_usage(
                &Statement::Block(try_statement.block.clone()),
                alias,
                surface,
            );
            let catch_uses = try_statement.handler.as_ref().is_some_and(|handler| {
                handler.parameter.as_deref() != Some(alias)
                    && module_alias_statement_contains_unshadowed_usage(
                        &Statement::Block(handler.body.clone()),
                        alias,
                        surface,
                    )
            });
            let finally_uses = try_statement.finalizer.as_ref().is_some_and(|finalizer| {
                module_alias_statement_contains_unshadowed_usage(
                    &Statement::Block(finalizer.clone()),
                    alias,
                    surface,
                )
            });
            try_uses || catch_uses || finally_uses
        }
        Statement::Switch(switch_statement) => {
            let discriminant_uses = module_alias_expr_contains_unshadowed_usage(
                &switch_statement.discriminant,
                alias,
                surface,
            );
            let switch_shadows = switch_statement
                .cases
                .iter()
                .any(|case| direct_lexical_binding_names(&case.consequent).contains(alias));
            discriminant_uses
                || (!switch_shadows
                    && switch_statement.cases.iter().any(|case| {
                        case.test.as_ref().is_some_and(|test| {
                            module_alias_expr_contains_unshadowed_usage(test, alias, surface)
                        }) || case.consequent.iter().any(|inner| {
                            module_alias_statement_contains_unshadowed_usage(inner, alias, surface)
                        })
                    }))
        }
        Statement::Labeled(labeled) => {
            module_alias_statement_contains_unshadowed_usage(&labeled.body, alias, surface)
        }
        Statement::Export(export) => match &export.kind {
            ExportKind::Default(expression) => {
                module_alias_expr_contains_unshadowed_usage(expression, alias, surface)
            }
            ExportKind::NamedClause(clause) => {
                clause.source().is_none()
                    && parse_named_export_clause_bindings(clause.canonical_head())
                        .iter()
                        .any(|(local_name, _)| local_name == alias)
            }
        },
        // `with` is rejected by lowering; imports and control-only statements
        // carry no module-alias use.
        _ => false,
    }
}

pub(super) fn module_alias_block_has_rejected_use(
    body: &[Statement],
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    if direct_lexical_binding_names(body).contains(alias) {
        false
    } else {
        body.iter()
            .any(|statement| module_alias_statement_has_rejected_use(statement, alias, surface))
    }
}

pub(super) fn module_alias_statement_has_rejected_use(
    statement: &Statement,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    match statement {
        Statement::Expression(expression)
            if surface == LoweringOnlyModuleAliasSurface::Cluster
                && is_discarded_cluster_listener_registration(&expression.expression, alias) =>
        {
            let Expression::Call { arguments, .. } = &expression.expression else {
                unreachable!("discarded cluster listener registration is a call")
            };
            arguments
                .iter()
                .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Statement::Expression(expression)
            if is_discarded_crypto_identity_call(&expression.expression, alias, surface) =>
        {
            let Expression::Call { arguments, .. } = &expression.expression else {
                unreachable!("discarded crypto identity use is a call")
            };
            arguments
                .iter()
                .any(|argument| module_alias_expr_has_rejected_use(argument, alias, surface))
        }
        Statement::Expression(expression) => {
            module_alias_expr_has_rejected_use(&expression.expression, alias, surface)
        }
        Statement::VariableDeclaration(declaration) => {
            declaration.declarations.iter().any(|declarator| {
                !net_pattern_binds_alias(&declarator.pattern, alias)
                    && (module_alias_binding_pattern_has_rejected_use(
                        &declarator.pattern,
                        alias,
                        surface,
                    ) || declarator.initializer.as_ref().is_some_and(|initializer| {
                        module_alias_expr_has_rejected_use(initializer, alias, surface)
                    }))
            })
        }
        Statement::Block(block) => module_alias_block_has_rejected_use(&block.body, alias, surface),
        Statement::FunctionDeclaration(function) => {
            let unshadowed = !net_function_scope_shadows_alias(
                function.name.as_deref(),
                &function.params,
                &function.body.body,
                alias,
            );
            if surface.is_authenticated_object() {
                return crypto_object_params_have_outer_alias_use(
                    function.name.as_deref(),
                    &function.params,
                    alias,
                    surface,
                ) || crypto_object_body_has_outer_alias_use(
                    function.name.as_deref(),
                    &function.params,
                    &function.body.body,
                    alias,
                    surface,
                );
            }
            unshadowed
                && (function.params.iter().any(|param| {
                    module_alias_binding_pattern_has_rejected_use(&param.pattern, alias, surface)
                }) || function
                    .body
                    .body
                    .iter()
                    .any(|inner| module_alias_statement_has_rejected_use(inner, alias, surface)))
        }
        Statement::ClassDeclaration(class) => {
            if surface.is_authenticated_object()
                && class.name.as_deref() != Some(alias)
                && class.body.iter().any(|method| {
                    crypto_object_params_have_outer_alias_use(None, &method.params, alias, surface)
                        || crypto_object_body_has_outer_alias_use(
                            None,
                            &method.params,
                            &method.body.body,
                            alias,
                            surface,
                        )
                })
            {
                return true;
            }
            class.super_class.as_deref().is_some_and(|super_class| {
                !is_event_emitter_heritage(super_class, alias, surface)
                    && module_alias_expr_has_rejected_use(super_class, alias, surface)
            }) || (class.name.as_deref() != Some(alias)
                && class.body.iter().any(|method| {
                    (method.computed
                        && module_alias_expr_has_rejected_use(&method.key, alias, surface))
                        || (!net_function_scope_shadows_alias(
                            None,
                            &method.params,
                            &method.body.body,
                            alias,
                        ) && (method.params.iter().any(|param| {
                            module_alias_binding_pattern_has_rejected_use(
                                &param.pattern,
                                alias,
                                surface,
                            )
                        }) || method.body.body.iter().any(|inner| {
                            module_alias_statement_has_rejected_use(inner, alias, surface)
                        })))
                }))
        }
        Statement::If(if_statement) => {
            module_alias_expr_has_rejected_use(&if_statement.condition, alias, surface)
                || module_alias_statement_has_rejected_use(&if_statement.consequent, alias, surface)
                || if_statement.alternate.as_deref().is_some_and(|alternate| {
                    module_alias_statement_has_rejected_use(alternate, alias, surface)
                })
        }
        Statement::For(for_statement) => {
            let init_shadows = for_statement.init.as_deref().is_some_and(|initializer| {
                direct_lexical_binding_names(std::slice::from_ref(initializer)).contains(alias)
                    || net_statement_hoists_var_alias(initializer, alias)
            });
            if init_shadows {
                return false;
            }
            for_statement.init.as_deref().is_some_and(|initializer| {
                module_alias_statement_has_rejected_use(initializer, alias, surface)
            }) || for_statement.condition.as_ref().is_some_and(|condition| {
                module_alias_expr_has_rejected_use(condition, alias, surface)
            }) || for_statement
                .update
                .as_ref()
                .is_some_and(|update| module_alias_expr_has_rejected_use(update, alias, surface))
                || module_alias_statement_has_rejected_use(&for_statement.body, alias, surface)
        }
        Statement::ForIn(for_statement) => {
            if net_pattern_binds_alias(&for_statement.binding, alias) {
                return for_statement.binding_kind.is_none();
            }
            module_alias_binding_pattern_has_rejected_use(&for_statement.binding, alias, surface)
                || module_alias_expr_has_rejected_use(&for_statement.object, alias, surface)
                || module_alias_statement_has_rejected_use(&for_statement.body, alias, surface)
        }
        Statement::ForOf(for_statement) => {
            if net_pattern_binds_alias(&for_statement.binding, alias) {
                return for_statement.binding_kind.is_none();
            }
            module_alias_binding_pattern_has_rejected_use(&for_statement.binding, alias, surface)
                || module_alias_expr_has_rejected_use(&for_statement.iterable, alias, surface)
                || module_alias_statement_has_rejected_use(&for_statement.body, alias, surface)
        }
        Statement::While(while_statement) => {
            module_alias_expr_has_rejected_use(&while_statement.condition, alias, surface)
                || module_alias_statement_has_rejected_use(&while_statement.body, alias, surface)
        }
        Statement::DoWhile(do_while_statement) => {
            module_alias_expr_has_rejected_use(&do_while_statement.condition, alias, surface)
                || module_alias_statement_has_rejected_use(&do_while_statement.body, alias, surface)
        }
        Statement::Return(return_statement) => return_statement
            .argument
            .as_ref()
            .is_some_and(|argument| module_alias_expr_has_rejected_use(argument, alias, surface)),
        Statement::Throw(throw_statement) => {
            module_alias_expr_has_rejected_use(&throw_statement.argument, alias, surface)
        }
        Statement::TryCatch(try_statement) => {
            module_alias_block_has_rejected_use(&try_statement.block.body, alias, surface)
                || try_statement.handler.as_ref().is_some_and(|handler| {
                    handler.parameter.as_deref() != Some(alias)
                        && module_alias_block_has_rejected_use(&handler.body.body, alias, surface)
                })
                || try_statement.finalizer.as_ref().is_some_and(|finalizer| {
                    module_alias_block_has_rejected_use(&finalizer.body, alias, surface)
                })
        }
        Statement::Switch(switch_statement) => {
            if module_alias_expr_has_rejected_use(&switch_statement.discriminant, alias, surface) {
                return true;
            }
            let switch_shadows = switch_statement
                .cases
                .iter()
                .any(|case| direct_lexical_binding_names(&case.consequent).contains(alias));
            !switch_shadows
                && switch_statement.cases.iter().any(|case| {
                    case.test.as_ref().is_some_and(|test| {
                        module_alias_expr_has_rejected_use(test, alias, surface)
                    }) || case
                        .consequent
                        .iter()
                        .any(|inner| module_alias_statement_has_rejected_use(inner, alias, surface))
                })
        }
        Statement::Labeled(labeled) => {
            module_alias_statement_has_rejected_use(&labeled.body, alias, surface)
        }
        Statement::Export(export) => match &export.kind {
            ExportKind::Default(expression) => {
                module_alias_expr_has_rejected_use(expression, alias, surface)
            }
            ExportKind::NamedClause(clause) => {
                clause.source().is_none()
                    && parse_named_export_clause_bindings(clause.canonical_head())
                        .iter()
                        .any(|(local_name, _)| local_name == alias)
            }
        },
        _ => false,
    }
}

/// A lowering-only module alias must not gain provenance before its lexical
/// initializer executes. The sentinels are seeded for the whole unit before
/// statement lowering, so reject candidates whose pre-declaration prefix can
/// observe the alias directly or execute arbitrary call/new code that could
/// reach a hoisted closure capturing the alias. This is intentionally
/// conservative: ambient denial is safer than manufacturing a value through
/// the JavaScript temporal dead zone.
pub(super) fn module_alias_expression_is_predeclaration_call_hazard(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    // A builtin module's require runs no guest code, so it cannot reach a
    // hoisted closure that observes a later alias: `const path =
    // require('path'); const cp = require('child_process');` keeps `cp`.
    matches!(
        expression,
        Expression::OptionalCall { .. } | Expression::New { .. }
    ) || matches!(expression, Expression::Call { .. })
        && !is_require_fs_module_initializer(expression, binding_lookup)
        && !is_require_fs_promises_module_initializer(expression, binding_lookup)
        && !is_require_path_module_initializer(expression, binding_lookup)
        && !is_require_querystring_module_initializer(expression, binding_lookup)
        && !is_require_os_module_initializer(expression, binding_lookup)
        && !is_require_timers_module_initializer(expression, binding_lookup)
        && !is_require_timers_promises_module_initializer(expression, binding_lookup)
        && !is_require_net_module_initializer(expression, binding_lookup)
        && !is_require_http_module_initializer(expression, binding_lookup)
        && !is_require_https_module_initializer(expression, binding_lookup)
        && !is_require_tls_module_initializer(expression, binding_lookup)
        && !is_require_zlib_module_initializer(expression, binding_lookup)
        && !is_require_crypto_module_initializer(expression, binding_lookup)
        && !is_require_cluster_module_initializer(expression, binding_lookup)
        && !is_require_child_process_module_initializer(expression, binding_lookup)
        && !is_require_url_module_initializer(expression, binding_lookup)
        && !is_require_events_module_initializer(expression, binding_lookup)
        && !matches!(
            expression,
            Expression::Call {
                callee,
                arguments,
                ..
            } if arguments.is_empty()
                && matches!(
                    callee.as_ref(),
                    Expression::Identifier(name) if util_module::is_module_binding(name)
                )
        )
}

pub(super) fn module_alias_expression_has_predeclaration_call_hazard(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    timers_scan_expr_deep(expression, &|nested| {
        module_alias_expression_is_predeclaration_call_hazard(nested, binding_lookup)
    })
}

pub(super) fn module_alias_binding_pattern_has_predeclaration_call_hazard(
    pattern: &BindingPattern,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match pattern {
        BindingPattern::Identifier(_) => false,
        BindingPattern::ObjectPattern(properties) => properties.iter().any(|property| {
            (property.computed
                && module_alias_expression_has_predeclaration_call_hazard(
                    &property.key,
                    binding_lookup,
                ))
                || module_alias_binding_pattern_has_predeclaration_call_hazard(
                    &property.value,
                    binding_lookup,
                )
        }),
        BindingPattern::ArrayPattern(elements) => elements.iter().flatten().any(|element| {
            module_alias_binding_pattern_has_predeclaration_call_hazard(element, binding_lookup)
        }),
        BindingPattern::Rest(inner) => {
            module_alias_binding_pattern_has_predeclaration_call_hazard(inner, binding_lookup)
        }
        BindingPattern::AssignmentPattern { left, right } => {
            module_alias_binding_pattern_has_predeclaration_call_hazard(left, binding_lookup)
                || module_alias_expression_has_predeclaration_call_hazard(right, binding_lookup)
        }
    }
}

pub(super) fn module_alias_has_predeclaration_hazard(
    body: &[Statement],
    statement_index: usize,
    declarator_index: usize,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    // Crypto lifecycle objects have a stricter, whole-body provenance scan:
    // every unshadowed function/arrow/class capture of the object alias is a
    // rejected use. An unrelated call before the lexical initializer therefore
    // cannot reach a hoisted closure that observes the alias. Applying the
    // generic call/new hazard here would reject ordinary setup expressions such
    // as `const bytes = Buffer.from(...); const hash = crypto.createHash(...)`.
    // Direct prefix uses and all rejected/escaped uses remain fail-closed below.
    let arbitrary_call_can_observe_hoisted_alias = !surface.is_authenticated_object();
    // The util and path modules (`util_module.rs`, `path_module.rs`) are
    // engine-owned code that names no program binding, so building them
    // cannot observe the alias.
    let statement_prefix_has_hazard = body[..statement_index].iter().any(|statement| {
        !util_module::is_module_declaration(statement)
            && !path_module::is_module_declaration(statement)
            && (module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
                || module_alias_statement_has_rejected_use(statement, alias, surface)
                || (arbitrary_call_can_observe_hoisted_alias
                    && timers_scan_statement_deep(statement, &|expression| {
                        module_alias_expression_is_predeclaration_call_hazard(
                            expression,
                            binding_lookup,
                        )
                    })))
    });
    let declarator_prefix_has_hazard = match &body[statement_index] {
        Statement::VariableDeclaration(declaration) => declaration.declarations[..declarator_index]
            .iter()
            .any(|declarator| {
                net_pattern_binds_alias(&declarator.pattern, alias)
                    || module_alias_binding_pattern_contains_unshadowed_usage(
                        &declarator.pattern,
                        alias,
                        surface,
                    )
                    || module_alias_binding_pattern_has_rejected_use(
                        &declarator.pattern,
                        alias,
                        surface,
                    )
                    || (arbitrary_call_can_observe_hoisted_alias
                        && module_alias_binding_pattern_has_predeclaration_call_hazard(
                            &declarator.pattern,
                            binding_lookup,
                        ))
                    || declarator.initializer.as_ref().is_some_and(|initializer| {
                        module_alias_expr_contains_unshadowed_usage(initializer, alias, surface)
                            || module_alias_expr_has_rejected_use(initializer, alias, surface)
                            || (arbitrary_call_can_observe_hoisted_alias
                                && module_alias_expression_has_predeclaration_call_hazard(
                                    initializer,
                                    binding_lookup,
                                ))
                    })
            }),
        _ => true,
    };
    statement_prefix_has_hazard || declarator_prefix_has_hazard
}

pub(super) fn confirmed_net_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                if let (BindingPattern::Identifier(alias), Some(initializer)) =
                    (&declarator.pattern, &declarator.initializer)
                    && is_require_net_module_initializer(initializer, binding_lookup)
                {
                    candidates.insert(alias.clone(), (statement_index, declarator_index));
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                LoweringOnlyModuleAliasSurface::Net,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Net,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Net,
                )
            })
        })
        .map(|(alias, _)| alias)
        .collect()
}

// ---------------------------------------------------------------------------
// Node `tls` builtin recognition (bd-70cv1)
//
// This is a lowering-only semantic layer over the hermetic net loopback
// kernel. It never routes through extension-host rustls/OS networking.

pub(super) fn is_tls_module_specifier(specifier: &str) -> bool {
    specifier == "tls" || specifier == "node:tls"
}

pub(super) fn tls_module_alias_sentinel(name: &str) -> String {
    format!("\0tlsmod\0{name}")
}

pub(super) fn seed_tls_module_alias_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(body_lookup, outer_lookup, &["\0tlsmod\0"]);
}

pub(super) fn is_require_tls_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
        && matches!(arguments.as_slice(), [specifier]
            if well_formed_string_literal(specifier).is_some_and(is_tls_module_specifier))
}

pub(super) fn tls_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "getCiphers" => Some("builtin:TlsGetCiphers"),
        "createSecureContext" => Some("builtin:TlsCreateSecureContext"),
        "checkServerIdentity" => Some("builtin:TlsCheckServerIdentity"),
        "createServer" => Some("builtin:TlsCreateServer"),
        "connect" => Some("builtin:TlsConnect"),
        _ => None,
    }
}

pub(super) enum TlsMemberReadLowering {
    RootCertificates,
    StringConstant(&'static str),
}

pub(super) fn tls_property_read_lowering(property: &str) -> Option<TlsMemberReadLowering> {
    match property {
        "rootCertificates" => Some(TlsMemberReadLowering::RootCertificates),
        "DEFAULT_MIN_VERSION" => Some(TlsMemberReadLowering::StringConstant("TLSv1.2")),
        _ => None,
    }
}

pub(super) fn is_tls_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&tls_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => is_require_tls_module_initializer(expr, binding_lookup),
        _ => false,
    }
}

pub(super) fn tls_member_name<'a>(
    expression: &'a Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'a str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = expression
    else {
        return None;
    };
    if !is_tls_module_object(object, binding_lookup) {
        return None;
    }
    well_formed_static_name(property)
}

pub(super) fn tls_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    tls_member_name(callee, binding_lookup).and_then(tls_method_capability)
}

pub(super) fn tls_member_read_lowering(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<TlsMemberReadLowering> {
    if !is_tls_module_object(object, binding_lookup) {
        return None;
    }
    if computed {
        return None;
    }
    let property = well_formed_static_name(property)?;
    tls_property_read_lowering(property)
}

pub(super) fn confirmed_tls_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                if let (BindingPattern::Identifier(alias), Some(initializer)) =
                    (&declarator.pattern, &declarator.initializer)
                    && is_require_tls_module_initializer(initializer, binding_lookup)
                {
                    candidates.insert(alias.clone(), (statement_index, declarator_index));
                }
            }
        }
    }
    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                LoweringOnlyModuleAliasSurface::Tls,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Tls,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::Tls,
                )
            })
        })
        .map(|(alias, _)| alias)
        .collect()
}

/// bd-suwvw: compute the identifier names BOTH bound via `const/let/var
/// <name> = require('timers')` at the unit root AND used as a recognized
/// timers export (member call OR member read) somewhere reachable by the
/// deep statement scan (control flow + function/arrow bodies). Mirror of
/// [`confirmed_querystring_module_aliases`] apart from the deep recursion —
/// see [`timers_scan_expr_deep`].
pub(super) fn confirmed_timers_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                if let (BindingPattern::Identifier(name), Some(init)) = (&d.pattern, &d.initializer)
                    && is_require_timers_module_initializer(init, binding_lookup)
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
            timers_scan_statement_deep(stmt, &|member| is_timers_alias_member(member, &single))
        }) {
            used.insert(name.clone());
        }
    }
    used
}

/// bd-suwvw: like [`confirmed_timers_module_aliases`] for
/// `require('timers/promises')` (member CALLS count as usage).
pub(super) fn confirmed_timers_promises_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                if let (BindingPattern::Identifier(name), Some(init)) = (&d.pattern, &d.initializer)
                    && is_require_timers_promises_module_initializer(init, binding_lookup)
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
            timers_scan_statement_deep(stmt, &|e| {
                matches!(e, Expression::Call { callee, .. } | Expression::OptionalCall { callee, .. }
                    if is_timers_promises_alias_method_callee(callee, &single))
            })
        }) {
            used.insert(name.clone());
        }
    }
    used
}

// ---------------------------------------------------------------------------
// Node `stream` builtin recognition (bd-fw7zd)
//
// The stream kernel is exposed only through statically proven exports. This
// supported slices recognize `Readable.from(...)`, `new Readable(...)`,
// `new Writable(...)`, and `new PassThrough(...)` through either a const CJS
// destructure or an ESM named import. They do not materialize the stream
// module or constructor values;
// namespace imports, computed properties, and dynamic module names remain
// unsupported.

pub(super) fn is_stream_module_specifier(specifier: &str) -> bool {
    specifier == "stream" || specifier == "node:stream"
}

pub(super) fn is_stream_promises_module_specifier(specifier: &str) -> bool {
    specifier == "stream/promises" || specifier == "node:stream/promises"
}

pub(super) fn stream_readable_binding_sentinel(name: &str) -> String {
    format!("\0stream-readable\0{name}")
}

pub(super) fn stream_writable_binding_sentinel(name: &str) -> String {
    format!("\0stream-writable\0{name}")
}

pub(super) fn stream_passthrough_binding_sentinel(name: &str) -> String {
    format!("\0stream-passthrough\0{name}")
}

pub(super) fn stream_transform_binding_sentinel(name: &str) -> String {
    format!("\0stream-transform\0{name}")
}

pub(super) fn stream_pipeline_binding_sentinel(name: &str) -> String {
    format!("\0stream-pipeline\0{name}")
}

pub(super) fn stream_promises_binding_sentinel(name: &str) -> String {
    format!("\0stream-promises\0{name}")
}

pub(super) fn stream_promises_pipeline_binding_sentinel(name: &str) -> String {
    format!("\0stream-promises-pipeline\0{name}")
}

pub(super) fn pending_stream_readable_binding_sentinel(name: &str) -> String {
    format!("\0stream-readable-pending\0{name}")
}

pub(super) fn pending_stream_writable_binding_sentinel(name: &str) -> String {
    format!("\0stream-writable-pending\0{name}")
}

pub(super) fn pending_stream_passthrough_binding_sentinel(name: &str) -> String {
    format!("\0stream-passthrough-pending\0{name}")
}

pub(super) fn pending_stream_transform_binding_sentinel(name: &str) -> String {
    format!("\0stream-transform-pending\0{name}")
}

pub(super) fn pending_stream_pipeline_binding_sentinel(name: &str) -> String {
    format!("\0stream-pipeline-pending\0{name}")
}

pub(super) fn pending_stream_promises_binding_sentinel(name: &str) -> String {
    format!("\0stream-promises-pending\0{name}")
}

pub(super) fn suppress_stream_module_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
) {
    binding_lookup.remove(&stream_readable_binding_sentinel(name));
    binding_lookup.remove(&stream_writable_binding_sentinel(name));
    binding_lookup.remove(&stream_passthrough_binding_sentinel(name));
    binding_lookup.remove(&stream_transform_binding_sentinel(name));
    binding_lookup.remove(&stream_pipeline_binding_sentinel(name));
    binding_lookup.remove(&stream_promises_binding_sentinel(name));
    binding_lookup.remove(&stream_promises_pipeline_binding_sentinel(name));
    binding_lookup.remove(&pending_stream_readable_binding_sentinel(name));
    binding_lookup.remove(&pending_stream_writable_binding_sentinel(name));
    binding_lookup.remove(&pending_stream_passthrough_binding_sentinel(name));
    binding_lookup.remove(&pending_stream_transform_binding_sentinel(name));
    binding_lookup.remove(&pending_stream_pipeline_binding_sentinel(name));
    binding_lookup.remove(&pending_stream_promises_binding_sentinel(name));
}

pub(super) fn suppress_stream_module_sentinels(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    names: &BTreeSet<String>,
) {
    for name in names {
        suppress_stream_module_sentinel(binding_lookup, name);
    }
}

pub(super) fn is_require_stream_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [specifier]
        if well_formed_string_literal(specifier).is_some_and(is_stream_module_specifier))
}

pub(super) fn is_stream_readable_from_direct_call(expr: &Expression, local: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, .. }
            if matches!(callee.as_ref(), Expression::Member {
                object,
                property,
                computed: false,
                ..
            } if matches!(object.as_ref(), Expression::Identifier(name) if name == local)
                && well_formed_static_name(property).is_some_and(|name| name == "from")))
}

pub(super) fn is_stream_constructor_use(expr: &Expression, local: &str) -> bool {
    matches!(expr,
        Expression::New { callee, .. }
            if matches!(callee.as_ref(), Expression::Identifier(name) if name == local))
}

pub(super) fn is_stream_pipeline_direct_call(expr: &Expression, local: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, .. }
            if matches!(callee.as_ref(), Expression::Identifier(name) if name == local))
}

pub(super) fn is_stream_promises_pipeline_call(expr: &Expression, local: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, .. }
            if matches!(callee.as_ref(), Expression::Member {
                object,
                property,
                computed: false,
                ..
            } if matches!(object.as_ref(), Expression::Identifier(name) if name == local)
                && well_formed_static_name(property).is_some_and(|name| name == "pipeline")))
}

pub(super) fn is_stream_readable_usage(expr: &Expression, local: &str) -> bool {
    is_stream_readable_from_direct_call(expr, local) || is_stream_constructor_use(expr, local)
}

/// A lowering-only constructor binding is safe to elide only when it has at
/// least one supported unshadowed `new` site and every other unshadowed use is
/// consumed by that finite surface. This prevents one valid site from
/// authorizing an unrelated alias/escape, while nested same-named bindings do
/// not count as either confirmation or rejection.
pub(super) fn stream_constructor_binding_is_exhaustively_supported(
    body: &[Statement],
    local: &str,
) -> bool {
    stream_binding_is_exhaustively_supported(
        body,
        local,
        LoweringOnlyModuleAliasSurface::StreamConstructor,
    )
}

pub(super) fn stream_binding_is_exhaustively_supported(
    body: &[Statement],
    local: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    body.iter().any(|statement| {
        module_alias_statement_contains_unshadowed_usage(statement, local, surface)
    }) && !body
        .iter()
        .any(|statement| module_alias_statement_has_rejected_use(statement, local, surface))
}

pub(super) fn confirmed_stream_readable_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            if vd.kind != VariableDeclarationKind::Const {
                continue;
            }
            for declaration in &vd.declarations {
                let (Some(init), BindingPattern::ObjectPattern(properties)) =
                    (&declaration.initializer, &declaration.pattern)
                else {
                    continue;
                };
                if !is_require_stream_module_initializer(init, binding_lookup) {
                    continue;
                }
                for property in properties {
                    if property.computed
                        || !well_formed_static_name(&property.key)
                            .is_some_and(|name| name == "Readable")
                    {
                        continue;
                    }
                    if let BindingPattern::Identifier(local) = &property.value {
                        candidates.insert(local.clone());
                    }
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|local| {
            body.iter().any(|stmt| {
                timers_scan_statement_deep(stmt, &|expr| is_stream_readable_usage(expr, local))
            })
        })
        .collect()
}

pub(super) fn confirmed_stream_writable_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            if vd.kind != VariableDeclarationKind::Const {
                continue;
            }
            for declaration in &vd.declarations {
                let (Some(init), BindingPattern::ObjectPattern(properties)) =
                    (&declaration.initializer, &declaration.pattern)
                else {
                    continue;
                };
                if !is_require_stream_module_initializer(init, binding_lookup) {
                    continue;
                }
                for property in properties {
                    if property.computed
                        || !well_formed_static_name(&property.key)
                            .is_some_and(|name| name == "Writable")
                    {
                        continue;
                    }
                    if let BindingPattern::Identifier(local) = &property.value {
                        candidates.insert(local.clone());
                    }
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|local| stream_constructor_binding_is_exhaustively_supported(body, local))
        .collect()
}

pub(super) fn confirmed_stream_passthrough_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, stmt) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(vd) = stmt {
            if vd.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declaration) in vd.declarations.iter().enumerate() {
                let (Some(init), BindingPattern::ObjectPattern(properties)) =
                    (&declaration.initializer, &declaration.pattern)
                else {
                    continue;
                };
                if !is_require_stream_module_initializer(init, binding_lookup) {
                    continue;
                }
                for property in properties {
                    if property.computed
                        || !well_formed_static_name(&property.key)
                            .is_some_and(|name| name == "PassThrough")
                    {
                        continue;
                    }
                    if let BindingPattern::Identifier(local) = &property.value {
                        candidates.insert(local.clone(), (statement_index, declarator_index));
                    }
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(local, (statement_index, declarator_index))| {
            stream_constructor_binding_is_exhaustively_supported(body, local)
                && !module_alias_has_predeclaration_hazard(
                    body,
                    *statement_index,
                    *declarator_index,
                    local,
                    LoweringOnlyModuleAliasSurface::StreamConstructor,
                    binding_lookup,
                )
        })
        .map(|(local, _)| local)
        .collect()
}

pub(super) fn confirmed_stream_destructured_export(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
    export: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, stmt) in body.iter().enumerate() {
        let Statement::VariableDeclaration(vd) = stmt else {
            continue;
        };
        if vd.kind != VariableDeclarationKind::Const {
            continue;
        }
        for (declarator_index, declaration) in vd.declarations.iter().enumerate() {
            let (Some(init), BindingPattern::ObjectPattern(properties)) =
                (&declaration.initializer, &declaration.pattern)
            else {
                continue;
            };
            if !is_require_stream_module_initializer(init, binding_lookup) {
                continue;
            }
            for property in properties {
                if !property.computed
                    && well_formed_static_name(&property.key).is_some_and(|name| name == export)
                    && let BindingPattern::Identifier(local) = &property.value
                {
                    candidates.insert(local.clone(), (statement_index, declarator_index));
                }
            }
        }
    }
    candidates
        .into_iter()
        .filter(|(local, (statement_index, declarator_index))| {
            stream_binding_is_exhaustively_supported(body, local, surface)
                && !module_alias_has_predeclaration_hazard(
                    body,
                    *statement_index,
                    *declarator_index,
                    local,
                    surface,
                    binding_lookup,
                )
        })
        .map(|(local, _)| local)
        .collect()
}

pub(super) fn confirmed_stream_transform_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    confirmed_stream_destructured_export(
        body,
        binding_lookup,
        "Transform",
        LoweringOnlyModuleAliasSurface::StreamConstructor,
    )
}

pub(super) fn confirmed_stream_pipeline_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    confirmed_stream_destructured_export(
        body,
        binding_lookup,
        "pipeline",
        LoweringOnlyModuleAliasSurface::StreamPipeline,
    )
}

pub(super) fn confirmed_stream_promises_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    confirmed_stream_destructured_export(
        body,
        binding_lookup,
        "promises",
        LoweringOnlyModuleAliasSurface::StreamPromises,
    )
}

pub(super) fn confirmed_stream_readable_named_imports(body: &[Statement]) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && import.import_attributes.is_empty()
            && module_source_matches(&import.source, is_stream_module_specifier)
            && let ImportClause::Named { specifiers } = &import.clause
        {
            for specifier in specifiers {
                if specifier.import_name == "Readable" {
                    candidates.insert(specifier.local_name.clone());
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|local| {
            body.iter().any(|stmt| {
                timers_scan_statement_deep(stmt, &|expr| is_stream_readable_usage(expr, local))
            })
        })
        .collect()
}

pub(super) fn confirmed_stream_writable_named_imports(body: &[Statement]) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && import.import_attributes.is_empty()
            && module_source_matches(&import.source, is_stream_module_specifier)
            && let ImportClause::Named { specifiers } = &import.clause
        {
            for specifier in specifiers {
                if specifier.import_name == "Writable" {
                    candidates.insert(specifier.local_name.clone());
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|local| stream_constructor_binding_is_exhaustively_supported(body, local))
        .collect()
}

pub(super) fn confirmed_stream_passthrough_named_imports(body: &[Statement]) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && import.import_attributes.is_empty()
            && module_source_matches(&import.source, is_stream_module_specifier)
            && let ImportClause::Named { specifiers } = &import.clause
        {
            for specifier in specifiers {
                if specifier.import_name == "PassThrough" {
                    candidates.insert(specifier.local_name.clone());
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|local| stream_constructor_binding_is_exhaustively_supported(body, local))
        .collect()
}

pub(super) fn confirmed_stream_named_export(
    body: &[Statement],
    promises_module: bool,
    export: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && import.import_attributes.is_empty()
            && (if promises_module {
                module_source_matches(&import.source, is_stream_promises_module_specifier)
            } else {
                module_source_matches(&import.source, is_stream_module_specifier)
            })
            && let ImportClause::Named { specifiers } = &import.clause
        {
            for specifier in specifiers {
                if specifier.import_name == export {
                    candidates.insert(specifier.local_name.clone());
                }
            }
        }
    }
    candidates
        .into_iter()
        .filter(|local| stream_binding_is_exhaustively_supported(body, local, surface))
        .collect()
}

pub(super) fn confirmed_stream_transform_named_imports(body: &[Statement]) -> BTreeSet<String> {
    confirmed_stream_named_export(
        body,
        false,
        "Transform",
        LoweringOnlyModuleAliasSurface::StreamConstructor,
    )
}

pub(super) fn confirmed_stream_pipeline_named_imports(body: &[Statement]) -> BTreeSet<String> {
    confirmed_stream_named_export(
        body,
        false,
        "pipeline",
        LoweringOnlyModuleAliasSurface::StreamPipeline,
    )
}

pub(super) fn confirmed_stream_promises_pipeline_named_imports(
    body: &[Statement],
) -> BTreeSet<String> {
    confirmed_stream_named_export(
        body,
        true,
        "pipeline",
        LoweringOnlyModuleAliasSurface::StreamPipeline,
    )
}

pub(super) fn confirmed_stream_destructure_locals(
    pattern: &BindingPattern,
    init: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<Vec<String>> {
    let BindingPattern::ObjectPattern(properties) = pattern else {
        return None;
    };
    if !is_require_stream_module_initializer(init, binding_lookup) {
        return None;
    }

    let mut locals = Vec::new();
    for property in properties {
        if property.computed {
            return None;
        }
        let constructor = well_formed_static_name(&property.key)?;
        let BindingPattern::Identifier(local) = &property.value else {
            return None;
        };
        let confirmed = match constructor {
            "Readable" => {
                binding_lookup.contains_key(&pending_stream_readable_binding_sentinel(local))
            }
            "Writable" => {
                binding_lookup.contains_key(&pending_stream_writable_binding_sentinel(local))
            }
            "PassThrough" => {
                binding_lookup.contains_key(&pending_stream_passthrough_binding_sentinel(local))
            }
            "Transform" => {
                binding_lookup.contains_key(&pending_stream_transform_binding_sentinel(local))
            }
            "pipeline" => {
                binding_lookup.contains_key(&pending_stream_pipeline_binding_sentinel(local))
            }
            "promises" => {
                binding_lookup.contains_key(&pending_stream_promises_binding_sentinel(local))
            }
            _ => false,
        };
        if !confirmed {
            return None;
        }
        locals.push(local.clone());
    }
    (!locals.is_empty()).then_some(locals)
}

pub(super) fn seed_stream_module_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_prefixed_sentinels(
        body_lookup,
        outer_lookup,
        &[
            "\0stream-readable\0",
            "\0stream-writable\0",
            "\0stream-passthrough\0",
            "\0stream-transform\0",
            "\0stream-pipeline\0",
            "\0stream-promises\0",
            "\0stream-promises-pipeline\0",
        ],
    );
}

pub(super) fn stream_constructor_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(name) = callee else {
        return None;
    };
    if binding_lookup.contains_key(&stream_readable_binding_sentinel(name)) {
        Some("builtin:StreamReadable")
    } else if binding_lookup.contains_key(&stream_writable_binding_sentinel(name)) {
        Some("builtin:StreamWritable")
    } else if binding_lookup.contains_key(&stream_passthrough_binding_sentinel(name)) {
        Some("builtin:StreamPassThrough")
    } else if binding_lookup.contains_key(&stream_transform_binding_sentinel(name)) {
        Some("builtin:StreamTransform")
    } else {
        None
    }
}

pub(super) fn stream_pipeline_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    match callee {
        Expression::Identifier(name)
            if binding_lookup.contains_key(&stream_pipeline_binding_sentinel(name)) =>
        {
            Some("builtin:StreamPipeline")
        }
        Expression::Identifier(name)
            if binding_lookup.contains_key(&stream_promises_pipeline_binding_sentinel(name)) =>
        {
            Some("builtin:StreamPromisesPipeline")
        }
        Expression::Member {
            object,
            property,
            computed: false,
            ..
        } if matches!(object.as_ref(), Expression::Identifier(name)
            if binding_lookup.contains_key(&stream_promises_binding_sentinel(name)))
            && well_formed_static_name(property).is_some_and(|name| name == "pipeline") =>
        {
            Some("builtin:StreamPromisesPipeline")
        }
        _ => None,
    }
}

pub(super) fn stream_readable_from_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    matches!(object.as_ref(), Expression::Identifier(name)
        if binding_lookup.contains_key(&stream_readable_binding_sentinel(name)))
    .then_some(())?;
    well_formed_static_name(property)
        .is_some_and(|name| name == "from")
        .then_some("builtin:StreamReadableFrom")
}

// ---------------------------------------------------------------------------
// Node `events` builtin recognition (bd-2dmnn)
//
// The engine does not materialize a Node `events` module object. Instead, a
// pre-scan confirms only supported static export shapes and records provenance
// sentinels in the lowering lookup:
//   * `const { EventEmitter } = require('events')`, when the local is used by
//     `new EventEmitter(...)` or `EventEmitter.defaultMaxListeners`;
//   * `const { once } = require('events')` or `import { once } from
//     'node:events'`, when the local is called;
//   * `const events = require('events')`, when the alias is read as
//     `events.captureRejections` or called as `events.once(...)`.
// Bare/unused requires/imports and unsupported exports do not get a sentinel,
// so they preserve the ambient-authority denial/module-load failure.

pub(super) fn is_events_module_specifier(specifier: &str) -> bool {
    specifier == "events" || specifier == "node:events"
}

pub(super) fn event_emitter_binding_sentinel(name: &str) -> String {
    format!("\0eventemitter\0{name}")
}

pub(super) fn commonjs_event_emitter_instanceof_sentinel(name: &str) -> String {
    format!("\0cjs-eventemitter-instanceof\0{name}")
}

pub(super) fn events_once_binding_sentinel(name: &str) -> String {
    format!("\0eventsonce\0{name}")
}

pub(super) fn events_module_alias_sentinel(name: &str) -> String {
    format!("\0eventsmod\0{name}")
}

pub(super) fn is_require_events_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    // Runtime CommonJS exports are shared and mutable. A finite script facade
    // must not replace events.once or fold constructor/module settings after
    // a package or another source module changes the retained provider.
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [specifier]
        if well_formed_string_literal(specifier).is_some_and(is_events_module_specifier))
}

pub(super) fn is_require_event_emitter_member_initializer(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = expression
    else {
        return false;
    };
    is_require_events_module_initializer(object, binding_lookup)
        && well_formed_static_name(property).is_some_and(|name| name == "EventEmitter")
}

/// bd-dspwz: In CommonJS wrapper mode, `require('events')` stays on the real
/// mutable runtime module loader (never elided), and in script mode
/// `PureModule::Events` rewrites `require('events')` to the engine-owned
/// `%events_module` binding, while `const cluster = require('cluster')` uses
/// the authenticated cluster facade. Recognizing unshadowed top-level `const`
/// bindings initialized from those live `events` providers lets lowering admit
/// `cluster instanceof EventEmitter` via a runtime strict-equality identity
/// guard against the canonical `EventEmitter` constructor. Unlike elided
/// facade bindings, the RHS binding is NEVER elided — lowering always reads
/// the real lexical binding (preserving TDZ and runtime mutations) and returns
/// `false` without running `[Symbol.hasInstance]` or leaking `cluster` if
/// another module mutated `events.EventEmitter`.
pub(super) fn is_commonjs_require_events_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if matches!(expr, Expression::Identifier(name) if name == "%events_module")
        || matches!(
            expr,
            Expression::Call {
                callee,
                arguments,
                ..
            } if matches!(callee.as_ref(), Expression::Identifier(name) if name == "%events_module")
                && arguments.is_empty()
        )
    {
        return true;
    }
    if !require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [specifier]
        if well_formed_string_literal(specifier).is_some_and(is_events_module_specifier))
}

pub(super) fn is_commonjs_require_event_emitter_member_initializer(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = expression
    else {
        return false;
    };
    is_commonjs_require_events_module_initializer(object, binding_lookup)
        && well_formed_static_name(property).is_some_and(|name| name == "EventEmitter")
}

pub(super) fn confirmed_commonjs_event_emitter_instanceof_bindings(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut confirmed = BTreeSet::new();
    for statement in body {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for declarator in &declaration.declarations {
                let Some(initializer) = &declarator.initializer else {
                    continue;
                };
                match &declarator.pattern {
                    BindingPattern::Identifier(local)
                        if is_commonjs_require_event_emitter_member_initializer(
                            initializer,
                            binding_lookup,
                        ) || is_commonjs_require_events_module_initializer(
                            initializer,
                            binding_lookup,
                        ) =>
                    {
                        confirmed.insert(local.clone());
                    }
                    BindingPattern::ObjectPattern(properties)
                        if is_commonjs_require_events_module_initializer(
                            initializer,
                            binding_lookup,
                        ) =>
                    {
                        for property in properties {
                            if !property.computed
                                && well_formed_static_name(&property.key)
                                    .is_some_and(|name| name == "EventEmitter")
                                && let BindingPattern::Identifier(local) = &property.value
                            {
                                confirmed.insert(local.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    confirmed
}

pub(super) fn event_emitter_default_max_listeners_member(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if computed {
        return false;
    }
    matches!(object, Expression::Identifier(name)
        if binding_lookup.contains_key(&event_emitter_binding_sentinel(name)))
        && well_formed_static_name(property).is_some_and(|name| name == "defaultMaxListeners")
}

pub(super) fn event_emitter_prototype_member(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if computed {
        return false;
    }
    matches!(object, Expression::Identifier(name)
        if binding_lookup.contains_key(&event_emitter_binding_sentinel(name)))
        && well_formed_static_name(property).is_some_and(|name| name == "prototype")
}

pub(super) fn events_capture_rejections_member(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if computed {
        return false;
    }
    matches!(object, Expression::Identifier(name)
        if binding_lookup.contains_key(&events_module_alias_sentinel(name)))
        && well_formed_static_name(property).is_some_and(|name| name == "captureRejections")
}

/// `class X extends <EventEmitter binding>` (bd-9vouw.165): the binding is a
/// real constructor value (builtin:EventEmitterConstructorRef, bd-dspwz), and
/// a class heritage reads it as one. Only the bare binding counts; any other
/// heritage expression is judged as an ordinary use.
pub(super) fn is_event_emitter_heritage(
    super_class: &Expression,
    alias: &str,
    surface: LoweringOnlyModuleAliasSurface,
) -> bool {
    surface == LoweringOnlyModuleAliasSurface::EventEmitter
        && matches!(super_class, Expression::Identifier(name) if name == alias)
}

pub(super) fn is_event_emitter_usage(expr: &Expression, local: &str) -> bool {
    match expr {
        Expression::Call { callee, .. } | Expression::New { callee, .. } => {
            matches!(callee.as_ref(), Expression::Identifier(name) if name == local)
        }
        Expression::Unary {
            operator: UnaryOperator::Typeof,
            argument,
        } => matches!(argument.as_ref(), Expression::Identifier(name) if name == local),
        Expression::Binary {
            operator: BinaryOperator::Instanceof,
            right,
            ..
        } => matches!(right.as_ref(), Expression::Identifier(name) if name == local),
        Expression::Binary {
            operator: BinaryOperator::StrictEqual | BinaryOperator::StrictNotEqual,
            left,
            right,
        } => {
            matches!(left.as_ref(), Expression::Identifier(name) if name == local)
                || matches!(right.as_ref(), Expression::Identifier(name) if name == local)
        }
        Expression::Member {
            object,
            property,
            computed: false,
            ..
        } => {
            matches!(object.as_ref(), Expression::Identifier(name) if name == local)
                && well_formed_static_name(property)
                    .is_some_and(|name| matches!(name, "defaultMaxListeners" | "prototype"))
        }
        _ => false,
    }
}

pub(super) fn is_events_alias_capture_rejections_read(expr: &Expression, alias: &str) -> bool {
    matches!(expr,
        Expression::Member {
            object,
            property,
            computed: false,
            ..
        } if matches!(object.as_ref(), Expression::Identifier(name) if name == alias)
            && well_formed_static_name(property)
                .is_some_and(|name| name == "captureRejections"))
}

pub(super) fn is_events_once_direct_call(expr: &Expression, local: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, .. }
            if matches!(callee.as_ref(), Expression::Identifier(name) if name == local))
}

pub(super) fn is_events_alias_once_call(expr: &Expression, alias: &str) -> bool {
    matches!(expr,
        Expression::Call { callee, .. }
            if matches!(callee.as_ref(), Expression::Member {
                object,
                property,
                computed: false,
                ..
            } if matches!(object.as_ref(), Expression::Identifier(name) if name == alias)
                && well_formed_static_name(property).is_some_and(|name| name == "once")))
}

pub(super) fn confirmed_event_emitter_bindings(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                let Some(initializer) = &declarator.initializer else {
                    continue;
                };
                match &declarator.pattern {
                    BindingPattern::Identifier(local)
                        if is_require_event_emitter_member_initializer(
                            initializer,
                            binding_lookup,
                        ) || is_require_events_module_initializer(
                            initializer,
                            binding_lookup,
                        ) =>
                    {
                        candidates.insert(local.clone(), (statement_index, declarator_index));
                    }
                    BindingPattern::ObjectPattern(properties)
                        if is_require_events_module_initializer(initializer, binding_lookup) =>
                    {
                        for property in properties {
                            if !property.computed
                                && well_formed_static_name(&property.key)
                                    .is_some_and(|name| name == "EventEmitter")
                                && let BindingPattern::Identifier(local) = &property.value
                            {
                                candidates
                                    .insert(local.clone(), (statement_index, declarator_index));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(local, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                local,
                LoweringOnlyModuleAliasSurface::EventEmitter,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    local,
                    LoweringOnlyModuleAliasSurface::EventEmitter,
                )
            }) && !body.iter().any(|statement| {
                module_alias_statement_has_rejected_use(
                    statement,
                    local,
                    LoweringOnlyModuleAliasSurface::EventEmitter,
                )
            })
        })
        .map(|(local, _)| local)
        .collect()
}

pub(super) fn confirmed_events_once_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for declaration in &vd.declarations {
                let (Some(init), BindingPattern::ObjectPattern(properties)) =
                    (&declaration.initializer, &declaration.pattern)
                else {
                    continue;
                };
                if !is_require_events_module_initializer(init, binding_lookup) {
                    continue;
                }
                for property in properties {
                    if property.computed
                        || !well_formed_static_name(&property.key)
                            .is_some_and(|name| name == "once")
                    {
                        continue;
                    }
                    if let BindingPattern::Identifier(local) = &property.value {
                        candidates.insert(local.clone());
                    }
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|local| {
            body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    local,
                    LoweringOnlyModuleAliasSurface::EventsOnce,
                )
            })
        })
        .collect()
}

pub(super) fn confirmed_events_once_named_imports(body: &[Statement]) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && import.import_attributes.is_empty()
            && module_source_matches(&import.source, is_events_module_specifier)
            && let ImportClause::Named { specifiers } = &import.clause
        {
            for specifier in specifiers {
                if specifier.import_name == "once" {
                    candidates.insert(specifier.local_name.clone());
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|local| {
            body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    local,
                    LoweringOnlyModuleAliasSurface::EventsOnce,
                )
            })
        })
        .collect()
}

pub(super) fn confirmed_events_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for declaration in &vd.declarations {
                if let (BindingPattern::Identifier(alias), Some(init)) =
                    (&declaration.pattern, &declaration.initializer)
                    && is_require_events_module_initializer(init, binding_lookup)
                {
                    candidates.insert(alias.clone());
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|alias| {
            body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(
                    statement,
                    alias,
                    LoweringOnlyModuleAliasSurface::EventsModule,
                )
            })
        })
        .collect()
}

pub(super) fn confirmed_events_destructure_locals(
    pattern: &BindingPattern,
    init: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<Vec<String>> {
    let BindingPattern::ObjectPattern(properties) = pattern else {
        return None;
    };
    if !is_require_events_module_initializer(init, binding_lookup) {
        return None;
    }

    let mut locals = Vec::new();
    for property in properties {
        if property.computed {
            return None;
        }
        let BindingPattern::Identifier(local) = &property.value else {
            return None;
        };
        let confirmed = match well_formed_static_name(&property.key) {
            Some("EventEmitter") => {
                binding_lookup.contains_key(&event_emitter_binding_sentinel(local))
            }
            Some("once") => binding_lookup.contains_key(&events_once_binding_sentinel(local)),
            _ => false,
        };
        if !confirmed {
            return None;
        }
        locals.push(local.clone());
    }
    (!locals.is_empty()).then_some(locals)
}

pub(super) fn seed_events_module_sentinels(
    body_lookup: &mut BTreeMap<String, BindingId>,
    outer_lookup: &BTreeMap<String, BindingId>,
) {
    seed_url_module_sentinels(body_lookup, outer_lookup);
    seed_prefixed_sentinels(
        body_lookup,
        outer_lookup,
        &[
            "\0eventemitter\0",
            "\0cjs-eventemitter-instanceof\0",
            "\0eventsonce\0",
            "\0eventsmod\0",
        ],
    );
}

pub(super) fn suppress_events_module_sentinel(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    name: &str,
) {
    binding_lookup.remove(&event_emitter_binding_sentinel(name));
    binding_lookup.remove(&commonjs_event_emitter_instanceof_sentinel(name));
    binding_lookup.remove(&events_once_binding_sentinel(name));
    binding_lookup.remove(&events_module_alias_sentinel(name));
    suppress_url_module_sentinel(binding_lookup, name);
}

pub(super) fn suppress_events_module_sentinels(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    names: &BTreeSet<String>,
) {
    for name in names {
        suppress_events_module_sentinel(binding_lookup, name);
    }
    suppress_url_module_sentinels(binding_lookup, names);
}

pub(super) fn events_once_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    match callee {
        Expression::Identifier(name)
            if binding_lookup.contains_key(&events_once_binding_sentinel(name)) =>
        {
            Some("builtin:EventsOnce")
        }
        Expression::Member {
            object,
            property,
            computed: false,
            ..
        } if matches!(object.as_ref(), Expression::Identifier(name)
            if binding_lookup.contains_key(&events_module_alias_sentinel(name)))
            && well_formed_static_name(property).is_some_and(|name| name == "once") =>
        {
            Some("builtin:EventsOnce")
        }
        _ => None,
    }
}

/// bd-qmy52: true when `specifier` names the Node os module — `os` or
/// `node:os`.
pub(super) fn is_os_module_specifier(specifier: &str) -> bool {
    specifier == "os" || specifier == "node:os"
}

/// bd-qmy52: sentinel key recording that `name` is bound to the os module via
/// `const <name> = require('os')` AND used as a recognized os builtin. Mirror
/// of [`path_module_alias_sentinel`].
pub(super) fn os_module_alias_sentinel(name: &str) -> String {
    format!("\0osmod\0{name}")
}

/// bd-qmy52: true when `expr` is exactly `require('os')` / `require('node:os')`
/// with an unshadowed `require`.
pub(super) fn is_require_os_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_os_module_specifier))
}

/// bd-qmy52: capability tag for a recognized `os` method. Single source of
/// truth shared by the usage-lookahead scan and the call-site recognizer. All
/// of these are pure-compute in this engine: the interpreter dispatch returns
/// FIXED engine-contained values (documented at the dispatch arms) — the
/// engine has no ambient authority, so nothing here reads the real host.
pub(crate) fn os_method_capability(method: &str) -> Option<&'static str> {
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

/// The `os` methods in Node v22's key order, each with an
/// [`os_method_capability`]: the members of the runtime `require('os')`
/// module object (bd-9vouw.204) and the names of their builtins.
pub(crate) const OS_METHOD_NAMES: [&str; 20] = [
    "arch",
    "availableParallelism",
    "cpus",
    "endianness",
    "freemem",
    "getPriority",
    "homedir",
    "hostname",
    "loadavg",
    "networkInterfaces",
    "platform",
    "release",
    "setPriority",
    "tmpdir",
    "totalmem",
    "type",
    "userInfo",
    "uptime",
    "version",
    "machine",
];

/// bd-qmy52: what a recognized `os` property READ lowers to.
pub(super) enum OsMemberReadLowering {
    /// Deterministic constant (`os.EOL`, `os.devNull`) — a string literal.
    StringConstant(&'static str),
    /// `os.constants` — a 0-arg `builtin:OsConstants` HostCall allocating the
    /// nested `{ signals, errno, priority }` object.
    ConstantsHostcall,
}

/// bd-qmy52: the lowering of a recognized `os` property name, per Node
/// (linux). Shared by the scan and the member arm so the confirmed-alias gate
/// can never diverge from what the lowering rewrites.
pub(super) fn os_property_read_lowering(property: &str) -> Option<OsMemberReadLowering> {
    match property {
        "EOL" => Some(OsMemberReadLowering::StringConstant("\n")),
        "devNull" => Some(OsMemberReadLowering::StringConstant("/dev/null")),
        "constants" => Some(OsMemberReadLowering::ConstantsHostcall),
        _ => None,
    }
}

/// bd-qmy52: true when `expr` IS the os module object at lowering time — a
/// sentinel-recorded require-binding alias or the inline `require('os')` call.
pub(super) fn is_os_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&os_module_alias_sentinel(alias))
        }
        Expression::Call {
            callee, arguments, ..
        } => {
            matches!(callee.as_ref(), Expression::Identifier(name)
                if is_builtin_require_callee(binding_lookup, name))
                && matches!(arguments.as_slice(), [spec]
                    if well_formed_string_literal(spec).is_some_and(is_os_module_specifier))
        }
        _ => false,
    }
}

/// bd-qmy52: recognize an `os` builtin member call and return its
/// `builtin:Os*` capability. Purely syntactic; no sub-namespaces.
pub(super) fn os_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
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

/// bd-qmy52: recognize an `os` property READ (`os.EOL`, `os.devNull`,
/// `os.constants`) on a recognized os-module object and return its lowering.
/// Accepts the same static/quoted property shapes as [`path_member_constant`].
pub(super) fn os_member_read_lowering(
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
pub(super) fn is_os_alias_method_callee(
    callee: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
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
pub(super) fn is_os_alias_property_read(expr: &Expression, alias_names: &BTreeSet<String>) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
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
pub(super) fn expr_contains_os_alias_usage(
    expr: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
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
pub(super) fn confirmed_os_module_aliases(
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

/// bd-d0n7u: only plaintext `http` enters the hermetic loopback facade.
pub(super) fn is_http_module_specifier(specifier: &str) -> bool {
    matches!(specifier, "http" | "node:http")
}

/// HTTPS retains its existing external `net:*` path. Keeping a distinct
/// recognizer prevents the hermetic HTTP facade from silently treating TLS as
/// plaintext.
pub(super) fn is_https_module_specifier(specifier: &str) -> bool {
    matches!(specifier, "https" | "node:https")
}

pub(super) fn http_module_alias_sentinel(name: &str) -> String {
    format!("\0httpmod\0{name}")
}

pub(super) fn https_module_alias_sentinel(name: &str) -> String {
    format!("\0httpsmod\0{name}")
}

pub(super) fn is_require_http_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_http_module_specifier))
}

pub(super) fn is_require_https_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_https_module_specifier))
}

pub(super) fn http_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "createServer" => Some("builtin:HttpCreateServer"),
        "get" => Some("builtin:HttpGet"),
        "request" => Some("builtin:HttpRequest"),
        _ => None,
    }
}

pub(super) fn https_external_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "get" => Some("builtin:HttpsGet"),
        "request" => Some("builtin:HttpsRequest"),
        _ => None,
    }
}

pub(super) fn http_property_capability(property: &str) -> Option<&'static str> {
    match property {
        "STATUS_CODES" => Some("builtin:HttpStatusCodes"),
        "METHODS" => Some("builtin:HttpMethods"),
        _ => None,
    }
}

pub(super) fn is_http_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&http_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => is_require_http_module_initializer(expr, binding_lookup),
        _ => false,
    }
}

pub(super) fn is_https_module_object(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    match expr {
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&https_module_alias_sentinel(alias))
        }
        Expression::Call { .. } => is_require_https_module_initializer(expr, binding_lookup),
        _ => false,
    }
}

pub(super) fn http_member_name<'a>(
    expression: &'a Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'a str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = expression
    else {
        return None;
    };
    if !is_http_module_object(object, binding_lookup) {
        return None;
    }
    well_formed_static_name(property)
}

pub(super) fn https_member_name<'a>(
    expression: &'a Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'a str> {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = expression
    else {
        return None;
    };
    if !is_https_module_object(object, binding_lookup) {
        return None;
    }
    well_formed_static_name(property)
}

pub(super) fn http_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    http_member_name(callee, binding_lookup).and_then(http_method_capability)
}

pub(super) fn https_external_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    https_member_name(callee, binding_lookup).and_then(https_external_method_capability)
}

pub(super) fn http_agent_constructor_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    (http_member_name(callee, binding_lookup) == Some("Agent")).then_some("builtin:HttpAgent")
}

pub(super) fn http_member_read_capability(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    if computed || !is_http_module_object(object, binding_lookup) {
        return None;
    }
    well_formed_static_name(property).and_then(http_property_capability)
}

pub(super) fn confirmed_http_like_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
    initializer_matches: fn(&Expression, &BTreeMap<String, BindingId>) -> bool,
    surface: LoweringOnlyModuleAliasSurface,
) -> BTreeSet<String> {
    // Authenticated CommonJS owns mutable, first-class module objects. A
    // const binding does not make its exported methods immutable.
    if require_is_commonjs_wrapper(binding_lookup) {
        return BTreeSet::new();
    }
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(declaration) = statement {
            if declaration.kind != VariableDeclarationKind::Const {
                continue;
            }
            for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
                if let (BindingPattern::Identifier(alias), Some(initializer)) =
                    (&declarator.pattern, &declarator.initializer)
                    && initializer_matches(initializer, binding_lookup)
                {
                    candidates.insert(alias.clone(), (statement_index, declarator_index));
                }
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                surface,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
            }) && !body
                .iter()
                .any(|statement| module_alias_statement_has_rejected_use(statement, alias, surface))
        })
        .map(|(alias, _)| alias)
        .collect()
}

pub(super) fn confirmed_http_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    confirmed_http_like_module_aliases(
        body,
        binding_lookup,
        is_require_http_module_initializer,
        LoweringOnlyModuleAliasSurface::Http,
    )
}

pub(super) fn confirmed_https_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    confirmed_http_like_module_aliases(
        body,
        binding_lookup,
        is_require_https_module_initializer,
        LoweringOnlyModuleAliasSurface::HttpsExternal,
    )
}

pub(super) fn http_named_import_sentinel(local_name: &str, capability: &str) -> String {
    format!("\0httpnamed\0{capability}\0{local_name}")
}

pub(super) fn confirmed_http_like_namespace_import_aliases(
    body: &[Statement],
    source_matches: fn(&str) -> bool,
    surface: LoweringOnlyModuleAliasSurface,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && import.import_attributes.is_empty()
            && module_source_matches(&import.source, source_matches)
        {
            match &import.clause {
                ImportClause::Namespace { local } | ImportClause::Default { local } => {
                    candidates.insert(local.clone());
                }
                _ => {}
            }
        }
    }
    candidates
        .into_iter()
        .filter(|alias| {
            body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
            }) && !body
                .iter()
                .any(|statement| module_alias_statement_has_rejected_use(statement, alias, surface))
        })
        .collect()
}

pub(super) fn confirmed_http_namespace_import_aliases(body: &[Statement]) -> BTreeSet<String> {
    confirmed_http_like_namespace_import_aliases(
        body,
        is_http_module_specifier,
        LoweringOnlyModuleAliasSurface::Http,
    )
}

pub(super) fn confirmed_https_namespace_import_aliases(body: &[Statement]) -> BTreeSet<String> {
    confirmed_http_like_namespace_import_aliases(
        body,
        is_https_module_specifier,
        LoweringOnlyModuleAliasSurface::HttpsExternal,
    )
}

pub(super) fn confirmed_http_like_named_imports(
    body: &[Statement],
    source_matches: fn(&str) -> bool,
    capability_for_name: fn(&str) -> Option<&'static str>,
) -> BTreeMap<String, &'static str> {
    let mut candidates: BTreeMap<String, &'static str> = BTreeMap::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && import.import_attributes.is_empty()
            && module_source_matches(&import.source, source_matches)
            && let ImportClause::Named { specifiers } = &import.clause
        {
            for spec in specifiers {
                let Some(capability) = capability_for_name(&spec.import_name) else {
                    continue;
                };
                candidates.insert(spec.local_name.clone(), capability);
            }
        }
    }
    candidates
        .into_iter()
        .filter(|(local, capability)| {
            let surface = if *capability == "builtin:HttpCreateServer" {
                LoweringOnlyModuleAliasSurface::HttpNamedCreateServer
            } else {
                LoweringOnlyModuleAliasSurface::HttpNamedRequest
            };
            body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(statement, local, surface)
            }) && !body
                .iter()
                .any(|statement| module_alias_statement_has_rejected_use(statement, local, surface))
        })
        .collect()
}

pub(super) fn confirmed_http_named_imports(body: &[Statement]) -> BTreeMap<String, &'static str> {
    confirmed_http_like_named_imports(body, is_http_module_specifier, http_method_capability)
}

pub(super) fn confirmed_https_named_imports(body: &[Statement]) -> BTreeMap<String, &'static str> {
    confirmed_http_like_named_imports(
        body,
        is_https_module_specifier,
        https_external_method_capability,
    )
}

pub(super) fn http_named_import_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(name) = callee else {
        return None;
    };
    [
        "builtin:HttpCreateServer",
        "builtin:HttpGet",
        "builtin:HttpRequest",
        "builtin:HttpsGet",
        "builtin:HttpsRequest",
    ]
    .into_iter()
    .find(|&capability| binding_lookup.contains_key(&http_named_import_sentinel(name, capability)))
}

/// bd-201vt: the *async callback* analogue of [`fs_builtin_call_capability`].
/// Recognizes the idiomatic Node callback forms
///   * inline:  `require('fs').readFile(path, cb)` / `.writeFile(path, data, cb)`
///   * binding: `fs.readFile(path, cb)` where `fs` was aliased via
///     `const fs = require('fs')` (recorded as a NUL-sentinel, gated on usage by
///     the same pre-scan as the sync form — see [`is_fs_alias_method_callee`]).
///
/// Returns the SAME `fs:read`/`fs:write` capability as the sync form: the host
/// effect is identical, and the trailing callback closure is carried as a normal
/// trailing HostCall argument that `dispatch_host_io_hostcall` detects (a
/// `Value::Closure` in the last slot) to switch to the async path — schedule the
/// callback as an `IoCompletion` macrotask and return `undefined`. Only the
/// `fs`/`node:fs` specifier and the async `readFile`/`writeFile` methods match
/// (the `*Sync` methods stay with the sync recognizer; fs/promises is separate).
pub(super) fn fs_callback_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    if binding_lookup.contains_key(PRESERVE_RUNTIME_MODULE_LOADS_SENTINEL) {
        return None;
    }
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    let receiver_is_fs_module = match object.as_ref() {
        // inline `require('fs')` / `require('node:fs')` receiver.
        Expression::Call {
            callee: require_callee,
            arguments: require_args,
            ..
        } => {
            matches!(require_callee.as_ref(), Expression::Identifier(name) if name == "require")
                && matches!(require_args.as_slice(), [spec]
                    if well_formed_string_literal(spec).is_some_and(is_fs_module_specifier))
        }
        // binding form: identifier aliased to the fs module.
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&fs_module_alias_sentinel(alias))
        }
        _ => false,
    };
    if !receiver_is_fs_module {
        return None;
    }
    let method = well_formed_static_name(property)?;
    match method {
        "readFile" => Some("fs:read"),
        "writeFile" => Some("fs:write"),
        _ => None,
    }
}

/// True when `callee` is exactly the bare identifier `name` — the direct-call
/// shape `readFileSync(path)` of an fs function brought in by a named ESM import
/// `import { readFileSync } from 'node:fs'` (bd-1xl17.b). Used as the
/// usage-lookahead target for [`expr_contains_matching_call`].
pub(super) fn is_fs_named_callee(callee: &Expression, name: &str) -> bool {
    matches!(callee, Expression::Identifier(n) if n == name)
}

pub(super) fn body_deep_contains_fs_named_call(body: &[Statement], local: &str) -> bool {
    body.iter().any(|stmt| {
        timers_scan_statement_deep(stmt, &|candidate| {
            matches!(candidate,
                Expression::Call { callee, .. } | Expression::OptionalCall { callee, .. }
                    if is_fs_named_callee(callee, local))
        })
    })
}

/// Sentinel key recording that the local binding `local_name` is an fs *named
/// import* (`import { readFileSync } from 'node:fs'`, incl. `as` renames) bound to
/// `capability` ("fs:read"/"fs:write") AND used as a direct call (bd-1xl17.b).
/// Like [`fs_module_alias_sentinel`] it lives in the lowering `binding_lookup`;
/// the leading NUL and the `:` inside the capability cannot occur in a JS
/// identifier, so the composite key never collides with a real binding. This lets
/// the direct-call recognizer map `readFileSync(...)` to its `fs:` hostcall
/// without threading an import-provenance map through the IR1 recursion.
pub(super) fn fs_named_import_sentinel(local_name: &str, capability: &str) -> String {
    format!("\0fsnamed\0{capability}\0{local_name}")
}

fn is_primitive_fs_option(expr: &Expression) -> bool {
    matches!(
        expr,
        Expression::UndefinedLiteral | Expression::NullLiteral | Expression::StringLiteral(_)
    )
}

/// CommonJS and ESM must agree on which reads can skip the JS facade.
/// The native file reader decodes bytes. Directory and link operations
/// return UTF-8 names. Leave other conversions and error ordering to JS.
pub(super) fn direct_fs_read_options(method: &str, options: Option<&Expression>) -> bool {
    let file = match method {
        "readFileSync" | "readFile" => true,
        "readdirSync" | "readdir" | "readlinkSync" | "realpathSync" => false,
        _ => return true,
    };
    match options {
        None | Some(Expression::UndefinedLiteral | Expression::NullLiteral) => true,
        Some(Expression::StringLiteral(name)) => name.as_str().is_some_and(|name| {
            name.is_empty()
                || name.eq_ignore_ascii_case("utf8")
                || name.eq_ignore_ascii_case("utf-8")
                || (file
                    && crate::baseline_interpreter::InterpreterCore::is_recognized_fs_encoding(
                        name,
                    ))
        }),
        _ => false,
    }
}

fn is_valid_legacy_fs_named_call(import_name: &str, arguments: &[Expression]) -> bool {
    if arguments
        .iter()
        .any(|arg| matches!(arg, Expression::SpreadElement(_)))
    {
        return false;
    }
    match import_name {
        "readFileSync" => {
            (1..=2).contains(&arguments.len())
                && direct_fs_read_options(import_name, arguments.get(1))
        }
        "writeFileSync" => {
            (2..=3).contains(&arguments.len())
                && arguments.get(2).is_none_or(is_primitive_fs_option)
        }
        "readFile" => {
            arguments.len() == 2
                || (arguments.len() == 3 && direct_fs_read_options(import_name, arguments.get(1)))
        }
        "writeFile" => {
            arguments.len() == 3 && !matches!(arguments[2], Expression::ObjectLiteral(_))
        }
        _ => false,
    }
}

fn is_valid_legacy_fs_promises_named_call(import_name: &str, arguments: &[Expression]) -> bool {
    if arguments
        .iter()
        .any(|arg| matches!(arg, Expression::SpreadElement(_)))
    {
        return false;
    }
    match import_name {
        "readFile" => {
            (1..=2).contains(&arguments.len())
                && direct_fs_read_options(import_name, arguments.get(1))
        }
        "writeFile" => arguments.len() == 2,
        _ => false,
    }
}

fn is_valid_legacy_fs_namespace_method_call(method: &str, arguments: &[Expression]) -> bool {
    if arguments
        .iter()
        .any(|arg| matches!(arg, Expression::SpreadElement(_)))
    {
        return false;
    }
    if matches!(method, "readFile" | "writeFile") {
        return is_valid_legacy_fs_named_call(method, arguments);
    }
    let Some(spec) = fs_sync_builtin_spec(method) else {
        return false;
    };
    spec.accepts_arity(arguments.len())
        && direct_fs_read_options(method, arguments.get(1))
        && (!matches!(method, "writeFileSync" | "appendFileSync")
            || arguments.get(2).is_none_or(is_primitive_fs_option))
}

fn is_valid_legacy_fs_promises_namespace_method_call(
    method: &str,
    arguments: &[Expression],
) -> bool {
    if arguments
        .iter()
        .any(|arg| matches!(arg, Expression::SpreadElement(_)))
    {
        return false;
    }
    match method {
        "readFile" | "readdir" => {
            (1..=2).contains(&arguments.len()) && direct_fs_read_options(method, arguments.get(1))
        }
        "mkdir" => {
            (1..=2).contains(&arguments.len())
                && arguments.get(1).is_none_or(is_primitive_fs_option)
        }
        "writeFile" => arguments.len() == 2,
        _ => false,
    }
}

#[derive(Default)]
struct FsLegacyBindingUse {
    is_promises: bool,
    import_name: String,
    valid_uses: usize,
    invalid_or_escaped: bool,
}

struct FsLegacyEsmUses {
    scopes: Vec<BTreeSet<String>>,
    named: BTreeMap<String, FsLegacyBindingUse>,
    namespaces: BTreeMap<String, FsLegacyBindingUse>,
    assignment_target: bool,
}

impl FsLegacyEsmUses {
    fn analyze(body: &[Statement]) -> Self {
        let mut named = BTreeMap::new();
        let mut namespaces = BTreeMap::new();
        for stmt in body {
            let Statement::Import(import) = stmt else {
                continue;
            };
            if !import.import_attributes.is_empty() {
                continue;
            }
            let is_promises = if module_source_matches(&import.source, is_fs_module_specifier) {
                false
            } else if module_source_matches(&import.source, is_fs_promises_module_specifier) {
                true
            } else {
                continue;
            };
            match &import.clause {
                ImportClause::Namespace { local } | ImportClause::Default { local } => {
                    namespaces.insert(
                        local.clone(),
                        FsLegacyBindingUse {
                            is_promises,
                            import_name: String::new(),
                            valid_uses: 0,
                            invalid_or_escaped: false,
                        },
                    );
                }
                ImportClause::Named { specifiers } => {
                    for spec in specifiers {
                        named.insert(
                            spec.local_name.clone(),
                            FsLegacyBindingUse {
                                is_promises,
                                import_name: spec.import_name.clone(),
                                valid_uses: 0,
                                invalid_or_escaped: false,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        let mut walker = Self {
            scopes: Vec::new(),
            named,
            namespaces,
            assignment_target: false,
        };
        if walker.named.is_empty() && walker.namespaces.is_empty() {
            return walker;
        }
        for stmt in body {
            if let Statement::Export(export) = stmt
                && let ExportKind::NamedClause(clause) = &export.kind
                && clause.source().is_none()
            {
                for (local, _) in parse_named_export_clause_bindings(clause.canonical_head()) {
                    if let Some(entry) = walker.named.get_mut(&local) {
                        entry.invalid_or_escaped = true;
                    }
                    if let Some(entry) = walker.namespaces.get_mut(&local) {
                        entry.invalid_or_escaped = true;
                    }
                }
            }
        }
        let mut cloned_body = body.to_vec();
        let _ = with_statement::Walk::statements(&mut walker, &mut cloned_body);
        walker
    }

    fn scoped(
        &mut self,
        names: BTreeSet<String>,
        walk: impl FnOnce(&mut Self) -> with_statement::Outcome,
    ) -> with_statement::Outcome {
        self.scopes.push(names);
        let outcome = walk(self);
        self.scopes.pop();
        outcome
    }

    fn shadowed(&self, name: &str) -> bool {
        self.scopes.iter().any(|scope| scope.contains(name))
    }

    fn invalidate_all(&mut self) {
        for entry in self.named.values_mut() {
            entry.invalid_or_escaped = true;
        }
        for entry in self.namespaces.values_mut() {
            entry.invalid_or_escaped = true;
        }
    }

    fn import_handled_by_legacy_oneshot(&self, import: &crate::ast::ImportDeclaration) -> bool {
        if !import.import_attributes.is_empty() {
            return false;
        }
        let is_promises = if module_source_matches(&import.source, is_fs_module_specifier) {
            false
        } else if module_source_matches(&import.source, is_fs_promises_module_specifier) {
            true
        } else {
            return false;
        };
        match &import.clause {
            ImportClause::Namespace { local } | ImportClause::Default { local } => self
                .namespaces
                .get(local)
                .is_some_and(|entry| !entry.invalid_or_escaped && entry.valid_uses > 0),
            ImportClause::Named { specifiers } => {
                if specifiers.is_empty() {
                    return false;
                }
                let mut any_called = false;
                for spec in specifiers {
                    let supported = if is_promises {
                        matches!(spec.import_name.as_str(), "readFile" | "writeFile")
                    } else {
                        matches!(
                            spec.import_name.as_str(),
                            "readFileSync" | "writeFileSync" | "readFile" | "writeFile"
                        )
                    };
                    if !supported {
                        return false;
                    }
                    let Some(entry) = self.named.get(&spec.local_name) else {
                        return false;
                    };
                    if entry.invalid_or_escaped {
                        return false;
                    }
                    if entry.valid_uses > 0 {
                        any_called = true;
                    }
                }
                any_called
            }
            _ => false,
        }
    }
}

impl with_statement::Walk for FsLegacyEsmUses {
    fn block(&mut self, statements: &mut [Statement]) -> with_statement::Outcome {
        let mut names = BTreeSet::new();
        with_statement::lexical_names(statements, &mut names);
        self.scoped(names, |walker| {
            with_statement::Walk::statements(walker, statements)
        })
    }

    fn catch_clause(&mut self, clause: &mut crate::ast::CatchClause) -> with_statement::Outcome {
        let mut names: BTreeSet<String> = clause.parameter.iter().cloned().collect();
        with_statement::lexical_names(&clause.body.body, &mut names);
        self.scoped(names, |walker| {
            with_statement::Walk::statements(walker, &mut clause.body.body)
        })
    }

    fn switch_cases(&mut self, cases: &mut [crate::ast::SwitchCase]) -> with_statement::Outcome {
        let mut names = BTreeSet::new();
        for case in cases.iter() {
            with_statement::lexical_names(&case.consequent, &mut names);
        }
        self.scoped(names, |walker| {
            with_statement::walk_switch_cases(walker, cases)
        })
    }

    fn function(&mut self, function: with_statement::FunctionParts<'_>) -> with_statement::Outcome {
        let mut names = BTreeSet::new();
        names.extend(function.own_name.map(str::to_string));
        for param in function.params.iter() {
            names.extend(
                param
                    .pattern
                    .binding_names()
                    .into_iter()
                    .map(str::to_string),
            );
        }
        if let with_statement::FunctionBody::Block(block) = &function.body {
            with_statement::var_names(&block.body, &mut names);
            with_statement::lexical_names(&block.body, &mut names);
        }
        self.scoped(names, |walker| {
            with_statement::walk_function(walker, function)
        })
    }

    fn statement(&mut self, statement: &mut Statement) -> with_statement::Outcome {
        if matches!(statement, Statement::With(_)) {
            self.invalidate_all();
            return Ok(());
        }
        let names = |pattern: &BindingPattern| {
            pattern
                .binding_names()
                .into_iter()
                .map(str::to_string)
                .collect::<BTreeSet<_>>()
        };
        let head = match &*statement {
            Statement::For(for_stmt) => match for_stmt.init.as_deref() {
                Some(Statement::VariableDeclaration(declaration)) => declaration
                    .declarations
                    .iter()
                    .flat_map(|declarator| names(&declarator.pattern))
                    .collect(),
                _ => BTreeSet::new(),
            },
            Statement::ForIn(for_in) if for_in.binding_kind.is_some() => names(&for_in.binding),
            Statement::ForOf(for_of) if for_of.binding_kind.is_some() => names(&for_of.binding),
            _ => BTreeSet::new(),
        };
        if head.is_empty() {
            with_statement::walk_statement(self, statement)
        } else {
            self.scoped(head, |walker| {
                with_statement::walk_statement(walker, statement)
            })
        }
    }

    fn class(
        &mut self,
        name: Option<&str>,
        super_class: Option<&mut Expression>,
        body: &mut [MethodDefinition],
    ) -> with_statement::Outcome {
        let names: BTreeSet<String> = name.map(str::to_string).into_iter().collect();
        self.scoped(names, |walker| {
            with_statement::walk_class(walker, super_class, body)
        })
    }

    fn expression(&mut self, expression: &mut Expression) -> with_statement::Outcome {
        let is_target = self.assignment_target;
        self.assignment_target = false;
        if let Expression::Assignment { left, right, .. } = expression {
            self.assignment_target = true;
            let outcome = self.expression(left);
            self.assignment_target = false;
            outcome?;
            return self.expression(right);
        }
        if let Expression::Unary {
            operator: UnaryOperator::Delete | UnaryOperator::StrictDelete,
            argument,
        } = expression
        {
            self.assignment_target = true;
            let outcome = self.expression(argument);
            self.assignment_target = false;
            return outcome;
        }
        if !is_target
            && let Expression::Member {
                object,
                property: const_prop,
                computed: false,
                ..
            } = expression
            && let Expression::Member {
                object: fs_obj,
                property: constants_prop,
                computed: false,
                ..
            } = object.as_ref()
            && well_formed_static_name(constants_prop) == Some("constants")
            && matches!(
                well_formed_static_name(const_prop),
                Some("F_OK" | "R_OK" | "W_OK" | "X_OK")
            )
            && let Expression::Identifier(local) = fs_obj.as_ref()
            && !self.shadowed(local)
            && let Some(entry) = self.namespaces.get_mut(local)
            && !entry.is_promises
        {
            entry.valid_uses += 1;
            return Ok(());
        }
        if !is_target
            && let Expression::Call {
                callee, arguments, ..
            } = expression
        {
            if let Expression::Identifier(local) = callee.as_ref()
                && !self.shadowed(local)
                && self.named.contains_key(local)
            {
                let local = local.clone();
                for arg in arguments.iter_mut() {
                    self.expression(arg)?;
                }
                if let Some(entry) = self.named.get_mut(&local) {
                    let valid = if entry.is_promises {
                        is_valid_legacy_fs_promises_named_call(&entry.import_name, arguments)
                    } else {
                        is_valid_legacy_fs_named_call(&entry.import_name, arguments)
                    };
                    if valid {
                        entry.valid_uses += 1;
                    } else {
                        entry.invalid_or_escaped = true;
                    }
                }
                return Ok(());
            }
            if let Expression::Member {
                object,
                property,
                computed: false,
                ..
            } = callee.as_ref()
                && let Expression::Identifier(local) = object.as_ref()
                && !self.shadowed(local)
                && self.namespaces.contains_key(local)
            {
                let local = local.clone();
                let method = well_formed_static_name(property).map(str::to_string);
                for arg in arguments.iter_mut() {
                    self.expression(arg)?;
                }
                if let Some(entry) = self.namespaces.get_mut(&local) {
                    let valid = method.as_deref().is_some_and(|method| {
                        if entry.is_promises {
                            is_valid_legacy_fs_promises_namespace_method_call(method, arguments)
                        } else {
                            is_valid_legacy_fs_namespace_method_call(method, arguments)
                        }
                    });
                    if valid {
                        entry.valid_uses += 1;
                    } else {
                        entry.invalid_or_escaped = true;
                    }
                }
                return Ok(());
            }
        }
        if let Expression::Identifier(name) = expression
            && !self.shadowed(name)
        {
            if let Some(entry) = self.named.get_mut(name) {
                entry.invalid_or_escaped = true;
            }
            if let Some(entry) = self.namespaces.get_mut(name) {
                entry.invalid_or_escaped = true;
            }
            return Ok(());
        }
        with_statement::walk_expression(self, expression)
    }
}

/// True when `import` (targeting `'fs'` / `'node:fs'` / `'fs/promises'` /
/// `'node:fs/promises'`) is completely and soundly handled by the lightweight
/// one-shot ESM direct-call lowering (no option objects, no unsupported exports,
/// no escaping value uses).
pub(super) fn fs_import_handled_by_legacy_oneshot(
    body: &[Statement],
    import: &crate::ast::ImportDeclaration,
) -> bool {
    FsLegacyEsmUses::analyze(body).import_handled_by_legacy_oneshot(import)
}

/// Confirmed fs *namespace/default* ESM import aliases (bd-1xl17.b): a local
/// bound via `import * as <local> from 'node:fs'` or `import <local> from
/// 'node:fs'` whose every unshadowed use in `body` is a compatible one-shot
/// `<local>.readFileSync/writeFileSync/readFile/writeFile(...)` call or
/// `<local>.constants.<F_OK|R_OK|W_OK|X_OK>` read. Gated on usage so a
/// bare/unused fs import keeps its fail-closed runtime module-load behavior.
pub(super) fn confirmed_fs_namespace_import_aliases(body: &[Statement]) -> BTreeSet<String> {
    let uses = FsLegacyEsmUses::analyze(body);
    let mut confirmed = BTreeSet::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && module_source_matches(&import.source, is_fs_module_specifier)
            && uses.import_handled_by_legacy_oneshot(import)
            && let ImportClause::Namespace { local } | ImportClause::Default { local } =
                &import.clause
        {
            confirmed.insert(local.clone());
        }
    }
    confirmed
}

/// Confirmed fs *named* ESM imports (bd-1xl17.b): `import { readFileSync[,
/// writeFileSync, readFile, writeFile] } from 'node:fs'` (incl. `as` renames)
/// where EVERY specifier in the import statement is in the one-shot set, every
/// unshadowed use is a compatible direct call (no option objects, no spread, no
/// escaping value reference), and at least one specifier is called.
pub(super) fn confirmed_fs_named_imports(body: &[Statement]) -> BTreeMap<String, &'static str> {
    let uses = FsLegacyEsmUses::analyze(body);
    let mut confirmed: BTreeMap<String, &'static str> = BTreeMap::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && module_source_matches(&import.source, is_fs_module_specifier)
            && uses.import_handled_by_legacy_oneshot(import)
            && let ImportClause::Named { specifiers } = &import.clause
        {
            for spec in specifiers {
                let Some(entry) = uses.named.get(&spec.local_name) else {
                    continue;
                };
                if entry.valid_uses == 0 {
                    continue;
                }
                let capability = match spec.import_name.as_str() {
                    "readFileSync" | "readFile" => "fs:read",
                    "writeFileSync" | "writeFile" => "fs:write",
                    _ => continue,
                };
                confirmed.insert(spec.local_name.clone(), capability);
            }
        }
    }
    confirmed
}

/// bd-rmaze: confirmed *destructured CJS* sync-fs requires — `const {
/// readFileSync[, writeFileSync, readFile, writeFile] } = require('fs')` (incl.
/// `{ readFileSync: rd }` renames) whose destructured local is used as a direct
/// call `<local>(...)` at a top-level program position. Returns a map local-name
/// -> fs capability ("fs:read"/"fs:write"). The CJS-destructure analogue of
/// [`confirmed_fs_named_imports`] (the ESM named import) — both record the same
/// [`fs_named_import_sentinel`], so the shared direct-call recognizer
/// [`fs_named_import_call_capability`] + the named-import dispatch (which already
/// disambiguates the sync `readFileSync` from the async-callback `readFile` on
/// the trailing closure) handle the call sites unchanged. Mirrors
/// [`confirmed_fs_promises_destructured_requires`] for the synchronous module.
/// Usage-gated: a bare/unused destructured require is not recorded and keeps the
/// ambient-authority denial of `require('fs')`.
pub(super) fn confirmed_fs_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeMap<String, &'static str> {
    let mut candidates: BTreeMap<String, &'static str> = BTreeMap::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                let (Some(init), BindingPattern::ObjectPattern(props)) =
                    (&d.initializer, &d.pattern)
                else {
                    continue;
                };
                if !is_require_fs_module_initializer(init, binding_lookup) {
                    continue;
                }
                for prop in props {
                    if prop.computed {
                        continue;
                    }
                    let capability = match well_formed_static_name(&prop.key) {
                        // sync forms
                        Some("readFileSync") => "fs:read",
                        Some("writeFileSync") => "fs:write",
                        // async callback forms — same fs: capability; the
                        // trailing callback closure is detected at dispatch.
                        Some("readFile") => "fs:read",
                        Some("writeFile") => "fs:write",
                        _ => continue,
                    };
                    if let BindingPattern::Identifier(local) = &prop.value {
                        candidates.insert(local.clone(), capability);
                    }
                }
            }
        }
    }
    candidates
        .into_iter()
        .filter(|(local, _)| body_deep_contains_fs_named_call(body, local))
        .collect()
}

/// bd-rmaze: if `pattern`/`init` form a confirmed *destructured* sync-fs require
/// (`const { readFileSync } = require('fs')`), return the simple-identifier local
/// names to bind to `undefined` (eliding the faulting `require('fs')` load and
/// the property extraction; there is no real fs module object). Gated on at least
/// one local having been confirmed at the program pre-scan (recorded as an
/// [`fs_named_import_sentinel`]). Returns `None` for any non-plain pattern
/// (rest/nested/computed targets) or when no local is confirmed, leaving the
/// existing ambient-denial path intact. Unconfirmed sibling locals in a confirmed
/// declaration are still bound to `undefined` (fail-closed: invoking one faults,
/// exactly as the elided require would have). The synchronous analogue of
/// [`confirmed_fs_promises_destructure_locals`] (whose `const { promises } =
/// require('fs')` shape this defers to — a `promises` local is not an
/// `fs_named_import_sentinel`, so this returns `None` for it).
pub(super) fn confirmed_fs_destructure_locals(
    pattern: &BindingPattern,
    init: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<Vec<String>> {
    let BindingPattern::ObjectPattern(props) = pattern else {
        return None;
    };
    if !is_require_fs_module_initializer(init, binding_lookup) {
        return None;
    }
    let mut locals = Vec::new();
    let mut any_confirmed = false;
    for prop in props {
        if prop.computed {
            return None;
        }
        let BindingPattern::Identifier(local) = &prop.value else {
            return None;
        };
        let confirmed = binding_lookup.contains_key(&fs_named_import_sentinel(local, "fs:read"))
            || binding_lookup.contains_key(&fs_named_import_sentinel(local, "fs:write"));
        any_confirmed |= confirmed;
        locals.push(local.clone());
    }
    any_confirmed.then_some(locals)
}

/// Recognize a direct call to an fs *named import* — `readFileSync(path)` /
/// `writeFileSync(path, data)` brought in by `import { ... } from 'node:fs'`
/// (bd-1xl17.b) — and return its `fs:` hostcall capability. The local name
/// (respecting `as` renames) was recorded as a NUL-sentinel in `binding_lookup`
/// by the program pre-scan, gated on actual direct-call usage so a bare/unused fs
/// import keeps its current behavior. This is the ESM-named-import analogue of
/// [`fs_builtin_call_capability`]'s inline/binding member-call recognition.
pub(super) fn fs_named_import_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(name) = callee else {
        return None;
    };
    if binding_lookup.contains_key(&fs_named_import_sentinel(name, "fs:read")) {
        Some("fs:read")
    } else if binding_lookup.contains_key(&fs_named_import_sentinel(name, "fs:write")) {
        Some("fs:write")
    } else {
        None
    }
}

/// True when `specifier` names the Node promises filesystem module —
/// `fs/promises` or `node:fs/promises` (bd-1xl17.c). The async analogue of
/// [`is_fs_module_specifier`]; kept separate so the synchronous recognizers never
/// accept the promises module (its functions return Promises, not raw values).
pub(super) fn is_fs_promises_module_specifier(specifier: &str) -> bool {
    specifier == "fs/promises" || specifier == "node:fs/promises"
}

/// Sentinel key recording that the local binding `local_name` is an fs/promises
/// *named import* (`import { readFile } from 'node:fs/promises'`, incl. `as`
/// renames) bound to the underlying `capability` ("fs:read"/"fs:write") AND used
/// as a direct call (bd-1xl17.c). Mirrors [`fs_named_import_sentinel`] with a
/// distinct prefix so the async (Promise-returning) and synchronous forms never
/// collide in `binding_lookup`.
pub(super) fn fs_promises_named_import_sentinel(local_name: &str, capability: &str) -> String {
    format!("\0fspromnamed\0{capability}\0{local_name}")
}

/// Confirmed fs/promises *named* ESM imports (bd-1xl17.c): `import { readFile[,
/// writeFile] } from 'node:fs/promises'` (incl. `as` renames) whose local binding
/// is used as a direct call `<local>(...)` at a top-level program position.
/// Returns a map local-name -> underlying fs capability ("fs:read"/"fs:write").
/// The promises module exposes the un-suffixed names (`readFile`/`writeFile`),
/// each returning a Promise. Recorded as NUL-sentinels (see
/// [`fs_promises_named_import_sentinel`]) and gated on usage, exactly like the
/// synchronous named-import form ([`confirmed_fs_named_imports`]).
pub(super) fn confirmed_fs_promises_named_imports(
    body: &[Statement],
) -> BTreeMap<String, &'static str> {
    let uses = FsLegacyEsmUses::analyze(body);
    let mut confirmed: BTreeMap<String, &'static str> = BTreeMap::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && module_source_matches(&import.source, is_fs_promises_module_specifier)
            && uses.import_handled_by_legacy_oneshot(import)
            && let ImportClause::Named { specifiers } = &import.clause
        {
            for spec in specifiers {
                let Some(entry) = uses.named.get(&spec.local_name) else {
                    continue;
                };
                if entry.valid_uses == 0 {
                    continue;
                }
                let capability = match spec.import_name.as_str() {
                    "readFile" => "fs:read",
                    "writeFile" => "fs:write",
                    _ => continue,
                };
                confirmed.insert(spec.local_name.clone(), capability);
            }
        }
    }
    confirmed
}

/// Recognize a direct call to an fs/promises *named import* —
/// `readFile(path[, encoding])` / `writeFile(path, data)` brought in by
/// `import { ... } from 'node:fs/promises'` (bd-1xl17.c) — and return its
/// underlying `fs:` hostcall capability. The call site lowers this to the same
/// `fs:` HostCall as the synchronous form and then wraps the result in a
/// `promise:resolve` HostCall, so the call evaluates to a (resolved) Promise that
/// matches the Promise-returning contract of `fs/promises`. The async analogue of
/// [`fs_named_import_call_capability`].
pub(super) fn fs_promises_named_import_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(name) = callee else {
        return None;
    };
    if binding_lookup.contains_key(&fs_promises_named_import_sentinel(name, "fs:read")) {
        Some("fs:read")
    } else if binding_lookup.contains_key(&fs_promises_named_import_sentinel(name, "fs:write")) {
        Some("fs:write")
    } else {
        None
    }
}

/// True when `expr` is exactly `require('fs/promises')` / `require('node:fs/promises')`
/// with an unshadowed `require` — the initializer that aliases the promises fs
/// module in `const fsp = require('fs/promises')` (bd-1xl17.c). Mirrors
/// [`is_require_fs_module_initializer`].
pub(super) fn is_require_fs_promises_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_fs_promises_module_specifier))
}

/// Sentinel recording that `name` is bound to the fs/promises module via
/// `const <name> = require('fs/promises')` (bd-1xl17.c). Distinct prefix from
/// [`fs_module_alias_sentinel`] so the member-call recognizer knows the call is
/// async (Promise-returning) and wraps the result in `promise:resolve`.
pub(super) fn fs_promises_module_alias_sentinel(name: &str) -> String {
    format!("\0fsprommod\0{name}")
}

pub(super) fn fs_promises_method_spec(method: &str) -> Option<FsBuiltinCall> {
    let (capability, operation, min_args, max_args) = match method {
        "readFile" => ("fs:read", FsOperation::Read, 1, 2),
        "writeFile" => ("fs:write", FsOperation::Write, 2, 3),
        "mkdir" => ("fs:write", FsOperation::Mkdir, 1, 2),
        "readdir" => ("fs:read", FsOperation::ReadDir, 1, 2),
        _ => return None,
    };
    Some(FsBuiltinCall {
        capability,
        operation,
        min_args,
        max_args,
    })
}

/// True when `callee` is `<obj>.readFile` / `.writeFile` whose object identifier
/// is in `alias_names` — an fs/promises host method call on a
/// `const fsp = require('fs/promises')` alias (bd-1xl17.c). Mirrors
/// [`is_fs_alias_method_callee`] with the promises (un-suffixed) method names.
pub(super) fn is_fs_promises_alias_method_callee(
    callee: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return false;
    };
    let Expression::Identifier(obj) = object.as_ref() else {
        return false;
    };
    if !alias_names.contains(obj) {
        return false;
    }
    well_formed_static_name(property)
        .is_some_and(|method| fs_promises_method_spec(method).is_some())
}

/// Confirmed fs/promises module aliases (bd-1xl17.c): names bound via
/// `const <name> = require('fs/promises')` AND used as
/// `<name>.readFile/writeFile(...)` at a top-level position. Usage-gated exactly
/// like the synchronous [`confirmed_fs_module_aliases`], so a bare/unused
/// `const fsp = require('fs/promises')` keeps its current behavior.
pub(super) fn confirmed_fs_promises_module_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                // `const fsp = require('fs/promises')` (the promises module) OR
                // `const fsp = require('fs').promises` (the promises sub-object
                // hung off the synchronous fs module). Both alias the same
                // Promise-returning API, so both record the same module-alias
                // sentinel and share `fs_promises_builtin_call_capability`.
                if let (BindingPattern::Identifier(name), Some(init)) = (&d.pattern, &d.initializer)
                    && (is_require_fs_promises_module_initializer(init, binding_lookup)
                        || is_fs_promises_subobject(init, binding_lookup))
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
            timers_scan_statement_deep(stmt, &|candidate| {
                matches!(candidate,
                    Expression::Call { callee, .. } | Expression::OptionalCall { callee, .. }
                        if is_fs_promises_alias_method_callee(callee, &single))
            })
        }) {
            used.insert(name.clone());
        }
    }
    used
}

/// Confirmed fs/promises *namespace/default* ESM import aliases (bd-1xl17.c): a
/// local bound via `import * as fsp from 'node:fs/promises'` or `import fsp from
/// 'node:fs/promises'` that is actually used as `fsp.readFile/writeFile(...)` at a
/// top-level program position. The ESM analogue of the require-binding form
/// ([`confirmed_fs_promises_module_aliases`]); both record the same
/// [`fs_promises_module_alias_sentinel`] and reuse
/// [`fs_promises_builtin_call_capability`], so the call sites need no extra
/// handling. Usage-gated so a bare/unused fs/promises namespace/default import
/// keeps its current (runtime module-load) behavior.
pub(super) fn confirmed_fs_promises_namespace_import_aliases(
    body: &[Statement],
) -> BTreeSet<String> {
    let uses = FsLegacyEsmUses::analyze(body);
    let mut confirmed = BTreeSet::new();
    for stmt in body {
        if let Statement::Import(import) = stmt
            && module_source_matches(&import.source, is_fs_promises_module_specifier)
            && uses.import_handled_by_legacy_oneshot(import)
            && let ImportClause::Namespace { local } | ImportClause::Default { local } =
                &import.clause
        {
            confirmed.insert(local.clone());
        }
    }
    confirmed
}

/// Recognize an fs/promises read/write member call — inline
/// `require('fs/promises').readFile(path)` or binding `fsp.readFile(path)` where
/// `fsp` was aliased via `const fsp = require('fs/promises')` (bd-1xl17.c) — and
/// return its underlying `fs:` capability. The call site lowers this to the same
/// `fs:` HostCall as the synchronous form plus a `promise:resolve` wrap. The async
/// analogue of [`fs_builtin_call_capability`].
pub(super) fn fs_promises_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<FsBuiltinCall> {
    if binding_lookup.contains_key(PRESERVE_RUNTIME_MODULE_LOADS_SENTINEL)
        || require_is_commonjs_wrapper(binding_lookup)
    {
        return None;
    }
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    let receiver_is_fs_promises = match object.as_ref() {
        // inline `require('fs/promises')` / `require('node:fs/promises')` receiver.
        Expression::Call { .. } => {
            is_require_fs_promises_module_initializer(object, binding_lookup)
        }
        // binding form: identifier aliased to the fs/promises module.
        Expression::Identifier(alias) => {
            binding_lookup.contains_key(&fs_promises_module_alias_sentinel(alias))
        }
        // sub-object form: `require('fs').promises.readFile(...)` — the promises
        // API hung off the synchronous fs module (bd-1xl17.c).
        member @ Expression::Member { .. } => is_fs_promises_subobject(member, binding_lookup),
        _ => false,
    };
    if !receiver_is_fs_promises {
        return None;
    }
    let method = well_formed_static_name(property)?;
    fs_promises_method_spec(method)
}

/// True when `expr` is the `require('fs').promises` sub-object — the promises API
/// hung off the synchronous fs module (`const fsp = require('fs').promises` /
/// `require('fs').promises.readFile(...)`, bd-1xl17.c). Purely syntactic like the
/// other fs recognizers: there is no real `fs` heap object, so `.promises` is
/// recognized at lowering time and is never read at runtime. Both `fs` and
/// `node:fs` specifiers are accepted (via [`is_fs_module_specifier`]).
pub(super) fn is_fs_promises_subobject(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = expr
    else {
        return false;
    };
    let property_is_promises =
        well_formed_static_name(property).is_some_and(|name| name == "promises");
    if !property_is_promises {
        return false;
    }
    is_fs_module_object(object, binding_lookup)
}

/// Confirmed fs/promises *destructured* CJS requires (bd-1xl17.c):
/// `const { readFile[, writeFile] } = require('fs/promises')` (incl. `{ readFile:
/// rf }` renames) whose destructured local is used as a direct call
/// `<local>(...)` at a top-level program position. Returns a map local-name ->
/// underlying fs capability ("fs:read"/"fs:write"). The destructured locals are
/// the CJS analogue of the ESM named import and reuse the SAME direct-call
/// recognizer ([`fs_promises_named_import_call_capability`] via
/// [`fs_promises_named_import_sentinel`]); usage-gated exactly like every other
/// fs form so a bare/unused destructure keeps the ambient-authority denial.
pub(super) fn confirmed_fs_promises_destructured_requires(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeMap<String, &'static str> {
    let mut candidates: BTreeMap<String, &'static str> = BTreeMap::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                let (Some(init), BindingPattern::ObjectPattern(props)) =
                    (&d.initializer, &d.pattern)
                else {
                    continue;
                };
                if !is_require_fs_promises_module_initializer(init, binding_lookup) {
                    continue;
                }
                for prop in props {
                    if prop.computed {
                        continue;
                    }
                    let capability = match well_formed_static_name(&prop.key) {
                        Some("readFile") => "fs:read",
                        Some("writeFile") => "fs:write",
                        _ => continue,
                    };
                    if let BindingPattern::Identifier(local) = &prop.value {
                        candidates.insert(local.clone(), capability);
                    }
                }
            }
        }
    }
    candidates
        .into_iter()
        .filter(|(local, _)| body_deep_contains_fs_named_call(body, local))
        .collect()
}

/// Confirmed fs/promises *sub-object* destructures (bd-1xl17.c):
/// `const { promises } = require('fs')` (incl. `{ promises: fsp }` renames) whose
/// destructured local is used as `<local>.readFile/writeFile(...)` at a top-level
/// program position. Returns the set of local names, each recorded as an
/// fs/promises *module-alias* sentinel so the existing member-call recognizer
/// ([`fs_promises_builtin_call_capability`]) handles the call sites unchanged.
/// Only the `promises` property is matched — sibling sync names destructured off
/// `require('fs')` are outside bd-1xl17.c and keep their current behavior. Usage-
/// gated like the simple-id require-binding form.
pub(super) fn confirmed_fs_promises_subobject_destructures(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeSet::new();
    for stmt in body {
        if let Statement::VariableDeclaration(vd) = stmt {
            for d in &vd.declarations {
                let (Some(init), BindingPattern::ObjectPattern(props)) =
                    (&d.initializer, &d.pattern)
                else {
                    continue;
                };
                if !is_require_fs_module_initializer(init, binding_lookup) {
                    continue;
                }
                for prop in props {
                    if prop.computed {
                        continue;
                    }
                    let key_is_promises =
                        well_formed_static_name(&prop.key).is_some_and(|name| name == "promises");
                    if !key_is_promises {
                        continue;
                    }
                    if let BindingPattern::Identifier(local) = &prop.value {
                        candidates.insert(local.clone());
                    }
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
            timers_scan_statement_deep(stmt, &|candidate| {
                matches!(candidate,
                    Expression::Call { callee, .. } | Expression::OptionalCall { callee, .. }
                        if is_fs_promises_alias_method_callee(callee, &single))
            })
        }) {
            used.insert(name.clone());
        }
    }
    used
}

/// If `pattern`/`init` form a confirmed *destructured* fs/promises require
/// declaration, return the simple-identifier local names that should be bound to
/// `undefined` (eliding the faulting `require(...)` load and the property
/// extraction; there is no real fs module object to destructure). Two shapes
/// (bd-1xl17.c), gated on at least one local having been confirmed at the program
/// pre-scan:
///   * `const { readFile } = require('fs/promises')` — locals recorded as
///     fs/promises named-import sentinels (direct-call recognizer).
///   * `const { promises } = require('fs')` — the `promises` local recorded as an
///     fs/promises module-alias sentinel (member-call recognizer).
///
/// Returns `None` for any non-plain pattern (rest/nested/computed targets) or
/// when no local is confirmed, leaving the existing ambient-denial path intact —
/// the destructure analogue of the simple-id elision's usage gating. Unconfirmed
/// sibling locals in a confirmed declaration are still bound to `undefined`
/// (fail-closed: invoking one faults, exactly as the elided `require` would have),
/// mirroring the ESM named-import elision.
pub(super) fn confirmed_fs_promises_destructure_locals(
    pattern: &BindingPattern,
    init: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<Vec<String>> {
    let BindingPattern::ObjectPattern(props) = pattern else {
        return None;
    };
    let from_fs_promises = is_require_fs_promises_module_initializer(init, binding_lookup);
    let from_fs = !from_fs_promises && is_require_fs_module_initializer(init, binding_lookup);
    if !from_fs_promises && !from_fs {
        return None;
    }
    let mut locals = Vec::new();
    let mut any_confirmed = false;
    for prop in props {
        // Only plain `{ name }` / `{ key: local }` props participate; bail on
        // rest/nested/computed targets so unusual shapes keep their current path.
        if prop.computed {
            return None;
        }
        let BindingPattern::Identifier(local) = &prop.value else {
            return None;
        };
        let confirmed = if from_fs_promises {
            binding_lookup.contains_key(&fs_promises_named_import_sentinel(local, "fs:read"))
                || binding_lookup
                    .contains_key(&fs_promises_named_import_sentinel(local, "fs:write"))
        } else {
            binding_lookup.contains_key(&fs_promises_module_alias_sentinel(local))
        };
        any_confirmed |= confirmed;
        locals.push(local.clone());
    }
    any_confirmed.then_some(locals)
}

/// Capability for a `Reflect.<method>(...)` static member call (bd-v93ds).
/// The `Reflect` global has no eval-scope binding, so recognize the member
/// callee and route to the matching `builtin:Reflect*` hostcall (whose
/// implementations already exist in `dispatch_builtin_hostcall_inner`). Returns
/// `None` when `Reflect` is shadowed by a user binding in scope.
pub(super) fn reflect_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if name == "Reflect")
        || is_lexically_shadowed(binding_lookup, "Reflect")
    {
        return None;
    }
    let method = match *computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    reflect_member_capability(method)
}

/// The native hostcall behind `Reflect.<member>`, shared by the direct-call
/// interception above and the first-class `Reflect` object.
pub(crate) fn reflect_member_capability(member: &str) -> Option<&'static str> {
    match member {
        "has" => Some("builtin:ReflectHas"),
        "get" => Some("builtin:ReflectGet"),
        "set" => Some("builtin:ReflectSet"),
        "deleteProperty" => Some("builtin:ReflectDeleteProperty"),
        "apply" => Some("builtin:ReflectApply"),
        "construct" => Some("builtin:ReflectConstruct"),
        "ownKeys" => Some("builtin:ReflectOwnKeys"),
        "getPrototypeOf" => Some("builtin:ReflectGetPrototypeOf"),
        "setPrototypeOf" => Some("builtin:ReflectSetPrototypeOf"),
        "isExtensible" => Some("builtin:ReflectIsExtensible"),
        "preventExtensions" => Some("builtin:ReflectPreventExtensions"),
        "defineProperty" => Some("builtin:ReflectDefineProperty"),
        "getOwnPropertyDescriptor" => Some("builtin:ReflectGetOwnPropertyDescriptor"),
        _ => None,
    }
}

/// The member name of an unshadowed `process.<name>` / `process["<name>"]`
/// reference. A source binding named `process` in scope, an assignment to the
/// global or a computed key yields `None`, so the recognizers below only ever
/// match the engine's own. Like the process-shape read path (bd-y30zw), only a *source*
/// binding shadows: the plain name entry that path installs for the injected
/// receiver must not hide `process.exit` after a `process.argv` read.
pub(super) fn unshadowed_process_member<'a>(
    expression: &'a Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'a str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = expression
    else {
        return None;
    };
    if *computed || !names_engine_process(object, binding_lookup) {
        return None;
    }
    well_formed_static_name(property)
}

/// Capability for a statically recognized `process` method call: the exact
/// unshadowed `process.nextTick(...)` (bd-8nrud) and `process.exit(...)`
/// (bd-my9hk) shapes route to dedicated hostcalls. Any other `process` member
/// falls through to the ordinary lowering and its ambient-authority denial, so
/// raw process authority is never exposed: the recognizer grants next-tick
/// scheduling and ending the program itself, nothing else.
pub(super) fn process_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    match unshadowed_process_member(callee, binding_lookup)? {
        "nextTick" => Some("builtin:ProcessNextTick"),
        "exit" => Some("builtin:ProcessExit"),
        _ => None,
    }
}

/// The `process` members whose value the engine fixes itself: the constants
/// `os.platform()` and `os.arch()` already return to every program, and the
/// Node major whose built-ins it implements (bd-9vouw.200). None describes the
/// host, so reading one needs no more authority than those `os` calls. `argv`,
/// `pid`, `execPath` and `title` come from the embedder and stay gated.
pub(super) fn fixed_process_member_capability(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    match unshadowed_process_member(expression, binding_lookup)? {
        "platform" => Some("builtin:OsPlatform"),
        "arch" => Some("builtin:OsArch"),
        "version" => Some("builtin:ProcessVersion"),
        "versions" => Some("builtin:ProcessVersions"),
        _ => None,
    }
}

/// `process.nextTick` read as a value (bd-9vouw.186): the engine's next-tick
/// scheduler as a first-class function, the same hostcall the call shape
/// lowers to. Libraries probe and keep it (`typeof process.nextTick ===
/// 'function'`, `defer = process.nextTick`); a module holding such a read was
/// refused whole as an `env.read`. It grants scheduling only.
pub(crate) const PROCESS_NEXT_TICK_VALUE_CAPABILITY: &str =
    "builtin:static-value:builtin:ProcessNextTick";

pub(super) fn is_process_next_tick_read(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    unshadowed_process_member(expression, binding_lookup) == Some("nextTick")
}

/// `eval` read as a value (bd-9vouw.191): an inert function named `eval`
/// whose every call throws EvalError, so a module that only keeps the
/// intrinsic (get-intrinsic's `'%eval%': eval`, under qs, call-bind and
/// side-channel) lowers instead of being refused whole as `runtime.eval`. A
/// direct `eval(src)` keeps its ambient check; no source text is compiled
/// through either form.
pub(crate) const EVAL_VALUE_CAPABILITY: &str = "builtin:static-value:builtin:Eval";

/// A tagged template's `%TemplateObject(site, [cooked...], [raw...])`
/// (crate::parser::TEMPLATE_OBJECT_INTRINSIC): the call site's one frozen
/// template object (ES2020 12.2.9.3, bd-9vouw.343). Pure: it builds or
/// returns an array of the literal strings.
pub(crate) const TEMPLATE_OBJECT_CAPABILITY: &str = "builtin:TemplateObject";

pub(super) fn is_eval_value_read(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    matches!(expression, Expression::Identifier(name)
        if name == "eval" && !has_source_lexical_binding(binding_lookup, name))
}

/// Whether an assignment target is the unshadowed `process.exitCode`
/// (bd-my9hk), which lowers to `builtin:ProcessSetExitCode` instead of a
/// property store on the (never lowered) raw `process` object.
pub(super) fn is_process_exit_code_target(
    target: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    unshadowed_process_member(target, binding_lookup) == Some("exitCode")
}

/// Capability tag for a recognized timer-global name (bd-1lw7r.13, extended
/// for the Node-compat timers breadth under bd-suwvw). Single source of truth
/// shared by live name authority checks, the `require('timers')`
/// member-call recognizer and the usage-lookahead alias scan.
pub(super) fn timer_global_capability(name: &str) -> Option<&'static str> {
    match name {
        "setTimeout" => Some("builtin:SetTimeout"),
        "setInterval" => Some("builtin:SetInterval"),
        "clearTimeout" => Some("builtin:ClearTimeout"),
        "clearInterval" => Some("builtin:ClearInterval"),
        "setImmediate" => Some("builtin:SetImmediate"),
        "clearImmediate" => Some("builtin:ClearImmediate"),
        "queueMicrotask" => Some("builtin:QueueMicrotask"),
        _ => None,
    }
}

/// bd-suwvw: the exports of `require('timers')` (`node:timers`), each mapped
/// to the like-named global. Note the Node timers module does NOT export
/// `queueMicrotask` (that is only a global), so it is absent here.
pub(super) fn timers_module_export_global(name: &str) -> Option<&'static str> {
    match name {
        "setTimeout" => Some("setTimeout"),
        "setInterval" => Some("setInterval"),
        "clearTimeout" => Some("clearTimeout"),
        "clearInterval" => Some("clearInterval"),
        "setImmediate" => Some("setImmediate"),
        "clearImmediate" => Some("clearImmediate"),
        _ => None,
    }
}

/// Only an authenticated timers-module reference can name the export
/// directly. A bare timer call must read its mutable binding before any
/// argument effects. Native function values enforce Timer on invocation.
pub(super) fn timers_module_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    timers_member_global_read(object, property, *computed, binding_lookup)
        .and_then(timer_global_capability)
}

/// Positional conversions retain an explicit native arm when the saved
/// callee has the original intrinsic identity. Other global functions use
/// the first-class call path directly.
pub(super) fn global_function_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(name) = callee else {
        return None;
    };
    if is_lexically_shadowed(binding_lookup, name)
        || GLOBAL_FUNCTION_VALUE_NAMES.contains(&name.as_str())
    {
        return None;
    }
    global_function_capability(name.as_str())
}

/// bd-9vouw.17: prefix of the pure factory hostcall that materializes a static
/// builtin read as a value (`const keys = Object.keys`, `arr.map(parseInt)`).
/// Lowering emits it instead of a bare member/name read, so the module's
/// declared authority footprint names the Builtin-class authority the value
/// will exercise exactly as a direct call would; the runtime call of the value
/// then passes the ordinary hostcall capability gate.
pub(crate) const STATIC_VALUE_CAPABILITY_PREFIX: &str = "builtin:static-value:";

/// These standard constructors and namespace objects have real runtime
/// bindings and mutable static properties. Source member operations must
/// resolve their live properties; internal native HostCalls stay explicit.
pub(super) fn has_mutable_static_builtins(name: &str) -> bool {
    matches!(
        name,
        "Object"
            | "Array"
            | "String"
            | "Number"
            | "JSON"
            | "Reflect"
            | "Symbol"
            | "Proxy"
            | "Map"
            | "ArrayBuffer"
            | "Buffer"
    )
}

/// Standard global namespaces whose live methods exercise `RuntimeCapability::Builtin`
/// through first-class builtin values (`LoadName` + property call) rather than
/// static `HostCall` instructions. Includes `has_mutable_static_builtins` plus
/// the writable clock/PRNG globals (`Date`, `Math`, `performance`).
pub(super) fn has_runtime_builtin_global_capability(name: &str) -> bool {
    has_mutable_static_builtins(name)
        || matches!(name, "Date" | "Math" | "performance")
        || crate::capability::constructor_value_hostcall(name).is_some()
}

pub(super) fn is_mutable_static_builtin_receiver(
    object: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    matches!(object, Expression::Identifier(name)
        if has_mutable_static_builtins(name) && !is_lexically_shadowed(binding_lookup, name))
}

/// Bare global functions that read as first-class values.
pub(crate) const GLOBAL_FUNCTION_VALUE_NAMES: [&str; 14] = [
    "parseInt",
    "parseFloat",
    "isNaN",
    "isFinite",
    "btoa",
    "atob",
    "escape",
    "unescape",
    "encodeURIComponent",
    "decodeURIComponent",
    "encodeURI",
    "decodeURI",
    "structuredClone",
    "fetch",
];

pub(super) fn static_member_value_capability(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<String> {
    let Expression::Identifier(global) = object else {
        return None;
    };
    if is_lexically_shadowed(binding_lookup, global) {
        return None;
    }
    let property_name = match computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    slot0_static_member_capability(global, property_name)
        .map(|tag| format!("{STATIC_VALUE_CAPABILITY_PREFIX}{tag}"))
}

/// `JSON` read as a value (`const J = JSON; J.stringify(v)`): the factory
/// yields the realm's `JSON` binding and declares the Builtin authority its
/// methods exercise.
pub(crate) const JSON_VALUE_CAPABILITY: &str = "builtin:static-value:JSON";

/// Pure global-function value retrieval declares Builtin-class authority,
/// matching the native value factories. Invocation of a saved native value
/// separately enforces its exact capability, including network authority for
/// fetch; retrieving that value must not introduce a network effect boundary.
pub(super) fn runtime_global_function_capability(name: &str) -> Option<&'static str> {
    GLOBAL_FUNCTION_VALUE_NAMES
        .contains(&name)
        .then_some("builtin")
}

/// Capability tags for canonical callable globals. Shared by the remaining
/// constructor lowering paths and the runtime's first-class global function
/// values (bd-9vouw.17).
pub(crate) fn global_function_capability(name: &str) -> Option<&'static str> {
    match name {
        "fetch" => Some("net:fetch"),
        "parseInt" => Some("builtin:parseInt"),
        "parseFloat" => Some("builtin:parseFloat"),
        "isNaN" => Some("builtin:isNaN"),
        "isFinite" => Some("builtin:isFinite"),
        // Call-time conversions start at slot zero. Construction of a boxed
        // primitive and the static member surface use their own paths.
        "String" | "Symbol" | "Number" | "Boolean" => {
            crate::capability::constructor_value_hostcall(name)
        }
        // bd-9vouw.96: the HTML Standard's base64 pair (Node globals) and
        // ES2020 B.2.1's escape/unescape.
        "btoa" => Some("builtin:Btoa"),
        "atob" => Some("builtin:Atob"),
        "escape" => Some("builtin:Escape"),
        "unescape" => Some("builtin:Unescape"),
        // The URI codecs: direct calls and first-class values
        // (`options.decode || decodeURIComponent`, path-to-regexp).
        "encodeURIComponent" => Some("builtin:EncodeURIComponent"),
        "decodeURIComponent" => Some("builtin:DecodeURIComponent"),
        "encodeURI" => Some("builtin:EncodeURI"),
        "decodeURI" => Some("builtin:DecodeURI"),
        // bd-9vouw.96: HTML structuredClone (a Node global).
        "structuredClone" => Some("builtin:StructuredClone"),
        _ => None,
    }
}

/// Recognize the one supported first-class static builtin member read.
///
/// The engine intentionally has no materialized `Array` global object, so an
/// unshadowed `Array.isArray` value read needs a dedicated pure factory
/// hostcall. Keep this allowlist separate from direct-call interception:
/// widening arbitrary capability-backed functions into guest-callable values
/// would bypass the normal hostcall authority boundary.
pub(super) fn static_builtin_member_factory_capability(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(global) = object else {
        return None;
    };
    if is_lexically_shadowed(binding_lookup, global) {
        return None;
    }
    let property_name = match computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    match (global.as_str(), property_name) {
        ("Array", "isArray") => Some("builtin:ArrayIsArrayFunction"),
        _ => None,
    }
}

/// Recognize calls to the standard `Object.*` / `JSON.*` / `Array.*` / `String.*`
/// STATIC methods whose receiver is the bare (unbound) global identifier. These
/// globals have no binding on the eval scope, so — like the timer/Number/
/// global-function interceptions — route the recognized member call to the
/// canonical `builtin:*` hostcall whose impl already exists in
/// `dispatch_builtin_hostcall_inner` (bd-9a8cz.2 seeded Object/JSON; bd-tvpjk
/// added the remaining Object statics + Array/String statics whose handlers were
/// present but unwired). Returns `None` when the global is shadowed by a user
/// binding (so `let JSON = …` is honored) or the property is not a supported
/// static method. Instance/prototype methods (e.g. `obj.hasOwnProperty`) are NOT
/// handled here — those go through the receiver-aware member-access seam.
pub(super) fn object_json_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    let Expression::Identifier(global) = object.as_ref() else {
        return None;
    };
    if is_lexically_shadowed(binding_lookup, global) {
        return None;
    }
    let property_name = match *computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    slot0_static_member_capability(global.as_str(), property_name)
}

/// The slot-0 static builtin table: `(global, member)` -> the `builtin:*`
/// hostcall whose handler reads its arguments from slot 0 with no receiver
/// placeholder. Shared by call-site interception above and by the runtime's
/// first-class standard-constructor values (bd-9vouw.17), so a static read as
/// a value (`const keys = Object.keys`) dispatches exactly the hostcall a
/// direct call would.
pub(crate) fn slot0_static_member_capability(global: &str, member: &str) -> Option<&'static str> {
    match (global, member) {
        ("Object", "keys") => Some("builtin:ObjectKeys"),
        ("Object", "values") => Some("builtin:ObjectValues"),
        ("Object", "entries") => Some("builtin:ObjectEntries"),
        // Additional `Object.*` statics whose execution handlers + id-registry
        // entries already exist in `dispatch_builtin_hostcall_inner` but were
        // never wired into this lowering interception (bd-tvpjk). All read their
        // arguments from slot 0 with no receiver placeholder, the same
        // convention as `Object.keys`.
        ("Object", "assign") => Some("builtin:ObjectAssign"),
        ("Object", "freeze") => Some("builtin:ObjectFreeze"),
        ("Object", "isFrozen") => Some("builtin:ObjectIsFrozen"),
        ("Object", "create") => Some("builtin:ObjectCreate"),
        ("Object", "getPrototypeOf") => Some("builtin:ObjectGetPrototypeOf"),
        ("Object", "setPrototypeOf") => Some("builtin:ObjectSetPrototypeOf"),
        ("Object", "defineProperty") => Some("builtin:ObjectDefineProperty"),
        ("Object", "defineProperties") => Some("builtin:ObjectDefineProperties"),
        ("Object", "getOwnPropertyNames") => Some("builtin:ObjectGetOwnPropertyNames"),
        ("Object", "getOwnPropertySymbols") => Some("builtin:ObjectGetOwnPropertySymbols"),
        ("Object", "getOwnPropertyDescriptor") => Some("builtin:ObjectGetOwnPropertyDescriptor"),
        ("Object", "getOwnPropertyDescriptors") => Some("builtin:ObjectGetOwnPropertyDescriptors"),
        ("Object", "fromEntries") => Some("builtin:ObjectFromEntries"),
        // ES2024 grouping (bd-9vouw.95): items, callback in slots 0 and 1.
        ("Object", "groupBy") => Some("builtin:ObjectGroupBy"),
        // ES2022 Object.hasOwn(object, key): slots 0 and 1.
        ("Object", "hasOwn") => Some("builtin:ObjectHasOwn"),
        ("Map", "groupBy") => Some("builtin:MapGroupBy"),
        ("ArrayBuffer", "isView") => Some("builtin:ArrayBufferIsView"),
        // Node's Buffer statics read as values off the global constructor
        // (bd-9vouw.104); direct calls keep buffer_static_builtin_call_capability,
        // which maps to the same builtins.
        ("Buffer", "from") => Some("builtin:BufferFrom"),
        ("Buffer", "alloc") => Some("builtin:BufferAlloc"),
        ("Buffer", "allocUnsafe") => Some("builtin:BufferAllocUnsafe"),
        ("Buffer", "allocUnsafeSlow") => Some("builtin:BufferAllocUnsafeSlow"),
        ("Buffer", "of") => Some("builtin:BufferOf"),
        ("Buffer", "copyBytesFrom") => Some("builtin:BufferCopyBytesFrom"),
        ("Buffer", "byteLength") => Some("builtin:BufferByteLength"),
        ("Buffer", "concat") => Some("builtin:BufferConcat"),
        ("Buffer", "compare") => Some("builtin:BufferCompare"),
        ("Buffer", "isBuffer") => Some("builtin:BufferIsBuffer"),
        ("Buffer", "isEncoding") => Some("builtin:BufferIsEncoding"),
        // NOTE: Object.is / Object.isExtensible use the RECEIVER-PLACEHOLDER
        // calling convention (handler reads args.start+1.., guards count<N
        // counting a slot-0 receiver) — they are wired via
        // `object_receiver_static_call_capability` below, NOT here.
        ("JSON", "parse") => Some("builtin:JsonParse"),
        ("JSON", "stringify") => Some("builtin:JsonStringify"),
        // JSON.parse source text access (Node v22, bd-9vouw.380).
        ("JSON", "rawJSON") => Some("builtin:JsonRawJson"),
        ("JSON", "isRawJSON") => Some("builtin:JsonIsRawJson"),
        // `Array.*` and `String.*` statics — same family, same slot-0 convention
        // (bd-tvpjk). `Array`/`String` globals have no eval-scope binding either.
        ("Array", "isArray") => Some("builtin:ArrayIsArray"),
        ("Array", "from") => Some("builtin:ArrayFrom"),
        // ES2024 Array.fromAsync (bd-9vouw.172): a promise of the array.
        ("Array", "fromAsync") => Some("builtin:ArrayFromAsync"),
        ("Array", "of") => Some("builtin:ArrayOf"),
        ("String", "fromCharCode") => Some("builtin:StringFromCharCode"),
        ("String", "fromCodePoint") => Some("builtin:StringFromCodePoint"),
        // `String.raw` (bd-bl591): used almost exclusively as a template tag
        // (`String.raw`x${y}z``). The tagged-template desugar (parser.rs) rewrites
        // that into `String.raw(<strings-with-.raw>, ...substitutions)`, a normal
        // `Expression::Call` whose callee is `String.raw` — so this slot-0
        // interception fires for both the tag form and direct calls. The `String`
        // global has no eval-scope binding, same as `fromCharCode`. Shadowing-safe.
        ("String", "raw") => Some("builtin:StringRaw"),
        // Symbol global registry (bd-hitj1): Symbol.for(key)/Symbol.keyFor(sym).
        ("Symbol", "for") => Some("builtin:SymbolFor"),
        ("Symbol", "keyFor") => Some("builtin:SymbolKeyFor"),
        // Like the Reflect statics, Proxy.revocable is a slot-zero native
        // factory, not an ambient global binding. The lexical-shadowing check
        // above keeps a user-defined Proxy object's method entirely ordinary.
        ("Proxy", "revocable") => Some("builtin:ProxyRevocable"),
        // Number statics read as values (`[x].filter(Number.isNaN)`, `const
        // { isInteger } = Number`); direct calls keep
        // number_static_builtin_call_capability, which is checked first.
        // Number.parseInt and Number.parseFloat are the global functions
        // (ES2020 20.1.2.12-13), so they share those tags and identities.
        ("Number", "isInteger") => Some("builtin:NumberIsInteger"),
        ("Number", "isSafeInteger") => Some("builtin:NumberIsSafeInteger"),
        ("Number", "isFinite") => Some("builtin:NumberIsFinite"),
        ("Number", "isNaN") => Some("builtin:NumberIsNaN"),
        ("Number", "parseInt") => Some("builtin:parseInt"),
        ("Number", "parseFloat") => Some("builtin:parseFloat"),
        _ => None,
    }
}

/// `Object.*` statics whose execution handlers use the RECEIVER-PLACEHOLDER
/// calling convention — they read their first meaningful argument from
/// `args.start + 1` (slot 0 is the call receiver) and guard on a count that
/// includes that receiver. Routed through the timer-style call-site that pushes
/// an `undefined` receiver placeholder, NOT the slot-0 static call-site
/// (bd-tvpjk). Kept separate from `object_json_builtin_call_capability` because
/// mixing the two conventions at one call-site silently mis-feeds arguments
/// (e.g. `Object.is(1, 1)` returned `false` when fed slot-0). Shadowing-safe.
pub(super) fn object_receiver_static_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    let Expression::Identifier(global) = object.as_ref() else {
        return None;
    };
    if global.as_str() != "Object" || is_lexically_shadowed(binding_lookup, global) {
        return None;
    }
    let property_name = match *computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    object_receiver_static_member_capability(property_name)
}

/// The `Object.*` statics whose handlers use the receiver-placeholder
/// convention (see `object_receiver_static_call_capability`).
pub(crate) const OBJECT_RECEIVER_STATIC_MEMBERS: [&str; 5] = [
    "is",
    "isExtensible",
    "preventExtensions",
    "seal",
    "isSealed",
];

/// The hostcall of the receiver-placeholder `Object.*` static `member`.
pub(crate) fn object_receiver_static_member_capability(member: &str) -> Option<&'static str> {
    match member {
        "is" => Some("builtin:ObjectIs"),
        "isExtensible" => Some("builtin:ObjectIsExtensible"),
        "preventExtensions" => Some("builtin:ObjectPreventExtensions"),
        "seal" => Some("builtin:ObjectSeal"),
        "isSealed" => Some("builtin:ObjectIsSealed"),
        _ => None,
    }
}

/// Recognize calls to the standard `Number.*` STATIC methods whose receiver is
/// the bare (unbound) global identifier `Number` — `Number.isInteger(x)`,
/// `Number.isFinite(x)`, `Number.isNaN(x)`, `Number.parseInt(s)`,
/// `Number.parseFloat(s)`. Like `Object`/`JSON`, the `Number` global has
/// no binding on the eval scope, so the member-call must be recognized here and
/// routed to the canonical `builtin:Number*` hostcall whose impl already exists
/// in `dispatch_builtin_hostcall_inner` (bd-6kkg6 — execution + id-registry were
/// already present; only this lowering interception was missing). Returns `None`
/// when `Number` is shadowed by a user binding (so `let Number = …` is honored),
/// when the receiver is computed in a way we can't statically resolve, or when
/// the property is not a supported static method (instance/prototype methods like
/// `n.toFixed` are handled by the receiver-aware member-access seam, not here).
pub(super) fn number_static_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    let Expression::Identifier(global) = object.as_ref() else {
        return None;
    };
    if global.as_str() != "Number" || is_lexically_shadowed(binding_lookup, global) {
        return None;
    }
    let property_name = match *computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    match property_name {
        "isInteger" => Some("builtin:NumberIsInteger"),
        "isSafeInteger" => Some("builtin:NumberIsSafeInteger"),
        "isFinite" => Some("builtin:NumberIsFinite"),
        "isNaN" => Some("builtin:NumberIsNaN"),
        "parseInt" => Some("builtin:NumberParseInt"),
        "parseFloat" => Some("builtin:NumberParseFloat"),
        _ => None,
    }
}

/// Recognize the core Node-compatible `Buffer.*` static calls used by the
/// compatibility corpus. Buffer values reuse the interpreter's Uint8Array
/// substrate, but the global itself is intentionally not materialized: an
/// unshadowed, statically named member call lowers directly to a pure-compute
/// builtin. A lexical `Buffer` binding always wins, and dynamic property names
/// remain ordinary JavaScript member calls (bd-ys3f4).
pub(super) fn buffer_static_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    let Expression::Identifier(global) = object.as_ref() else {
        return None;
    };
    if global.as_str() != "Buffer" || is_lexically_shadowed(binding_lookup, global) {
        return None;
    }
    let property_name = match *computed {
        false => well_formed_static_name(property)?,
        true => well_formed_string_literal(property)?,
    };
    match property_name {
        "from" => Some("builtin:BufferFrom"),
        "alloc" => Some("builtin:BufferAlloc"),
        "allocUnsafe" => Some("builtin:BufferAllocUnsafe"),
        "allocUnsafeSlow" => Some("builtin:BufferAllocUnsafeSlow"),
        "of" => Some("builtin:BufferOf"),
        "copyBytesFrom" => Some("builtin:BufferCopyBytesFrom"),
        "byteLength" => Some("builtin:BufferByteLength"),
        "concat" => Some("builtin:BufferConcat"),
        "compare" => Some("builtin:BufferCompare"),
        "isBuffer" => Some("builtin:BufferIsBuffer"),
        "isEncoding" => Some("builtin:BufferIsEncoding"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Authenticated Node Buffer instance observations (bd-nx5cb)
// ---------------------------------------------------------------------------

pub(super) fn buffer_object_alias_sentinel(name: &str) -> String {
    format!("\0bufferobj\0{name}")
}

pub(super) fn buffer_object_method_capability(method: &str) -> Option<&'static str> {
    match method {
        "toString" => Some("builtin:BufferObjectToString"),
        "readUInt32LE" => Some("builtin:BufferObjectReadUInt32LE"),
        "equals" => Some("builtin:BufferObjectEquals"),
        _ => None,
    }
}

pub(super) fn buffer_object_argument_is_static_primitive(expression: &Expression) -> bool {
    matches!(
        expression,
        Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::FloatLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral
            | Expression::UndefinedLiteral
    )
}

pub(super) fn buffer_factory_expression_is_authenticated(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    let Expression::Call {
        callee, arguments, ..
    } = expression
    else {
        return false;
    };
    if !arguments
        .iter()
        .all(buffer_object_argument_is_static_primitive)
    {
        return false;
    }
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee.as_ref()
    else {
        return false;
    };
    // A source-level Buffer factory is a mutable property, not proof of the
    // returned object's private brand. It can be replaced by a guest function
    // or getter and return an arbitrary object with its own observation methods.
    // Native HostCalls retain their BufferObject flow contract independently.
    if is_mutable_static_builtin_receiver(object, binding_lookup) {
        return false;
    }
    matches!(object.as_ref(), Expression::Identifier(global)
        if global == "Buffer" && !is_lexically_shadowed(binding_lookup, global))
        && matches!(well_formed_static_name(property), Some("from" | "alloc"))
}

pub(super) fn buffer_object_expression_is_authenticated(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    buffer_factory_expression_is_authenticated(expression, binding_lookup)
        || matches!(expression, Expression::Identifier(alias)
            if binding_lookup.contains_key(&buffer_object_alias_sentinel(alias)))
}

pub(super) fn buffer_object_builtin_call_capability(
    callee: &Expression,
    arguments: &[Expression],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    if !arguments
        .iter()
        .all(buffer_object_argument_is_static_primitive)
    {
        return None;
    }
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return None;
    };
    if !buffer_object_expression_is_authenticated(object, binding_lookup) {
        return None;
    }
    buffer_object_method_capability(well_formed_static_name(property)?)
}

pub(super) fn is_buffer_object_alias_usage(expr: &Expression, alias: &str) -> bool {
    matches!(
        expr,
        Expression::Call {
            callee,
            arguments,
            ..
        } if module_alias_member_name(callee, alias)
            .and_then(buffer_object_method_capability)
            .is_some()
            && arguments
                .iter()
                .all(buffer_object_argument_is_static_primitive)
    )
}

pub(super) fn confirmed_buffer_object_aliases(
    body: &[Statement],
    binding_lookup: &BTreeMap<String, BindingId>,
) -> BTreeSet<String> {
    let mut candidates = BTreeMap::new();
    for (statement_index, statement) in body.iter().enumerate() {
        let Statement::VariableDeclaration(declaration) = statement else {
            continue;
        };
        if declaration.kind != VariableDeclarationKind::Const {
            continue;
        }
        for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
            let (BindingPattern::Identifier(alias), Some(initializer)) =
                (&declarator.pattern, &declarator.initializer)
            else {
                continue;
            };
            if buffer_factory_expression_is_authenticated(initializer, binding_lookup)
                && !module_alias_expr_has_rejected_use(
                    initializer,
                    alias,
                    LoweringOnlyModuleAliasSurface::BufferObject,
                )
            {
                candidates.insert(alias.clone(), (statement_index, declarator_index));
            }
        }
    }

    candidates
        .into_iter()
        .filter(|(alias, (statement_index, declarator_index))| {
            let surface = LoweringOnlyModuleAliasSurface::BufferObject;
            !module_alias_has_predeclaration_hazard(
                body,
                *statement_index,
                *declarator_index,
                alias,
                surface,
                binding_lookup,
            ) && body.iter().any(|statement| {
                module_alias_statement_contains_unshadowed_usage(statement, alias, surface)
            }) && !crypto_object_alias_has_rejected_use(
                body,
                alias,
                surface,
                binding_lookup,
                &mut BTreeSet::new(),
            )
        })
        .map(|(alias, _)| alias)
        .collect()
}

pub(super) fn array_literal_builtin_call_capability(callee: &Expression) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    if *computed || !matches!(object.as_ref(), Expression::ArrayLiteral(_)) {
        return None;
    }
    well_formed_static_name(property)
        .is_some_and(|name| name == "some")
        .then_some("builtin:ArrayPrototypeSome")
}

pub(super) fn string_literal_builtin_call_capability(callee: &Expression) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    if *computed || !matches!(object.as_ref(), Expression::StringLiteral(_)) {
        return None;
    }
    well_formed_static_name(property)
        .is_some_and(|name| name == "charAt")
        .then_some("builtin:StringPrototypeCharAt")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lower_member_property_key_to_ir1(
    property: &Expression,
    computed: bool,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut LoweringBindings,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
    span_table: &mut Ir1SpanCollector,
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
            span_table,
        )?;
        return Ok(Ir1PropertyKey::Dynamic);
    }

    let key = match property {
        Expression::Identifier(name) => name.clone().into(),
        Expression::StringLiteral(value) => value.clone(),
        Expression::NumericLiteral(_) | Expression::FloatLiteral(_) => {
            canonical_static_object_property_key(property)?
        }
        Expression::BigIntLiteral(value) => value.clone().into(),
        _ => "unknown".into(),
    };
    Ok(Ir1PropertyKey::Static(key))
}

/// Include authority exercised by a directly invoked, zero-argument function
/// expression. The adjacent stack operations prove the callee's identity;
/// aliases, property lookups and other indirect calls need separate summaries.
/// Calling a generator only creates an iterator and does not execute its body.
/// Use an explicit work list so deeply nested factories do not recurse here.
pub(super) fn collect_immediately_invoked_capabilities(
    ops: &[Ir1Op],
    required: &mut BTreeSet<String>,
) {
    collect_immediately_invoked_capabilities_with_legacy_markers(ops, required, true);
}

pub(super) fn collect_immediately_invoked_capabilities_with_legacy_markers(
    ops: &[Ir1Op],
    required: &mut BTreeSet<String>,
    allow_legacy_string_hostcall_markers: bool,
) {
    let mut pending = vec![ops];
    while let Some(ops) = pending.pop() {
        for pair in ops.windows(2) {
            let [
                Ir1Op::CreateFunction {
                    body_ops,
                    is_generator: false,
                    ..
                },
                Ir1Op::Call { arg_count: 0 },
            ] = pair
            else {
                continue;
            };
            for op in body_ops {
                if let (_, Some(capability), _) =
                    classify_ir1_op_with_legacy_markers(op, allow_legacy_string_hostcall_markers)
                {
                    required.insert(capability.0);
                }
            }
            pending.push(body_ops);
        }
    }
}

/// The native module rewriter binds only reserved, engine-owned names to
/// `(function (initialize) { ... return cachedLoader; })(initializerThunk)`.
/// Read the actual thunk rather than hard-coding a module's capability list.
/// Creating the cache does not initialize a module; only a call to its private
/// binding exercises these capabilities. Ordinary guest functions/aliases are
/// not claimed by this bounded summary.
pub(super) fn collect_native_module_initializer_capabilities(
    ir1: &Ir1Module,
    required: &mut BTreeSet<String>,
    allow_legacy_string_hostcall_markers: bool,
) {
    let native_bindings: BTreeSet<BindingId> = ir1
        .scopes
        .iter()
        .flat_map(|scope| &scope.bindings)
        .filter(|binding| util_module::is_module_binding(&binding.name))
        .map(|binding| binding.binding_id)
        .collect();
    let mut initializers = BTreeMap::new();
    for window in ir1.ops.windows(4) {
        let [
            Ir1Op::CreateFunction { .. },
            Ir1Op::CreateFunction {
                body_ops,
                is_generator: false,
                ..
            },
            Ir1Op::Call { arg_count: 1 },
            Ir1Op::StoreBinding { binding_id } | Ir1Op::InitializeBinding { binding_id },
        ] = window
        else {
            continue;
        };
        if native_bindings.contains(binding_id) {
            initializers.insert(*binding_id, body_ops.as_slice());
        }
    }
    for window in ir1.ops.windows(2) {
        let [
            Ir1Op::LoadBinding { binding_id },
            Ir1Op::Call { arg_count: 0 },
        ] = window
        else {
            continue;
        };
        if let Some(body) = initializers.remove(binding_id) {
            for op in body {
                if let (_, Some(capability), _) =
                    classify_ir1_op_with_legacy_markers(op, allow_legacy_string_hostcall_markers)
                {
                    required.insert(capability.0);
                }
            }
            collect_immediately_invoked_capabilities_with_legacy_markers(
                body,
                required,
                allow_legacy_string_hostcall_markers,
            );
        }
    }
}

pub(super) fn classify_ir1_op(
    op: &Ir1Op,
) -> (
    EffectBoundary,
    Option<CapabilityTag>,
    Option<FlowAnnotation>,
) {
    classify_ir1_op_with_legacy_markers(op, true)
}

pub(super) fn classify_ir1_op_with_legacy_markers(
    op: &Ir1Op,
    allow_legacy_string_hostcall_markers: bool,
) -> (
    EffectBoundary,
    Option<CapabilityTag>,
    Option<FlowAnnotation>,
) {
    match op {
        Ir1Op::LoadName { name, .. } => {
            // Match the IR3/runtime authority for first-class realm values.
            // Lexically shadowed names use LoadBinding and cannot acquire this
            // authority merely by being spelled Object or a timer.
            let capability = timer_global_capability(name)
                .map(|_| CapabilityTag("timer".to_string()))
                .or_else(|| {
                    has_runtime_builtin_global_capability(name)
                        .then(|| CapabilityTag("builtin".to_string()))
                })
                .or_else(|| {
                    runtime_global_function_capability(name)
                        .map(|tag| CapabilityTag(tag.to_string()))
                })
                .or_else(|| (name == "console").then(|| CapabilityTag("console".to_string())));
            (EffectBoundary::ReadEffect, capability, None)
        }
        Ir1Op::ResolveNameStatus { .. } => (EffectBoundary::ReadEffect, None, None),
        Ir1Op::PutName { .. } | Ir1Op::PutNameWithStatus { .. } => {
            (EffectBoundary::WriteEffect, None, None)
        }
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
        Ir1Op::Await => (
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
            if allow_legacy_string_hostcall_markers
                && let Some(capability) = extract_hostcall_capability(raw)
            {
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
        // A property READ observes a value; it is not an information sink. Its
        // result already carries the receiver's label (join, in
        // simulate_ir2_flow_labels) so any real egress downstream still checks
        // it -- exactly like an ordinary Call (also Pure) whose getter body is
        // checked separately. Classifying it as a ReadEffect gave it an Internal
        // sink clearance, which wrongly DENIED the single most common error
        // idiom `catch (e) { e.message }`: the caught exception carries the
        // fail-high TopSecret user-Call exception label, and reading a property
        // off it tripped a TopSecret -> Internal egress denial even though
        // nothing leaves the program (bd-az056).
        Ir1Op::GetProperty { .. } => (EffectBoundary::Pure, None, None),
        // Synchronous iterator operations transfer labeled values inside the
        // interpreter. Like CallMethod, the protocol operation itself is not
        // egress. Acquisition/stepping/closing callbacks and generator resume
        // retain their receiver, lookup and completion provenance; any actual
        // callback effects still gate at their own sinks. Await remains on its
        // separately modeled asynchronous settlement boundary above.
        Ir1Op::IteratorClose { .. }
        | Ir1Op::ForOfInit
        | Ir1Op::ForOfNext { .. }
        | Ir1Op::Yield { .. } => (EffectBoundary::Pure, None, None),
        // SetProperty and DeleteProperty stay checked: they MUTATE the heap,
        // whose per-property IFC labels are not yet persisted (bd-ojvo1), so
        // their Internal sink is a fail-closed guard against laundering a high
        // value through an untracked property slot.
        Ir1Op::SetProperty { .. } | Ir1Op::DeleteProperty { .. } => {
            (EffectBoundary::ReadEffect, None, None)
        }
        Ir1Op::ForInInit
        | Ir1Op::ForInNext { .. }
        | Ir1Op::Construct { .. }
        | Ir1Op::ConstructSuper { .. }
        | Ir1Op::RegisterDerivedConstructor { .. }
        | Ir1Op::TemplateLiteral { .. } => (EffectBoundary::ReadEffect, None, None),
        _ => (EffectBoundary::Pure, None, None),
    }
}

/// Canonical lexical cell identity across a lowering unit's scope tree
/// (bd-cx8gb): `0` is the root module scope and `1..=N` are nested function
/// bodies discovered in deterministic pre-order.
pub(super) type CanonicalCell = (usize, BindingId);

#[derive(Clone, Debug)]
pub(super) struct FlowValue {
    pub(super) identity: usize,
    pub(super) label: Label,
    pub(super) crypto_origin: Option<usize>,
    pub(super) shape: FlowValueShape,
    pub(super) process_operation: Option<ChildProcessOperation>,
    /// bd-pafik: stream-protocol provenance (callback summaries on function
    /// and options-object literals, authenticated stream states, and
    /// pipeline-promise rejection origins).
    pub(super) stream: Option<StreamFlowInfo>,
    /// bd-zco6t: the fs-operation discriminator carried by a NUL-sentinel
    /// `fsop:` string literal, so the flow simulation can distinguish finite
    /// fd-lifecycle results from generic fs reads.
    pub(super) fs_operation: Option<FsOperation>,
    /// bd-cx8gb: canonical binding cells whose referenced heap object this
    /// value may directly alias (empty for immutable primitives).
    pub(super) origin_cells: BTreeSet<CanonicalCell>,
    /// bd-cx8gb: canonical binding cells held inside a freshly constructed
    /// aggregate literal (`[a, b]`, `{ k: a }`). Stored separately from
    /// `origin_cells` so mutating `a` taints the enclosing container without
    /// spuriously tainting sibling `b`.
    pub(super) contained_cells: BTreeSet<CanonicalCell>,
    /// bd-cx8gb: true when this value originates from an unbounded external
    /// module import or dynamic module loader outside this IR.
    pub(super) opaque_external: bool,
    /// bd-cx8gb: true when this value references a global object, global
    /// binding, or prototype reachable through `LoadName` / `__proto__` /
    /// `Object.getPrototypeOf`, so writing a sensitive value onto it flags
    /// global/prototype pollution in the whole-program fixpoint.
    pub(super) is_global_root: bool,
    /// Whether this value is a synchronous, non-generator closure factory
    /// (`FactoryReturnKind::UnsummarizedCallable` for any closure-returning
    /// factory so callback-position hostcalls know it is not an options object;
    /// `FactoryReturnKind::SummarizedCallable` only for pure closure factories
    /// whose returned closure cannot observe externally mutated factory-local
    /// state).
    pub(super) returns_callable: FactoryReturnKind,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum FactoryReturnKind {
    #[default]
    None,
    /// Every normal return path yields a fresh `CreateFunction` closure, so
    /// invoking the factory produces `FlowValueShape::UnsummarizedCallable`.
    UnsummarizedCallable,
    /// Pure closure factory (no sibling closures, no side-effecting ops, no
    /// captured factory-local containers, no nested captured-var mutators), so
    /// invoking the factory produces summarized `FlowValueShape::Callable`.
    SummarizedCallable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BufferStaticFactoryKind {
    From,
    Alloc,
    Concat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FlowValueShape {
    Unknown,
    Primitive,
    Callable,
    /// Value proven to be a JS function (for example returned by a synchronous
    /// non-generator closure factory) so callback-position hostcalls
    /// (`child_process`, deferred `crypto.random*`) know it is not an options
    /// object, while direct invocation (`Call`/`CallMethod`) remains
    /// unsummarized and fails high to `TopSecret`.
    UnsummarizedCallable,
    CallableContainer,
    /// The exact callable-only native returned by
    /// `builtin:ArrayIsArrayFunction`. Calls are finite and primitive-valued;
    /// construction deterministically rejects before dispatching arguments.
    ArrayIsArrayFunction,
    /// The runtime-injected global `Function` constructor. Construction from
    /// primitive source fragments produces a summarized callable.
    FunctionConstructor,
    /// Only while the global surface is pristine. The Error constructor's
    /// finite exception contract also requires primitive arguments.
    NativeErrorConstructor,
    /// Only while the global surface is pristine. `new ArrayBuffer(4)` or
    /// `new Uint8Array(view)` over closed data runs no guest code, so it can
    /// throw only the engine's own errors and returns closed bytes.
    NativeBinaryConstructor,
    /// A pristine String, Number, Boolean or Symbol called as a function
    /// produces a primitive. Its argument can still run coercion hooks.
    PrimitiveConversion,
    /// Global `Buffer` constructor read while no global-surface mutation or
    /// opaque operation has been observed in the lowering unit.
    BufferConstructor,
    /// Pristine `Buffer.from` / `alloc` / `allocUnsafe` / `concat` static
    /// factory method read from [`Self::BufferConstructor`].
    BufferStaticFactoryMethod(BufferStaticFactoryKind),
    /// Pristine primitive-returning `Buffer` static method (`byteLength`,
    /// `compare`, `isBuffer`, `isEncoding`) read from [`Self::BufferConstructor`].
    BufferStaticPrimitiveMethod,
    /// Global `console` namespace read while no global-surface mutation or
    /// opaque operation has been observed in the lowering unit.
    ConsoleNamespace,
    /// Pristine intrinsic method read from [`Self::ConsoleNamespace`] for the
    /// unreachable guest-fallback arm of guarded console dispatch.
    ConsoleIntrinsicMethod,
    /// Authenticated constructor reference returned by the finite
    /// `builtin:EventEmitterConstructorRef` hostcall.
    EventEmitterConstructor,
    /// Fresh engine-owned EventEmitter instance produced by constructing the
    /// authenticated constructor reference.
    EventEmitterObject,
    /// Receiver-preserving `EventEmitter.on` / `once` method reference.
    EventEmitterFluentMethod,
    /// Boolean-returning `EventEmitter.emit` method reference.
    EventEmitterEmitMethod,
    /// A fresh engine-owned array returned by `Object.keys`. Its elements are
    /// primitive strings and its prototype is the native Array prototype, so
    /// an immediate static `.join` lookup is finite and cannot invoke guest
    /// accessors. Any mutation, escape, or control-flow merge clears this
    /// proof through the ordinary shape invalidation paths.
    OwnKeyArray,
    /// The exact native `Array.prototype.join` method read from an
    /// authenticated `OwnKeyArray`. Keeping this distinct from a generic
    /// callable lets CallMethod retain the primitive-string result contract.
    OwnKeyJoinMethod,
    /// Fresh engine-owned array literal (or native array return such as
    /// `os.loadavg()` / `os.cpus()`) whose elements are all closed and that has
    /// not yet been mutated or escaped. Kept distinct from [`Self::FreshAggregate`]
    /// so `Buffer.from` / `Buffer.concat` admit fresh array literals without
    /// admitting generic object literals (`{}`).
    FreshArray,
    FreshAggregate,
    ClosedResult,
    BufferObject,
    ConstantsObject,
}

impl FlowValueShape {
    /// Whether a value of this shape, passed as an argument, can make the
    /// callee run guest code: a callback, or coercion / accessor hooks on a
    /// guest-reachable object. Only primitives and engine-owned closed
    /// results are known to be inert.
    pub(super) fn argument_cannot_run_guest_code(self) -> bool {
        matches!(
            self,
            Self::Primitive
                | Self::OwnKeyArray
                | Self::ClosedResult
                | Self::BufferObject
                | Self::ConstantsObject
        )
    }

    pub(super) fn is_callable_callback(self) -> bool {
        matches!(
            self,
            Self::Callable
                | Self::UnsummarizedCallable
                | Self::NativeErrorConstructor
                | Self::PrimitiveConversion
        )
    }

    pub(super) fn is_closed(self) -> bool {
        matches!(
            self,
            Self::Primitive
                | Self::OwnKeyArray
                | Self::ClosedResult
                | Self::BufferObject
                | Self::FreshArray
                | Self::FreshAggregate
                | Self::ConstantsObject
                | Self::EventEmitterObject
        )
    }
}

pub(super) fn invalidate_nonprimitive_flow_shapes(values: &mut [FlowValue]) {
    for value in values {
        if !matches!(
            value.shape,
            FlowValueShape::Primitive
                | FlowValueShape::Callable
                | FlowValueShape::UnsummarizedCallable
                | FlowValueShape::ArrayIsArrayFunction
                | FlowValueShape::FunctionConstructor
                | FlowValueShape::NativeErrorConstructor
                | FlowValueShape::NativeBinaryConstructor
                | FlowValueShape::PrimitiveConversion
                | FlowValueShape::BufferConstructor
                | FlowValueShape::BufferStaticFactoryMethod(_)
                | FlowValueShape::BufferStaticPrimitiveMethod
                | FlowValueShape::ConsoleNamespace
                | FlowValueShape::ConsoleIntrinsicMethod
                | FlowValueShape::EventEmitterObject
                // bd-zco6t: BufferObject must survive GetProperty/CallMethod
                // on unrelated `fs.*` members and `console.log` so
                // `buf.toString` still sees the engine receiver. StoreBinding
                // of a new value still overwrites the binding shape.
                | FlowValueShape::BufferObject
                // bd-dign3: ClosedResult is engine-vouched closed data
                // (catalog arrays, typed-array views, cipher results). It
                // must survive unrelated GetProperty/CallMethod invalidation
                // exactly as BufferObject does: the synthetic receiver path
                // (`StoreBinding` -> `GetProperty` -> `LoadBinding`) reads
                // the stack copy immediately, and wiping it here turns every
                // finite method call on such a value into an unknown-callee
                // fail-high. Mutation and escape paths still clear it via
                // their own explicit invalidations.
                | FlowValueShape::ClosedResult
                | FlowValueShape::ConstantsObject
        ) {
            value.shape = FlowValueShape::Unknown;
            value.returns_callable = FactoryReturnKind::None;
        }
    }
}

fn is_native_binary_constructor(name: &str) -> bool {
    matches!(
        name,
        "ArrayBuffer"
            | "DataView"
            | "Uint8Array"
            | "Uint8ClampedArray"
            | "Int8Array"
            | "Int16Array"
            | "Uint16Array"
            | "Int32Array"
            | "Uint32Array"
            | "Float32Array"
            | "Float64Array"
            | "BigInt64Array"
            | "BigUint64Array"
    )
}

/// Whether the nonprimitive sweep resets a binding holding `shape` to
/// `Unknown` (an `Unknown` shape stays as it is).
pub(super) fn nonprimitive_binding_sweep_resets(shape: FlowValueShape) -> bool {
    !matches!(
        shape,
        FlowValueShape::Unknown
            | FlowValueShape::Primitive
            | FlowValueShape::Callable
            | FlowValueShape::ArrayIsArrayFunction
            | FlowValueShape::FunctionConstructor
            | FlowValueShape::NativeErrorConstructor
            | FlowValueShape::NativeBinaryConstructor
            | FlowValueShape::PrimitiveConversion
            | FlowValueShape::BufferConstructor
            | FlowValueShape::BufferStaticFactoryMethod(_)
            | FlowValueShape::BufferStaticPrimitiveMethod
            | FlowValueShape::ConsoleNamespace
            | FlowValueShape::ConsoleIntrinsicMethod
            | FlowValueShape::EventEmitterObject
            // Named `buf` must still be BufferObject after `fs.readSync`
            // / `fs.closeSync` so the later `buf.toString` hostcall
            // authenticates (bd-zco6t).
            | FlowValueShape::BufferObject
            // bd-dign3: named bindings holding engine-vouched closed
            // data keep their proof across unrelated invalidation for
            // the synthetic-receiver and later-read paths, exactly as
            // BufferObject does.
            | FlowValueShape::ClosedResult
            | FlowValueShape::ConstantsObject
    )
}

/// Heap-backed retained proofs (see [`invalidate_heap_backed_flow_shapes`]).
pub(super) fn is_heap_backed_flow_shape(shape: FlowValueShape) -> bool {
    matches!(
        shape,
        FlowValueShape::BufferObject
            | FlowValueShape::ClosedResult
            | FlowValueShape::FreshArray
            | FlowValueShape::FreshAggregate
            | FlowValueShape::ConstantsObject
    )
}

/// The flow shapes of a unit's bindings (bd-9vouw.227). The two sweeps below
/// run at every call, property write, coercion and merge; each visits only
/// the bindings whose shape it changes, kept apart as shapes are stored,
/// instead of every binding of the unit (simulation was quadratic: bindings
/// x calls). Every write goes through `insert`, so the sets stay exact.
#[derive(Default)]
pub(super) struct BindingFlowShapes {
    pub(super) shapes: BTreeMap<BindingId, FlowValueShape>,
    /// Bindings whose shape the nonprimitive sweep resets.
    pub(super) nonprimitive: BTreeSet<BindingId>,
    /// Bindings whose shape is heap-backed.
    pub(super) heap_backed: BTreeSet<BindingId>,
    /// Bindings currently known to hold a synchronous non-generator function
    /// whose every normal return path yields a freshly constructed
    /// `CreateFunction` closure. Cleared on every nonprimitive sweep so calls,
    /// accessors, or branches that may reassign the binding cannot retain a
    /// stale proof.
    pub(super) returns_callable: BTreeMap<BindingId, FactoryReturnKind>,
}

impl BindingFlowShapes {
    pub(super) fn get(&self, binding_id: &BindingId) -> Option<&FlowValueShape> {
        self.shapes.get(binding_id)
    }

    pub(super) fn insert(&mut self, binding_id: BindingId, shape: FlowValueShape) {
        self.shapes.insert(binding_id, shape);
        // Fail closed on every binding shape overwrite: callers that prove a
        // newly stored callable always returns a fresh closure must explicitly
        // re-assert `set_returns_callable(binding_id, kind)`.
        self.returns_callable.remove(&binding_id);
        if nonprimitive_binding_sweep_resets(shape) {
            self.nonprimitive.insert(binding_id);
        } else {
            self.nonprimitive.remove(&binding_id);
        }
        if is_heap_backed_flow_shape(shape) {
            self.heap_backed.insert(binding_id);
        } else {
            self.heap_backed.remove(&binding_id);
        }
    }

    pub(super) fn set_returns_callable(
        &mut self,
        binding_id: BindingId,
        returns_callable: FactoryReturnKind,
    ) {
        if returns_callable == FactoryReturnKind::None {
            self.returns_callable.remove(&binding_id);
        } else {
            self.returns_callable.insert(binding_id, returns_callable);
        }
    }

    pub(super) fn returns_callable(&self, binding_id: &BindingId) -> FactoryReturnKind {
        self.returns_callable
            .get(binding_id)
            .copied()
            .unwrap_or(FactoryReturnKind::None)
    }

    pub(super) fn reset_to_unknown(&mut self, bindings: BTreeSet<BindingId>) {
        for binding_id in bindings {
            self.insert(binding_id, FlowValueShape::Unknown);
        }
    }
}

pub(super) fn invalidate_nonprimitive_binding_flow_shapes(binding_shapes: &mut BindingFlowShapes) {
    let reset = std::mem::take(&mut binding_shapes.nonprimitive);
    binding_shapes.reset_to_unknown(reset);
    binding_shapes.returns_callable.clear();
}

/// Heap-backed retained proofs (`BufferObject`, `ClosedResult`,
/// `FreshAggregate`, `ConstantsObject`) summarize engine-vouched structure
/// whose backing store lives on the shared heap (bd-b1etn). Guest call
/// boundaries, property mutations, and control-flow merges can observe or
/// mutate that store through aliases, so the soundness-critical sites must
/// clear heap-backed proofs outright instead of keeping them alive for later
/// finite-method reads. Unrelated-call sweeps keep using the weaker
/// nonprimitive invalidation so synthetic-receiver reads survive (bd-zco6t,
/// bd-dign3).
pub(super) fn invalidate_heap_backed_flow_shapes(values: &mut [FlowValue]) {
    for value in values {
        if matches!(
            value.shape,
            FlowValueShape::BufferObject
                | FlowValueShape::ClosedResult
                | FlowValueShape::FreshArray
                | FlowValueShape::FreshAggregate
                | FlowValueShape::ConstantsObject
        ) {
            value.shape = FlowValueShape::Unknown;
            value.returns_callable = FactoryReturnKind::None;
        }
    }
}

pub(super) fn invalidate_heap_backed_binding_flow_shapes(binding_shapes: &mut BindingFlowShapes) {
    let reset = std::mem::take(&mut binding_shapes.heap_backed);
    binding_shapes.reset_to_unknown(reset);
}

// ---------------------------------------------------------------------------
// bd-pafik: stream pipeline callback and Promise rejection provenance
// ---------------------------------------------------------------------------

/// Conservative symbolic exception summary for a user callback handed to a
/// stream constructor (bd-pafik). `Supported(label)` bounds the provenance of
/// every value the callback can throw, pass to its engine continuation
/// (`callback(error)`), or reject with — EXCEPT contributions derived from the
/// callback's parameters, which the pipeline site covers separately by joining
/// its operand labels. `Unsupported` means no sound bound was established and
/// every consumer must fail high (TopSecret).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StreamCallbackSummary {
    Supported(Label),
    Unsupported,
}

impl StreamCallbackSummary {
    pub(super) fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Supported(a), Self::Supported(b)) => Self::Supported(a.join(b)),
            _ => Self::Unsupported,
        }
    }
}

/// bd-pafik: stream-protocol provenance carried by a [`FlowValue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StreamFlowInfo {
    /// A function literal (or options-object literal aggregating function
    /// literals) whose callback exception sources were symbolically
    /// summarized at creation.
    CallbackCarrier(StreamCallbackSummary),
    /// A stream constructed by an audited stream hostcall; `origin` keys its
    /// authenticated callback-error state.
    Stream { origin: usize },
    /// The Promise produced by `stream/promises` `pipeline`; `origin` keys
    /// its static rejection summary.
    PipelinePromise { origin: usize },
}

/// Per-slot abstract tag for the callback-body dataflow walk. The three
/// non-`Data` tags are MUST properties (definitely that thing on every path);
/// the merge of unequal tags is therefore `Data`, which admits nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamCallbackTag {
    /// Definitely the engine-provided continuation parameter (the last
    /// declared parameter, per the Node stream callback convention this
    /// engine implements for `write`/`transform`/`flush`/`final`).
    Continuation,
    /// Definitely a plain fresh aggregate: either a body-local array/object
    /// literal of closed values, or a capture of an outer binding that
    /// provably held such an aggregate when the callback was created. Its
    /// methods are the engine's own Array/Object prototype natives, whose
    /// exceptions are engine-internal and operand-derived.
    PlainAggregate,
    /// Definitely a primitive value.
    Primitive,
    /// Anything else.
    Data,
}

impl StreamCallbackTag {
    pub(super) fn merge(self, other: Self) -> Self {
        if self == other { self } else { Self::Data }
    }
}

/// bd-pafik: resolve a stream constructor's authenticated callback-error
/// state from its popped inputs (`pop_flow_values` order: inputs[0] is the
/// LAST argument). Zero arguments means no user callbacks; a single options
/// argument must carry a supported callback summary; anything else is
/// unsupported.
pub(super) fn stream_constructor_summary(
    inputs: &[FlowValue],
    operation_data_label: &Label,
) -> StreamCallbackSummary {
    match inputs {
        [] => StreamCallbackSummary::Supported(Label::Internal.join(operation_data_label)),
        [options] => match &options.stream {
            Some(StreamFlowInfo::CallbackCarrier(StreamCallbackSummary::Supported(
                callback_label,
            ))) => {
                // Deliberately do NOT join the options object's own value
                // label: it is the JoinInputs of the callback FUNCTION value,
                // whose bd-qjh7y return summary fails high on the engine
                // continuation call (`callback(...)` has no Callable-shaped
                // callee) and would poison every authenticated stream with
                // TopSecret. The symbolic callback summary is the exact
                // audited bound for what the constructor consumes.
                StreamCallbackSummary::Supported(Label::Internal.join(callback_label))
            }
            _ => StreamCallbackSummary::Unsupported,
        },
        _ => StreamCallbackSummary::Unsupported,
    }
}

/// bd-pafik: compute the static rejection summary for a `stream/promises`
/// pipeline whose every stage must be an authenticated stream with a
/// supported callback summary. `None` = at least one unknown stage: fail
/// high.
pub(super) fn stream_pipeline_rejection(
    inputs: &[FlowValue],
    stream_states: &BTreeMap<usize, StreamCallbackSummary>,
) -> Option<Label> {
    if inputs.is_empty() {
        return None;
    }
    // Start at the Internal engine-failure floor and join ONLY the
    // authenticated per-stage summaries. Each summary already covers its
    // stage's data (`Readable.from` joins the iterable; constructors carry
    // the audited callback bound), while the raw operand join would re-import
    // the bd-qjh7y JoinInputs poison from the stream VALUES' labels.
    let mut rejection = Label::Internal;
    for input in inputs {
        let Some(StreamFlowInfo::Stream { origin }) = &input.stream else {
            return None;
        };
        let Some(StreamCallbackSummary::Supported(summary)) = stream_states.get(origin) else {
            return None;
        };
        rejection = rejection.join(summary);
    }
    Some(rejection)
}

/// Build the [`StreamFlowInfo::CallbackCarrier`] for a function literal:
/// resolve which captures provably held a fresh plain aggregate at creation
/// time (their body-side ids admit `PlainAggregate` method calls in the
/// summary walk), then summarize the body's exception sources.
pub(super) fn stream_callback_carrier_for_function(
    param_names: &[String],
    rest_param_index: Option<u32>,
    body_ops: &[Ir1Op],
    free_vars: &[String],
    free_var_ids: &[BindingId],
    binding_labels: &BTreeMap<BindingId, Label>,
    binding_flow_shapes: &BindingFlowShapes,
) -> StreamFlowInfo {
    let aggregate_captures = free_vars
        .iter()
        .zip(free_var_ids.iter())
        .filter_map(|(name, body_id)| {
            let (origin_id, _) = parse_capture_cell_name(name)?;
            matches!(
                binding_flow_shapes.get(&origin_id).copied(),
                Some(FlowValueShape::FreshArray | FlowValueShape::FreshAggregate)
            )
            .then_some(*body_id)
        })
        .collect::<BTreeSet<_>>();
    StreamFlowInfo::CallbackCarrier(summarize_stream_callback_exceptions(
        param_names.len(),
        rest_param_index,
        body_ops,
        free_var_ids,
        free_vars,
        &aggregate_captures,
        binding_labels,
    ))
}

/// Symbolically bound the exception sources of a stream callback body
/// (bd-pafik). Returns `Supported(label)` only when every operation in the
/// body is on the audited allowlist below; ANY other construct — mutation
/// (`SetProperty`/`DeleteProperty`), alias escape into an unknown call,
/// nested function creation (recursion), `try` regions, dynamic name access,
/// un-audited hostcalls, iterators, `await`/`yield` — bails to `Unsupported`,
/// as does dataflow nonconvergence (step cap) or any stack-height merge
/// mismatch.
///
/// Soundness shape: the returned label joins the callback's capture labels
/// (via [`infer_function_capture_label`], Internal-floored) — every
/// NON-parameter value the body can reach flows from a literal (Public), a
/// capture (≤ that join), or an admitted engine-finite operation over those.
/// Parameter-derived values are excluded here by construction and covered at
/// the pipeline site by the operand join. Admissions that lean on the same
/// bd-ojvo1-era heap approximations as the main pass (`GetProperty` joins the
/// receiver label; `PlainAggregate` method calls trust the aggregate's
/// creation-time shape) are the documented heap-property provenance
/// prerequisites of this summary.
pub(super) fn summarize_stream_callback_exceptions(
    param_count: usize,
    rest_param_index: Option<u32>,
    body_ops: &[Ir1Op],
    free_var_ids: &[BindingId],
    free_vars: &[String],
    aggregate_captures: &BTreeSet<BindingId>,
    binding_labels: &BTreeMap<BindingId, Label>,
) -> StreamCallbackSummary {
    const STEP_CAP: usize = 20_000;

    // Non-parameter provenance floor: Internal (engine-owned failures) joined
    // with every capture's enclosing label. An unparseable capture identity
    // has no sound bound.
    let mut concrete = Label::Internal;
    for name in free_vars {
        let origin = parse_capture_cell_name(name)
            .or_else(|| parse_class_expression_self_capture_name(name))
            .map(|(origin_id, _)| origin_id);
        let Some(origin_id) = origin else {
            return StreamCallbackSummary::Unsupported;
        };
        concrete = concrete.join(binding_labels.get(&origin_id).unwrap_or(&Label::Internal));
    }
    let capture_ids = free_var_ids.iter().copied().collect::<BTreeSet<_>>();
    // Body binding ids allocate parameters first (0..param_count); a capture
    // cell colliding with a parameter slot would make tagging ambiguous.
    if capture_ids.iter().any(|id| (*id as usize) < param_count) {
        return StreamCallbackSummary::Unsupported;
    }
    // The engine invokes the LAST declared parameter as the continuation. A
    // rest parameter makes the final slot a fresh array instead, so no
    // parameter is provably the continuation.
    let continuation_id = match rest_param_index {
        Some(_) => None,
        None => param_count
            .checked_sub(1)
            .and_then(|index| u32::try_from(index).ok()),
    };

    let mut label_targets = BTreeMap::<u32, usize>::new();
    for (index, body_op) in body_ops.iter().enumerate() {
        if let Ir1Op::Label { id } = body_op
            && label_targets.insert(*id, index).is_some()
        {
            return StreamCallbackSummary::Unsupported;
        }
    }

    type TagState = (
        Vec<StreamCallbackTag>,
        BTreeMap<BindingId, StreamCallbackTag>,
    );
    let merge_states = |a: &TagState, b: &TagState| -> Option<TagState> {
        if a.0.len() != b.0.len() {
            return None;
        }
        let stack =
            a.0.iter()
                .zip(b.0.iter())
                .map(|(x, y)| x.merge(*y))
                .collect::<Vec<_>>();
        let mut locals = BTreeMap::new();
        for key in a.1.keys().chain(b.1.keys()) {
            let merged = match (a.1.get(key), b.1.get(key)) {
                (Some(x), Some(y)) => x.merge(*y),
                _ => StreamCallbackTag::Data,
            };
            locals.insert(*key, merged);
        }
        Some((stack, locals))
    };

    let mut states = BTreeMap::<usize, TagState>::new();
    let mut worklist = vec![(0usize, (Vec::new(), BTreeMap::new()))];
    let mut steps = 0usize;

    let load_tag = |binding_id: u32, locals: &BTreeMap<BindingId, StreamCallbackTag>| {
        if capture_ids.contains(&binding_id) {
            if aggregate_captures.contains(&binding_id) {
                StreamCallbackTag::PlainAggregate
            } else {
                StreamCallbackTag::Data
            }
        } else if let Some(tag) = locals.get(&binding_id) {
            *tag
        } else if continuation_id == Some(binding_id) {
            StreamCallbackTag::Continuation
        } else {
            StreamCallbackTag::Data
        }
    };

    while let Some((entry_index, entry_state)) = worklist.pop() {
        let merged_entry = match states.get(&entry_index) {
            Some(existing) => {
                let Some(merged) = merge_states(existing, &entry_state) else {
                    return StreamCallbackSummary::Unsupported;
                };
                if merged == *existing {
                    continue;
                }
                merged
            }
            None => entry_state,
        };
        states.insert(entry_index, merged_entry.clone());
        let (mut stack, mut locals) = merged_entry;

        let mut index = entry_index;
        loop {
            steps += 1;
            if steps > STEP_CAP {
                return StreamCallbackSummary::Unsupported;
            }
            let Some(body_op) = body_ops.get(index) else {
                break;
            };
            match body_op {
                Ir1Op::LoadLiteral { .. } => stack.push(StreamCallbackTag::Primitive),
                Ir1Op::LoadBinding { binding_id } => stack.push(load_tag(*binding_id, &locals)),
                Ir1Op::StoreBinding { binding_id } | Ir1Op::InitializeBinding { binding_id } => {
                    let Some(tag) = stack.pop() else {
                        return StreamCallbackSummary::Unsupported;
                    };
                    locals.insert(*binding_id, tag);
                    stack.push(tag);
                }
                Ir1Op::BinaryOp { .. } => {
                    if stack.len() < 2 {
                        return StreamCallbackSummary::Unsupported;
                    }
                    stack.pop();
                    stack.pop();
                    stack.push(StreamCallbackTag::Primitive);
                }
                Ir1Op::UnaryOp { .. } => {
                    if stack.pop().is_none() {
                        return StreamCallbackSummary::Unsupported;
                    }
                    stack.push(StreamCallbackTag::Primitive);
                }
                Ir1Op::GetProperty { key } => {
                    let pops = if matches!(key, Ir1PropertyKey::Dynamic) {
                        2
                    } else {
                        1
                    };
                    if stack.len() < pops {
                        return StreamCallbackSummary::Unsupported;
                    }
                    for _ in 0..pops {
                        stack.pop();
                    }
                    stack.push(StreamCallbackTag::Data);
                }
                Ir1Op::NewArray { count } => {
                    let count = *count as usize;
                    if stack.len() < count {
                        return StreamCallbackSummary::Unsupported;
                    }
                    let closed = stack[stack.len() - count..]
                        .iter()
                        .all(|tag| matches!(tag, StreamCallbackTag::Primitive));
                    for _ in 0..count {
                        stack.pop();
                    }
                    stack.push(if closed {
                        StreamCallbackTag::PlainAggregate
                    } else {
                        StreamCallbackTag::Data
                    });
                }
                Ir1Op::NewObject { count } => {
                    let Some(needed) = (*count as usize).checked_mul(2) else {
                        return StreamCallbackSummary::Unsupported;
                    };
                    if stack.len() < needed {
                        return StreamCallbackSummary::Unsupported;
                    }
                    let closed = stack[stack.len() - needed..]
                        .iter()
                        .all(|tag| matches!(tag, StreamCallbackTag::Primitive));
                    for _ in 0..needed {
                        stack.pop();
                    }
                    stack.push(if closed {
                        StreamCallbackTag::PlainAggregate
                    } else {
                        StreamCallbackTag::Data
                    });
                }
                Ir1Op::Call { arg_count } => {
                    let args = *arg_count as usize;
                    if stack.len() < args + 1 {
                        return StreamCallbackSummary::Unsupported;
                    }
                    for _ in 0..args {
                        stack.pop();
                    }
                    let callee = stack.pop().expect("callee presence checked above");
                    // Only the engine continuation is a known-finite callee;
                    // its error argument's non-parameter provenance is covered
                    // by `concrete` and the pipeline operand join.
                    if callee != StreamCallbackTag::Continuation {
                        return StreamCallbackSummary::Unsupported;
                    }
                    stack.push(StreamCallbackTag::Data);
                }
                Ir1Op::CallMethod { arg_count } => {
                    let args = *arg_count as usize;
                    // Stack order: args, then method-name value, then receiver.
                    if stack.len() < args + 2 {
                        return StreamCallbackSummary::Unsupported;
                    }
                    for _ in 0..args + 1 {
                        stack.pop();
                    }
                    let receiver = stack.pop().expect("receiver presence checked above");
                    // Plain-aggregate receivers dispatch the engine's own
                    // Array/Object prototype natives (heap-property
                    // provenance prerequisite: creation-time shape).
                    if receiver != StreamCallbackTag::PlainAggregate {
                        return StreamCallbackSummary::Unsupported;
                    }
                    stack.push(StreamCallbackTag::Data);
                }
                Ir1Op::HostCall {
                    capability,
                    arg_count,
                } => {
                    let args = *arg_count as usize;
                    if stack.len() < args {
                        return StreamCallbackSummary::Unsupported;
                    }
                    let arg_tags = stack.split_off(stack.len() - args);
                    match capability.as_str() {
                        // `String(value)` is a finite engine formatter
                        // (`value_to_string` takes `&self`: it can never
                        // re-enter guest code), so its exceptions are
                        // engine-internal for every operand.
                        "builtin:String" => stack.push(StreamCallbackTag::Primitive),
                        // The unshadowed native Error family is finite for
                        // primitive messages (bd-8y64t); object arguments can
                        // re-enter guest coercion, so they bail.
                        "builtin:Error"
                        | "builtin:TypeError"
                        | "builtin:RangeError"
                        | "builtin:ReferenceError"
                        | "builtin:SyntaxError"
                        | "builtin:EvalError"
                        | "builtin:URIError" => {
                            if !arg_tags
                                .iter()
                                .all(|tag| matches!(tag, StreamCallbackTag::Primitive))
                            {
                                return StreamCallbackSummary::Unsupported;
                            }
                            stack.push(StreamCallbackTag::Data);
                        }
                        _ => return StreamCallbackSummary::Unsupported,
                    }
                }
                Ir1Op::Throw => {
                    // The thrown value's non-parameter provenance is bounded
                    // by `concrete`; parameter-derived provenance is covered
                    // by the pipeline operand join.
                    if stack.pop().is_none() {
                        return StreamCallbackSummary::Unsupported;
                    }
                    break;
                }
                Ir1Op::Return => {
                    stack.pop();
                    break;
                }
                Ir1Op::Pop | Ir1Op::Discard => {
                    if stack.pop().is_none() {
                        return StreamCallbackSummary::Unsupported;
                    }
                }
                Ir1Op::Nop => {}
                Ir1Op::Label { .. } => {}
                Ir1Op::Jump { label_id } => {
                    let Some(&target_index) = label_targets.get(label_id) else {
                        return StreamCallbackSummary::Unsupported;
                    };
                    worklist.push((target_index, (stack, locals)));
                    break;
                }
                Ir1Op::JumpIfFalsy { label_id } => {
                    if stack.last().is_none() {
                        return StreamCallbackSummary::Unsupported;
                    }
                    let Some(&target_index) = label_targets.get(label_id) else {
                        return StreamCallbackSummary::Unsupported;
                    };
                    worklist.push((target_index, (stack.clone(), locals.clone())));
                }
                Ir1Op::JumpIfFalsyConsume { label_id }
                | Ir1Op::JumpIfTruthy { label_id }
                | Ir1Op::JumpIfNullish { label_id } => {
                    if stack.pop().is_none() {
                        return StreamCallbackSummary::Unsupported;
                    }
                    let Some(&target_index) = label_targets.get(label_id) else {
                        return StreamCallbackSummary::Unsupported;
                    };
                    worklist.push((target_index, (stack.clone(), locals.clone())));
                }
                _ => return StreamCallbackSummary::Unsupported,
            }
            index += 1;
            // Straight-line successor states merge through the same map when
            // the successor is a join point (a Label op).
            if matches!(body_ops.get(index), Some(Ir1Op::Label { .. })) {
                worklist.push((index, (stack.clone(), locals.clone())));
                break;
            }
        }
    }

    StreamCallbackSummary::Supported(concrete)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CryptoFlowObjectKind {
    Hash,
    Hmac,
    Cipher,
    Sign,
    Verify,
}

pub(super) fn crypto_flow_kind_supports_capability(
    kind: CryptoFlowObjectKind,
    capability: &str,
) -> bool {
    match kind {
        CryptoFlowObjectKind::Hash => matches!(
            capability,
            "builtin:CryptoObjectUpdate"
                | "builtin:CryptoObjectDigest"
                | "builtin:CryptoObjectCopy"
        ),
        CryptoFlowObjectKind::Hmac => matches!(
            capability,
            "builtin:CryptoObjectUpdate" | "builtin:CryptoObjectDigest"
        ),
        CryptoFlowObjectKind::Cipher => matches!(
            capability,
            "builtin:CryptoObjectUpdate"
                | "builtin:CryptoObjectFinal"
                | "builtin:CryptoObjectGetAuthTag"
                | "builtin:CryptoObjectSetAuthTag"
                | "builtin:CryptoObjectSetAAD"
                | "builtin:CryptoObjectSetAutoPadding"
        ),
        CryptoFlowObjectKind::Sign => matches!(
            capability,
            "builtin:CryptoObjectUpdate" | "builtin:CryptoObjectEnd" | "builtin:CryptoObjectSign"
        ),
        CryptoFlowObjectKind::Verify => matches!(
            capability,
            "builtin:CryptoObjectUpdate" | "builtin:CryptoObjectEnd" | "builtin:CryptoObjectVerify"
        ),
    }
}

#[derive(Clone, Debug)]
pub(super) struct CryptoFlowObjectState {
    pub(super) kind: CryptoFlowObjectKind,
    pub(super) lifecycle_label: Label,
}

pub(super) fn pop_flow_value(
    value_stack: &mut Vec<FlowValue>,
) -> Result<FlowValue, LoweringPipelineError> {
    value_stack
        .pop()
        .ok_or(LoweringPipelineError::ValueStackUnderflow)
}

// A static key has no stack operand. Public is the identity for the full
// label order used by Label::join, including named labels at the same level.
fn pop_property_key_label(
    stack: &mut Vec<FlowValue>,
    key: &Ir1PropertyKey,
) -> Result<Label, LoweringPipelineError> {
    match key {
        Ir1PropertyKey::Static(_) => Ok(Label::Public),
        Ir1PropertyKey::Dynamic => Ok(pop_flow_value(stack)?.label),
    }
}

pub(super) fn pop_flow_values(
    value_stack: &mut Vec<FlowValue>,
    count: usize,
) -> Result<Vec<FlowValue>, LoweringPipelineError> {
    if count > value_stack.len() {
        return Err(LoweringPipelineError::ValueStackUnderflow);
    }
    let mut values = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        values.push(pop_flow_value(value_stack)?);
    }
    Ok(values)
}

pub(super) fn join_flow_values(values: &[FlowValue]) -> Label {
    Label::join_all(values.iter().map(|value| value.label.clone())).unwrap_or(Label::Public)
}

pub(super) fn process_spawn_request_label(inputs: &[FlowValue]) -> Label {
    let Some(discriminator) = inputs.last() else {
        return Label::TopSecret;
    };
    let Some(operation) = discriminator.process_operation else {
        return Label::TopSecret;
    };
    let logical_reversed = &inputs[..inputs.len() - 1];
    let source_argument = |index: usize| {
        logical_reversed
            .len()
            .checked_sub(index + 1)
            .and_then(|reversed_index| logical_reversed.get(reversed_index))
    };
    let request_argument_count = match operation {
        ChildProcessOperation::SpawnSync
        | ChildProcessOperation::ExecFileSync
        | ChildProcessOperation::Spawn => 3,
        ChildProcessOperation::ExecSync => 2,
        ChildProcessOperation::Exec => {
            if source_argument(1).is_some_and(|value| value.shape.is_callable_callback()) {
                1
            } else {
                2
            }
        }
        ChildProcessOperation::ExecFile => {
            if source_argument(1).is_some_and(|value| value.shape.is_callable_callback()) {
                1
            } else if source_argument(2).is_some_and(|value| value.shape.is_callable_callback()) {
                2
            } else {
                // `execFile(file[, args][, options][, callback])` has at most
                // three request-bearing arguments. A callback at index 3 and
                // an omitted callback therefore both join the first three.
                3
            }
        }
    };
    Label::join_all(
        logical_reversed
            .iter()
            .rev()
            .take(request_argument_count)
            .map(|value| value.label.clone()),
    )
    .unwrap_or(Label::Public)
}

// Standalone function summaries use scope zero, just like module roots.
// Neither scope nor binding is trusted as an allocation size.
const fn root_cell_slot((scope, binding): CanonicalCell) -> Option<usize> {
    if scope == 0 && binding < u128::BITS {
        Some(binding as usize)
    } else {
        None
    }
}

/// Keep the common binding range directly addressable across fixpoint passes.
/// A missing label is distinct from an explicit Public label: inserting the
/// latter must still report a change and invalidate dependent summaries.
#[derive(Default)]
pub(super) struct CellLabels {
    root: Vec<Option<Label>>,
    // Lookup only. The simulator follows IR order and the alias adjacency
    // lists, never the order of the buckets or the process hash seed.
    sparse: std::collections::HashMap<CanonicalCell, Label>,
}

impl CellLabels {
    pub(super) fn get(&self, cell: &CanonicalCell) -> Option<&Label> {
        match root_cell_slot(*cell) {
            Some(index) => self.root.get(index)?.as_ref(),
            None => self.sparse.get(cell),
        }
    }

    fn get_mut(&mut self, cell: &CanonicalCell) -> Option<&mut Label> {
        match root_cell_slot(*cell) {
            Some(index) => self.root.get_mut(index)?.as_mut(),
            None => self.sparse.get_mut(cell),
        }
    }

    fn insert(&mut self, cell: CanonicalCell, label: Label) {
        if let Some(index) = root_cell_slot(cell) {
            if self.root.len() <= index {
                self.root.resize_with(index + 1, || None);
            }
            self.root[index] = Some(label);
        } else {
            self.sparse.insert(cell, label);
        }
    }

    #[cfg(test)]
    pub(super) fn ordered(&self) -> BTreeMap<CanonicalCell, Label> {
        let mut all: BTreeMap<_, _> = self
            .sparse
            .iter()
            .map(|(&cell, label)| (cell, label.clone()))
            .collect();
        for (binding, slot) in self.root.iter().enumerate() {
            if let Some(label) = slot {
                assert!(all.insert((0, binding as u32), label.clone()).is_none());
            }
        }
        all
    }
}

/// Whole-program alias and containment graph over canonical binding cells
/// (bd-cx8gb). Distinguishes direct aliases (`alias = box`) from container
/// membership (`arr = [box]`, `obj.k = box`, `events.push(item)`) so mutating
/// one member taints its enclosing containers without spuriously tainting
/// unrelated siblings inside the same container.
#[derive(Clone, Debug, Default)]
pub(super) struct CellAliasGraph {
    // Flow passes revisit the same low-numbered root bindings and arcs.
    // Keep these lookups direct without allocating by an untrusted ID.
    // Only the indexes are split: all traversals still follow insertion order.
    root_ids: Vec<Option<u32>>,
    sparse_ids: std::collections::HashMap<CanonicalCell, u32>,
    id_to_cell: Vec<CanonicalCell>,
    edge_rows: Vec<u128>,
    sparse_edges: std::collections::HashSet<(u32, u32)>,
    contains: Vec<Vec<u32>>,
    contained_by: Vec<Vec<u32>>,
    /// Downward-closed monotonic propagation floor: when
    /// `propagated_taint[id] == Some(L)`, every cell in
    /// `reachable_for_mutation({id_to_cell[id]})` already holds
    /// `cell_labels[cell] >= L` under the current edge topology, and every
    /// `contains` child `c` of `id` satisfies `propagated_taint[c] >= Some(L)`.
    propagated_taint: Vec<Option<Label>>,
    max_propagated_taint: Option<Label>,
    /// A mark in the current nonzero generation certifies that *every*
    /// descendant (including this node) has a propagation floor <= clamp_cap.
    /// This describes the cached floors only, never the actual cell labels.
    clamp_cap: Option<Label>,
    clamp_generation: u32,
    clamp_marks: Vec<u32>,
    visit_marks: Vec<u32>,
    visit_stamp: u32,
}

impl CellAliasGraph {
    fn cell_id(&self, cell: CanonicalCell) -> Option<u32> {
        match root_cell_slot(cell) {
            Some(index) => self.root_ids.get(index).copied().flatten(),
            None => self.sparse_ids.get(&cell).copied(),
        }
    }

    fn intern(&mut self, cell: CanonicalCell, labels: &CellLabels) -> u32 {
        let next_id = || {
            u32::try_from(self.id_to_cell.len()).expect("alias graph cell count exceeds u32::MAX")
        };
        let id = if let Some(index) = root_cell_slot(cell) {
            if self.root_ids.len() <= index {
                self.root_ids.resize(index + 1, None);
            }
            if let Some(id) = self.root_ids[index] {
                return id;
            }
            let id = next_id();
            self.root_ids[index] = Some(id);
            id
        } else {
            match self.sparse_ids.entry(cell) {
                std::collections::hash_map::Entry::Occupied(entry) => return *entry.get(),
                std::collections::hash_map::Entry::Vacant(entry) => *entry.insert(next_id()),
            }
        };
        self.id_to_cell.push(cell);
        self.contains.push(Vec::new());
        self.contained_by.push(Vec::new());
        // Before the first edge, the mutation closure is exactly {cell}.
        // A store has often already joined its RHS into this binding. Starting
        // that alias at None would invalidate the entire component on every
        // assignment. Missing bindings must stay None, even for Public: the
        // simulator observes whether a mutation inserts a new binding.
        let floor = labels.get(&cell).cloned();
        if floor > self.max_propagated_taint {
            self.max_propagated_taint.clone_from(&floor);
        }
        self.propagated_taint.push(floor);
        self.clamp_marks.push(0);
        self.visit_marks.push(0);
        id
    }

    fn next_visit_stamp(&mut self) -> u32 {
        if self.visit_stamp == u32::MAX {
            self.visit_marks.fill(0);
            self.visit_stamp = 0;
        }
        self.visit_stamp += 1;
        self.visit_stamp
    }

    fn invalidate_clamp_marks(&mut self) {
        if self.clamp_generation == u32::MAX {
            self.clamp_marks.fill(0);
            self.clamp_generation = 0;
        }
        self.clamp_generation += 1;
    }

    fn clamp_ancestors_from_queue(&mut self, mut queue: Vec<u32>, cap: &Option<Label>) {
        let mut head = 0usize;
        while head < queue.len() {
            let u = queue[head];
            head += 1;
            let len = self.contained_by[u as usize].len();
            for i in 0..len {
                let parent = self.contained_by[u as usize][i];
                if self.propagated_taint[parent as usize] > *cap {
                    self.propagated_taint[parent as usize] = cap.clone();
                    queue.push(parent);
                }
            }
        }
    }

    fn invalidate_propagated_taint_for_edge(&mut self, c_id: u32, m_id: u32) {
        if self.max_propagated_taint.is_none() {
            return;
        }
        let c_label = self.propagated_taint[c_id as usize].clone();
        let m_label = self.propagated_taint[m_id as usize].clone();
        // Forward paths `x ->contains* c_id -> m_id -> ... -> z`:
        // every `x in contained_by*(c_id)` exceeding `m_label` is clamped to `m_label`.
        if c_label > m_label {
            self.propagated_taint[c_id as usize] = m_label.clone();
            self.clamp_ancestors_from_queue(vec![c_id], &m_label);
        }
        // Backward paths `x ->contains* y ->contained_by* m_id -> c_id -> ... -> z`:
        // every `x in contained_by*(contains*(m_id))` exceeding `c_label` is clamped to `c_label`.
        if c_label < self.max_propagated_taint
            && (m_label > c_label || !self.contains[m_id as usize].is_empty())
        {
            // A new edge cannot increase a previously certified maximum.
            // Any newly reachable node is below m_id, and after this walk
            // its floor is at most the *old* floor of c_id, which was
            // already reachable. Reuse earlier walks at the same cap even
            // when many edges point into a shared cyclic component.
            if self.clamp_generation == 0 || self.clamp_cap != c_label {
                self.invalidate_clamp_marks();
                self.clamp_cap.clone_from(&c_label);
            }
            let generation = self.clamp_generation;
            if self.clamp_marks[m_id as usize] == generation {
                return;
            }
            self.clamp_marks[m_id as usize] = generation;
            let mut down_queue = vec![m_id];
            let mut up_queue = Vec::new();
            let mut head = 0usize;
            while head < down_queue.len() {
                let u = down_queue[head];
                head += 1;
                if self.propagated_taint[u as usize] > c_label {
                    self.propagated_taint[u as usize] = c_label.clone();
                    up_queue.push(u);
                }
                let len = self.contains[u as usize].len();
                for i in 0..len {
                    let child = self.contains[u as usize][i];
                    if self.clamp_marks[child as usize] != generation {
                        self.clamp_marks[child as usize] = generation;
                        down_queue.push(child);
                    }
                }
            }
            if !up_queue.is_empty() {
                self.clamp_ancestors_from_queue(up_queue, &c_label);
            }
        }
    }

    pub(super) fn add_contains(
        &mut self,
        container: CanonicalCell,
        member: CanonicalCell,
        labels: &CellLabels,
    ) -> bool {
        if container == member {
            return false;
        }
        let c_id = self.intern(container, labels);
        let m_id = self.intern(member, labels);
        self.add_edge(c_id, m_id)
    }

    fn add_edge(&mut self, c_id: u32, m_id: u32) -> bool {
        // These are interned IDs, independent of binding number and scope.
        // Allocate at most 128 rows (2 KiB) and never truncate a sparse ID.
        if c_id < u128::BITS && m_id < u128::BITS {
            let index = c_id as usize;
            if self.edge_rows.len() <= index {
                self.edge_rows.resize(index + 1, 0);
            }
            let row = &mut self.edge_rows[index];
            let bit = 1_u128 << m_id;
            if *row & bit != 0 {
                return false;
            }
            *row |= bit;
        } else if !self.sparse_edges.insert((c_id, m_id)) {
            return false;
        }
        self.contains[c_id as usize].push(m_id);
        self.contained_by[m_id as usize].push(c_id);
        self.invalidate_propagated_taint_for_edge(c_id, m_id);
        true
    }

    pub(super) fn add_exact_alias(
        &mut self,
        a: CanonicalCell,
        b: CanonicalCell,
        labels: &CellLabels,
    ) -> bool {
        if a == b {
            return false;
        }
        let a = self.intern(a, labels);
        let b = self.intern(b, labels);
        let ab = self.add_edge(a, b);
        let ba = self.add_edge(b, a);
        ab || ba
    }

    /// Return whether any cell reachable downward through `contains` (objects
    /// held inside a mutated container or aliased by it) and then upward
    /// through `contained_by` (containers or aliases observing any mutated
    /// target) satisfies `predicate`.
    pub(super) fn reachable_for_mutation_any(
        &mut self,
        target_origins: &BTreeSet<CanonicalCell>,
        target_contained: &BTreeSet<CanonicalCell>,
        mut predicate: impl FnMut(CanonicalCell) -> bool,
    ) -> bool {
        let mut down_queue = Vec::new();
        let mut down_stamp: Option<u32> = None;
        for &cell in target_origins.iter().chain(target_contained.iter()) {
            if predicate(cell) {
                return true;
            }
            if let Some(id) = self.cell_id(cell) {
                let stamp = *down_stamp.get_or_insert_with(|| self.next_visit_stamp());
                if self.visit_marks[id as usize] != stamp {
                    self.visit_marks[id as usize] = stamp;
                    down_queue.push(id);
                }
            }
        }
        let Some(down_stamp) = down_stamp else {
            return false;
        };
        let mut head = 0usize;
        while head < down_queue.len() {
            let u = down_queue[head];
            head += 1;
            let len = self.contains[u as usize].len();
            for i in 0..len {
                let child = self.contains[u as usize][i];
                if self.visit_marks[child as usize] != down_stamp {
                    if predicate(self.id_to_cell[child as usize]) {
                        return true;
                    }
                    self.visit_marks[child as usize] = down_stamp;
                    down_queue.push(child);
                }
            }
        }
        let up_stamp = self.next_visit_stamp();
        for &id in &down_queue {
            self.visit_marks[id as usize] = up_stamp;
        }
        head = 0;
        while head < down_queue.len() {
            let u = down_queue[head];
            head += 1;
            let len = self.contained_by[u as usize].len();
            for i in 0..len {
                let parent = self.contained_by[u as usize][i];
                if self.visit_marks[parent as usize] != up_stamp {
                    if predicate(self.id_to_cell[parent as usize]) {
                        return true;
                    }
                    self.visit_marks[parent as usize] = up_stamp;
                    down_queue.push(parent);
                }
            }
        }
        false
    }

    /// Taint every cell reachable from a mutation across `contains` /
    /// `contained_by` alias edges, skipping cells whose full mutation closure
    /// already holds `cell_labels >= label` under the current edge topology.
    pub(super) fn taint_mutated_pair(
        &mut self,
        target_origins: &BTreeSet<CanonicalCell>,
        target_contained: &BTreeSet<CanonicalCell>,
        label: &Label,
        cell_labels: &mut CellLabels,
    ) -> bool {
        if target_origins.is_empty() && target_contained.is_empty() {
            return false;
        }
        let mut changed = false;
        let mut down_queue = Vec::new();
        let mut down_stamp: Option<u32> = None;
        for &cell in target_origins.iter().chain(target_contained.iter()) {
            let Some(id) = self.cell_id(cell) else {
                changed |= join_cell_label(cell_labels, cell, label);
                continue;
            };
            if self.propagated_taint[id as usize]
                .as_ref()
                .is_some_and(|prev| prev >= label)
            {
                continue;
            }
            let stamp = *down_stamp.get_or_insert_with(|| self.next_visit_stamp());
            if self.visit_marks[id as usize] != stamp {
                self.visit_marks[id as usize] = stamp;
                down_queue.push(id);
            }
        }
        let Some(down_stamp) = down_stamp else {
            return changed;
        };
        let mut head = 0usize;
        while head < down_queue.len() {
            let u = down_queue[head];
            head += 1;
            let len = self.contains[u as usize].len();
            for i in 0..len {
                let child = self.contains[u as usize][i];
                if self.visit_marks[child as usize] != down_stamp
                    && self.propagated_taint[child as usize]
                        .as_ref()
                        .is_none_or(|prev| prev < label)
                {
                    self.visit_marks[child as usize] = down_stamp;
                    down_queue.push(child);
                }
            }
        }
        let down_count = down_queue.len();
        let up_stamp = self.next_visit_stamp();
        for &id in &down_queue {
            self.visit_marks[id as usize] = up_stamp;
        }
        head = 0;
        while head < down_queue.len() {
            let u = down_queue[head];
            head += 1;
            changed |= join_cell_label(cell_labels, self.id_to_cell[u as usize], label);
            let len = self.contained_by[u as usize].len();
            for i in 0..len {
                let parent = self.contained_by[u as usize][i];
                if self.visit_marks[parent as usize] != up_stamp
                    && self.propagated_taint[parent as usize]
                        .as_ref()
                        .is_none_or(|prev| prev < label)
                {
                    self.visit_marks[parent as usize] = up_stamp;
                    down_queue.push(parent);
                }
            }
        }
        // This is the only operation that raises propagation floors. Even a
        // write that leaves the real labels unchanged can raise a floor and
        // invalidate the upper bound for any of the cell's ancestors.
        if self.clamp_generation != 0 && self.clamp_cap.as_ref().is_none_or(|cap| cap < label) {
            self.invalidate_clamp_marks();
        }
        for &id in &down_queue[..down_count] {
            self.propagated_taint[id as usize] = Some(label.clone());
        }
        if self
            .max_propagated_taint
            .as_ref()
            .is_none_or(|prev| prev < label)
        {
            self.max_propagated_taint = Some(label.clone());
        }
        changed
    }
}

pub(super) fn join_cell_label(
    cell_labels: &mut CellLabels,
    cell: CanonicalCell,
    label: &Label,
) -> bool {
    match cell_labels.get_mut(&cell) {
        Some(existing) => {
            if &*existing >= label {
                false
            } else {
                *existing = label.clone();
                true
            }
        }
        None => {
            cell_labels.insert(cell, label.clone());
            true
        }
    }
}

pub(super) fn fresh_flow_value(label: Label, next_identity: &mut usize) -> FlowValue {
    let identity = *next_identity;
    *next_identity = (*next_identity).saturating_add(1);
    FlowValue {
        identity,
        label,
        crypto_origin: None,
        shape: FlowValueShape::Unknown,
        process_operation: None,
        stream: None,
        fs_operation: None,
        origin_cells: BTreeSet::new(),
        contained_cells: BTreeSet::new(),
        opaque_external: false,
        is_global_root: false,
        returns_callable: FactoryReturnKind::None,
    }
}

/// Check whether a returned closure body contains dynamic code execution or a
/// nested closure that writes to any captured variable (which could otherwise
/// escape onto a global/prototype and mutate a factory-local lexical cell
/// outside the returned closure's own call-site alias graph).
fn returned_closure_may_leak_captured_mutator(ops: &[Ir1Op]) -> bool {
    fn body_writes_free_var_or_evals(ops: &[Ir1Op], captured_ids: &BTreeSet<BindingId>) -> bool {
        ops.iter().any(|op| match op {
            Ir1Op::StoreBinding { binding_id } | Ir1Op::AssignOp { binding_id, .. } => {
                captured_ids.contains(binding_id)
            }
            Ir1Op::HostCall { capability, .. }
                if matches!(
                    capability.as_str(),
                    "builtin:Eval" | "builtin:FunctionConstructor"
                ) =>
            {
                true
            }
            Ir1Op::CreateFunction {
                free_var_ids,
                body_ops,
                ..
            }
            | Ir1Op::DeclareFunction {
                free_var_ids,
                body_ops,
                ..
            } => {
                let inner_captured: BTreeSet<BindingId> = free_var_ids.iter().copied().collect();
                body_writes_free_var_or_evals(body_ops, &inner_captured)
            }
            _ => false,
        })
    }

    ops.iter().any(|op| match op {
        Ir1Op::HostCall { capability, .. }
            if matches!(
                capability.as_str(),
                "builtin:Eval" | "builtin:FunctionConstructor"
            ) =>
        {
            true
        }
        Ir1Op::CreateFunction {
            free_var_ids,
            body_ops,
            ..
        }
        | Ir1Op::DeclareFunction {
            free_var_ids,
            body_ops,
            ..
        } => {
            let captured: BTreeSet<BindingId> = free_var_ids.iter().copied().collect();
            body_writes_free_var_or_evals(body_ops, &captured)
        }
        _ => false,
    })
}

/// Conservative proof classifying synchronous, non-generator closure factories.
///
/// Every normal return path must be immediately preceded by
/// `Ir1Op::CreateFunction` (never a `Label`) with no `try`/`finally` blocks.
/// Factories that only perform pure setup and never install sibling closures,
/// execute side-effecting ops, capture factory-local mutable containers, or
/// return a closure containing a nested captured-var mutator qualify for
/// [`FactoryReturnKind::SummarizedCallable`]; all other closure-returning
/// factories receive [`FactoryReturnKind::UnsummarizedCallable`], proving they
/// return a JS callback (not an options object) while keeping direct invocation
/// fail-high (`TopSecret`).
pub(super) fn function_body_factory_return_kind(
    body_ops: &[Ir1Op],
    child_captured_locals: &[(String, BindingId)],
) -> FactoryReturnKind {
    // Every return must immediately follow a closure, including the final
    // return. Rule out ordinary functions before scanning their entire body.
    if !matches!(body_ops, [.., Ir1Op::CreateFunction { .. }, Ir1Op::Return]) {
        return FactoryReturnKind::None;
    }
    let mut pure_summarizable = true;
    let mut creates_local_container = false;
    for (index, op) in body_ops.iter().enumerate() {
        match op {
            Ir1Op::BeginTry { .. } | Ir1Op::EndTry | Ir1Op::EnterFinally | Ir1Op::EndFinally => {
                return FactoryReturnKind::None;
            }
            Ir1Op::DeclareFunction { .. }
            | Ir1Op::PutName { .. }
            | Ir1Op::PutNameWithStatus { .. }
            | Ir1Op::DeleteName { .. }
            | Ir1Op::SetProperty { .. }
            | Ir1Op::DeleteProperty { .. }
            | Ir1Op::DefineAccessor { .. }
            | Ir1Op::DefineMethod { .. }
            | Ir1Op::Call { .. }
            | Ir1Op::CallMethod { .. }
            | Ir1Op::Construct { .. }
            | Ir1Op::ConstructSuper { .. }
            | Ir1Op::HostCall { .. }
            | Ir1Op::ImportModule { .. } => {
                pure_summarizable = false;
            }
            Ir1Op::NewObject { .. }
            | Ir1Op::NewArray { .. }
            | Ir1Op::ArrayPush
            | Ir1Op::ArraySlice
            | Ir1Op::SpreadIntoArray
            | Ir1Op::SpreadIntoObject => {
                creates_local_container = true;
            }
            Ir1Op::CreateFunction {
                body_ops: nested, ..
            } => {
                if !matches!(body_ops.get(index + 1), Some(Ir1Op::Return))
                    || returned_closure_may_leak_captured_mutator(nested)
                {
                    pure_summarizable = false;
                }
            }
            Ir1Op::Return
                if index == 0 || !matches!(body_ops[index - 1], Ir1Op::CreateFunction { .. }) =>
            {
                return FactoryReturnKind::None;
            }
            _ => {}
        }
    }
    if pure_summarizable && !(creates_local_container && !child_captured_locals.is_empty()) {
        FactoryReturnKind::SummarizedCallable
    } else {
        FactoryReturnKind::UnsummarizedCallable
    }
}

pub(super) fn fresh_shaped_flow_value(
    label: Label,
    shape: FlowValueShape,
    next_identity: &mut usize,
) -> FlowValue {
    let mut value = fresh_flow_value(label, next_identity);
    value.shape = shape;
    value
}

pub(super) fn fresh_crypto_flow_value(
    label: Label,
    crypto_origin: Option<usize>,
    next_identity: &mut usize,
) -> FlowValue {
    let mut value = fresh_flow_value(label, next_identity);
    value.crypto_origin = crypto_origin;
    value
}

#[cfg(test)]
pub(super) fn infer_function_capture_label(
    free_vars: &[String],
    free_var_ids: &[BindingId],
    body_ops: &[Ir1Op],
    binding_labels: &BTreeMap<BindingId, Label>,
    host_io_exception_provenance: HostIoExceptionProvenance,
    summary_depth: usize,
) -> Label {
    summarize_function_body(
        free_vars,
        free_var_ids,
        body_ops,
        binding_labels,
        host_io_exception_provenance,
        summary_depth,
    )
}

/// FRANKEN_CAPTURE_DEBUG, read once: the flow analysis checked it for every
/// function summary and capture (bd-9vouw.153).
pub(super) fn capture_debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FRANKEN_CAPTURE_DEBUG").is_some())
}

/// FRANKEN_IFC_DEBUG, read once: the flow analysis checked it for every
/// method call it simulated (bd-9vouw.153).
pub(super) fn ifc_debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FRANKEN_IFC_DEBUG").is_some())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FunctionCaptureOrigin {
    pub(super) enclosing_id: BindingId,
    pub(super) body_id: BindingId,
}

/// Decode the same capture-cell identity pair used when the runtime installs a
/// closure call frame: the encoded id selects the retained enclosing cell,
/// while `free_var_ids` selects the body-local slot that receives that cell.
/// Any ambiguity is unsound for a static summary and therefore has no mapping.
// bd-h7p1a: gated diagnostic — emit the free_var / return-value pair on
// None so the next agent can see the exact closure shape the capture
// resolver is failing on, without building the full closure-cell
// reconstruction. Activated by FRANKEN_CAPTURE_DEBUG=1.
pub(super) fn canonical_function_capture_origins(
    free_vars: &[String],
    free_var_ids: &[BindingId],
) -> Option<Vec<FunctionCaptureOrigin>> {
    if capture_debug_enabled() {
        eprintln!(
            "[capture-debug] canonical_function_capture_origins free_vars={:?} body_ids={:?}",
            free_vars, free_var_ids
        );
    }
    if free_vars.len() != free_var_ids.len() {
        return None;
    }

    let mut enclosing_ids = BTreeSet::<BindingId>::new();
    let mut body_ids = BTreeSet::<BindingId>::new();
    free_vars
        .iter()
        .zip(free_var_ids)
        .map(|(runtime_name, body_id)| {
            let parse_cell = parse_capture_cell_name(runtime_name);
            let parse_self = parse_class_expression_self_capture_name(runtime_name);
            if capture_debug_enabled() && parse_cell.is_none() && parse_self.is_none() {
                eprintln!(
                    "[capture-debug] unparseable free_var name={:?}",
                    runtime_name
                );
            }
            let enclosing_id = parse_cell.or(parse_self).map(|(origin_id, _)| origin_id)?;
            if !enclosing_ids.insert(enclosing_id) || !body_ids.insert(*body_id) {
                return None;
            }
            Some(FunctionCaptureOrigin {
                enclosing_id,
                body_id: *body_id,
            })
        })
        .collect()
}

/// Compute the hidden IFC sources of a function value. `free_var_ids` live in
/// the detached body namespace; the canonical capture-cell name carries the
/// enclosing binding origin. Keeping the two aligned here mirrors runtime
/// closure setup, which binds each body-local scoped load to that exact outer
/// cell rather than treating the body ID as a module binding ID.
pub(super) struct FunctionBodySummaryInput<'a> {
    pub(super) param_names: &'a [String],
    pub(super) free_vars: &'a [String],
    pub(super) free_var_ids: &'a [BindingId],
    pub(super) child_captured_locals: &'a [(String, BindingId)],
    pub(super) body_ops: &'a [Ir1Op],
}

#[cfg(test)]
pub(super) fn summarize_function_body(
    free_vars: &[String],
    free_var_ids: &[BindingId],
    body_ops: &[Ir1Op],
    enclosing_labels: &BTreeMap<BindingId, Label>,
    host_io_exception_provenance: HostIoExceptionProvenance,
    summary_depth: usize,
) -> Label {
    let origin_labels = free_vars
        .iter()
        .map(|name| {
            parse_capture_cell_name(name)
                .or_else(|| parse_class_expression_self_capture_name(name))
                .and_then(|(id, _)| enclosing_labels.get(&id))
                .cloned()
                .unwrap_or(Label::Internal)
        })
        .collect();
    summarize_function_body_with_params_tracked(
        FunctionBodySummaryInput {
            param_names: &[],
            free_vars,
            free_var_ids,
            child_captured_locals: &[],
            body_ops,
        },
        origin_labels,
        host_io_exception_provenance,
        true,
        summary_depth,
    )
    .0
}

const MAX_FUNCTION_SUMMARY_DEPTH: usize = 64;

/// Summarize `input` while also returning `(max_relative_depth, hit_depth_limit)`
/// so callers and the memo table can reuse depth-independent summaries whenever
/// `summary_depth + max_relative_depth <= MAX_FUNCTION_SUMMARY_DEPTH` without
/// changing exact `MAX_FUNCTION_SUMMARY_DEPTH` cutoffs.
pub(super) fn summarize_function_body_with_params_tracked(
    input: FunctionBodySummaryInput<'_>,
    origin_labels: Vec<Label>,
    host_io_exception_provenance: HostIoExceptionProvenance,
    allow_legacy_string_hostcall_markers: bool,
    summary_depth: usize,
) -> (Label, usize, bool) {
    if summary_depth > MAX_FUNCTION_SUMMARY_DEPTH {
        return (unknown_flow_label(), 0, true);
    }
    if input.body_ops.is_empty()
        || input.free_vars.len() != input.free_var_ids.len()
        || input.free_vars.len() != origin_labels.len()
    {
        return (unknown_flow_label(), 0, false);
    }
    // bd-9vouw.153 / bd-qzf31: a summary is a function of the body, its
    // captures' enclosing labels, provenance, and (only when the subtree hits
    // MAX_FUNCTION_SUMMARY_DEPTH) `summary_depth`. Storing `(label,
    // max_relative_depth)` in `depth_independent` lets whole-program nested
    // scopes reuse summaries computed at another nesting depth with exact
    // boundary equivalence.
    let base_key = FunctionSummaryBaseKey {
        body: (input.body_ops.as_ptr() as usize, input.body_ops.len()),
        free_vars: input.free_vars.as_ptr() as usize,
        free_var_ids: (
            input.free_var_ids.as_ptr() as usize,
            input.free_var_ids.len(),
        ),
        origin_labels,
    };
    if let Some(cached) = FUNCTION_SUMMARY_MEMO.with(|memo| {
        memo.borrow().as_ref().and_then(|memo| {
            if memo.provenance != host_io_exception_provenance
                || memo.allow_legacy_string_hostcall_markers != allow_legacy_string_hostcall_markers
            {
                return None;
            }
            if let Some((label, max_rel_depth)) = memo.depth_independent.get(&base_key)
                && summary_depth.saturating_add(*max_rel_depth) <= MAX_FUNCTION_SUMMARY_DEPTH
            {
                return Some((label.clone(), *max_rel_depth, false));
            }
            if !memo.depth_dependent.is_empty()
                && let Some((label, max_rel_depth, hit_limit)) =
                    memo.depth_dependent.get(&(base_key.clone(), summary_depth))
            {
                return Some((label.clone(), *max_rel_depth, *hit_limit));
            }
            None
        })
    }) {
        return cached;
    }
    // Only validated, one-to-one mappings enter the memo. A hit includes
    // the exact immutable name and id slices, plus the labels read on this
    // pass. An invalid mapping must never share a valid mapping's summary.
    let Some(capture_origins) =
        canonical_function_capture_origins(input.free_vars, input.free_var_ids)
    else {
        return (unknown_flow_label(), 0, false);
    };
    let (label, max_rel_depth, hit_limit) = summarize_function_body_uncached(
        input,
        &capture_origins,
        &base_key.origin_labels,
        host_io_exception_provenance,
        allow_legacy_string_hostcall_markers,
        summary_depth,
    );
    FUNCTION_SUMMARY_MEMO.with(|memo| {
        if let Some(memo) = memo.borrow_mut().as_mut()
            && memo.provenance == host_io_exception_provenance
            && memo.allow_legacy_string_hostcall_markers == allow_legacy_string_hostcall_markers
        {
            if !hit_limit {
                memo.depth_independent
                    .insert(base_key, (label.clone(), max_rel_depth));
            } else {
                memo.depth_dependent.insert(
                    (base_key, summary_depth),
                    (label.clone(), max_rel_depth, true),
                );
            }
        }
    });
    (label, max_rel_depth, hit_limit)
}

/// bd-9vouw.153 / bd-qzf31: depth-independent key for a function summary.
/// The body, names and ids belong to immutable ops for the lifetime of a
/// [`FunctionSummaryMemoScope`]. The two capture slices share one checked length.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct FunctionSummaryBaseKey {
    pub(super) body: (usize, usize),
    pub(super) free_vars: usize,
    pub(super) free_var_ids: (usize, usize),
    pub(super) origin_labels: Vec<Label>,
}

pub(super) struct FunctionSummaryMemo {
    pub(super) provenance: HostIoExceptionProvenance,
    pub(super) allow_legacy_string_hostcall_markers: bool,
    pub(super) depth_independent: std::collections::HashMap<FunctionSummaryBaseKey, (Label, usize)>,
    pub(super) depth_dependent:
        std::collections::HashMap<(FunctionSummaryBaseKey, usize), (Label, usize, bool)>,
}

thread_local! {
    static FUNCTION_SUMMARY_MEMO: std::cell::RefCell<Option<FunctionSummaryMemo>> =
        const { std::cell::RefCell::new(None) };
}

thread_local! {
    static ONLY_CERTAIN_FLOWS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While this scope is open, the simulation raises a label above `Internal`
/// only for data that itself reaches an operation, through variables,
/// operators and calls it can follow (bd-pfen7). It says nothing about the
/// result of a call it cannot follow, about a call that was handed the data,
/// or about an object that the data was stored in: what is read there later
/// may be something else.
///
/// An analysis enters a fresh [`FunctionSummaryMemoScope`], so its summaries
/// never mix with those made outside of this scope.
pub(super) struct CertainFlowScope {
    saved: bool,
}

impl CertainFlowScope {
    pub(super) fn enter() -> Self {
        Self {
            saved: ONLY_CERTAIN_FLOWS.replace(true),
        }
    }
}

impl Drop for CertainFlowScope {
    fn drop(&mut self) {
        ONLY_CERTAIN_FLOWS.set(self.saved);
    }
}

/// The label of a value the simulation cannot follow.
fn unknown_flow_label() -> Label {
    if ONLY_CERTAIN_FLOWS.get() {
        Label::Internal
    } else {
        Label::TopSecret
    }
}

/// The label that data of label `data` gives to an object it is stored in, or
/// to the result of a call it is handed to.
fn indirect_flow_label(data: Label) -> Label {
    if ONLY_CERTAIN_FLOWS.get() {
        data.meet(&Label::Internal)
    } else {
        data
    }
}

/// Function summaries are memoized while this scope is open: one flow
/// analysis of one module. A nested analysis gets a fresh memo and the
/// enclosing one is restored when it ends, so no entry outlives the ops
/// whose addresses key it.
pub(super) struct FunctionSummaryMemoScope {
    pub(super) saved: Option<FunctionSummaryMemo>,
}

impl FunctionSummaryMemoScope {
    pub(super) fn enter(
        provenance: HostIoExceptionProvenance,
        allow_legacy_string_hostcall_markers: bool,
    ) -> Self {
        let saved = FUNCTION_SUMMARY_MEMO.with(|memo| {
            memo.replace(Some(FunctionSummaryMemo {
                provenance,
                allow_legacy_string_hostcall_markers,
                depth_independent: std::collections::HashMap::new(),
                depth_dependent: std::collections::HashMap::new(),
            }))
        });
        Self { saved }
    }
}

impl Drop for FunctionSummaryMemoScope {
    fn drop(&mut self) {
        let saved = self.saved.take();
        FUNCTION_SUMMARY_MEMO.with(|memo| {
            memo.replace(saved);
        });
    }
}

pub(super) fn summarize_function_body_uncached(
    input: FunctionBodySummaryInput<'_>,
    capture_origins: &[FunctionCaptureOrigin],
    origin_labels: &[Label],
    host_io_exception_provenance: HostIoExceptionProvenance,
    allow_legacy_string_hostcall_markers: bool,
    summary_depth: usize,
) -> (Label, usize, bool) {
    let FunctionBodySummaryInput {
        param_names,
        free_vars,
        free_var_ids,
        child_captured_locals,
        body_ops,
    } = input;
    const MAX_FUNCTION_SUMMARY_PASSES: usize = 16;

    if summary_depth > MAX_FUNCTION_SUMMARY_DEPTH {
        return (unknown_flow_label(), 0, true);
    }
    if body_ops.is_empty() {
        return (unknown_flow_label(), 0, false);
    }

    let mut cell_labels = CellLabels::default();
    let mut capture_label = Label::Public;
    for (origin, label) in capture_origins.iter().zip(origin_labels) {
        capture_label = capture_label.join(label);
        cell_labels.insert((0, origin.body_id), label.clone());
    }

    let Ok(catch_region_events) = ir2_catch_region_events(body_ops) else {
        return (unknown_flow_label(), 0, false);
    };

    // Every external input to this body — both parameters and captured outer
    // bindings (including parameters captured by inner closures) — can carry
    // side-effect mutations back to callers. Mutations performed on any of
    // them (or on `this`) using secrets minted inside this body must be
    // visible at call sites via the function's summary label (bd-cx8gb).
    let external_body_ids =
        own_external_binding_reads(body_ops, param_names, free_var_ids, child_captured_locals);

    // Persist canonical cells, alias edges, and opaque-external marks across
    // passes so monotonicity terminates cleanly once every alias and label has
    // converged (bd-cx8gb).
    let mut alias_graph = CellAliasGraph::default();
    let mut opaque_external_cells = BTreeSet::new();
    let mut global_root_cells = BTreeSet::new();
    let mut global_mutation_label = Label::Public;
    // Standalone function summaries may be invoked after outer code mutates
    // globals, so never assume global static builtins stay pristine here.
    let mut global_surface_mutated = true;
    let ceiling = Label::TopSecret;

    // The pass that changes no binding label read the fixed point
    // throughout, so its labels are the converged ones: a further pass
    // recomputed exactly them (debug builds still check that).
    let mut fixed_point = None;
    let mut summary_param_mutation_label = Label::Public;
    let mut depth_tracker = (0usize, false);
    let names = CaptureNames::new(child_captured_locals, free_vars, free_var_ids);
    let capture_names =
        (!child_captured_locals.is_empty() || !free_vars.is_empty()).then_some(&names);
    for _ in 0..MAX_FUNCTION_SUMMARY_PASSES {
        let mut param_mutation = Label::Public;
        let mut env = FlowSimEnv {
            scope_index: 0,
            capture_map: None,
            propagate_heap_mutations: true,
            capture_names,
            cell_labels: &mut cell_labels,
            alias_graph: &mut alias_graph,
            opaque_external_cells: &mut opaque_external_cells,
            global_root_cells: &mut global_root_cells,
            global_mutation_label: &mut global_mutation_label,
            global_surface_mutated: &mut global_surface_mutated,
            bounded_imports: false,
            allow_legacy_string_hostcall_markers,
            program_label_ceiling: &ceiling,
            param_body_ids: Some(&external_body_ids),
            param_mutation_label: Some(&mut param_mutation),
            summary_depth_tracker: Some(&mut depth_tracker),
        };
        let Ok((labels, changed, _, _)) = simulate_ir2_flow_labels_inner(
            body_ops,
            &mut env,
            &catch_region_events,
            host_io_exception_provenance,
            summary_depth,
        ) else {
            return (unknown_flow_label(), depth_tracker.0, depth_tracker.1);
        };
        summary_param_mutation_label = summary_param_mutation_label.join(&param_mutation);
        if !changed {
            fixed_point = Some(labels);
            break;
        }
    }
    let Some(labels) = fixed_point else {
        return (unknown_flow_label(), depth_tracker.0, depth_tracker.1);
    };
    #[cfg(debug_assertions)]
    {
        let mut again_param_mutation = Label::Public;
        let mut env = FlowSimEnv {
            scope_index: 0,
            capture_map: None,
            propagate_heap_mutations: true,
            capture_names,
            cell_labels: &mut cell_labels,
            alias_graph: &mut alias_graph,
            opaque_external_cells: &mut opaque_external_cells,
            global_root_cells: &mut global_root_cells,
            global_mutation_label: &mut global_mutation_label,
            global_surface_mutated: &mut global_surface_mutated,
            bounded_imports: false,
            allow_legacy_string_hostcall_markers,
            program_label_ceiling: &ceiling,
            param_body_ids: Some(&external_body_ids),
            param_mutation_label: Some(&mut again_param_mutation),
            summary_depth_tracker: Some(&mut depth_tracker),
        };
        let again = simulate_ir2_flow_labels_inner(
            body_ops,
            &mut env,
            &catch_region_events,
            host_io_exception_provenance,
            summary_depth,
        );
        debug_assert!(
            matches!(&again, Ok((again_labels, false, _, _)) if *again_labels == labels),
            "a function's flow summary changed after its fixed point"
        );
    }

    let return_label = Label::join_all(body_ops.iter().zip(labels).filter_map(|(op, label)| {
        matches!(op, Ir1Op::Return | Ir1Op::Yield { .. }).then_some(label)
    }))
    .unwrap_or(Label::Public);
    let mut summary = capture_label
        .join(&return_label)
        .join(&summary_param_mutation_label);
    if global_mutation_label > Label::Internal {
        summary = summary.join(&global_mutation_label);
    }
    (summary, depth_tracker.0, depth_tracker.1)
}

/// bd-9vouw.153: the IR1 operation a flow-simulation step reads. The
/// simulation and the catch-region scan read nothing else, so a function
/// summary runs them over the nested body's IR1 ops in place; it cloned the
/// whole nested body into IR2 ops on every call.
pub(super) trait FlowOp {
    fn inner(&self) -> &Ir1Op;
}

impl FlowOp for Ir2Op {
    fn inner(&self) -> &Ir1Op {
        &self.inner
    }
}

impl FlowOp for Ir1Op {
    fn inner(&self) -> &Ir1Op {
        self
    }
}

pub(super) type CatchRegionEvents = (
    BTreeMap<usize, Vec<u32>>,
    BTreeMap<usize, Vec<u32>>,
    BTreeMap<u32, Label>,
);

pub(super) fn ir2_catch_region_events<O: FlowOp>(
    ops: &[O],
) -> Result<CatchRegionEvents, LoweringPipelineError> {
    let mut label_positions = BTreeMap::new();
    for (index, op) in ops.iter().enumerate() {
        let Ir1Op::Label { id } = op.inner() else {
            continue;
        };
        if label_positions.insert(*id, index).is_some() {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "lowered exception flow contains a duplicate label",
            });
        }
    }
    let explicit_finally_entry_labels = ops
        .windows(2)
        .filter_map(|pair| match (pair[0].inner(), pair[1].inner()) {
            (Ir1Op::Label { id }, Ir1Op::EnterFinally) => Some(*id),
            _ => None,
        })
        .collect::<BTreeSet<_>>();

    struct ProtectedRegion {
        start_index: usize,
        target_index: usize,
        catch_label: Option<u32>,
        end_index: Option<usize>,
    }

    let mut regions = Vec::<ProtectedRegion>::new();
    let mut region_by_begin = BTreeMap::<usize, usize>::new();
    for (index, op) in ops.iter().enumerate() {
        let Ir1Op::BeginTry {
            catch_label,
            finally_label,
        } = op.inner()
        else {
            continue;
        };
        let Some(&target_index) = label_positions.get(catch_label) else {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "lowered try references missing catch label",
            });
        };
        let Some(start_index) = index.checked_add(1) else {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "lowered try region index overflow",
            });
        };
        if target_index < start_index {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "lowered catch label precedes its protected region",
            });
        }
        let region_id = regions.len();
        regions.push(ProtectedRegion {
            start_index,
            target_index,
            catch_label: (finally_label.as_ref() != Some(catch_label)
                && !explicit_finally_entry_labels.contains(catch_label))
            .then_some(*catch_label),
            end_index: None,
        });
        region_by_begin.insert(index, region_id);
    }

    // Abrupt-exit lowering can emit several mutually exclusive `EndTry`
    // forwarders for one protected region. Attribute every marker to the
    // innermost lexical region whose target still lies ahead, and use only its
    // first marker as the end of exception provenance. This excludes the
    // forwarders' finalizer bodies without letting duplicate inner markers
    // accidentally terminate an enclosing region.
    let mut active_regions = Vec::<usize>::new();
    for (op_index, op) in ops.iter().enumerate() {
        while active_regions
            .last()
            .is_some_and(|region_id| regions[*region_id].target_index <= op_index)
        {
            active_regions.pop();
        }

        if let Some(&region_id) = region_by_begin.get(&op_index) {
            if active_regions.last().is_some_and(|parent_id| {
                regions[region_id].target_index > regions[*parent_id].target_index
            }) {
                return Err(LoweringPipelineError::InvariantViolation {
                    detail: "lowered protected regions cross instead of nesting",
                });
            }
            active_regions.push(region_id);
        }

        if !matches!(op.inner(), Ir1Op::EndTry) {
            continue;
        }
        let Some(&region_id) = active_regions.last() else {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "lowered EndTry is outside a protected region",
            });
        };
        regions[region_id].end_index.get_or_insert(op_index);
    }

    let mut starts = BTreeMap::<usize, Vec<u32>>::new();
    let mut ends = BTreeMap::<usize, Vec<u32>>::new();
    let mut labels = BTreeMap::<u32, Label>::new();

    for region in regions {
        let Some(end_index) = region.end_index else {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "lowered protected region has no EndTry marker",
            });
        };
        let Some(catch_label) = region.catch_label else {
            continue;
        };
        // Even a data-independent engine failure can disclose internal error
        // details. Direct operands may raise this floor, but never lower it.
        labels.entry(catch_label).or_insert(Label::Internal);
        // An empty `try {}` protects no operation: its EndTry is the op its
        // region would start at, so the region would end before it began
        // (and flow simulation refused `try {} catch {}` as improperly
        // nested). Nothing in it can throw, so it has no region events.
        if end_index == region.start_index {
            continue;
        }
        starts
            .entry(region.start_index)
            .or_default()
            .push(catch_label);
        if ends.insert(end_index, vec![catch_label]).is_some() {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "multiple catch regions share one EndTry marker",
            });
        }
    }

    Ok((starts, ends, labels))
}

/// A direct primitive argument cannot dispatch a guest coercion method.
/// Keep the same requirement for an Error HostCall and a saved constructor.
fn primitive_arguments(arguments: &[FlowValue]) -> bool {
    arguments
        .iter()
        .all(|arg| matches!(arg.shape, FlowValueShape::Primitive))
}

pub(super) fn hostcall_exception_is_operand_derived(
    capability: &str,
    inputs: &[FlowValue],
    host_io_exception_provenance: HostIoExceptionProvenance,
) -> bool {
    let all_inputs_are_closed = || inputs.iter().all(|value| value.shape.is_closed());

    // Method guards read only internal callable identity and a primitive
    // tag. They cannot invoke guest hooks, even for an object callee.
    // The ordinary JoinInputs contract still preserves every input label.
    if capability == "builtin:IsConsoleIntrinsic" {
        return inputs.len() == 2;
    }
    if capability == "builtin:LiteralMethodReceiver" {
        return inputs.len() == 3;
    }
    if crate::capability::constructor_guard_name(capability).is_some() {
        return inputs.len() == 1;
    }

    // bd-dign3: entropy completion callbacks stay inside the interpreter's
    // deterministic bd-opsnv macrotask lane; the typed random-read request
    // carries only size/count operands. A deferred-callback argument is an
    // engine-consumed reference, not disclosed data, so it must not defeat
    // the operand-derived exception contract (its own body summary governs
    // the later macrotask invocation instead).
    if matches!(
        capability,
        "builtin:CryptoRandomBytes"
            | "builtin:CryptoRandomInt"
            | "builtin:CryptoRandomFillSync"
            | "builtin:CryptoRandomFill"
            | "builtin:CryptoRandomUUID"
    ) {
        return inputs
            .iter()
            .all(|value| value.shape.is_callable_callback() || value.shape.is_closed());
    }

    if matches!(capability, "fs:read" | "fs:write") {
        return host_io_exception_provenance == HostIoExceptionProvenance::ProviderInternal
            && all_inputs_are_closed();
    }

    if matches!(
        capability,
        "builtin:CryptoCreateHash"
            | "builtin:CryptoCreateHmac"
            | "builtin:CryptoCreateSign"
            | "builtin:CryptoCreateVerify"
            | "builtin:CryptoTimingSafeEqual"
            | "builtin:CryptoPbkdf2Sync"
            | "builtin:CryptoPbkdf2"
            | "builtin:CryptoScryptSync"
            | "builtin:CryptoScrypt"
            | "builtin:CryptoHkdfSync"
            | "builtin:CryptoHkdf"
            | "builtin:CryptoCreateSecretKey"
            | "builtin:CryptoCreatePrivateKey"
            | "builtin:CryptoCreatePublicKey"
            | "builtin:CryptoCreateCipheriv"
            | "builtin:CryptoCreateDecipheriv"
            | "builtin:CryptoGetHashes"
            | "builtin:CryptoGetCiphers"
            | "builtin:CryptoGetCipherInfo"
            | "builtin:CryptoHash"
            | "builtin:CryptoConstants"
            | "builtin:ZlibConstants"
            | "builtin:OsConstants"
            | "builtin:CryptoInvalidRandomInt"
            | "builtin:CryptoObjectUpdate"
            | "builtin:CryptoObjectDigest"
            | "builtin:CryptoObjectCopy"
            | "builtin:CryptoObjectFinal"
            | "builtin:CryptoObjectGetAuthTag"
            | "builtin:CryptoObjectSetAuthTag"
            | "builtin:CryptoObjectSetAAD"
            | "builtin:CryptoObjectSetAutoPadding"
            | "builtin:CryptoObjectSign"
            | "builtin:CryptoObjectVerify"
            | "builtin:CryptoObjectEnd"
            // bd-53l89 slice 2: pure-compute Ed25519 sign/verify over
            // KeyPairActive handles and closed inputs.
            | "builtin:CryptoSign"
            | "builtin:CryptoVerify"
    ) {
        return inputs
            .iter()
            .all(|value| value.shape.is_closed() || value.crypto_origin.is_some());
    }

    match capability {
        // These product-path builtins are finite engine implementations: they
        // neither invoke guest code nor perform accessor/coercion callbacks.
        // Keep the closed-shape requirement because zlib also has distinct
        // callback entry points, while zlib/console can receive objects whose
        // transitive provenance is not summarized after escape yet. The
        // Internal exception floor below accounts for engine failures without
        // discarding stronger operand labels.
        "builtin:ConsoleLog"
        | "builtin:ConsoleError"
        | "builtin:ConsoleWarn"
        | "builtin:ConsoleInfo"
        | "console:log"
        | "console:error"
        | "console:warn"
        | "console:info"
        | "console:debug"
        | "console:trace"
        | "console:dir"
        | "console:dirxml"
        | "console:time"
        | "console:timeEnd"
        | "console:timeLog"
        | "console:count"
        | "console:countReset"
        | "console:group"
        | "console:groupCollapsed"
        | "console:groupEnd"
        | "console:assert"
        | "console:clear"
        | "console:table"
        // bd-dign3 follow-up: the whole zlib sync family shares this arm -
        // pure-compute engine implementations over closed inputs whose only
        // exceptional outcomes are engine-owned validation errors.
        | "builtin:ZlibCrc32"
        | "builtin:ZlibGunzipSync"
        | "builtin:ZlibGzipSync"
        | "builtin:ZlibDeflateSync"
        | "builtin:ZlibInflateSync"
        | "builtin:ZlibDeflateRawSync"
        | "builtin:ZlibInflateRawSync"
        | "builtin:ZlibUnzipSync"
        // bd-zlib-residual-l6ev2: brotli sync codecs share the zlib family's
        // pure-compute contract — engine-owned compression over closed
        // inputs, exceptional outcomes are engine validation errors only.
        | "builtin:ZlibBrotliCompressSync"
        | "builtin:ZlibBrotliDecompressSync"
        | "builtin:TimersPromisesSetTimeout"
        | "builtin:TimersPromisesSetImmediate"
        | "builtin:TimersPromisesSetInterval" => all_inputs_are_closed(),
        // These exact pure-compute entry points validate only primitive
        // arguments. Object inputs remain fail-high because their coercion or
        // transitive state does not yet have a complete static summary.
        "builtin:PathJoin"
        | "builtin:OsGetPriority"
        | "builtin:OsSetPriority"
        | "builtin:Url"
        | "builtin:UrlFileUrlToPath"
        | "builtin:UrlParse"
        | "builtin:UrlResolve"
        | "builtin:UrlResolveObject"
        | "builtin:UrlResolveObjectUrl" => inputs
            .iter()
            .all(|value| value.shape == FlowValueShape::Primitive),
        "builtin:UrlFormat" => inputs.iter().all(|value| value.shape.is_closed()),
        // Object.keys is finite for primitives and for aggregates whose own
        // properties are still statically authenticated. Aggregates holding
        // summarized callables qualify too: keys() reads structural key
        // names only — never property values — so callable contents cannot
        // disclose unsummarized labels through the produced key array,
        // exactly as for plain fresh aggregates. Querystring.parse is
        // finite for primitive arguments and returns a fresh null-prototype
        // data object. Arbitrary objects remain fail-high: proxy traps,
        // accessors, or coercions can otherwise disclose unsummarized labels.
        "builtin:ObjectKeys" => matches!(inputs, [value]
            if matches!(value.shape, FlowValueShape::Primitive
                | FlowValueShape::FreshArray
                | FlowValueShape::FreshAggregate
                | FlowValueShape::CallableContainer
                | FlowValueShape::OwnKeyArray)),
        "builtin:ArrayIsArrayFunction" | "builtin:QuerystringModule" => inputs.is_empty(),
        // bd-9vouw.17: materializes an engine-owned builtin function value.
        _ if capability.starts_with(STATIC_VALUE_CAPABILITY_PREFIX) => inputs.is_empty(),
        _ if capability.starts_with("builtin:instanceof:") => true,
        "builtin:QuerystringParse" => !inputs.is_empty()
            && inputs
                .iter()
                .all(|value| value.shape == FlowValueShape::Primitive),
        // bd-dmnqx: net loopback constructors build engine-owned server and
        // socket aggregates from finite inputs — option bags and callbacks
        // the runtime stores as summarized listeners. Their results are
        // engine state mirrors, so closed data or summarized callables keep
        // the whole construction operand-derived; unknown shapes stay
        // fail-high.
        "builtin:NetCreateServer"
        | "builtin:NetConnect"
        | "builtin:NetCreateConnection"
        | "builtin:NetServerAddress"
        | "builtin:HttpCreateServer"
        | "builtin:HttpGet"
        | "builtin:HttpRequest"
        | "builtin:HttpsGet"
        | "builtin:HttpsRequest"
        | "builtin:TlsCreateServer"
        | "builtin:TlsConnect"
        | "builtin:TlsCreateSecureContext"
        | "builtin:TlsCheckServerIdentity"
        | "builtin:TlsGetCiphers"
        | "builtin:TlsRootCertificates" => inputs.iter().all(|value| {
            value.shape.is_closed()
                || matches!(
                    value.shape,
                    FlowValueShape::Callable | FlowValueShape::CallableContainer
                )
        }),
        // qs.stringify walks own enumerable string keys of a closed data
        // object and formats primitive values. Fresh object literals and
        // parse results stay finite; unknown objects remain fail-high.
        "builtin:QuerystringStringify" => !inputs.is_empty()
            && inputs.iter().all(|value| value.shape.is_closed()),
        // The authenticated EventEmitter constructor reference is a finite
        // engine-owned value with no guest operands or callbacks.
        "builtin:EventEmitterConstructorRef" => inputs.is_empty(),
        // Private zero-argument queries of the recorded execution target.
        // They return primitives and cannot read guest or ambient host state.
        "builtin:StreamPreserveChunks" | "builtin:StreamDeferIdleEof" | "builtin:NodeBuiltinMajor" => inputs.is_empty(),
        // The private MIME operations inspect only primitive strings or
        // branded Map storage. They never dispatch guest conversion hooks.
        // Map reads also join the mutation label in the interpreter.
        "builtin:NodeMimeParse" | "builtin:NodeMimeParametersString" => inputs.len() == 1,
        "builtin:NodeMimeParameterError" => inputs.len() == 2,
        // Private abort registration checks native slots and callable identity,
        // then allocates a listener record. It never invokes the listener or
        // guest getters/coercions; argument labels still join the result and
        // the Internal exception floor, while fatal budget refusals stay fatal.
        "builtin:EventsAddAbortListener" => inputs.len() == 2,
        // An error that a module of the engine has just made, and its code.
        "builtin:NodeError" => inputs.len() == 2,
        // Destructuring's null/undefined check inspects only the immediate
        // value tag without invoking guest getters, proxies, or coercions.
        "builtin:RequireObjectCoercible" => inputs.len() == 1,
        // These constructors are intercepted only for the unshadowed native
        // globals. Closed direct inputs cover primitive lengths/offsets,
        // engine-owned ArrayBuffers/views, and fresh array literals without
        // admitting arbitrary array-like objects whose properties could carry
        // unsummarized provenance.
        "builtin:ArrayBuffer"
        | "builtin:Uint8Array"
        | "builtin:Int32Array"
        | "builtin:Uint32Array"
        | "builtin:Int8Array"
        | "builtin:Uint8ClampedArray"
        | "builtin:Int16Array"
        | "builtin:Uint16Array"
        | "builtin:Float32Array"
        | "builtin:Float64Array"
        | "builtin:BigInt64Array"
        | "builtin:BigUint64Array"
        | "builtin:DataView" => inputs.iter().all(|value| value.shape.is_closed()),
        // Unshadowed native Error-family constructors are finite engine
        // implementations for primitive arguments: stringifying a primitive
        // message never invokes guest coercion, so the only exceptional
        // outcomes are engine-owned (allocation) and operand-derived. Object
        // arguments — including an options/cause bag — keep the fail-high
        // default because ToString / property reads on them can run guest
        // code whose thrown values are not summarized here (bd-8y64t: this
        // is what lets `try { throw new Error("m") } catch (e) { e.message }`
        // work).
        "builtin:Error"
        | "builtin:TypeError"
        | "builtin:RangeError"
        | "builtin:ReferenceError"
        | "builtin:SyntaxError"
        | "builtin:EvalError"
        | "builtin:URIError" => primitive_arguments(inputs),
        // These two receiver-aware Buffer observations are finite only when
        // slot zero came from the dedicated authenticated Buffer shape and
        // every method argument is statically primitive. `pop_flow_values`
        // reverses stack order, so the source receiver is the final input.
        "builtin:BufferObjectToString" | "builtin:BufferObjectReadUInt32LE" => {
            inputs.split_last().is_some_and(|(receiver, arguments)| {
                receiver.shape == FlowValueShape::BufferObject
                    && arguments
                        .iter()
                        .all(|value| value.shape == FlowValueShape::Primitive)
            })
        }
        // bd-dign3 follow-up: `buf.equals(other)` never throws for Buffer
        // operands and rejects non-buffer operands with an engine-owned
        // TypeError before any byte comparison, so a closed receiver plus
        // closed arguments bounds every exceptional outcome.
        "builtin:BufferObjectEquals" => {
            inputs.split_last().is_some_and(|(receiver, arguments)| {
                receiver.shape == FlowValueShape::BufferObject
                    && !arguments.is_empty()
                    && arguments.iter().all(|value| value.shape.is_closed())
            })
        }
        // Buffer.from and Buffer.alloc/allocUnsafe have a closed exception
        // contract for direct primitive arguments (bd-znj5l): Buffer.from
        // also admits a single fresh aggregate — an array literal is
        // engine-fresh, invalidated by any mutation or opaque escape, and
        // Buffer.from copies its enumerable elements through engine-owned
        // byte coercion without invoking guest code, the same trust the
        // Buffer.concat arm already places in its list argument. Generic
        // object arguments stay fail-high: array-likes, TypedArrays, and
        // iterables can carry accessors or unsummarized backing stores.
        // Buffer.alloc/allocUnsafe keep primitive-only arguments; their
        // allocation-size coercion is a different contract.
        "builtin:BufferFrom"
        | "builtin:BufferAlloc"
        | "builtin:BufferAllocUnsafe"
        | "builtin:BufferAllocUnsafeSlow"
        | "builtin:BufferOf" => {
            !inputs.is_empty()
                && inputs.iter().all(|value| match value.shape {
                    FlowValueShape::Primitive => true,
                    FlowValueShape::FreshArray | FlowValueShape::ClosedResult => {
                        capability == "builtin:BufferFrom"
                    }
                    _ => false,
                })
        }
        "builtin:ArrayFrom" => {
            !inputs.is_empty()
                && inputs.iter().all(|value| {
                    value.shape.is_closed()
                        || matches!(
                            value.shape,
                            FlowValueShape::Callable | FlowValueShape::CallableContainer
                        )
                })
        }
        // Buffer.concat is finite only when its list is a fresh array of
        // closed elements. Passive binding storage may retain that proof, but
        // every mutation, opaque escape, or control-flow merge invalidates it.
        "builtin:BufferConcat" => inputs.last().is_some_and(|list| {
            list.shape == FlowValueShape::FreshArray
                && inputs[..inputs.len() - 1]
                    .iter()
                    .all(|value| value.shape == FlowValueShape::Primitive)
        }),
        _ => false,
    }
}

pub(super) fn ir1_exception_flow_label(
    op: &Ir1Op,
    inferred_label: &Label,
    operation_exception_is_operand_derived: bool,
    is_event_emitter_error_throw: bool,
) -> Option<Label> {
    match op {
        // An explicit throw carries precisely the thrown value's provenance.
        Ir1Op::Throw => Some(inferred_label.clone()),
        // Finite engine-owned hostcalls derive both results and validation
        // errors from their direct operands. Dynamic hostcalls have no such
        // closed contract and therefore remain fail-high.
        Ir1Op::HostCall { .. } if operation_exception_is_operand_derived => {
            Some(Label::Internal.join(inferred_label))
        }
        // Unary operations over a statically primitive operand cannot invoke
        // guest coercion. `typeof`, `void`, and logical-not are non-coercing for
        // every operand shape. Their only exceptional outcomes are therefore
        // engine-owned and direct-operand-derived; object/unknown operands to
        // numeric/bitwise unary operators still fail high below.
        Ir1Op::UnaryOp { .. } if operation_exception_is_operand_derived => {
            Some(Label::Internal.join(inferred_label))
        }
        // bd-pafik: an Await whose operand carries an authenticated pipeline
        // rejection summary throws at most that summary (routed here through
        // the exception-label override); every other Await stays fail-high
        // below.
        Ir1Op::Await if operation_exception_is_operand_derived => {
            Some(Label::Internal.join(inferred_label))
        }
        // Node EventEmitter error-channel parity (runtime
        // emit_event_listener_snapshot): with no listener registered,
        // emit("error", payload) throws the payload value itself carrying
        // the joined emit-argument labels; a payload-less emit throws an
        // engine-constructed Error and stays fail-high below.
        //
        // Finite engine methods (summarized callee, primitive receiver, or
        // closed aggregate) share the HostCall operand-derived exception
        // contract. Without this, `'x'.repeat(n)` inside `try` around
        // `tls.connect({ servername })` poisoned catch as TopSecret and
        // denied `console.log(error.name)` (bd-jux2l).
        Ir1Op::CallMethod { .. }
            if is_event_emitter_error_throw || operation_exception_is_operand_derived =>
        {
            Some(Label::Internal.join(inferred_label))
        }
        // Named builtins are fail-high unless their exception contract is
        // explicitly audited above. Some finite hostcalls synchronously run
        // guest callbacks, whose thrown values are not summarized by their
        // direct IR2 operands (for example Array.from and Array#some).
        Ir1Op::HostCall { .. } => Some(unknown_flow_label()),
        // User code, accessors, coercions, iterators, and resumed computations
        // can throw values that direct IR2 operands do not summarize yet.
        Ir1Op::Construct { .. } if operation_exception_is_operand_derived => {
            Some(Label::Internal.join(inferred_label))
        }
        // bd-kx70h engine residual: a static property read on a closed
        // receiver touches only data descriptors the engine itself
        // materialized, so it cannot invoke guest accessors or throw guest
        // values; its exceptional outcomes are engine-owned. Dynamic keys
        // and open receivers stay fail-high in the default arm below.
        Ir1Op::GetProperty { .. } if operation_exception_is_operand_derived => {
            Some(Label::Internal.join(inferred_label))
        }
        Ir1Op::Call { .. }
        | Ir1Op::CallMethod { .. }
        | Ir1Op::Construct { .. }
        | Ir1Op::ConstructSuper { .. }
        | Ir1Op::RegisterDerivedConstructor { .. }
        | Ir1Op::Await
        | Ir1Op::Yield { .. }
        | Ir1Op::GetProperty { .. }
        | Ir1Op::SetProperty { .. }
        | Ir1Op::DefineAccessor { .. }
        | Ir1Op::DefineMethod { .. }
        | Ir1Op::DeleteProperty { .. }
        | Ir1Op::BinaryOp { .. }
        | Ir1Op::UnaryOp { .. }
        | Ir1Op::ForInInit
        | Ir1Op::ForInNext { .. }
        | Ir1Op::ForOfInit
        | Ir1Op::ForOfNext { .. }
        | Ir1Op::IteratorClose { .. }
        | Ir1Op::SpreadIntoArray
        | Ir1Op::SpreadIntoObject
        | Ir1Op::ImportModule { .. } => Some(unknown_flow_label()),
        // Allocation and deterministic primitive operations can still fail for
        // engine-internal reasons, while any disclosed operand data retains its
        // inferred label.
        Ir1Op::NewArray { .. } | Ir1Op::NewObject { .. } | Ir1Op::ArraySlice => {
            Some(Label::Internal.join(inferred_label))
        }
        Ir1Op::TemplateLiteral { .. }
        | Ir1Op::AssignOp { .. }
        | Ir1Op::LoadName { .. }
        | Ir1Op::ResolveNameStatus { .. }
        | Ir1Op::PutName { .. }
        | Ir1Op::PutNameWithStatus { .. } => Some(Label::Internal.join(inferred_label)),
        // These throw nothing a catch could learn from. No wildcard here: an
        // operation missing above would silently leave the catch public.
        Ir1Op::DeclareFunction { .. }
        | Ir1Op::CreateFunction { .. }
        | Ir1Op::LoadLiteral { .. }
        | Ir1Op::LoadBinding { .. }
        | Ir1Op::DeleteName { .. }
        | Ir1Op::StoreBinding { .. }
        | Ir1Op::InitializeBinding { .. }
        | Ir1Op::CreatePerIterationBinding { .. }
        | Ir1Op::Return
        | Ir1Op::ExportBinding { .. }
        | Ir1Op::Nop
        | Ir1Op::Label { .. }
        | Ir1Op::Jump { .. }
        | Ir1Op::JumpIfFalsy { .. }
        | Ir1Op::JumpIfFalsyConsume { .. }
        | Ir1Op::JumpIfTruthy { .. }
        | Ir1Op::JumpIfNullish { .. }
        | Ir1Op::ArrayPush
        | Ir1Op::LoadThis
        | Ir1Op::LoadNewTarget
        | Ir1Op::LoadSuper
        | Ir1Op::BeginTry { .. }
        | Ir1Op::EndTry
        | Ir1Op::EnterFinally
        | Ir1Op::EndFinally
        | Ir1Op::DiscardAbruptCompletion
        | Ir1Op::Pop
        | Ir1Op::Discard => None,
    }
}

type SimulatedIr2FlowLabels = (Vec<Label>, bool, BTreeSet<usize>, BTreeSet<usize>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostcallMutationKind {
    ReadOnly,
    MutatesWithResult,
    MutatesWithOperands,
}

fn hostcall_mutation_kind(capability: &str) -> HostcallMutationKind {
    let target =
        crate::capability::authenticated_apply_hostcall_target(capability).unwrap_or(capability);
    if matches!(
        target,
        "fs:read"
            | "builtin:CryptoRandomFillSync"
            | "builtin:CryptoRandomFill"
            | "builtin:StreamReadPrefix"
    ) {
        return HostcallMutationKind::MutatesWithResult;
    }
    // Other wrappers retain conservative carrier aliases. Their aggregate
    // arguments are not a positional proof of a target's read-only behavior.
    if capability.starts_with("console:")
        || crate::capability::constructor_guard_name(capability).is_some()
        || capability.starts_with("builtin:Console")
        || capability.starts_with("builtin:instanceof:")
        || capability.starts_with(STATIC_VALUE_CAPABILITY_PREFIX)
        || capability.starts_with("builtin:Zlib")
        || capability.starts_with("builtin:Os")
        || capability.starts_with("builtin:Url")
        || capability.starts_with("builtin:Querystring")
        || capability.starts_with("builtin:Stream")
        || capability.starts_with("builtin:Net")
        || capability.starts_with("builtin:Tls")
        || capability.starts_with("builtin:Http")
        || capability.starts_with("builtin:TimersPromises")
        || capability.starts_with("builtin:DestructureIterator")
        || matches!(
            capability,
            "builtin:ObjectKeys"
                | "builtin:IsConsoleIntrinsic"
                | "builtin:LiteralMethodReceiver"
                | "builtin:StreamPreserveChunks"
                | "builtin:StreamDeferIdleEof"
                | "builtin:NodeBuiltinMajor"
                | "builtin:NodeMimeParse"
                | "builtin:NodeMimeParametersString"
                | "builtin:NodeMimeParameterError"
                | "builtin:BufferIsBuffer"
                | "builtin:ArrayIsArrayFunction"
                | "builtin:BufferObjectToString"
                | "builtin:BufferObjectReadUInt32LE"
                | "builtin:BufferObjectEquals"
                | "builtin:BufferFrom"
                | "builtin:BufferAlloc"
                | "builtin:BufferAllocUnsafe"
                | "builtin:BufferAllocUnsafeSlow"
                | "builtin:BufferOf"
                | "builtin:BufferCopyBytesFrom"
                | "builtin:BufferConcat"
                | "builtin:ArrayBuffer"
                | "builtin:Uint8Array"
                | "builtin:Int32Array"
                | "builtin:Uint32Array"
                | "builtin:Int8Array"
                | "builtin:Uint8ClampedArray"
                | "builtin:Int16Array"
                | "builtin:Uint16Array"
                | "builtin:Float32Array"
                | "builtin:Float64Array"
                | "builtin:BigInt64Array"
                | "builtin:BigUint64Array"
                | "builtin:DataView"
                | "builtin:Error"
                | "builtin:TypeError"
                | "builtin:RangeError"
                | "builtin:ReferenceError"
                | "builtin:SyntaxError"
                | "builtin:EvalError"
                | "builtin:URIError"
                | "builtin:String"
                | "builtin:RequireObjectCoercible"
                | "builtin:ToPropertyKey"
                | "builtin:JsonStringify"
                | "builtin:PathJoin"
                | "builtin:EventEmitterConstructorRef"
                | "builtin:EventsAddAbortListener"
                | "builtin:Proxy"
                | "builtin:ProxyRevocable"
                | "builtin:IfcBoundedImportsContract"
                | "builtin:CryptoCreateHash"
                | "builtin:CryptoCreateHmac"
                | "builtin:CryptoCreateCipheriv"
                | "builtin:CryptoCreateDecipheriv"
                | "builtin:CryptoCreateSign"
                | "builtin:CryptoCreateVerify"
                | "builtin:CryptoObjectDigest"
                | "builtin:CryptoObjectCopy"
                | "builtin:CryptoObjectFinal"
                | "builtin:CryptoObjectGetAuthTag"
                | "builtin:CryptoObjectSign"
                | "builtin:CryptoObjectVerify"
                | "builtin:CryptoSign"
                | "builtin:CryptoVerify"
                | "builtin:CryptoTimingSafeEqual"
                | "builtin:CryptoPbkdf2Sync"
                | "builtin:CryptoPbkdf2"
                | "builtin:CryptoScryptSync"
                | "builtin:CryptoScrypt"
                | "builtin:CryptoHkdfSync"
                | "builtin:CryptoHkdf"
                | "builtin:CryptoCreateSecretKey"
                | "builtin:CryptoCreatePrivateKey"
                | "builtin:CryptoCreatePublicKey"
                | "builtin:CryptoGetHashes"
                | "builtin:CryptoGetCiphers"
                | "builtin:CryptoGetCipherInfo"
                | "builtin:CryptoHash"
                | "builtin:CryptoConstants"
                | "builtin:CryptoRandomUUID"
                | "builtin:CryptoRandomBytes"
                | "builtin:CryptoRandomInt"
                | "builtin:CryptoInvalidRandomInt"
                | "fs:write"
        )
    {
        return HostcallMutationKind::ReadOnly;
    }
    HostcallMutationKind::MutatesWithOperands
}

fn flow_value_all_cells(value: &FlowValue) -> BTreeSet<CanonicalCell> {
    let mut cells = value.origin_cells.clone();
    cells.extend(value.contained_cells.iter().copied());
    cells
}

/// A local binding shadows a free variable of the same name. Two bindings
/// at the winning depth are ambiguous even if their IDs happen to agree.
/// Index the borrowed names once for wide scopes, only if a child actually
/// needs them. Never cache the current label of a resolved cell.
struct CaptureNames<'a> {
    locals: &'a [(String, BindingId)],
    free: &'a [String],
    free_ids: &'a [BindingId],
    index: std::cell::OnceCell<Vec<(&'a str, bool, BindingId)>>,
}

impl<'a> CaptureNames<'a> {
    fn new(
        locals: &'a [(String, BindingId)],
        free: &'a [String],
        free_ids: &'a [BindingId],
    ) -> Self {
        Self {
            locals,
            free,
            free_ids,
            index: std::cell::OnceCell::new(),
        }
    }

    fn entries(&self) -> impl Iterator<Item = (&'a str, bool, BindingId)> {
        self.locals
            .iter()
            .map(|(name, id)| (name.as_str(), false, *id))
            .chain(
                self.free
                    .iter()
                    .zip(self.free_ids)
                    .map(|(name, id)| (name.as_str(), true, *id)),
            )
    }

    fn lookup(&self, name: &str) -> Option<BindingId> {
        let (first, next) = if self.locals.len() + self.free.len().min(self.free_ids.len()) <= 16 {
            let mut matching = self.entries().filter(|entry| entry.0 == name);
            (matching.next()?, matching.next())
        } else {
            let index = self.index.get_or_init(|| {
                let mut entries: Vec<_> = self.entries().collect();
                entries.sort_unstable_by_key(|&(key, outer, _)| (key, outer));
                entries
            });
            let pos = index.partition_point(|entry| entry.0 < name);
            let first = *index.get(pos).filter(|entry| entry.0 == name)?;
            (
                first,
                index.get(pos + 1).copied().filter(|entry| entry.0 == name),
            )
        };
        next.is_none_or(|entry| entry.1 != first.1)
            .then_some(first.2)
    }
}

struct ChildCaptureView {
    /// One current label per capture, in the child's binding order.
    labels: Vec<Label>,
    /// Heap containment is independent of the label and of summary validity.
    cells: BTreeSet<CanonicalCell>,
    /// Only stream callback analysis needs to look labels up by origin id.
    stream_labels: BTreeMap<BindingId, Label>,
}

struct FlowSimEnv<'a, 'ir> {
    scope_index: usize,
    capture_map: Option<&'a BTreeMap<BindingId, CanonicalCell>>,
    /// When `true` (whole-program fixpoints for modules with nested functions
    /// and per-function side-effect summaries), heap mutations propagate across
    /// `alias_graph` into `cell_labels` and global/prototype mutations feed
    /// `global_mutation_label`. When `false` (flat scripts without nested
    /// functions), heap mutations do not overwrite binding labels so existing
    /// static-vs-runtime IFC checks stay unchanged (bd-cx8gb).
    propagate_heap_mutations: bool,
    capture_names: Option<&'a CaptureNames<'ir>>,
    cell_labels: &'a mut CellLabels,
    alias_graph: &'a mut CellAliasGraph,
    opaque_external_cells: &'a mut BTreeSet<CanonicalCell>,
    global_root_cells: &'a mut BTreeSet<CanonicalCell>,
    global_mutation_label: &'a mut Label,
    /// Monotonic flag set whenever any global binding, global-root property,
    /// prototype, opaque external module, or unsummarized call may mutate
    /// global static builtins (such as `Buffer.from` / `console.log`).
    global_surface_mutated: &'a mut bool,
    bounded_imports: bool,
    allow_legacy_string_hostcall_markers: bool,
    program_label_ceiling: &'a Label,
    param_body_ids: Option<&'a BTreeSet<BindingId>>,
    param_mutation_label: Option<&'a mut Label>,
    summary_depth_tracker: Option<&'a mut (usize, bool)>,
}

impl FlowSimEnv<'_, '_> {
    /// [`unknown_flow_label`], bounded by what the program can introduce.
    fn unknown_label(&self) -> Label {
        unknown_flow_label().meet(self.program_label_ceiling)
    }

    fn resolve(&self, binding_id: BindingId) -> CanonicalCell {
        self.capture_map
            .and_then(|map| map.get(&binding_id).copied())
            .unwrap_or((self.scope_index, binding_id))
    }

    fn get_label(&self, binding_id: BindingId) -> Label {
        self.cell_labels
            .get(&self.resolve(binding_id))
            .cloned()
            .unwrap_or(Label::Internal)
    }

    fn join_label(&mut self, binding_id: BindingId, label: &Label) -> bool {
        let cell = self.resolve(binding_id);
        join_cell_label(self.cell_labels, cell, label)
    }

    fn record_global_mutation(&mut self, write_label: &Label) -> bool {
        if !self.propagate_heap_mutations || ONLY_CERTAIN_FLOWS.get() {
            return false;
        }
        if &*self.global_mutation_label >= write_label {
            false
        } else {
            *self.global_mutation_label = write_label.clone();
            true
        }
    }

    fn record_global_surface_mutation(&mut self) -> bool {
        if *self.global_surface_mutated {
            false
        } else {
            *self.global_surface_mutated = true;
            true
        }
    }

    fn active_global_poison(&self) -> Option<&Label> {
        (*self.global_mutation_label > Label::Internal).then_some(&*self.global_mutation_label)
    }

    fn record_mutation(
        &mut self,
        target_origins: &BTreeSet<CanonicalCell>,
        target_contained: &BTreeSet<CanonicalCell>,
        write_label: &Label,
    ) -> bool {
        if ONLY_CERTAIN_FLOWS.get() {
            return false;
        }
        let needs_param_check = self
            .param_mutation_label
            .as_deref()
            .is_some_and(|pm| pm < write_label);
        if needs_param_check {
            let touches_param_or_this = if target_origins.is_empty() {
                true
            } else if let Some(params) = self.param_body_ids
                && !params.is_empty()
            {
                let scope_index = self.scope_index;
                self.alias_graph.reachable_for_mutation_any(
                    target_origins,
                    target_contained,
                    |(scope, bid)| scope == scope_index && params.contains(&bid),
                )
            } else {
                false
            };
            if touches_param_or_this && let Some(pm) = self.param_mutation_label.as_deref_mut() {
                *pm = pm.join(write_label);
            }
        }
        if !self.propagate_heap_mutations {
            return false;
        }
        self.alias_graph.taint_mutated_pair(
            target_origins,
            target_contained,
            write_label,
            self.cell_labels,
        )
    }

    fn link_contains(
        &mut self,
        containers: &BTreeSet<CanonicalCell>,
        members: &BTreeSet<CanonicalCell>,
    ) -> bool {
        if containers.is_empty() || members.is_empty() {
            return false;
        }
        let mut changed = false;
        for &container in containers {
            for &member in members {
                changed |= self
                    .alias_graph
                    .add_contains(container, member, self.cell_labels);
            }
        }
        changed
    }

    fn resolve_child_capture_cell(&self, runtime_name: &str) -> Option<CanonicalCell> {
        if let Some(names) = self.capture_names {
            return names.lookup(runtime_name).map(|id| self.resolve(id));
        }
        let (origin_id, _) = parse_capture_cell_name(runtime_name)
            .or_else(|| parse_class_expression_self_capture_name(runtime_name))?;
        Some((0, origin_id))
    }

    fn build_child_capture_view(
        &self,
        child_free_vars: &[String],
        child_free_var_ids: &[BindingId],
        has_stream_constructor: bool,
    ) -> ChildCaptureView {
        let count = child_free_vars.len().min(child_free_var_ids.len());
        let mut view = ChildCaptureView {
            labels: Vec::with_capacity(count),
            cells: BTreeSet::new(),
            stream_labels: BTreeMap::new(),
        };
        for runtime_name in &child_free_vars[..count] {
            // A closure can precede a captured binding's first store. Keep
            // the unresolved-binding floor until a later pass raises it.
            let Some(cell) = self.resolve_child_capture_cell(runtime_name) else {
                view.labels.push(Label::Internal);
                continue;
            };
            view.cells.insert(cell);
            let label = self
                .cell_labels
                .get(&cell)
                .cloned()
                .unwrap_or(Label::Internal);
            if has_stream_constructor
                && let Some((origin_id, _)) = parse_capture_cell_name(runtime_name)
                    .or_else(|| parse_class_expression_self_capture_name(runtime_name))
            {
                view.stream_labels.insert(origin_id, label.clone());
            }
            view.labels.push(label);
        }
        view
    }
}

fn simulate_ir2_flow_labels_inner<O: FlowOp>(
    ops: &[O],
    env: &mut FlowSimEnv<'_, '_>,
    catch_region_events: &CatchRegionEvents,
    host_io_exception_provenance: HostIoExceptionProvenance,
    summary_depth: usize,
) -> Result<SimulatedIr2FlowLabels, LoweringPipelineError> {
    let mut value_stack = Vec::<FlowValue>::new();
    let mut next_identity = 0usize;
    let (catch_region_starts, catch_region_ends, initial_catch_entry_labels) = catch_region_events;
    let mut catch_entry_labels = initial_catch_entry_labels.clone();
    // bd-pafik: identities of live catch-entry values and the op indexes of
    // the binding stores that consume one. A catch-parameter store is where
    // exception provenance becomes observable to source code, so the
    // annotation pass materializes a flow annotation there even though
    // ordinary binding stores stay unannotated.
    let mut catch_entry_identities = BTreeSet::<usize>::new();
    let mut catch_entry_store_indexes = BTreeSet::<usize>::new();
    let mut hmac_update_indexes = BTreeSet::<usize>::new();
    let mut active_catch_regions = Vec::<u32>::new();
    let mut iterator_cleanup_labels = BTreeMap::<u32, usize>::new();
    let mut binding_crypto_origins = BTreeMap::<BindingId, Option<usize>>::new();
    let mut binding_flow_shapes = BindingFlowShapes::default();
    let mut crypto_flow_states = BTreeMap::<usize, CryptoFlowObjectState>::new();
    // bd-pafik: authenticated stream callback-error states (keyed by the
    // constructing hostcall's op index), static pipeline rejection summaries
    // (keyed by the pipeline hostcall's op index), and the binding round-trip
    // map that lets `const sink = new Writable({...})` keep its provenance.
    let mut stream_states = BTreeMap::<usize, StreamCallbackSummary>::new();
    let mut pipeline_rejections = BTreeMap::<usize, Label>::new();
    let mut binding_stream_infos = BTreeMap::<BindingId, StreamFlowInfo>::new();
    let mut last_pristine_console_guard_identity: Option<usize> = None;
    // bd-qzf31: `StreamFlowInfo::CallbackCarrier` never enters bindings or
    // `FlowSimEnv` and is consumed solely by the four stream-constructor
    // hostcalls in this same `ops` slice (`stream_constructor_summary`).
    // Skipping the per-function callback abstract interpreter when `ops`
    // constructs no stream preserves exact IR2 flow annotations while
    // eliminating dead work on non-stream bundles.
    let has_stream_constructor = ops.iter().any(|op| {
        matches!(
            op.inner(),
            Ir1Op::HostCall { capability, .. }
                if matches!(
                    capability.as_str(),
                    "builtin:StreamReadable"
                        | "builtin:StreamWritable"
                        | "builtin:StreamTransform"
                        | "builtin:StreamPassThrough"
                )
        )
    });
    let mut inferred_labels = Vec::with_capacity(ops.len());
    let mut bindings_changed = false;

    for (op_index, op) in ops.iter().enumerate() {
        let adjacent_pristine_console_guard_identity = last_pristine_console_guard_identity.take();
        if let Some(ending) = catch_region_ends.get(&op_index) {
            for catch_label in ending {
                if active_catch_regions.pop().as_ref() != Some(catch_label) {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "catch region termination is not properly nested",
                    });
                }
            }
        }
        if let Some(starting) = catch_region_starts.get(&op_index) {
            active_catch_regions.extend(starting.iter().copied());
        }
        let mut operation_exception_is_operand_derived = false;
        let mut operation_exception_is_event_emitter_error = false;
        let mut operation_exception_label_override = None;
        let inferred = match op.inner() {
            Ir1Op::LoadLiteral { value } => {
                let label = if env.allow_legacy_string_hostcall_markers {
                    infer_data_label_for_op(op.inner(), &BTreeMap::new(), Label::Public)
                } else {
                    Label::Public
                };
                let mut flow_value = fresh_shaped_flow_value(
                    label.clone(),
                    FlowValueShape::Primitive,
                    &mut next_identity,
                );
                if let Ir1Literal::String(raw) = value {
                    flow_value.process_operation = raw
                        .as_str()
                        .and_then(ChildProcessOperation::from_discriminator);
                    // bd-zco6t: an engine-emitted fs NUL-sentinel discriminator
                    // identifies the concrete fs operation for the HostCall
                    // result-shape rules below. Guest strings cannot begin
                    // with NUL through the parser, so this is lowering-owned.
                    flow_value.fs_operation = raw
                        .as_str()
                        .and_then(|text| text.strip_prefix("\0fsop:"))
                        .and_then(FsOperation::parse_name);
                }
                value_stack.push(flow_value);
                label
            }
            Ir1Op::LoadBinding { binding_id } => {
                let cell = env.resolve(*binding_id);
                let crypto_origin = binding_crypto_origins
                    .get(binding_id)
                    .copied()
                    .flatten()
                    .filter(|origin| crypto_flow_states.contains_key(origin));
                let cell_label = env.get_label(*binding_id);
                let label = crypto_origin
                    .and_then(|origin| crypto_flow_states.get(&origin))
                    .map(|state| state.lifecycle_label.join(&cell_label))
                    .unwrap_or(cell_label);
                let mut value =
                    fresh_crypto_flow_value(label.clone(), crypto_origin, &mut next_identity);
                value.shape = binding_flow_shapes
                    .get(binding_id)
                    .copied()
                    .unwrap_or(FlowValueShape::Unknown);
                if value.shape != FlowValueShape::Primitive {
                    value.origin_cells.insert(cell);
                }
                value.opaque_external = env.opaque_external_cells.contains(&cell);
                value.is_global_root = env.global_root_cells.contains(&cell);
                value.returns_callable =
                    if value.shape == FlowValueShape::Callable && !value.opaque_external {
                        binding_flow_shapes.returns_callable(binding_id)
                    } else {
                        FactoryReturnKind::None
                    };
                // bd-pafik: restore stream provenance across the binding
                // round-trip, but only while its origin state still exists.
                value.stream = binding_stream_infos
                    .get(binding_id)
                    .filter(|info| match info {
                        StreamFlowInfo::Stream { origin } => stream_states.contains_key(origin),
                        StreamFlowInfo::PipelinePromise { origin } => {
                            pipeline_rejections.contains_key(origin)
                        }
                        StreamFlowInfo::CallbackCarrier(_) => false,
                    })
                    .cloned();
                value_stack.push(value);
                label
            }
            Ir1Op::LoadName { name, .. } => {
                let label = env
                    .active_global_poison()
                    .map_or(Label::Internal, |poison| Label::Internal.join(poison));
                let shape = if name == "Function" {
                    FlowValueShape::FunctionConstructor
                } else if name == "Buffer" && !*env.global_surface_mutated {
                    FlowValueShape::BufferConstructor
                } else if name == "console" && !*env.global_surface_mutated {
                    FlowValueShape::ConsoleNamespace
                } else if matches!(name.as_str(), "undefined" | "NaN" | "Infinity") {
                    FlowValueShape::Primitive
                } else if !*env.global_surface_mutated
                    && matches!(
                        name.as_str(),
                        "Error"
                            | "TypeError"
                            | "RangeError"
                            | "SyntaxError"
                            | "ReferenceError"
                            | "URIError"
                            | "EvalError"
                    )
                {
                    FlowValueShape::NativeErrorConstructor
                } else if !*env.global_surface_mutated && is_native_binary_constructor(name) {
                    FlowValueShape::NativeBinaryConstructor
                } else if !*env.global_surface_mutated
                    && matches!(name.as_str(), "String" | "Number" | "Boolean" | "Symbol")
                {
                    FlowValueShape::PrimitiveConversion
                } else if matches!(name.as_str(), "Array" | "Object" | "BigInt") {
                    FlowValueShape::Callable
                } else {
                    FlowValueShape::Unknown
                };
                let mut value = fresh_shaped_flow_value(label.clone(), shape, &mut next_identity);
                if shape == FlowValueShape::Unknown && *env.global_surface_mutated {
                    // After any global surface mutation, reading an unknown
                    // global name can invoke an accessor getter on `globalThis`
                    // or `Object.prototype` that mutates captured bindings or
                    // heap-backed objects.
                    invalidate_nonprimitive_flow_shapes(&mut value_stack);
                    invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                    invalidate_heap_backed_flow_shapes(&mut value_stack);
                    invalidate_heap_backed_binding_flow_shapes(&mut binding_flow_shapes);
                }
                if shape != FlowValueShape::Primitive {
                    value.is_global_root = true;
                }
                value_stack.push(value);
                label
            }
            Ir1Op::ResolveNameStatus { .. } => Label::Internal,
            Ir1Op::DeleteName { .. } => {
                bindings_changed |= env.record_global_surface_mutation();
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                invalidate_heap_backed_flow_shapes(&mut value_stack);
                invalidate_heap_backed_binding_flow_shapes(&mut binding_flow_shapes);
                // The boolean delete result observes whether a dynamic name
                // was resident; treat it as an Internal primitive, mirroring
                // the dynamic-name load lane.
                let label = Label::Internal;
                value_stack.push(fresh_shaped_flow_value(
                    label.clone(),
                    FlowValueShape::Primitive,
                    &mut next_identity,
                ));
                label
            }
            Ir1Op::StoreBinding { binding_id } | Ir1Op::InitializeBinding { binding_id } => {
                let mut value = pop_flow_value(&mut value_stack)?;
                if catch_entry_identities.contains(&value.identity) {
                    catch_entry_store_indexes.insert(op_index);
                }
                let dst_cell = env.resolve(*binding_id);
                bindings_changed |= env.join_label(*binding_id, &value.label);
                if value.opaque_external {
                    bindings_changed |= env.opaque_external_cells.insert(dst_cell);
                }
                if value.is_global_root {
                    bindings_changed |= env.global_root_cells.insert(dst_cell);
                }
                if value.shape != FlowValueShape::Primitive {
                    for &src_cell in &value.origin_cells {
                        bindings_changed |=
                            env.alias_graph
                                .add_exact_alias(dst_cell, src_cell, env.cell_labels);
                    }
                    for &member_cell in &value.contained_cells {
                        bindings_changed |=
                            env.alias_graph
                                .add_contains(dst_cell, member_cell, env.cell_labels);
                    }
                }
                binding_crypto_origins.insert(*binding_id, value.crypto_origin);
                binding_flow_shapes.insert(*binding_id, value.shape);
                binding_flow_shapes.set_returns_callable(
                    *binding_id,
                    if value.shape == FlowValueShape::Callable && !value.opaque_external {
                        value.returns_callable
                    } else {
                        FactoryReturnKind::None
                    },
                );
                // bd-pafik: stream and pipeline-promise provenance survives
                // binding storage; callback carriers deliberately do not
                // (options objects must flow literally into the stream
                // constructor to stay authenticated).
                match &value.stream {
                    Some(
                        info @ (StreamFlowInfo::Stream { .. }
                        | StreamFlowInfo::PipelinePromise { .. }),
                    ) => {
                        binding_stream_infos.insert(*binding_id, info.clone());
                    }
                    _ => {
                        binding_stream_infos.remove(binding_id);
                    }
                }
                let label = value.label.clone();
                // The binding retains a straight-line closed-shape proof until
                // an operation below can mutate or escape it. The assignment
                // expression's stack copy is no longer a fresh value. Preserve
                // only dedicated finite-method receivers long enough for the
                // generic method-call lowering's synthetic receiver binding:
                // it emits StoreBinding, GetProperty, then LoadBinding.
                // GetProperty immediately invalidates the stored alias, so the
                // proof cannot survive a mutation or opaque escape.
                if !matches!(
                    value.shape,
                    FlowValueShape::OwnKeyArray
                        | FlowValueShape::EventEmitterObject
                        | FlowValueShape::BufferObject
                        | FlowValueShape::BufferConstructor
                        | FlowValueShape::BufferStaticFactoryMethod(_)
                        | FlowValueShape::BufferStaticPrimitiveMethod
                        | FlowValueShape::ConsoleNamespace
                        | FlowValueShape::ConsoleIntrinsicMethod
                        | FlowValueShape::ClosedResult
                        | FlowValueShape::FreshArray
                        | FlowValueShape::FreshAggregate
                        | FlowValueShape::ConstantsObject
                ) {
                    invalidate_nonprimitive_flow_shapes(std::slice::from_mut(&mut value));
                }
                value_stack.push(value);
                label
            }
            Ir1Op::PutName { .. } | Ir1Op::PutNameWithStatus { .. } => {
                let mut value = pop_flow_value(&mut value_stack)?;
                let label = value.label.clone();
                bindings_changed |= env.record_global_mutation(&label);
                bindings_changed |= env.record_global_surface_mutation();
                // Assigning an undeclared global can invoke an accessor setter
                // on `globalThis` or `Object.prototype` that mutates captured
                // lexical bindings or heap-backed objects.
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_flow_shapes(std::slice::from_mut(&mut value));
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                invalidate_heap_backed_flow_shapes(&mut value_stack);
                invalidate_heap_backed_binding_flow_shapes(&mut binding_flow_shapes);
                value_stack.push(value);
                label
            }
            Ir1Op::CreatePerIterationBinding { binding_id, .. } => env.get_label(*binding_id),
            Ir1Op::Call { arg_count } => {
                let inputs = pop_flow_values(&mut value_stack, *arg_count as usize)?;
                let callee = pop_flow_value(&mut value_stack)?;
                let callee_shape = callee.shape;
                let callee_returns_callable =
                    if callee_shape == FlowValueShape::Callable && !callee.opaque_external {
                        callee.returns_callable
                    } else {
                        FactoryReturnKind::None
                    };
                let callee_is_summarized = matches!(
                    callee_shape,
                    FlowValueShape::Callable
                        | FlowValueShape::ArrayIsArrayFunction
                        | FlowValueShape::NativeErrorConstructor
                        | FlowValueShape::PrimitiveConversion
                );
                let args_label = join_flow_values(&inputs);
                let mut call_mutation_label = if callee.opaque_external {
                    env.unknown_label()
                } else {
                    callee.label.join(&args_label)
                };
                if let Some(poison) = env.active_global_poison() {
                    call_mutation_label = call_mutation_label.join(poison);
                }
                bindings_changed |= env.record_mutation(
                    &callee.origin_cells,
                    &callee.contained_cells,
                    &call_mutation_label,
                );
                let mut returned_origins = flow_value_all_cells(&callee);
                let mut all_arg_cells = BTreeSet::new();
                for arg in &inputs {
                    if arg.shape != FlowValueShape::Primitive {
                        bindings_changed |= env.record_mutation(
                            &arg.origin_cells,
                            &arg.contained_cells,
                            &call_mutation_label,
                        );
                        if arg.is_global_root {
                            bindings_changed |= env.record_global_surface_mutation();
                            if call_mutation_label > Label::Internal {
                                bindings_changed |=
                                    env.record_global_mutation(&call_mutation_label);
                            }
                        }
                        let cells = flow_value_all_cells(arg);
                        returned_origins.extend(cells.iter().copied());
                        all_arg_cells.extend(cells);
                    }
                }
                // These two cases have neither guest callbacks nor a returned
                // reference into the global object. Any other call can alter
                // globals or return an alias, even with a known result label.
                let pure_primitive_call = match callee_shape {
                    FlowValueShape::ArrayIsArrayFunction => true,
                    FlowValueShape::PrimitiveConversion => {
                        !callee.opaque_external
                            && !*env.global_surface_mutated
                            && primitive_arguments(&inputs)
                    }
                    _ => false,
                };
                if !pure_primitive_call {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                if inputs.len() >= 2 && all_arg_cells.len() >= 2 {
                    for arg in &inputs {
                        if arg.shape != FlowValueShape::Primitive {
                            let target_cells = flow_value_all_cells(arg);
                            bindings_changed |= env.link_contains(&target_cells, &all_arg_cells);
                        }
                    }
                }
                let result_opaque = callee.opaque_external;
                let mut label = if callee_shape == FlowValueShape::Callable {
                    callee.label.join(&indirect_flow_label(args_label))
                } else if callee_is_summarized {
                    callee.label.join(&args_label)
                } else {
                    unknown_flow_label()
                };
                // A standalone function summary starts with a clean local
                // `global_mutation_label`, so an anonymous IIFE or freshly
                // constructed callable with empty `origin_cells` must still
                // observe active outer global/prototype secret pollution.
                if callee_shape != FlowValueShape::ArrayIsArrayFunction
                    && let Some(poison) = env.active_global_poison()
                {
                    label = label.join(poison);
                }
                invalidate_heap_backed_flow_shapes(&mut value_stack);
                invalidate_heap_backed_binding_flow_shapes(&mut binding_flow_shapes);
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                let result_shape = if pure_primitive_call {
                    FlowValueShape::Primitive
                } else {
                    match callee_returns_callable {
                        FactoryReturnKind::SummarizedCallable => FlowValueShape::Callable,
                        FactoryReturnKind::UnsummarizedCallable => {
                            FlowValueShape::UnsummarizedCallable
                        }
                        FactoryReturnKind::None => FlowValueShape::Unknown,
                    }
                };
                let mut result =
                    fresh_shaped_flow_value(label.clone(), result_shape, &mut next_identity);
                if result_shape != FlowValueShape::Primitive {
                    result.origin_cells = returned_origins;
                    result.opaque_external = result_opaque;
                }
                value_stack.push(result);
                label
            }
            Ir1Op::CallMethod { arg_count } => {
                let mut inputs = pop_flow_values(&mut value_stack, *arg_count as usize)?;
                // Stack layout is `[..., callee, receiver, arg0, ...]`,
                // matching both IR1 -> IR3 lowering paths above. Pop the
                // receiver before the callee so finite receiver-aware method
                // shapes (notably EventEmitter.on/once/emit) are attributed
                // to the callable rather than mistaken for the receiver.
                let receiver = pop_flow_value(&mut value_stack)?;
                let receiver_shape = receiver.shape;
                let callee = pop_flow_value(&mut value_stack)?;
                let callee_shape = callee.shape;
                if ifc_debug_enabled() {
                    eprintln!(
                        "[ifc-debug] CallMethod arg_count={arg_count} callee_shape={callee_shape:?} receiver_shape={:?}",
                        receiver_shape
                    );
                }
                let arguments_are_inert = inputs
                    .iter()
                    .all(|argument| argument.shape.argument_cannot_run_guest_code());
                // Pristine `Buffer.*` static calls keep dynamic member lookup
                // in IR1 (honoring runtime replacement, getters and deletion)
                // while retaining the exact native Buffer flow contract when
                // the module performs no global-surface mutation or opaque
                // call. `pop_flow_values` returns arguments in reverse stack
                // order, so `inputs.last()` is `arg0`.
                let buffer_static_call_is_finite = !*env.global_surface_mutated
                    && receiver_shape == FlowValueShape::BufferConstructor
                    && match callee_shape {
                        FlowValueShape::BufferStaticFactoryMethod(
                            BufferStaticFactoryKind::From,
                        ) => {
                            !inputs.is_empty()
                                && inputs.iter().all(|value| {
                                    matches!(
                                        value.shape,
                                        FlowValueShape::Primitive
                                            | FlowValueShape::FreshArray
                                            | FlowValueShape::ClosedResult
                                    )
                                })
                        }
                        FlowValueShape::BufferStaticFactoryMethod(
                            BufferStaticFactoryKind::Alloc,
                        ) => {
                            !inputs.is_empty()
                                && inputs
                                    .iter()
                                    .all(|value| value.shape == FlowValueShape::Primitive)
                        }
                        FlowValueShape::BufferStaticFactoryMethod(
                            BufferStaticFactoryKind::Concat,
                        ) => inputs.last().is_some_and(|list| {
                            list.shape == FlowValueShape::FreshArray
                                && inputs[..inputs.len() - 1]
                                    .iter()
                                    .all(|value| value.shape == FlowValueShape::Primitive)
                        }),
                        FlowValueShape::BufferStaticPrimitiveMethod => {
                            !inputs.is_empty() && arguments_are_inert
                        }
                        _ => false,
                    };
                let console_fallback_is_unreachable = !*env.global_surface_mutated
                    && receiver_shape == FlowValueShape::ConsoleNamespace
                    && callee_shape == FlowValueShape::ConsoleIntrinsicMethod;
                let mut returned_origins = BTreeSet::new();
                let mut returned_contained = BTreeSet::new();
                if buffer_static_call_is_finite {
                    // Pristine `Buffer.*` static methods are read-only on the
                    // `Buffer` constructor and return fresh Buffer values (with
                    // `Buffer.from` retaining backing-store aliasing for views
                    // over an existing ArrayBuffer, mirroring `builtin:BufferFrom`).
                    let aliases_backing_store = matches!(
                        callee_shape,
                        FlowValueShape::BufferStaticFactoryMethod(BufferStaticFactoryKind::From)
                    );
                    for arg in &inputs {
                        if arg.shape != FlowValueShape::Primitive {
                            if aliases_backing_store {
                                returned_origins.extend(arg.origin_cells.iter().copied());
                                returned_contained.extend(arg.contained_cells.iter().copied());
                            } else {
                                returned_contained.extend(flow_value_all_cells(arg));
                            }
                        }
                    }
                } else {
                    let args_label = join_flow_values(&inputs);
                    let mut call_mutation_label =
                        if callee.opaque_external || receiver.opaque_external {
                            env.unknown_label()
                        } else {
                            callee.label.join(&receiver.label).join(&args_label)
                        };
                    if let Some(poison) = env.active_global_poison() {
                        call_mutation_label = call_mutation_label.join(poison);
                    }
                    bindings_changed |= env.record_mutation(
                        &callee.origin_cells,
                        &callee.contained_cells,
                        &call_mutation_label,
                    );
                    let mut all_arg_cells = BTreeSet::new();
                    for arg in &inputs {
                        if arg.shape != FlowValueShape::Primitive {
                            all_arg_cells.extend(flow_value_all_cells(arg));
                        }
                    }
                    if receiver_shape != FlowValueShape::Primitive {
                        bindings_changed |= env.record_mutation(
                            &receiver.origin_cells,
                            &receiver.contained_cells,
                            &call_mutation_label,
                        );
                        let receiver_cells = flow_value_all_cells(&receiver);
                        if !all_arg_cells.is_empty() {
                            bindings_changed |= env.link_contains(&receiver_cells, &all_arg_cells);
                        }
                    }
                    if inputs.len() >= 2 && all_arg_cells.len() >= 2 {
                        for arg in &inputs {
                            if arg.shape != FlowValueShape::Primitive {
                                let target_cells = flow_value_all_cells(arg);
                                bindings_changed |=
                                    env.link_contains(&target_cells, &all_arg_cells);
                            }
                        }
                    }
                    if callee.opaque_external
                        || receiver.opaque_external
                        || call_mutation_label > Label::Public
                    {
                        for arg in &inputs {
                            if arg.shape != FlowValueShape::Primitive {
                                bindings_changed |= env.record_mutation(
                                    &arg.origin_cells,
                                    &arg.contained_cells,
                                    &call_mutation_label,
                                );
                                if arg.is_global_root && call_mutation_label > Label::Internal {
                                    bindings_changed |=
                                        env.record_global_mutation(&call_mutation_label);
                                }
                            }
                        }
                    }
                    returned_origins = flow_value_all_cells(&callee);
                    if receiver_shape != FlowValueShape::Primitive {
                        returned_origins.extend(flow_value_all_cells(&receiver));
                    }
                    for arg in &inputs {
                        if arg.shape != FlowValueShape::Primitive {
                            returned_origins.extend(flow_value_all_cells(arg));
                        }
                    }
                }
                let result_opaque = callee.opaque_external || receiver.opaque_external;
                // bd-l0d6z Node parity: emit("error", payload) with no
                // listener throws the payload VALUE itself, labeled with the
                // joined emit-argument labels (runtime
                // emit_event_listener_snapshot pairs arguments.first() with
                // emission_label). With no payload argument the engine
                // constructs its own Error, which stays fail-high below.
                if callee_shape == FlowValueShape::EventEmitterEmitMethod && *arg_count >= 2 {
                    operation_exception_is_event_emitter_error = true;
                    operation_exception_label_override = Some(join_flow_values(&inputs));
                }
                let callee_is_summarized = matches!(
                    callee_shape,
                    FlowValueShape::Callable
                        | FlowValueShape::OwnKeyJoinMethod
                        | FlowValueShape::EventEmitterFluentMethod
                        | FlowValueShape::EventEmitterEmitMethod
                );
                let any_arg_is_global_root = inputs.iter().any(|arg| arg.is_global_root);
                let receiver_is_global_root = receiver.is_global_root;
                inputs.push(callee);
                inputs.push(receiver);
                // Primitive receivers (`str.startsWith`, `str.endsWith`) and
                // engine-owned closed aggregates (hermetic net/tls sockets
                // and `tls.rootCertificates` entries) are finite operations
                // over the receiver's own label. Failing them high made
                // nested TLS callbacks a TopSecret -> Internal console
                // denial after nested-body IFC walking (bd-jux2l / bd-wyazf).
                // That shortcut holds only while no argument can run guest
                // code; otherwise the call fails high, bounded by the lowering
                // unit's label ceiling (bd-9vouw.1), so programs without a
                // sensitive source are unaffected.
                let finite_engine_method = buffer_static_call_is_finite
                    || (console_fallback_is_unreachable && arguments_are_inert)
                    || callee_is_summarized
                    || ((receiver_shape == FlowValueShape::Primitive
                        || receiver_shape.is_closed())
                        && arguments_are_inert);
                if !buffer_static_call_is_finite
                    && !console_fallback_is_unreachable
                    && (!finite_engine_method
                        || (callee_shape == FlowValueShape::Callable
                            && !(receiver_shape.is_closed() && arguments_are_inert))
                        || result_opaque
                        || receiver_is_global_root
                        || any_arg_is_global_root)
                {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                // Payload-less EventEmitter.emit stays fail-high (engine Error).
                // The payload-throw path is handled via
                // `operation_exception_is_event_emitter_error` above.
                operation_exception_is_operand_derived =
                    finite_engine_method && callee_shape != FlowValueShape::EventEmitterEmitMethod;
                let label = if finite_engine_method {
                    join_flow_values(&inputs)
                } else {
                    unknown_flow_label()
                };
                // Array.prototype.join on an authenticated Object.keys array
                // and pristine read-only `Buffer.*` static calls cannot mutate
                // or escape unrelated closed bindings still live for a later
                // stringify or own-property read.
                if callee_shape != FlowValueShape::OwnKeyJoinMethod && !buffer_static_call_is_finite
                {
                    invalidate_nonprimitive_flow_shapes(&mut value_stack);
                    invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                }
                let result_shape = if buffer_static_call_is_finite {
                    match callee_shape {
                        FlowValueShape::BufferStaticFactoryMethod(_) => {
                            FlowValueShape::BufferObject
                        }
                        FlowValueShape::BufferStaticPrimitiveMethod => FlowValueShape::Primitive,
                        _ => FlowValueShape::Unknown,
                    }
                } else {
                    match callee_shape {
                        FlowValueShape::OwnKeyJoinMethod => FlowValueShape::Primitive,
                        FlowValueShape::EventEmitterFluentMethod => {
                            FlowValueShape::EventEmitterObject
                        }
                        FlowValueShape::EventEmitterEmitMethod => FlowValueShape::Primitive,
                        _ if receiver_shape == FlowValueShape::Primitive => {
                            FlowValueShape::Primitive
                        }
                        _ => FlowValueShape::Unknown,
                    }
                };
                let mut result =
                    fresh_shaped_flow_value(label.clone(), result_shape, &mut next_identity);
                if result_shape != FlowValueShape::Primitive {
                    result.origin_cells = returned_origins;
                    result.contained_cells = returned_contained;
                    result.opaque_external = result_opaque;
                }
                value_stack.push(result);
                label
            }
            Ir1Op::Return => {
                if op_index + 1 == ops.len() {
                    value_stack
                        .last()
                        .map_or(Label::Public, |value| value.label.clone())
                } else {
                    pop_flow_value(&mut value_stack)?.label
                }
            }
            Ir1Op::ImportModule { specifier, .. } => {
                bindings_changed |= env.record_global_surface_mutation();
                let label = Label::Internal;
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                let mut value = fresh_flow_value(label.clone(), &mut next_identity);
                value.opaque_external = !(env.bounded_imports
                    && specifier.as_str().is_some_and(is_bounded_import_specifier));
                value_stack.push(value);
                label
            }
            Ir1Op::ExportBinding { .. } => {
                let mut value = pop_flow_value(&mut value_stack)?;
                let label = value.label.clone();
                invalidate_nonprimitive_flow_shapes(std::slice::from_mut(&mut value));
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                value_stack.push(value);
                label
            }
            Ir1Op::Await | Ir1Op::Yield { .. } => {
                let value = pop_flow_value(&mut value_stack)?;
                // bd-pafik: Await transfers static settlement provenance. A
                // pipeline promise with an authenticated rejection summary
                // bounds what this Await can throw into the enclosing catch;
                // every other awaited value keeps the fail-high default.
                if matches!(op.inner(), Ir1Op::Await)
                    && let Some(StreamFlowInfo::PipelinePromise { origin }) = &value.stream
                    && let Some(rejection) = pipeline_rejections.get(origin)
                {
                    operation_exception_is_operand_derived = true;
                    // The rejection summary alone is the bound; the operand's
                    // own value label is the pipeline result label, which the
                    // authenticated path already set to this same summary.
                    operation_exception_label_override = Some(rejection.clone());
                }
                // Await resumes with a Promise settlement and Yield resumes
                // with a caller-supplied value. Neither output is an identity
                // transform of the suspended operand, so retain the historic
                // unknown-runtime floor while also preserving any stronger
                // direct-input label.
                let label = Label::Internal.join(&value.label);
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                let mut result = fresh_flow_value(label.clone(), &mut next_identity);
                result.origin_cells = flow_value_all_cells(&value);
                result.opaque_external = value.opaque_external;
                value_stack.push(result);
                label
            }
            Ir1Op::Nop => {
                let value = pop_flow_value(&mut value_stack)?;
                let label = value.label.clone();
                value_stack.push(value);
                label
            }
            Ir1Op::Pop | Ir1Op::Discard | Ir1Op::Throw => pop_flow_value(&mut value_stack)?.label,
            Ir1Op::BeginTry {
                catch_label: _,
                finally_label: _,
            } => Label::Public,
            Ir1Op::EndTry
            | Ir1Op::EnterFinally
            | Ir1Op::EndFinally
            | Ir1Op::DiscardAbruptCompletion => Label::Public,
            Ir1Op::BinaryOp { operator } => {
                if matches!(
                    operator,
                    BinaryOperator::LogicalAnd
                        | BinaryOperator::LogicalOr
                        | BinaryOperator::NullishCoalescing
                ) {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "logical operators must be short-circuit lowered before IR3",
                    });
                }
                let inputs = pop_flow_values(&mut value_stack, 2)?;
                let label = join_flow_values(&inputs);
                operation_exception_is_operand_derived = inputs
                    .iter()
                    .all(|value| value.shape == FlowValueShape::Primitive);
                if !operation_exception_is_operand_derived {
                    if !matches!(
                        operator,
                        BinaryOperator::StrictEqual | BinaryOperator::StrictNotEqual
                    ) && inputs.iter().any(|value| !value.shape.is_closed())
                    {
                        bindings_changed |= env.record_global_surface_mutation();
                    }
                    invalidate_nonprimitive_flow_shapes(&mut value_stack);
                    invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                }
                // Every successful ECMAScript binary operation produces a
                // primitive. Object operands can still run guest coercions,
                // so only all-primitive inputs receive the bounded exception
                // contract above; the result value-kind remains primitive in
                // either case, matching the UnaryOp rule below.
                value_stack.push(fresh_shaped_flow_value(
                    label.clone(),
                    FlowValueShape::Primitive,
                    &mut next_identity,
                ));
                label
            }
            Ir1Op::UnaryOp { operator } => {
                if matches!(
                    operator,
                    UnaryOperator::Delete | UnaryOperator::StrictDelete
                ) {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "delete must lower through delete_property or literal-true path before IR3",
                    });
                }
                let value = pop_flow_value(&mut value_stack)?;
                let operand_is_primitive = value.shape == FlowValueShape::Primitive;
                let operator_is_noncoercing = matches!(
                    operator,
                    UnaryOperator::LogicalNot | UnaryOperator::Typeof | UnaryOperator::Void
                );
                operation_exception_is_operand_derived =
                    operand_is_primitive || operator_is_noncoercing;
                let operand_is_closed = value.shape.is_closed();
                let label = value.label;
                if !operation_exception_is_operand_derived {
                    if !operand_is_closed {
                        bindings_changed |= env.record_global_surface_mutation();
                    }
                    invalidate_nonprimitive_flow_shapes(&mut value_stack);
                    invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                }
                // Every successful ECMAScript unary operation produces a
                // primitive, even when a numeric/bitwise operator first runs
                // an object coercion whose exception path must remain fail-high.
                value_stack.push(fresh_shaped_flow_value(
                    label.clone(),
                    FlowValueShape::Primitive,
                    &mut next_identity,
                ));
                label
            }
            Ir1Op::AssignOp {
                binding_id,
                operator,
                ..
            } => {
                if matches!(
                    operator,
                    AssignmentOperator::LogicalAndAssign
                        | AssignmentOperator::LogicalOrAssign
                        | AssignmentOperator::NullishCoalescingAssign
                ) {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "logical compound assignments must be short-circuit lowered before IR3",
                    });
                }
                let may_coerce = !matches!(operator, AssignmentOperator::Assign);
                let rhs = pop_flow_value(&mut value_stack)?;
                let dst_cell = env.resolve(*binding_id);
                let label = if matches!(operator, AssignmentOperator::Assign) {
                    rhs.label.clone()
                } else {
                    env.get_label(*binding_id).join(&rhs.label)
                };
                bindings_changed |= env.join_label(*binding_id, &label);
                if matches!(operator, AssignmentOperator::Assign) {
                    if rhs.opaque_external {
                        bindings_changed |= env.opaque_external_cells.insert(dst_cell);
                    }
                    if rhs.is_global_root {
                        bindings_changed |= env.global_root_cells.insert(dst_cell);
                    }
                    if rhs.shape != FlowValueShape::Primitive {
                        for &src_cell in &rhs.origin_cells {
                            bindings_changed |= env.alias_graph.add_exact_alias(
                                dst_cell,
                                src_cell,
                                env.cell_labels,
                            );
                        }
                        for &member_cell in &rhs.contained_cells {
                            bindings_changed |= env.alias_graph.add_contains(
                                dst_cell,
                                member_cell,
                                env.cell_labels,
                            );
                        }
                    }
                }
                binding_crypto_origins.insert(*binding_id, None);
                binding_flow_shapes.insert(
                    *binding_id,
                    match rhs.shape {
                        FlowValueShape::Primitive => FlowValueShape::Primitive,
                        FlowValueShape::Callable => FlowValueShape::Callable,
                        FlowValueShape::UnsummarizedCallable
                            if matches!(operator, AssignmentOperator::Assign) =>
                        {
                            FlowValueShape::UnsummarizedCallable
                        }
                        _ => FlowValueShape::Unknown,
                    },
                );
                binding_flow_shapes.set_returns_callable(
                    *binding_id,
                    if matches!(operator, AssignmentOperator::Assign)
                        && rhs.shape == FlowValueShape::Callable
                        && !rhs.opaque_external
                    {
                        rhs.returns_callable
                    } else {
                        FactoryReturnKind::None
                    },
                );
                if may_coerce {
                    invalidate_nonprimitive_flow_shapes(&mut value_stack);
                    invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                }
                let mut result = fresh_flow_value(label.clone(), &mut next_identity);
                if matches!(operator, AssignmentOperator::Assign)
                    && rhs.shape != FlowValueShape::Primitive
                {
                    result.origin_cells = rhs.origin_cells;
                    result.contained_cells = rhs.contained_cells;
                    result.opaque_external = rhs.opaque_external;
                    result.is_global_root = rhs.is_global_root;
                }
                value_stack.push(result);
                label
            }
            Ir1Op::Label { id } => {
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                if let Some(catch_label) = catch_entry_labels.get(id) {
                    let value = fresh_flow_value(catch_label.clone(), &mut next_identity);
                    catch_entry_identities.insert(value.identity);
                    value_stack.push(value);
                }
                if iterator_cleanup_labels.get(id).is_some_and(|expected| {
                    value_stack
                        .last()
                        .is_some_and(|value| value.identity == *expected)
                }) {
                    value_stack.pop();
                }
                Label::Public
            }
            Ir1Op::Jump { .. } => {
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                Label::Public
            }
            Ir1Op::JumpIfFalsy { .. } => {
                let value = pop_flow_value(&mut value_stack)?;
                let label = value.label.clone();
                value_stack.push(value);
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                invalidate_heap_backed_flow_shapes(&mut value_stack);
                invalidate_heap_backed_binding_flow_shapes(&mut binding_flow_shapes);
                label
            }
            Ir1Op::JumpIfFalsyConsume { .. }
            | Ir1Op::JumpIfTruthy { .. }
            | Ir1Op::JumpIfNullish { .. } => {
                let condition = pop_flow_value(&mut value_stack)?;
                let label = condition.label;
                // A pristine `console.<method>` guard emitted by
                // `lower_guarded_call_to_ir1` (`builtin:IsConsoleIntrinsic` on
                // an unmutated `ConsoleIntrinsicMethod`) always takes the
                // native sink branch; preserve retained `BufferObject` /
                // `ClosedResult` proofs across it while keeping normal branch
                // invalidation whenever the global surface may be mutated.
                let is_pristine_console_guard =
                    matches!(op.inner(), Ir1Op::JumpIfFalsyConsume { .. })
                        && !*env.global_surface_mutated
                        && adjacent_pristine_console_guard_identity == Some(condition.identity);
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                if !is_pristine_console_guard {
                    invalidate_heap_backed_flow_shapes(&mut value_stack);
                    invalidate_heap_backed_binding_flow_shapes(&mut binding_flow_shapes);
                }
                label
            }
            Ir1Op::GetProperty { key } => {
                let key_label = pop_property_key_label(&mut value_stack, key)?;
                let object = pop_flow_value(&mut value_stack)?;
                let object_shape = object.shape;
                let result_opaque = object.opaque_external;
                let result_is_global_root = object.is_global_root
                    || matches!(
                        key,
                        Ir1PropertyKey::Static(k)
                            if matches!(k.as_str(), Some("__proto__" | "prototype" | "constructor"))
                    );
                // bd-kx70h: a static read on an UNFORGEABLE engine-branded
                // receiver is finite (the runtime owns the layout; guest
                // Object.defineProperty cannot retrofit accessors onto
                // branded objects), so the read's exceptional outcomes are
                // engine-owned. FreshAggregate is guest-mutable through
                // defineProperty and stays excluded; dynamic keys and open
                // receivers leave the flag false and stay fail-high.
                operation_exception_is_operand_derived =
                    (matches!(
                        object.shape,
                        FlowValueShape::EventEmitterObject
                            | FlowValueShape::ConstantsObject
                            | FlowValueShape::OwnKeyArray
                            | FlowValueShape::BufferObject
                            | FlowValueShape::ClosedResult
                            | FlowValueShape::Primitive
                    ) && matches!(key, Ir1PropertyKey::Static(_)))
                        || (!*env.global_surface_mutated
                            && matches!(
                                (object.shape, key),
                                (
                                    FlowValueShape::BufferConstructor,
                                    Ir1PropertyKey::Static(k)
                                ) if matches!(
                                    k.as_str(),
                                    Some(
                                        "from"
                                            | "alloc"
                                            | "allocUnsafe"
                                            | "allocUnsafeSlow"
                                            | "of"
                                            | "copyBytesFrom"
                                            | "concat"
                                            | "byteLength"
                                            | "compare"
                                            | "isBuffer"
                                            | "isEncoding"
                                    )
                                )
                            ))
                        || (!*env.global_surface_mutated
                            && matches!(
                                (object.shape, key),
                                (
                                    FlowValueShape::ConsoleNamespace,
                                    Ir1PropertyKey::Static(k)
                                ) if matches!(
                                    k.as_str(),
                                    Some(
                                        "log"
                                            | "warn"
                                            | "error"
                                            | "info"
                                            | "debug"
                                            | "dir"
                                            | "trace"
                                            | "table"
                                            | "assert"
                                            | "count"
                                            | "countReset"
                                            | "time"
                                            | "timeEnd"
                                            | "timeLog"
                                            | "group"
                                            | "groupCollapsed"
                                            | "groupEnd"
                                            | "clear"
                                    )
                                )
                            ));
                let shape = match (&object.shape, key) {
                    (FlowValueShape::ConstantsObject, _) => FlowValueShape::Primitive,
                    (FlowValueShape::CallableContainer, _) => FlowValueShape::Callable,
                    (FlowValueShape::BufferConstructor, Ir1PropertyKey::Static(key))
                        if !*env.global_surface_mutated =>
                    {
                        match key.as_str() {
                            Some("from") => FlowValueShape::BufferStaticFactoryMethod(
                                BufferStaticFactoryKind::From,
                            ),
                            Some("alloc" | "allocUnsafe" | "allocUnsafeSlow") => {
                                FlowValueShape::BufferStaticFactoryMethod(
                                    BufferStaticFactoryKind::Alloc,
                                )
                            }
                            Some("concat") => FlowValueShape::BufferStaticFactoryMethod(
                                BufferStaticFactoryKind::Concat,
                            ),
                            Some("byteLength" | "compare" | "isBuffer" | "isEncoding") => {
                                FlowValueShape::BufferStaticPrimitiveMethod
                            }
                            _ => FlowValueShape::Unknown,
                        }
                    }
                    (FlowValueShape::ConsoleNamespace, Ir1PropertyKey::Static(key))
                        if !*env.global_surface_mutated
                            && matches!(
                                key.as_str(),
                                Some(
                                    "log"
                                        | "warn"
                                        | "error"
                                        | "info"
                                        | "debug"
                                        | "dir"
                                        | "trace"
                                        | "table"
                                        | "assert"
                                        | "count"
                                        | "countReset"
                                        | "time"
                                        | "timeEnd"
                                        | "timeLog"
                                        | "group"
                                        | "groupCollapsed"
                                        | "groupEnd"
                                        | "clear"
                                )
                            ) =>
                    {
                        FlowValueShape::ConsoleIntrinsicMethod
                    }
                    (FlowValueShape::EventEmitterObject, Ir1PropertyKey::Static(key))
                        if matches!(key.as_str(), Some("on" | "once")) =>
                    {
                        FlowValueShape::EventEmitterFluentMethod
                    }
                    (FlowValueShape::EventEmitterObject, Ir1PropertyKey::Static(key))
                        if key.as_str() == Some("emit") =>
                    {
                        FlowValueShape::EventEmitterEmitMethod
                    }
                    (FlowValueShape::OwnKeyArray, Ir1PropertyKey::Static(key))
                        if key.as_str() == Some("join") =>
                    {
                        FlowValueShape::OwnKeyJoinMethod
                    }
                    // bd-h7p1a: finite engine-owned array methods on an
                    // authenticated Object.keys result produce another finite
                    // own-key array; `.length` is a primitive numeric property.
                    (FlowValueShape::OwnKeyArray, Ir1PropertyKey::Static(key))
                        if matches!(key.as_str(), Some("sort" | "map" | "slice" | "filter")) =>
                    {
                        FlowValueShape::OwnKeyArray
                    }
                    (FlowValueShape::OwnKeyArray, Ir1PropertyKey::Static(key))
                        if matches!(key.as_str(), Some("length" | "size")) =>
                    {
                        FlowValueShape::Primitive
                    }
                    // receivers, mirroring the OwnKeyArray `.join` proof.
                    // `String.prototype.includes` on a primitive receiver and
                    // the authenticated Buffer's `toString`/`readUInt32LE`
                    // are engine-owned implementations, so the method value
                    // is a summarized callable and the subsequent CallMethod
                    // stays JoinInputs instead of the fail-high TopSecret.
                    (
                        FlowValueShape::Primitive | FlowValueShape::ClosedResult,
                        Ir1PropertyKey::Static(key),
                    ) if matches!(
                        key.as_str(),
                        Some(
                            "includes"
                                | "repeat"
                                | "slice"
                                | "substring"
                                | "trim"
                                | "toLowerCase"
                                | "toUpperCase"
                                | "concat"
                                | "indexOf"
                                | "charAt"
                                | "charCodeAt"
                                | "startsWith"
                                | "endsWith"
                                | "split"
                        )
                    ) =>
                    {
                        FlowValueShape::Callable
                    }
                    (
                        FlowValueShape::ClosedResult
                        | FlowValueShape::FreshArray
                        | FlowValueShape::FreshAggregate,
                        Ir1PropertyKey::Static(key),
                    ) if matches!(key.as_str(), Some("toString" | "valueOf")) => {
                        // bd-dign3: engine-owned closed data and fresh
                        // aggregates coerce through the engine's own
                        // ToString, never guest code, so the method value is
                        // summarized exactly like the Buffer lane above.
                        FlowValueShape::Callable
                    }
                    (FlowValueShape::BufferObject, Ir1PropertyKey::Static(key))
                        if matches!(key.as_str(), Some("toString" | "readUInt32LE" | "equals")) =>
                    {
                        FlowValueShape::Callable
                    }
                    (FlowValueShape::BufferObject, Ir1PropertyKey::Static(key))
                        if matches!(key.as_str(), Some("length" | "byteLength" | "byteOffset")) =>
                    {
                        FlowValueShape::Primitive
                    }
                    // bd-jux2l: engine-owned arrays (`tls.rootCertificates`,
                    // `tls.getCiphers()`) expose finite `length` and index
                    // reads. Without this, `roots[0].startsWith` saw an
                    // Unknown receiver and fail-high CallMethod poisoned
                    // the console sink.
                    (
                        FlowValueShape::ClosedResult
                        | FlowValueShape::FreshArray
                        | FlowValueShape::FreshAggregate,
                        Ir1PropertyKey::Static(key),
                    ) if key.as_str() == Some("length") => FlowValueShape::Primitive,
                    // Engine-owned fresh aggregates (array literals, os.loadavg,
                    // etc.) expose the standard non-mutating Array.prototype
                    // methods. Treating the method value as a summarized
                    // callable keeps the CallMethod on the JoinInputs lane
                    // instead of fail-high TopSecret.
                    (
                        FlowValueShape::FreshArray | FlowValueShape::FreshAggregate,
                        Ir1PropertyKey::Static(key),
                    ) if matches!(
                        key.as_str(),
                        Some(
                            "join"
                                | "slice"
                                | "every"
                                | "some"
                                | "map"
                                | "filter"
                                | "sort"
                                | "forEach"
                                | "reduce"
                                | "reduceRight"
                                | "find"
                                | "findIndex"
                                | "indexOf"
                                | "lastIndexOf"
                                | "includes"
                                | "flat"
                                | "flatMap"
                        )
                    ) =>
                    {
                        FlowValueShape::Callable
                    }
                    (
                        FlowValueShape::ClosedResult
                        | FlowValueShape::FreshArray
                        | FlowValueShape::FreshAggregate,
                        Ir1PropertyKey::Dynamic,
                    ) => FlowValueShape::ClosedResult,
                    // bd-jux2l: TLSSocket observation methods are engine-owned
                    // even when the receiver is an isolated nested-body
                    // LoadBinding (Unknown shape). Without this, nested
                    // `c.getPeerCertificate()` / `getProtocol()` CallMethods
                    // fail-high TopSecret into console.log.
                    (
                        FlowValueShape::Unknown
                        | FlowValueShape::FreshArray
                        | FlowValueShape::FreshAggregate
                        | FlowValueShape::ClosedResult,
                        Ir1PropertyKey::Static(key),
                    ) if matches!(
                        key.as_str(),
                        Some(
                            "getPeerCertificate"
                                | "getProtocol"
                                | "getCipher"
                                | "isSessionReused"
                                | "getSession"
                        )
                    ) =>
                    {
                        FlowValueShape::Callable
                    }
                    _ => FlowValueShape::Unknown,
                };
                let mut label = key_label.max(object.label);
                let reads_constants = matches!(object_shape, FlowValueShape::ConstantsObject);
                if !reads_constants && let Some(poison) = env.active_global_poison() {
                    label = label.join(poison);
                }
                // Finite Object.keys `.join` lookup and engine-owned array
                // `length` / index / string-method lookups cannot alias-mutate
                // other closed values; keep FreshAggregate bindings intact
                // for later stringify or own-property reads on the same object.
                if object_shape == FlowValueShape::CallableContainer {
                    // Reading a property on an object literal that defines
                    // guest accessors/methods can invoke a getter that mutates
                    // globals before a subsequent `Buffer.*` or `console.*` call.
                    bindings_changed |= env.record_global_surface_mutation();
                }
                if !matches!(
                    shape,
                    FlowValueShape::OwnKeyJoinMethod
                        | FlowValueShape::Primitive
                        | FlowValueShape::ClosedResult
                        | FlowValueShape::Callable
                        | FlowValueShape::BufferStaticFactoryMethod(_)
                        | FlowValueShape::BufferStaticPrimitiveMethod
                        | FlowValueShape::ConsoleIntrinsicMethod
                        | FlowValueShape::EventEmitterFluentMethod
                        | FlowValueShape::EventEmitterEmitMethod
                ) && !reads_constants
                {
                    invalidate_nonprimitive_flow_shapes(&mut value_stack);
                    invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                }
                let mut result = fresh_shaped_flow_value(label.clone(), shape, &mut next_identity);
                if shape != FlowValueShape::Primitive {
                    result.origin_cells = object.origin_cells;
                    result.origin_cells.extend(object.contained_cells);
                    result.opaque_external = result_opaque;
                    result.is_global_root = result_is_global_root;
                }
                value_stack.push(result);
                label
            }
            Ir1Op::SetProperty { key, .. } => {
                let mut value = pop_flow_value(&mut value_stack)?;
                // The mutation and the operation join the computed key.
                // The assignment expression still pushes the original RHS.
                let key_label = pop_property_key_label(&mut value_stack, key)?;
                let write_label = value.label.join(&key_label);
                let object = pop_flow_value(&mut value_stack)?;
                let object_was_closed = object.shape.is_closed();
                bindings_changed |= env.record_mutation(
                    &object.origin_cells,
                    &object.contained_cells,
                    &write_label,
                );
                if object.is_global_root {
                    bindings_changed |= env.record_global_mutation(&write_label);
                    bindings_changed |= env.record_global_surface_mutation();
                } else if !object_was_closed {
                    // Mutating an object whose shape is not proven closed
                    // (e.g. `b[k]` resolving `'constructor'`/`'__proto__'`)
                    // can overwrite global intrinsics without directly
                    // poisoning `global_mutation_label`.
                    bindings_changed |= env.record_global_surface_mutation();
                }
                if value.shape != FlowValueShape::Primitive {
                    let obj_cells = flow_value_all_cells(&object);
                    let val_cells = flow_value_all_cells(&value);
                    bindings_changed |= env.link_contains(&obj_cells, &val_cells);
                }
                let label = write_label.max(object.label);
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_flow_shapes(std::slice::from_mut(&mut value));
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                invalidate_heap_backed_flow_shapes(&mut value_stack);
                invalidate_heap_backed_binding_flow_shapes(&mut binding_flow_shapes);
                value_stack.push(value);
                label
            }
            Ir1Op::DefineAccessor { key, .. } | Ir1Op::DefineMethod { key } => {
                let function = pop_flow_value(&mut value_stack)?;
                let function_is_summarized = function.shape == FlowValueShape::Callable;
                let key_label = pop_property_key_label(&mut value_stack, key)?;
                let write_label = function.label.max(key_label);
                let mut object = pop_flow_value(&mut value_stack)?;
                let object_was_closed = object.shape.is_closed();
                // Adding an accessor or method mutates an object literal so it
                // is no longer closed data (`FreshAggregate`); an unsummarized
                // accessor/method must drop to `Unknown` rather than keeping a
                // prior `FreshAggregate` proof.
                object.shape = if function_is_summarized {
                    FlowValueShape::CallableContainer
                } else {
                    FlowValueShape::Unknown
                };
                bindings_changed |= env.record_mutation(
                    &object.origin_cells,
                    &object.contained_cells,
                    &write_label,
                );
                if object.is_global_root {
                    bindings_changed |= env.record_global_mutation(&write_label);
                    bindings_changed |= env.record_global_surface_mutation();
                } else if !object_was_closed {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                let obj_cells = flow_value_all_cells(&object);
                let mut function_cells = function.origin_cells;
                function_cells.extend(function.contained_cells);
                bindings_changed |= env.link_contains(&obj_cells, &function_cells);
                let mut next_contained = object.contained_cells;
                next_contained.extend(function_cells);
                let label = indirect_flow_label(write_label).max(object.label);
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                value_stack.push(FlowValue {
                    identity: object.identity,
                    label: label.clone(),
                    crypto_origin: None,
                    shape: object.shape,
                    process_operation: None,
                    // bd-pafik: DefineMethod/DefineAccessor mutate the object
                    // after literal construction, so any callback-carrier
                    // proof it held no longer covers its contents.
                    stream: None,
                    fs_operation: None,
                    origin_cells: object.origin_cells,
                    contained_cells: next_contained,
                    opaque_external: object.opaque_external,
                    is_global_root: object.is_global_root,
                    returns_callable: FactoryReturnKind::None,
                });
                label
            }
            Ir1Op::DeleteProperty { key } => {
                let write_label = pop_property_key_label(&mut value_stack, key)?;
                let object = pop_flow_value(&mut value_stack)?;
                bindings_changed |= env.record_mutation(
                    &object.origin_cells,
                    &object.contained_cells,
                    &write_label,
                );
                if object.is_global_root {
                    bindings_changed |= env.record_global_mutation(&write_label);
                    bindings_changed |= env.record_global_surface_mutation();
                } else if !object.shape.is_closed() {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                let label = write_label.max(object.label);
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                invalidate_heap_backed_flow_shapes(&mut value_stack);
                invalidate_heap_backed_binding_flow_shapes(&mut binding_flow_shapes);
                value_stack.push(fresh_flow_value(label.clone(), &mut next_identity));
                label
            }
            Ir1Op::NewArray { count } => {
                let inputs = pop_flow_values(&mut value_stack, *count as usize)?;
                let label = indirect_flow_label(join_flow_values(&inputs));
                let shape = if inputs.iter().all(|value| value.shape.is_closed()) {
                    FlowValueShape::FreshArray
                } else {
                    FlowValueShape::Unknown
                };
                let mut result = fresh_shaped_flow_value(label.clone(), shape, &mut next_identity);
                for input in &inputs {
                    if input.shape != FlowValueShape::Primitive {
                        result.contained_cells.extend(flow_value_all_cells(input));
                    }
                }
                value_stack.push(result);
                label
            }
            Ir1Op::NewObject { count } => {
                let needed = (*count as usize)
                    .checked_mul(2)
                    .ok_or(LoweringPipelineError::ValueStackUnderflow)?;
                let inputs = pop_flow_values(&mut value_stack, needed)?;
                let label = indirect_flow_label(join_flow_values(&inputs));
                let shape = if inputs
                    .iter()
                    .any(|value| value.shape == FlowValueShape::Callable)
                {
                    FlowValueShape::CallableContainer
                } else if inputs.iter().all(|value| value.shape.is_closed()) {
                    FlowValueShape::FreshAggregate
                } else {
                    FlowValueShape::Unknown
                };
                // bd-pafik: an object literal is a supported stream-options
                // carrier when every entry is closed data or a function
                // literal with a supported callback summary; the aggregated
                // summary joins the function summaries.
                let mut aggregated = StreamCallbackSummary::Supported(Label::Public);
                let mut contained = BTreeSet::new();
                for input in &inputs {
                    if input.shape != FlowValueShape::Primitive {
                        contained.extend(flow_value_all_cells(input));
                    }
                    if has_stream_constructor {
                        match &input.stream {
                            Some(StreamFlowInfo::CallbackCarrier(summary)) => {
                                aggregated = aggregated.join(summary);
                            }
                            None if input.shape.is_closed() => {}
                            _ => {
                                aggregated = StreamCallbackSummary::Unsupported;
                            }
                        }
                    }
                }
                let mut value = fresh_shaped_flow_value(label.clone(), shape, &mut next_identity);
                if has_stream_constructor {
                    value.stream = Some(StreamFlowInfo::CallbackCarrier(aggregated));
                }
                value.contained_cells = contained;
                value_stack.push(value);
                label
            }
            Ir1Op::ArrayPush
            | Ir1Op::ArraySlice
            | Ir1Op::SpreadIntoArray
            | Ir1Op::SpreadIntoObject => {
                let rhs = pop_flow_value(&mut value_stack)?;
                let lhs = pop_flow_value(&mut value_stack)?;
                let label = lhs.label.join(&indirect_flow_label(rhs.label.clone()));
                let preserve_identity = matches!(
                    op.inner(),
                    Ir1Op::ArrayPush | Ir1Op::SpreadIntoArray | Ir1Op::SpreadIntoObject
                );
                if preserve_identity {
                    bindings_changed |=
                        env.record_mutation(&lhs.origin_cells, &lhs.contained_cells, &rhs.label);
                    if lhs.is_global_root {
                        bindings_changed |= env.record_global_mutation(&rhs.label);
                        bindings_changed |= env.record_global_surface_mutation();
                    }
                    if rhs.shape != FlowValueShape::Primitive {
                        let lhs_cells = flow_value_all_cells(&lhs);
                        let rhs_cells = flow_value_all_cells(&rhs);
                        bindings_changed |= env.link_contains(&lhs_cells, &rhs_cells);
                    }
                }
                let mut next_contained = lhs.contained_cells.clone();
                if rhs.shape != FlowValueShape::Primitive {
                    next_contained.extend(flow_value_all_cells(&rhs));
                }
                if matches!(op.inner(), Ir1Op::SpreadIntoArray | Ir1Op::SpreadIntoObject)
                    && !rhs.shape.is_closed()
                    && rhs.shape != FlowValueShape::Primitive
                {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                if preserve_identity {
                    value_stack.push(FlowValue {
                        identity: lhs.identity,
                        label: label.clone(),
                        crypto_origin: None,
                        shape: FlowValueShape::Unknown,
                        process_operation: None,
                        stream: None,
                        fs_operation: None,
                        origin_cells: lhs.origin_cells,
                        contained_cells: next_contained,
                        opaque_external: lhs.opaque_external || rhs.opaque_external,
                        is_global_root: lhs.is_global_root,
                        returns_callable: FactoryReturnKind::None,
                    });
                } else {
                    let mut result = fresh_flow_value(label.clone(), &mut next_identity);
                    result.contained_cells = flow_value_all_cells(&lhs);
                    value_stack.push(result);
                }
                label
            }
            Ir1Op::LoadThis | Ir1Op::LoadNewTarget | Ir1Op::LoadSuper => {
                let label = Label::Internal;
                let mut value = fresh_flow_value(label.clone(), &mut next_identity);
                // Top-level sloppy `this` (and `super` / `new.target` chains)
                // can alias `globalThis` or intrinsic constructors/prototypes.
                value.is_global_root = true;
                value_stack.push(value);
                label
            }
            Ir1Op::DeclareFunction {
                param_names,
                rest_param_index,
                free_vars,
                free_var_ids,
                child_captured_locals,
                body_ops,
                is_generator,
                is_async,
                ..
            }
            | Ir1Op::CreateFunction {
                param_names,
                rest_param_index,
                free_vars,
                free_var_ids,
                child_captured_locals,
                body_ops,
                is_generator,
                is_async,
                ..
            } => {
                let captures =
                    env.build_child_capture_view(free_vars, free_var_ids, has_stream_constructor);
                let (label, child_depth, child_hit_limit) =
                    summarize_function_body_with_params_tracked(
                        FunctionBodySummaryInput {
                            param_names,
                            free_vars,
                            free_var_ids,
                            child_captured_locals,
                            body_ops,
                        },
                        captures.labels,
                        host_io_exception_provenance,
                        env.allow_legacy_string_hostcall_markers,
                        summary_depth.saturating_add(1),
                    );
                if let Some((max_depth, hit_limit)) = env.summary_depth_tracker.as_deref_mut() {
                    *hit_limit |= child_hit_limit;
                    *max_depth = (*max_depth).max(child_depth.saturating_add(1));
                }
                let returns_callable = if !*is_async && !*is_generator {
                    function_body_factory_return_kind(body_ops, child_captured_locals)
                } else {
                    FactoryReturnKind::None
                };
                if let Ir1Op::DeclareFunction { binding_id, .. } = op.inner() {
                    let dst_cell = env.resolve(*binding_id);
                    bindings_changed |= env.join_label(*binding_id, &label);
                    for &cell in &captures.cells {
                        bindings_changed |=
                            env.alias_graph
                                .add_contains(dst_cell, cell, env.cell_labels);
                    }
                    binding_flow_shapes.insert(*binding_id, FlowValueShape::Callable);
                    binding_flow_shapes.set_returns_callable(*binding_id, returns_callable);
                }
                let mut value = fresh_shaped_flow_value(
                    label.clone(),
                    FlowValueShape::Callable,
                    &mut next_identity,
                );
                value.contained_cells = captures.cells;
                value.returns_callable = returns_callable;
                if has_stream_constructor {
                    value.stream = Some(stream_callback_carrier_for_function(
                        param_names,
                        *rest_param_index,
                        body_ops,
                        free_vars,
                        free_var_ids,
                        &captures.stream_labels,
                        &binding_flow_shapes,
                    ));
                }
                value_stack.push(value);
                label
            }
            Ir1Op::ForInInit | Ir1Op::ForOfInit => {
                let source = pop_flow_value(&mut value_stack)?;
                let label = source.label.clone();
                let shape = if source.shape.is_closed() {
                    FlowValueShape::ClosedResult
                } else {
                    FlowValueShape::Unknown
                };
                let source_cells = flow_value_all_cells(&source);
                if !source.shape.is_closed() && source.shape != FlowValueShape::Primitive {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                let mut result = fresh_shaped_flow_value(label.clone(), shape, &mut next_identity);
                result.contained_cells = source_cells;
                result.opaque_external = source.opaque_external;
                value_stack.push(result);
                label
            }
            Ir1Op::ForInNext { done_label } | Ir1Op::ForOfNext { done_label } => {
                let iterator = value_stack
                    .last()
                    .cloned()
                    .ok_or(LoweringPipelineError::ValueStackUnderflow)?;
                iterator_cleanup_labels
                    .entry(*done_label)
                    .or_insert(iterator.identity);
                let label = iterator.label.clone();
                let shape = if matches!(op.inner(), Ir1Op::ForInNext { .. }) {
                    FlowValueShape::Primitive
                } else if iterator.shape.is_closed() {
                    FlowValueShape::ClosedResult
                } else {
                    FlowValueShape::Unknown
                };
                let iterator_shape = iterator.shape;
                let iterator_cells = flow_value_all_cells(&iterator);
                if matches!(op.inner(), Ir1Op::ForOfNext { .. }) && !iterator_shape.is_closed() {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                if let Some(top) = value_stack.last_mut() {
                    top.shape = iterator_shape;
                }
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                let mut result = fresh_shaped_flow_value(label.clone(), shape, &mut next_identity);
                if shape != FlowValueShape::Primitive {
                    result.origin_cells = iterator_cells;
                    result.opaque_external = iterator.opaque_external;
                }
                value_stack.push(result);
                label
            }
            Ir1Op::IteratorClose { .. } => {
                let label = pop_flow_value(&mut value_stack)?.label;
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                label
            }
            Ir1Op::Construct { arg_count } => {
                let count = (*arg_count as usize)
                    .checked_add(1)
                    .ok_or(LoweringPipelineError::ValueStackUnderflow)?;
                let inputs = pop_flow_values(&mut value_stack, count)?;
                let mut label = join_flow_values(&inputs);
                let callee = inputs.last();
                let callee_shape = callee.map_or(FlowValueShape::Unknown, |callee| callee.shape);
                let callee_opaque = callee.is_some_and(|callee| callee.opaque_external);
                if !matches!(
                    callee_shape,
                    FlowValueShape::ArrayIsArrayFunction | FlowValueShape::EventEmitterConstructor
                ) && let Some(poison) = env.active_global_poison()
                {
                    label = label.join(poison);
                }
                let label = indirect_flow_label(label);
                let arguments = &inputs[..inputs.len().saturating_sub(1)];
                let mut construct_mutation_label = if callee_opaque {
                    env.unknown_label()
                } else {
                    label.clone()
                };
                if let Some(poison) = env.active_global_poison() {
                    construct_mutation_label = construct_mutation_label.join(poison);
                }
                if let Some(callee) = callee {
                    bindings_changed |= env.record_mutation(
                        &callee.origin_cells,
                        &callee.contained_cells,
                        &construct_mutation_label,
                    );
                }
                let mut result_contained = callee.map(flow_value_all_cells).unwrap_or_default();
                let mut all_arg_cells = BTreeSet::new();
                for arg in arguments {
                    if arg.shape != FlowValueShape::Primitive {
                        bindings_changed |= env.record_mutation(
                            &arg.origin_cells,
                            &arg.contained_cells,
                            &construct_mutation_label,
                        );
                        if arg.is_global_root {
                            bindings_changed |= env.record_global_surface_mutation();
                            if construct_mutation_label > Label::Internal {
                                bindings_changed |=
                                    env.record_global_mutation(&construct_mutation_label);
                            }
                        }
                        let cells = flow_value_all_cells(arg);
                        result_contained.extend(cells.iter().copied());
                        all_arg_cells.extend(cells);
                    }
                }
                let finite_construction = !callee_opaque
                    && !*env.global_surface_mutated
                    && match callee_shape {
                        FlowValueShape::NativeErrorConstructor => primitive_arguments(arguments),
                        FlowValueShape::NativeBinaryConstructor => {
                            arguments.iter().all(|value| value.shape.is_closed())
                        }
                        _ => false,
                    };
                if callee_opaque
                    || (!finite_construction
                        && !matches!(
                            callee_shape,
                            FlowValueShape::ArrayIsArrayFunction
                                | FlowValueShape::EventEmitterConstructor
                        ))
                {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                if arguments.len() >= 2 && all_arg_cells.len() >= 2 {
                    for arg in arguments {
                        if arg.shape != FlowValueShape::Primitive {
                            let target_cells = flow_value_all_cells(arg);
                            bindings_changed |= env.link_contains(&target_cells, &all_arg_cells);
                        }
                    }
                }
                operation_exception_is_operand_derived = match callee_shape {
                    // Callable-only native construction rejects with an
                    // engine-owned TypeError before invoking the builtin.
                    FlowValueShape::ArrayIsArrayFunction => true,
                    FlowValueShape::NativeErrorConstructor
                    | FlowValueShape::NativeBinaryConstructor => finite_construction,
                    // Function source fragments cannot invoke guest coercion
                    // when every direct argument is already primitive, and an
                    // emitter reads no option then.
                    FlowValueShape::FunctionConstructor
                    | FlowValueShape::EventEmitterConstructor => primitive_arguments(arguments),
                    // A literal or an engine result is no constructor.
                    shape => shape.is_closed(),
                };
                let result_shape = match callee_shape {
                    FlowValueShape::EventEmitterConstructor => FlowValueShape::EventEmitterObject,
                    FlowValueShape::FunctionConstructor => FlowValueShape::Callable,
                    FlowValueShape::NativeBinaryConstructor if finite_construction => {
                        FlowValueShape::ClosedResult
                    }
                    _ => FlowValueShape::Unknown,
                };
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                let mut result =
                    fresh_shaped_flow_value(label.clone(), result_shape, &mut next_identity);
                result.contained_cells = result_contained;
                result.opaque_external = callee_opaque;
                value_stack.push(result);
                label
            }
            Ir1Op::ConstructSuper { arg_count } => {
                let inputs = pop_flow_values(&mut value_stack, *arg_count as usize)?;
                let label = Label::Internal.join(&join_flow_values(&inputs));
                bindings_changed |= env.record_global_surface_mutation();
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                value_stack.push(fresh_flow_value(label.clone(), &mut next_identity));
                label
            }
            Ir1Op::RegisterDerivedConstructor { .. } => {
                let inputs = pop_flow_values(&mut value_stack, 2)?;
                let label = Label::Internal.join(&join_flow_values(&inputs));
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                label
            }
            Ir1Op::TemplateLiteral { quasi_count } => {
                let count = if *quasi_count == 0 {
                    0
                } else {
                    (*quasi_count as usize)
                        .checked_mul(2)
                        .and_then(|count| count.checked_sub(1))
                        .ok_or(LoweringPipelineError::ValueStackUnderflow)?
                };
                let inputs = pop_flow_values(&mut value_stack, count)?;
                if inputs.iter().any(|value| !value.shape.is_closed()) {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                let label = join_flow_values(&inputs);
                invalidate_nonprimitive_flow_shapes(&mut value_stack);
                invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                value_stack.push(fresh_shaped_flow_value(
                    label.clone(),
                    FlowValueShape::Primitive,
                    &mut next_identity,
                ));
                label
            }
            Ir1Op::HostCall {
                capability,
                arg_count,
            } => {
                let inputs = pop_flow_values(&mut value_stack, *arg_count as usize)?;
                let hostcall_is_operand_derived = hostcall_exception_is_operand_derived(
                    capability,
                    &inputs,
                    host_io_exception_provenance,
                );
                operation_exception_is_operand_derived = hostcall_is_operand_derived;
                if !hostcall_is_operand_derived {
                    // Dynamic/callback-capable hostcalls can observe or mutate
                    // escaped values. Audited operand-derived hostcalls cannot,
                    // so they preserve unrelated closed values that are still
                    // on the stack during nested argument evaluation.
                    invalidate_nonprimitive_flow_shapes(&mut value_stack);
                    invalidate_nonprimitive_binding_flow_shapes(&mut binding_flow_shapes);
                }
                // `child_process` callback closures remain inside the
                // interpreter and never cross the typed ProcessSpawnRequest
                // boundary. Joining every syntactic hostcall argument would
                // therefore misclassify every callback form as Internal
                // egress. The runtime process dispatcher performs the exact
                // request-field join (command/argv/options only) and blocks a
                // non-Public request before the provider is called.
                //
                // bd-dign3: entropy APIs share the shape of problem. The
                // completion callback never crosses the typed random-read
                // boundary - the engine schedules it on the bd-opsnv
                // macrotask lane and labels the delivered payload at
                // schedule time (invocation label joined with Secret) - so
                // joining the callback value's fail-high function summary
                // into the effect data misclassified every deferred-entropy
                // form as TopSecret -> Internal egress.
                let mut operation_data_label = if capability == "process_spawn" {
                    process_spawn_request_label(&inputs)
                } else if matches!(
                    capability.as_str(),
                    "builtin:CryptoRandomBytes"
                        | "builtin:CryptoRandomInt"
                        | "builtin:CryptoRandomFillSync"
                        | "builtin:CryptoRandomFill"
                        | "builtin:CryptoRandomUUID"
                ) {
                    join_flow_values(
                        &inputs
                            .iter()
                            .filter(|value| !value.shape.is_callable_callback())
                            .cloned()
                            .collect::<Vec<_>>(),
                    )
                } else {
                    join_flow_values(&inputs)
                };
                // A HostCall has two independent IFC edges: operands flowing
                // into the effect, and the value produced by the host. The old
                // single-label approximation made every empty-argument source
                // Public, while applying a source floor to that same label would
                // incorrectly guard the source operation before it produced a
                // value. Keep the operation annotation operand-derived and push
                // the shared result-contract label onto the value stack.
                let is_deferred_entropy_callback = matches!(
                    capability.as_str(),
                    "builtin:CryptoRandomBytes" | "builtin:CryptoRandomInt"
                ) && inputs.len() >= 2
                    && inputs[0].shape.is_callable_callback();
                let mut result_label = if is_deferred_entropy_callback {
                    // Deferred entropy callbacks return `undefined` synchronously;
                    // `schedule_io_callback_with_label` labels the macrotask payload
                    // at runtime (Secret on success, invocation label on redacted failure).
                    operation_data_label.clone()
                } else {
                    hostcall_result_contract(capability).result_label(&operation_data_label, None)
                };
                let mut result_origin = None;
                let mut result_shape = if is_deferred_entropy_callback {
                    FlowValueShape::Primitive
                } else {
                    FlowValueShape::Unknown
                };
                let target = crate::capability::authenticated_apply_hostcall_target(capability)
                    .unwrap_or(capability);
                let is_opaque_loader = matches!(
                    target,
                    "module:require" | "module:import" | "module.import" | "module_load"
                ) || (target
                    == crate::capability::DYNAMIC_IMPORT_CAPABILITY
                    && !env.bounded_imports);
                let any_input_opaque = inputs.iter().any(|value| value.opaque_external);
                if is_opaque_loader
                    || any_input_opaque
                    || crate::capability::is_disposal_operation(target)
                    || matches!(
                        target,
                        "builtin:Eval"
                            | "builtin:ReflectApply"
                            | "builtin:ReflectConstruct"
                            | "builtin:FunctionConstructor"
                            | "builtin:WithObject"
                            | "builtin:WithHas"
                            | "builtin:WithBase"
                            | "builtin:WithReceiver"
                            | "builtin:ObjectSetPrototypeOf"
                            | "builtin:ReflectSetPrototypeOf"
                    )
                {
                    bindings_changed |= env.record_global_surface_mutation();
                }
                match hostcall_mutation_kind(capability) {
                    HostcallMutationKind::ReadOnly => {}
                    HostcallMutationKind::MutatesWithResult => {
                        let write_label = operation_data_label.join(&result_label);
                        for arg in &inputs {
                            if arg.shape != FlowValueShape::Primitive {
                                bindings_changed |= env.record_mutation(
                                    &arg.origin_cells,
                                    &arg.contained_cells,
                                    &write_label,
                                );
                                if arg.is_global_root {
                                    bindings_changed |= env.record_global_surface_mutation();
                                    if write_label > Label::Internal {
                                        bindings_changed |=
                                            env.record_global_mutation(&write_label);
                                    }
                                }
                            }
                        }
                    }
                    HostcallMutationKind::MutatesWithOperands => {
                        let write_label = if is_opaque_loader || any_input_opaque {
                            env.unknown_label()
                        } else {
                            operation_data_label.clone()
                        };
                        let mut all_arg_cells = BTreeSet::new();
                        for arg in &inputs {
                            if arg.shape != FlowValueShape::Primitive {
                                bindings_changed |= env.record_mutation(
                                    &arg.origin_cells,
                                    &arg.contained_cells,
                                    &write_label,
                                );
                                if arg.is_global_root {
                                    bindings_changed |= env.record_global_surface_mutation();
                                    if write_label > Label::Internal {
                                        bindings_changed |=
                                            env.record_global_mutation(&write_label);
                                    }
                                }
                                all_arg_cells.extend(flow_value_all_cells(arg));
                            }
                        }
                        // Hostcalls like Object.assign / Reflect.set can copy
                        // references from later arguments into an earlier target.
                        if inputs.len() >= 2 && all_arg_cells.len() >= 2 {
                            for arg in &inputs {
                                if arg.shape != FlowValueShape::Primitive {
                                    let target_cells = flow_value_all_cells(arg);
                                    bindings_changed |=
                                        env.link_contains(&target_cells, &all_arg_cells);
                                }
                            }
                        }
                    }
                }

                let constructor_kind = match capability.as_str() {
                    "builtin:CryptoCreateHash" => Some(CryptoFlowObjectKind::Hash),
                    "builtin:CryptoCreateHmac" => Some(CryptoFlowObjectKind::Hmac),
                    "builtin:CryptoCreateCipheriv" | "builtin:CryptoCreateDecipheriv" => {
                        Some(CryptoFlowObjectKind::Cipher)
                    }
                    "builtin:CryptoCreateSign" => Some(CryptoFlowObjectKind::Sign),
                    "builtin:CryptoCreateVerify" => Some(CryptoFlowObjectKind::Verify),
                    _ => None,
                };
                if let Some(kind) = constructor_kind {
                    crypto_flow_states.insert(
                        op_index,
                        CryptoFlowObjectState {
                            kind,
                            lifecycle_label: result_label.clone(),
                        },
                    );
                    result_origin = Some(op_index);
                } else if matches!(
                    capability.as_str(),
                    "builtin:CryptoObjectUpdate"
                        | "builtin:CryptoObjectDigest"
                        | "builtin:CryptoObjectCopy"
                        | "builtin:CryptoObjectFinal"
                        | "builtin:CryptoObjectGetAuthTag"
                        | "builtin:CryptoObjectSetAuthTag"
                        | "builtin:CryptoObjectSetAAD"
                        | "builtin:CryptoObjectSetAutoPadding"
                        | "builtin:CryptoObjectSign"
                        | "builtin:CryptoObjectVerify"
                        | "builtin:CryptoObjectEnd"
                ) {
                    let receiver_origin = inputs.last().and_then(|value| value.crypto_origin);
                    if let Some((origin, prior)) = receiver_origin
                        .and_then(|origin| {
                            crypto_flow_states
                                .get(&origin)
                                .cloned()
                                .map(|state| (origin, state))
                        })
                        .filter(|(_, state)| {
                            crypto_flow_kind_supports_capability(state.kind, capability)
                        })
                    {
                        result_label = prior.lifecycle_label.join(&operation_data_label);
                        if matches!(
                            prior.kind,
                            CryptoFlowObjectKind::Sign | CryptoFlowObjectKind::Verify
                        ) {
                            // The original context binding predates secret
                            // key/message ingress. A later lifecycle error
                            // observes retained state even with public direct
                            // operands (for example update after sign).
                            operation_exception_label_override = Some(result_label.clone());
                        }
                        match capability.as_str() {
                            "builtin:CryptoObjectUpdate" | "builtin:CryptoObjectEnd" => {
                                if capability == "builtin:CryptoObjectUpdate"
                                    && prior.kind == CryptoFlowObjectKind::Hmac
                                {
                                    // bd-vw7s1: `createHmac` already cleared key
                                    // ingress at `Internal` and elevated the
                                    // handle to `Secret`. Measure `hmac.update`
                                    // ingress over the message/encoding operands
                                    // so `Internal` messages remain legal while
                                    // `Secret` messages fail `Internal` clearance;
                                    // keep `Secret` on the returned handle and
                                    // on any thrown lifecycle error.
                                    let receiver_label = inputs
                                        .last()
                                        .map(|value| value.label.clone())
                                        .unwrap_or(Label::Public);
                                    let message_data_label =
                                        join_flow_values(&inputs[..inputs.len().saturating_sub(1)]);
                                    result_label = prior
                                        .lifecycle_label
                                        .join(&receiver_label)
                                        .join(&message_data_label);
                                    operation_exception_label_override = Some(result_label.clone());
                                    operation_data_label = message_data_label;
                                    hmac_update_indexes.insert(op_index);
                                }
                                crypto_flow_states.insert(
                                    origin,
                                    CryptoFlowObjectState {
                                        kind: prior.kind,
                                        lifecycle_label: result_label.clone(),
                                    },
                                );
                                if matches!(
                                    prior.kind,
                                    CryptoFlowObjectKind::Hash
                                        | CryptoFlowObjectKind::Hmac
                                        | CryptoFlowObjectKind::Sign
                                        | CryptoFlowObjectKind::Verify
                                ) {
                                    result_origin = Some(origin);
                                } else {
                                    // bd-dign3: `cipher.update(data)` yields a
                                    // Buffer; only a supplied output encoding
                                    // (arity >= 2 beyond the receiver) yields a
                                    // string. Arity alone cannot misreport a
                                    // Buffer as text, so ambiguous forms stay
                                    // closed rather than primitive.
                                    let arguments = &inputs[..inputs.len() - 1];
                                    result_shape = if arguments.len() == 1
                                        && arguments[0].shape == FlowValueShape::Primitive
                                    {
                                        FlowValueShape::BufferObject
                                    } else {
                                        FlowValueShape::ClosedResult
                                    };
                                }
                            }
                            "builtin:CryptoObjectCopy" => {
                                if prior.kind == CryptoFlowObjectKind::Hash {
                                    crypto_flow_states.insert(
                                        op_index,
                                        CryptoFlowObjectState {
                                            kind: CryptoFlowObjectKind::Hash,
                                            lifecycle_label: result_label.clone(),
                                        },
                                    );
                                    result_origin = Some(op_index);
                                }
                            }
                            "builtin:CryptoObjectDigest" | "builtin:CryptoObjectFinal" => {
                                crypto_flow_states.insert(
                                    origin,
                                    CryptoFlowObjectState {
                                        kind: prior.kind,
                                        lifecycle_label: result_label.clone(),
                                    },
                                );
                                // bd-dign3: `digest()` / `final()` yield a
                                // Buffer; `digest('hex')` and friends yield the
                                // encoded string. Arity is authoritative here
                                // because the optional argument IS the output
                                // encoding.
                                let arguments = &inputs[..inputs.len() - 1];
                                result_shape = match arguments {
                                    [] => FlowValueShape::BufferObject,
                                    [encoding] if encoding.shape == FlowValueShape::Primitive => {
                                        FlowValueShape::Primitive
                                    }
                                    _ => FlowValueShape::ClosedResult,
                                };
                            }
                            "builtin:CryptoObjectGetAuthTag" => {
                                crypto_flow_states.insert(
                                    origin,
                                    CryptoFlowObjectState {
                                        kind: prior.kind,
                                        lifecycle_label: result_label.clone(),
                                    },
                                );
                                result_shape = FlowValueShape::BufferObject;
                            }
                            "builtin:CryptoObjectSign" | "builtin:CryptoObjectVerify" => {
                                crypto_flow_states.insert(
                                    origin,
                                    CryptoFlowObjectState {
                                        kind: prior.kind,
                                        lifecycle_label: result_label.clone(),
                                    },
                                );
                                // Inputs are popped in reverse argument order.
                                // Final signatures and verdicts retain the key
                                // and every previously supplied message label.
                                let arguments = &inputs[..inputs.len() - 1];
                                result_shape = if capability == "builtin:CryptoObjectVerify" {
                                    FlowValueShape::Primitive
                                } else {
                                    match arguments {
                                        [_key] => FlowValueShape::BufferObject,
                                        // A falsy optional encoding returns a
                                        // Buffer, while a nonempty encoding
                                        // returns text. Primitive shape alone
                                        // cannot distinguish those cases.
                                        _ => FlowValueShape::ClosedResult,
                                    }
                                };
                            }
                            "builtin:CryptoObjectSetAuthTag"
                            | "builtin:CryptoObjectSetAAD"
                            | "builtin:CryptoObjectSetAutoPadding" => {
                                crypto_flow_states.insert(
                                    origin,
                                    CryptoFlowObjectState {
                                        kind: prior.kind,
                                        lifecycle_label: result_label.clone(),
                                    },
                                );
                                result_origin = Some(origin);
                            }
                            _ => unreachable!("matched finite crypto lifecycle capability"),
                        }
                    } else {
                        // A finite lifecycle capability without its statically
                        // authenticated origin is malformed or crossed an
                        // unsupported escape. Fail high instead of treating its
                        // direct arguments as the complete exception source.
                        result_label = unknown_flow_label();
                        operation_exception_label_override = Some(unknown_flow_label());
                    }
                }
                // bd-dign3: KDF results are engine-owned Buffers at runtime.
                // Carrying the authenticated BufferObject shape routes their
                // `toString([encoding])` reads through the existing audited
                // finite-method lane instead of failing high as unknown-
                // callee calls, without vouching for anything beyond the
                // buffer itself.
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:CryptoPbkdf2Sync" | "builtin:CryptoScryptSync"
                    )
                {
                    result_shape = FlowValueShape::BufferObject;
                }
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:BufferIsBuffer"
                            | "builtin:IsConsoleIntrinsic"
                            | "builtin:StreamPreserveChunks"
                            | "builtin:StreamDeferIdleEof"
                            | "builtin:NodeBuiltinMajor"
                            | "builtin:NodeMimeParametersString"
                            | "builtin:NodeMimeParameterError"
                    )
                {
                    result_shape = FlowValueShape::Primitive;
                }
                if hostcall_is_operand_derived
                    && (capability.starts_with("builtin:instanceof:")
                        || crate::capability::constructor_guard_name(capability).is_some())
                {
                    result_shape = FlowValueShape::Primitive;
                }
                // bd-53l89 slice 2: an Ed25519 signature is an engine-owned
                // 64-byte Buffer; the verify verdict is a plain boolean. Both
                // closed shapes keep chained sign->verify calls operand-derived.
                if hostcall_is_operand_derived && capability == "builtin:CryptoSign" {
                    result_shape = FlowValueShape::BufferObject;
                }
                if hostcall_is_operand_derived && capability == "builtin:CryptoVerify" {
                    result_shape = FlowValueShape::Primitive;
                }
                // bd-dign3: hash/cipher catalogs are engine-owned arrays of
                // primitive strings, `crypto.constants` is an engine-owned
                // bag of numeric primitives, and timing-safe comparison
                // yields a boolean. All closed, all runtime-truthful.
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:CryptoGetHashes"
                            | "builtin:CryptoGetCiphers"
                            | "builtin:CryptoGetCipherInfo"
                    )
                {
                    result_shape = FlowValueShape::ClosedResult;
                }
                // `crypto.hash(algorithm, data)` returns text, and with a third
                // argument text or a Buffer.
                if hostcall_is_operand_derived && capability == "builtin:CryptoHash" {
                    result_shape = if inputs.len() <= 2 {
                        FlowValueShape::Primitive
                    } else {
                        FlowValueShape::ClosedResult
                    };
                }
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:CryptoConstants" | "builtin:ZlibConstants" | "builtin:OsConstants"
                    )
                {
                    result_shape = FlowValueShape::ConstantsObject;
                }
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:CryptoTimingSafeEqual" | "builtin:ZlibCrc32"
                    )
                {
                    result_shape = FlowValueShape::Primitive;
                }
                // bd-9vouw.19: `crypto.randomUUID()` returns a string (runtime
                // crypto_random_uuid); its Secret label is the result
                // contract. Without the primitive shape, every later finite
                // operation on the UUID (an fs path, a string method) failed
                // high to TopSecret instead of carrying the Secret operand.
                if hostcall_is_operand_derived && capability == "builtin:CryptoRandomUUID" {
                    result_shape = FlowValueShape::Primitive;
                }
                // bd-dign3 follow-up: the zlib sync family returns
                // engine-owned Buffers; the authenticated BufferObject shape
                // routes their toString/equals reads through the audited
                // finite-method lane instead of unknown-callee fail-high.
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:ZlibGzipSync"
                            | "builtin:ZlibGunzipSync"
                            | "builtin:ZlibDeflateSync"
                            | "builtin:ZlibInflateSync"
                            | "builtin:ZlibDeflateRawSync"
                            | "builtin:ZlibInflateRawSync"
                            | "builtin:ZlibUnzipSync"
                            // bd-zlib-residual-l6ev2: brotli outputs are
                            // engine-owned Buffers like their deflate
                            // siblings and need the same authenticated
                            // BufferObject shape for finite-method reads.
                            | "builtin:ZlibBrotliCompressSync"
                            | "builtin:ZlibBrotliDecompressSync"
                    )
                {
                    result_shape = FlowValueShape::BufferObject;
                }
                if matches!(
                    capability.as_str(),
                    "builtin:BufferObjectToString" | "builtin:BufferObjectReadUInt32LE"
                ) {
                    let authenticated = inputs.split_last().is_some_and(|(receiver, arguments)| {
                        receiver.shape == FlowValueShape::BufferObject
                            && arguments
                                .iter()
                                .all(|value| value.shape == FlowValueShape::Primitive)
                    });
                    if authenticated && hostcall_is_operand_derived {
                        result_shape = FlowValueShape::Primitive;
                    } else {
                        // Hand-authored or malformed IR must not be able to
                        // manufacture the source-level Buffer proof.
                        result_label = unknown_flow_label();
                        result_shape = FlowValueShape::Unknown;
                        operation_exception_label_override = Some(unknown_flow_label());
                    }
                }
                // bd-dign3 follow-up: `buf.equals(other)` yields a boolean
                // derived from both operands' bytes. Authenticated receivers
                // with closed operands are finite; anything else keeps the
                // fail-high contract.
                if capability == "builtin:BufferObjectEquals" {
                    let authenticated = inputs.split_last().is_some_and(|(receiver, arguments)| {
                        receiver.shape == FlowValueShape::BufferObject
                            && !arguments.is_empty()
                            && arguments.iter().all(|value| value.shape.is_closed())
                    });
                    if authenticated && hostcall_is_operand_derived {
                        result_shape = FlowValueShape::Primitive;
                    } else {
                        result_label = unknown_flow_label();
                        result_shape = FlowValueShape::Unknown;
                        operation_exception_label_override = Some(unknown_flow_label());
                    }
                }
                if hostcall_is_operand_derived
                    && capability == "builtin:RequireObjectCoercible"
                    && let [input] = inputs.as_slice()
                {
                    result_shape = input.shape;
                    result_origin = input.crypto_origin;
                }
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:BufferFrom" | "builtin:BufferAlloc"
                    )
                {
                    result_shape = FlowValueShape::BufferObject;
                }
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:BufferAllocUnsafe"
                            | "builtin:BufferAllocUnsafeSlow"
                            | "builtin:BufferOf"
                            | "builtin:BufferConcat"
                            // bd-dign3: an engine-owned zero-filled ArrayBuffer
                            // is a closed aggregate of primitive bytes, same as
                            // its typed-array views; leaving it Unknown made the
                            // crypto lifecycle exception contract fail high on
                            // valid binary-like inputs.
                            | "builtin:ArrayBuffer"
                            | "builtin:ArrayFrom"
                            | "builtin:Uint8Array"
                            | "builtin:Int32Array"
                            | "builtin:Uint32Array"
                            | "builtin:Int8Array"
                            | "builtin:Uint8ClampedArray"
                            | "builtin:Int16Array"
                            | "builtin:Uint16Array"
                            | "builtin:Float32Array"
                            | "builtin:Float64Array"
                            | "builtin:BigInt64Array"
                            | "builtin:BigUint64Array"
                            | "builtin:DataView"
                    )
                {
                    result_shape = FlowValueShape::ClosedResult;
                }
                if hostcall_is_operand_derived && capability == "builtin:ObjectKeys" {
                    result_shape = FlowValueShape::OwnKeyArray;
                }
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:NetCreateServer"
                            | "builtin:NetConnect"
                            | "builtin:NetCreateConnection"
                            | "builtin:NetServerAddress"
                            | "builtin:HttpCreateServer"
                            | "builtin:HttpGet"
                            | "builtin:HttpRequest"
                            | "builtin:HttpsGet"
                            | "builtin:HttpsRequest"
                            | "builtin:TlsCreateServer"
                            | "builtin:TlsConnect"
                            | "builtin:TlsCreateSecureContext"
                    )
                {
                    // bd-dmnqx / bd-jux2l: constructed net/tls server/socket
                    // (and the TLS secure-context handle) are engine-owned
                    // data aggregates.
                    result_shape = FlowValueShape::FreshAggregate;
                }
                if hostcall_is_operand_derived
                    && matches!(
                        capability.as_str(),
                        "builtin:TlsGetCiphers"
                            | "builtin:TlsRootCertificates"
                            | "builtin:TlsCheckServerIdentity"
                    )
                {
                    result_shape = FlowValueShape::ClosedResult;
                }
                if hostcall_is_operand_derived && capability == "builtin:ArrayIsArrayFunction" {
                    result_shape = FlowValueShape::ArrayIsArrayFunction;
                }
                if hostcall_is_operand_derived && capability == "builtin:EventEmitterConstructorRef"
                {
                    result_shape = FlowValueShape::EventEmitterConstructor;
                }
                // bd-zco6t: finite fd-lifecycle results are closed primitives.
                // Every operand-derived `fs:write` hostcall yields a primitive
                // (openSync's numeric fd, writeSync's byte count, and the
                // undefined of writeFileSync/append/mkdir/closeSync/fsyncSync
                // and friends), so the fd a later writeSync/readSync consumes
                // is a CLOSED input and those calls stay operand-derived —
                // preserving unrelated Buffer proofs instead of poisoning
                // them. `fs:read` stays Unknown-shaped EXCEPT the fd-based
                // read_fd form, whose JS value is the byte count (the Buffer
                // is mutated in place); a no-encoding readFileSync returns a
                // Buffer the static layer deliberately does not vouch for.
                if hostcall_is_operand_derived && capability == "fs:write" {
                    result_shape = FlowValueShape::Primitive;
                }
                if hostcall_is_operand_derived
                    && capability == "fs:read"
                    && inputs
                        .first()
                        .and_then(|discriminator| discriminator.fs_operation)
                        == Some(FsOperation::ReadFd)
                {
                    result_shape = FlowValueShape::Primitive;
                }
                // bd-zco6t: `String(x)` always evaluates to a primitive
                // string regardless of its input — the shape is a value-kind
                // truth, not a finiteness claim. The result LABEL still joins
                // the input's provenance, and a non-operand-derived
                // invocation keeps its fail-high exception contract and the
                if hostcall_is_operand_derived && capability == "builtin:QuerystringParse" {
                    result_shape = FlowValueShape::FreshAggregate;
                }
                // bd-qmy52: `os` pure-compute accessors that return aggregate
                // structures are engine-owned fresh arrays/objects; summarize
                // them so chained Array.prototype operations stay finite.
                if matches!(capability.as_str(), "builtin:OsLoadavg" | "builtin:OsCpus") {
                    result_shape = FlowValueShape::FreshArray;
                } else if capability == "builtin:OsNetworkInterfaces" {
                    result_shape = FlowValueShape::FreshAggregate;
                }
                // not opened up — only the catch observation
                // `String(error).includes(...)` gains a primitive receiver.
                if capability == "builtin:String" {
                    result_shape = FlowValueShape::Primitive;
                }
                if hostcall_is_operand_derived && capability == "builtin:QuerystringStringify" {
                    result_shape = FlowValueShape::Primitive;
                }
                // bd-pafik: authenticated stream construction and promise-
                // pipeline rejection provenance.
                let mut result_stream = None;
                match capability.as_str() {
                    // `Readable.from(iterable)` executes no user callbacks:
                    // its rejection sources are engine failures and the
                    // iterable's own data.
                    "builtin:StreamReadableFrom" => {
                        stream_states.insert(
                            op_index,
                            StreamCallbackSummary::Supported(
                                Label::Internal.join(&operation_data_label),
                            ),
                        );
                        result_stream = Some(StreamFlowInfo::Stream { origin: op_index });
                    }
                    "builtin:StreamReadable"
                    | "builtin:StreamWritable"
                    | "builtin:StreamTransform"
                    | "builtin:StreamPassThrough" => {
                        let summary = stream_constructor_summary(&inputs, &operation_data_label);
                        if let StreamCallbackSummary::Supported(bound) = &summary {
                            // The authenticated callback-error bound is also
                            // the constructed stream VALUE's provenance: the
                            // constructor consumes only the options object,
                            // and the raw JoinInputs label carries the
                            // bd-qjh7y fail-high return summary of the
                            // callback function value.
                            result_label = bound.clone();
                        }
                        stream_states.insert(op_index, summary);
                        result_stream = Some(StreamFlowInfo::Stream { origin: op_index });
                    }
                    "builtin:StreamPromisesPipeline" => {
                        // The pipeline can reject with (a) its own validation
                        // and engine failures, (b) any stage's data, and (c)
                        // anything a stage callback throws / reports via
                        // `callback(error)` / rejects with. All three are
                        // bounded only when EVERY stage is an authenticated
                        // stream whose callback summary is supported; any
                        // unknown stage keeps the fail-high default.
                        if let Some(rejection) = stream_pipeline_rejection(&inputs, &stream_states)
                        {
                            pipeline_rejections.insert(op_index, rejection.clone());
                            result_stream =
                                Some(StreamFlowInfo::PipelinePromise { origin: op_index });
                            // The settlement value and the synchronous throw
                            // path are both bounded by the rejection summary.
                            result_label = rejection.clone();
                            operation_exception_is_operand_derived = true;
                            operation_exception_label_override = Some(rejection);
                        }
                    }
                    _ => {}
                }
                let mut result =
                    fresh_crypto_flow_value(result_label, result_origin, &mut next_identity);
                result.shape = result_shape;
                result.stream = result_stream;
                if result_shape != FlowValueShape::Primitive {
                    if matches!(
                        capability.as_str(),
                        "builtin:Proxy"
                            | "builtin:ProxyRevocable"
                            | "builtin:RequireObjectCoercible"
                            // Views and Buffers constructed over an existing
                            // ArrayBuffer/view share backing bytes, so mutating
                            // a view through one closure must taint the backing
                            // cell (and vice versa) across sibling closures.
                            | "builtin:BufferFrom"
                            | "builtin:DataView"
                            | "builtin:Uint8Array"
                            | "builtin:Int8Array"
                            | "builtin:Uint8ClampedArray"
                            | "builtin:Int16Array"
                            | "builtin:Uint16Array"
                            | "builtin:Int32Array"
                            | "builtin:Uint32Array"
                            | "builtin:Float32Array"
                            | "builtin:Float64Array"
                            | "builtin:BigInt64Array"
                            | "builtin:BigUint64Array"
                    ) {
                        for input in &inputs {
                            if input.shape != FlowValueShape::Primitive {
                                result
                                    .origin_cells
                                    .extend(input.origin_cells.iter().copied());
                                result
                                    .contained_cells
                                    .extend(input.contained_cells.iter().copied());
                            }
                        }
                    } else if hostcall_mutation_kind(capability) != HostcallMutationKind::ReadOnly
                        || matches!(
                            capability.as_str(),
                            "builtin:ArrayFrom"
                                | "builtin:ObjectCreate"
                                | "builtin:ObjectGetPrototypeOf"
                                | "builtin:ReflectGet"
                                | "builtin:ReflectGetPrototypeOf"
                                | "builtin:WeakRef"
                                | "builtin:WeakRefDeref"
                        )
                    {
                        for input in &inputs {
                            if input.shape != FlowValueShape::Primitive {
                                result.contained_cells.extend(flow_value_all_cells(input));
                            }
                        }
                    }
                    result.opaque_external = is_opaque_loader || any_input_opaque;
                    result.is_global_root = capability.starts_with("builtin:Native")
                        || matches!(
                            capability.as_str(),
                            "builtin:ObjectGetPrototypeOf"
                                | "builtin:ReflectGetPrototypeOf"
                                | "builtin:SloppyThis"
                                | "builtin:ReflectGet"
                                | "builtin:ObjectGetOwnPropertyDescriptor"
                                | "builtin:ObjectGetOwnPropertyDescriptors"
                                | "builtin:EventEmitterConstructorRef"
                        )
                        || (matches!(
                            capability.as_str(),
                            "builtin:Proxy"
                                | "builtin:ProxyRevocable"
                                | "builtin:RequireObjectCoercible"
                                | "builtin:ObjectValues"
                                | "builtin:ObjectEntries"
                        ) && inputs.iter().any(|value| value.is_global_root));
                }
                if capability == "builtin:IsConsoleIntrinsic"
                    && !*env.global_surface_mutated
                    && inputs.len() == 2
                    && inputs[1].shape == FlowValueShape::ConsoleIntrinsicMethod
                    && inputs[0].shape == FlowValueShape::Primitive
                {
                    last_pristine_console_guard_identity = Some(result.identity);
                }
                value_stack.push(result);
                operation_data_label
            }
        };
        let exception_input_label = operation_exception_label_override
            .as_ref()
            .unwrap_or(&inferred);
        if let Some(exception_label) = ir1_exception_flow_label(
            op.inner(),
            exception_input_label,
            operation_exception_is_operand_derived,
            operation_exception_is_event_emitter_error,
        ) {
            // The runtime routes an exception to the innermost active handler.
            // An enclosing handler is tainted only if the inner handler later
            // rethrows while the enclosing protected region remains active.
            if let Some(catch_label) = active_catch_regions.last() {
                let Some(entry) = catch_entry_labels.get_mut(catch_label) else {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "active catch region is missing its flow label",
                    });
                };
                *entry = entry.join(&exception_label);
            }
        }
        inferred_labels.push(inferred);
    }

    Ok((
        inferred_labels,
        bindings_changed,
        catch_entry_store_indexes,
        hmac_update_indexes,
    ))
}

/// Sound upper bound on every IFC label a value, thrown exception, binding,
/// or catch parameter can carry while this lowering unit executes
/// (bd-9vouw.1).
///
/// The flow simulation fails high (`TopSecret`) wherever it cannot summarize
/// provenance: unsummarized callees, unaudited method calls, guest-throwable
/// operations. That is sound but made ordinary programs with no sensitive
/// source at all unrunnable (`console.log(Math.max(1, 2))`, closure calls,
/// recursion). Fail-high only has to cover information that could actually
/// exist, and every label above the simulator's engine floors enters a
/// program through one of the operations enumerated here:
///
/// - HostCall results, via the shared result contract registry;
/// - HostCall exceptions that can carry host-originated data (provider-backed
///   authorities under unauthenticated provenance, native crypto failures);
/// - code this IR does not contain (`ImportModule`, `module:require`,
///   `module:import`), which may perform its own effects.
///
/// Literals are Public: a literal's text is program code, not evidence that
/// it holds a secret (bd-9vouw.19); only a legacy `hostcall<"cap"> payload`
/// marker models a labeled argument (see [`infer_data_label_for_op`]). Every
/// other operation computes from its operands or from engine-owned state at
/// or below `Internal`. Function bodies are embedded as `body_ops`
/// and are walked recursively. Runtime-compiled `Function` source is lowered
/// again under the same deny-all ambient-authority policy (eval, env, and
/// ambient require stay denied), which is the same trust assumption the
/// simulation already makes when it summarizes `FunctionConstructor` results.
///
/// Clamping every annotation to this bound therefore cannot admit a flow of
/// information that the program is able to hold. Programs that do touch a
/// sensitive source keep today's per-operation precision below the bound.
pub(super) fn ir2_ops_contain_try_begin(ops: &[Ir2Op]) -> bool {
    fn ir1_op_contains_try_begin(op: &Ir1Op) -> bool {
        match op {
            Ir1Op::BeginTry { .. } => true,
            Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
                body_ops.iter().any(ir1_op_contains_try_begin)
            }
            _ => false,
        }
    }
    ops.iter().any(|op| ir1_op_contains_try_begin(&op.inner))
}

#[derive(Clone, Copy)]
struct CeilingScanFlags {
    bounded_imports: bool,
    allow_legacy_string_hostcall_markers: bool,
    has_try_begin: bool,
    op_catchable: bool,
}

pub(super) fn ir2_flow_label_ceiling(
    ops: &[Ir2Op],
    host_io_exception_provenance: HostIoExceptionProvenance,
) -> Label {
    ir2_flow_label_ceiling_with_legacy_markers(ops, host_io_exception_provenance, true)
}

pub(super) fn ir2_flow_label_ceiling_with_legacy_markers(
    ops: &[Ir2Op],
    host_io_exception_provenance: HostIoExceptionProvenance,
    allow_legacy_string_hostcall_markers: bool,
) -> Label {
    let bounded_imports = ops_assume_bounded_imports(ops);
    ir2_flow_label_ceiling_impl(
        ops,
        host_io_exception_provenance,
        allow_legacy_string_hostcall_markers,
        bounded_imports,
    )
}

fn ir2_flow_label_ceiling_impl(
    ops: &[Ir2Op],
    host_io_exception_provenance: HostIoExceptionProvenance,
    allow_legacy_string_hostcall_markers: bool,
    bounded_imports: bool,
) -> Label {
    let has_try_begin = ir2_ops_contain_try_begin(ops);
    // Top-level code sits at the bottom of the call stack: a `BeginTry` inside
    // a nested function (such as an inlined pure module like `util`) can never
    // catch an exception thrown by a top-level op outside any top-level catch
    // region (bd-9vouw.128). Fail closed to `has_try_begin` if catch regions
    // are malformed.
    let top_level_catch_events = ir2_catch_region_events(ops).ok();
    let mut active_top_level_catch_regions = Vec::<u32>::new();
    let mut top_level_catch_malformed = top_level_catch_events.is_none();
    let mut ceiling = Label::Internal;
    let mut prev_op: Option<&Ir1Op> = None;
    for (op_index, op) in ops.iter().enumerate() {
        if !top_level_catch_malformed
            && let Some((starts, ends, _)) = top_level_catch_events.as_ref()
        {
            if let Some(ending) = ends.get(&op_index) {
                for catch_label in ending {
                    if active_top_level_catch_regions.pop().as_ref() != Some(catch_label) {
                        top_level_catch_malformed = true;
                        break;
                    }
                }
            }
            if !top_level_catch_malformed && let Some(starting) = starts.get(&op_index) {
                active_top_level_catch_regions.extend(starting.iter().copied());
            }
        }
        let op_catchable = if top_level_catch_malformed {
            has_try_begin
        } else {
            !active_top_level_catch_regions.is_empty()
        };
        let op_allow_legacy = if matches!(&op.inner, Ir1Op::LoadLiteral { .. }) {
            allow_legacy_string_hostcall_markers && op.effect == EffectBoundary::HostcallEffect
        } else {
            allow_legacy_string_hostcall_markers
        };
        accumulate_ir1_flow_label_ceiling(
            &op.inner,
            prev_op,
            host_io_exception_provenance,
            CeilingScanFlags {
                bounded_imports,
                allow_legacy_string_hostcall_markers: op_allow_legacy,
                has_try_begin,
                op_catchable,
            },
            &mut ceiling,
        );
        prev_op = Some(&op.inner);
    }
    ceiling
}

fn accumulate_ir1_flow_label_ceiling(
    op: &Ir1Op,
    prev_op: Option<&Ir1Op>,
    host_io_exception_provenance: HostIoExceptionProvenance,
    flags: CeilingScanFlags,
    ceiling: &mut Label,
) {
    if *ceiling == Label::TopSecret {
        return;
    }
    let contribution = match op {
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            let mut inner_prev: Option<&Ir1Op> = None;
            let nested_flags = CeilingScanFlags {
                op_catchable: flags.has_try_begin,
                ..flags
            };
            for inner in body_ops {
                // Any `try` in the unit could dynamically enclose a call into a
                // nested function, so nested ops conservatively use `has_try_begin`.
                accumulate_ir1_flow_label_ceiling(
                    inner,
                    inner_prev,
                    host_io_exception_provenance,
                    nested_flags,
                    ceiling,
                );
                inner_prev = Some(inner);
            }
            return;
        }
        // Only a legacy hostcall marker literal can carry a label above Public.
        Ir1Op::LoadLiteral { .. } => {
            if flags.allow_legacy_string_hostcall_markers {
                infer_data_label_for_op(op, &BTreeMap::new(), Label::Public)
            } else {
                Label::Public
            }
        }
        // Loading a module runs code this IR does not contain, unless the unit
        // is bounded (bd-j8f7q) and the module is a local file or a package,
        // whose own ceiling the interpreter checks against the bound before
        // running it.
        Ir1Op::ImportModule { specifier, .. }
            if flags.bounded_imports
                && specifier.as_str().is_some_and(is_bounded_import_specifier) =>
        {
            IFC_BOUNDED_IMPORT_LABEL
        }
        Ir1Op::ImportModule { .. } => Label::TopSecret,
        // An ImportCall's namespace is bounded like a static import's: in a
        // bounded unit the interpreter checks whichever module it loads.
        Ir1Op::HostCall { capability, .. }
            if flags.bounded_imports
                && capability == crate::capability::DYNAMIC_IMPORT_CAPABILITY =>
        {
            IFC_BOUNDED_IMPORT_LABEL
        }
        Ir1Op::HostCall {
            capability,
            arg_count,
        } if !flags.has_try_begin
            && matches!(
                capability.as_str(),
                "builtin:CryptoRandomBytes" | "builtin:CryptoRandomInt"
            )
            && *arg_count >= 2
            && matches!(prev_op, Some(Ir1Op::CreateFunction { .. })) =>
        {
            Label::Public
        }
        Ir1Op::HostCall { capability, .. } => hostcall_flow_label_ceiling(
            capability,
            host_io_exception_provenance,
            flags.op_catchable,
        ),
        Ir1Op::LoadBinding { .. }
        | Ir1Op::LoadName { .. }
        | Ir1Op::ResolveNameStatus { .. }
        | Ir1Op::DeleteName { .. }
        | Ir1Op::StoreBinding { .. }
        | Ir1Op::PutName { .. }
        | Ir1Op::PutNameWithStatus { .. }
        | Ir1Op::InitializeBinding { .. }
        | Ir1Op::CreatePerIterationBinding { .. }
        | Ir1Op::Call { .. }
        | Ir1Op::CallMethod { .. }
        | Ir1Op::ConstructSuper { .. }
        | Ir1Op::RegisterDerivedConstructor { .. }
        | Ir1Op::Return
        | Ir1Op::ExportBinding { .. }
        | Ir1Op::Await
        | Ir1Op::Yield { .. }
        | Ir1Op::Nop
        | Ir1Op::BinaryOp { .. }
        | Ir1Op::UnaryOp { .. }
        | Ir1Op::AssignOp { .. }
        | Ir1Op::Label { .. }
        | Ir1Op::Jump { .. }
        | Ir1Op::JumpIfFalsy { .. }
        | Ir1Op::JumpIfFalsyConsume { .. }
        | Ir1Op::JumpIfTruthy { .. }
        | Ir1Op::JumpIfNullish { .. }
        | Ir1Op::GetProperty { .. }
        | Ir1Op::SetProperty { .. }
        | Ir1Op::DefineAccessor { .. }
        | Ir1Op::DefineMethod { .. }
        | Ir1Op::DeleteProperty { .. }
        | Ir1Op::NewArray { .. }
        | Ir1Op::NewObject { .. }
        | Ir1Op::ArrayPush
        | Ir1Op::ArraySlice
        | Ir1Op::SpreadIntoArray
        | Ir1Op::SpreadIntoObject
        | Ir1Op::Throw
        | Ir1Op::LoadThis
        | Ir1Op::LoadNewTarget
        | Ir1Op::LoadSuper
        | Ir1Op::BeginTry { .. }
        | Ir1Op::EndTry
        | Ir1Op::EnterFinally
        | Ir1Op::EndFinally
        | Ir1Op::DiscardAbruptCompletion
        | Ir1Op::Pop
        | Ir1Op::Discard
        | Ir1Op::ForInInit
        | Ir1Op::ForInNext { .. }
        | Ir1Op::ForOfInit
        | Ir1Op::ForOfNext { .. }
        | Ir1Op::IteratorClose { .. }
        | Ir1Op::Construct { .. }
        | Ir1Op::TemplateLiteral { .. } => return,
    };
    *ceiling = ceiling.join(&contribution);
}

/// Highest label one HostCall can introduce: its result contract applied to
/// public operands, joined with whatever its exceptional completion can carry
/// from outside the program.
pub(super) fn hostcall_flow_label_ceiling(
    capability: &str,
    host_io_exception_provenance: HostIoExceptionProvenance,
    has_try_begin: bool,
) -> Label {
    use crate::capability::{RuntimeCapability, hostcall_registry_row};

    let capability =
        crate::capability::authenticated_apply_hostcall_target(capability).unwrap_or(capability);

    // Loading a module executes code this IR does not contain.
    if matches!(
        capability,
        "module:require"
            | "module:import"
            | "module.import"
            | "module_load"
            | crate::capability::DYNAMIC_IMPORT_CAPABILITY
    ) {
        return Label::TopSecret;
    }
    let Some(row) = hostcall_registry_row(capability) else {
        return Label::TopSecret;
    };
    let result_label = row.result_contract.result_label(&Label::Public, None);
    // Entropy/keygen crypto hostcalls (`result_label > Label::Internal`) raise
    // the module ceiling regardless of try/catch. Among deterministic crypto
    // hostcalls, only lifecycle `builtin:CryptoObject*` calls can rethrow a
    // fail-high TopSecret exception at runtime (on forged/wrong-kind receivers
    // or unclosed buffers), and only when dynamically catchable (bd-9vouw.128).
    if (result_label > Label::Internal && capability.starts_with("builtin:Crypto"))
        || (has_try_begin && capability.starts_with("builtin:CryptoObject"))
    {
        return Label::TopSecret;
    }
    let exception_label = match row.authority {
        None
        | Some(
            RuntimeCapability::Console
            | RuntimeCapability::Timer
            | RuntimeCapability::Builtin
            | RuntimeCapability::VmDispatch
            | RuntimeCapability::GcInvoke
            | RuntimeCapability::IrLowering
            | RuntimeCapability::HeapAllocate
            | RuntimeCapability::EvidenceEmit
            | RuntimeCapability::DecisionInvoke
            | RuntimeCapability::IdempotencyDerive,
        ) => Label::Internal,
        Some(_) => match host_io_exception_provenance {
            HostIoExceptionProvenance::ProviderInternal => Label::Internal,
            HostIoExceptionProvenance::Unknown => Label::TopSecret,
        },
    };
    result_label.join(&exception_label)
}

pub(super) const MAX_FLOW_INFERENCE_PASSES: usize = 16;

/// Def-use lists for both sparse solvers. Most values have only one user.
/// A head index per node and a single edge arena avoid a heap allocation
/// for each such value. Edges may be visited in either order because each
/// flood carries one fixed label.
#[derive(Default)]
struct FlowUsers {
    heads: Vec<usize>,
    edges: Vec<(usize, usize)>,
}

impl FlowUsers {
    const END: usize = usize::MAX;

    fn add_node(&mut self) {
        self.heads.push(Self::END);
    }

    fn connect(&mut self, source: usize, user: usize) {
        let next = std::mem::replace(&mut self.heads[source], self.edges.len());
        self.edges.push((user, next));
    }

    fn propagate(&self, labels: &mut [Label]) -> usize {
        debug_assert_eq!(labels.len(), self.heads.len());
        // A join-only node's solution is the greatest source label that
        // reaches it. Flood sources in descending order so even a cycle
        // settles on its first visit. Use linear buckets for the named
        // lattice. Custom labels require the full Ord tie-break by name.
        let mut named: [Vec<usize>; 4] = Default::default();
        let mut ordered = Vec::new();
        for (node, label) in labels.iter().enumerate() {
            match label {
                Label::Public => {}
                Label::TopSecret => named[0].push(node),
                Label::Secret => named[1].push(node),
                Label::Confidential => named[2].push(node),
                Label::Internal => named[3].push(node),
                Label::Custom { .. } => ordered.push(node),
            }
        }
        if !ordered.is_empty() {
            for group in &mut named {
                ordered.append(group);
            }
            ordered.sort_unstable_by(|&a, &b| labels[b].cmp(&labels[a]).then(a.cmp(&b)));
        }
        let mut pending = Vec::new();
        let mut reached = vec![false; labels.len()];
        let mut relaxations = 0;
        for seed in named.into_iter().flatten().chain(ordered) {
            if reached[seed] {
                continue;
            }
            reached[seed] = true;
            pending.push(seed);
            while let Some(node) = pending.pop() {
                let mut edge = self.heads[node];
                while edge != Self::END {
                    let (user, next) = self.edges[edge];
                    relaxations += 1;
                    if !reached[user] {
                        reached[user] = true;
                        labels[user] = labels[seed].clone();
                        pending.push(user);
                    }
                    edge = next;
                }
            }
        }
        debug_assert!(relaxations <= self.edges.len());
        if let Some(mut stats) = SPARSE_FLOW_STATS.get() {
            stats.graphs += 1;
            stats.nodes += labels.len();
            stats.edges += self.edges.len();
            stats.largest_graph_edges = stats.largest_graph_edges.max(self.edges.len());
            stats.relaxations += relaxations;
            SPARSE_FLOW_STATS.set(Some(stats));
        }
        relaxations
    }
}

/// Exact join constraints for flat scalar dataflow. This is an escape from
/// the bounded rescanning algorithm, not a replacement for the shape-, heap-,
/// closure-, and exception-aware simulator. Unsupported operations retain the
/// ordinary pass limit. Programs that stabilize in the first two passes
/// pay no graph construction cost.
///
/// Binding nodes accumulate stores; operation nodes represent stack values.
/// Every admitted transfer is a join of its inputs and a constant label. The
/// general simulator seeds the graph before propagation: an unresolved read's
/// `Internal` floor can already have tainted a different binding on an earlier
/// pass, and that historical taint must not be lost by solving from `Public`.
struct ScalarFlowGraph {
    labels: Vec<Label>,
    users: FlowUsers,
    bindings: BTreeMap<BindingId, usize>,
}

impl ScalarFlowGraph {
    fn binding_node(&mut self, binding_id: BindingId) -> usize {
        if let Some(&node) = self.bindings.get(&binding_id) {
            return node;
        }
        let node = self.labels.len();
        self.labels.push(Label::Public);
        self.users.add_node();
        self.bindings.insert(binding_id, node);
        node
    }

    fn build(ops: &[Ir2Op], allow_legacy_string_hostcall_markers: bool) -> Option<Self> {
        let mut graph = Self {
            labels: vec![Label::Public; ops.len()],
            users: FlowUsers {
                heads: vec![FlowUsers::END; ops.len()],
                edges: Vec::new(),
            },
            bindings: BTreeMap::new(),
        };
        let mut stack = Vec::<usize>::new();
        for (index, op) in ops.iter().enumerate() {
            match &op.inner {
                Ir1Op::LoadLiteral { .. } => {
                    if allow_legacy_string_hostcall_markers {
                        graph.labels[index] =
                            infer_data_label_for_op(&op.inner, &BTreeMap::new(), Label::Public);
                    }
                    stack.push(index);
                }
                Ir1Op::LoadBinding { binding_id } => {
                    let binding = graph.binding_node(*binding_id);
                    graph.users.connect(binding, index);
                    stack.push(index);
                }
                Ir1Op::StoreBinding { binding_id } | Ir1Op::InitializeBinding { binding_id } => {
                    let input = stack.pop()?;
                    let binding = graph.binding_node(*binding_id);
                    graph.users.connect(input, index);
                    graph.users.connect(index, binding);
                    stack.push(index);
                }
                Ir1Op::CreatePerIterationBinding { binding_id, .. } => {
                    let binding = graph.binding_node(*binding_id);
                    graph.users.connect(binding, index);
                }
                Ir1Op::BinaryOp { operator } => {
                    if matches!(
                        operator,
                        BinaryOperator::LogicalAnd
                            | BinaryOperator::LogicalOr
                            | BinaryOperator::NullishCoalescing
                    ) {
                        return None;
                    }
                    let right = stack.pop()?;
                    let left = stack.pop()?;
                    graph.users.connect(right, index);
                    graph.users.connect(left, index);
                    stack.push(index);
                }
                Ir1Op::UnaryOp { operator } => {
                    if matches!(
                        operator,
                        UnaryOperator::Delete | UnaryOperator::StrictDelete
                    ) {
                        return None;
                    }
                    let input = stack.pop()?;
                    graph.users.connect(input, index);
                    stack.push(index);
                }
                Ir1Op::AssignOp {
                    binding_id,
                    operator,
                    ..
                } => {
                    if matches!(
                        operator,
                        AssignmentOperator::LogicalAndAssign
                            | AssignmentOperator::LogicalOrAssign
                            | AssignmentOperator::NullishCoalescingAssign
                    ) {
                        return None;
                    }
                    let input = stack.pop()?;
                    let binding = graph.binding_node(*binding_id);
                    graph.users.connect(input, index);
                    if !matches!(operator, AssignmentOperator::Assign) {
                        graph.users.connect(binding, index);
                    }
                    graph.users.connect(index, binding);
                    stack.push(index);
                }
                Ir1Op::Nop | Ir1Op::ExportBinding { .. } | Ir1Op::JumpIfFalsy { .. } => {
                    graph.users.connect(*stack.last()?, index);
                }
                Ir1Op::Pop
                | Ir1Op::Discard
                | Ir1Op::Throw
                | Ir1Op::JumpIfFalsyConsume { .. }
                | Ir1Op::JumpIfTruthy { .. }
                | Ir1Op::JumpIfNullish { .. } => {
                    graph.users.connect(stack.pop()?, index);
                }
                Ir1Op::Return => {
                    if index + 1 == ops.len() {
                        if let Some(&input) = stack.last() {
                            graph.users.connect(input, index);
                        }
                    } else {
                        graph.users.connect(stack.pop()?, index);
                    }
                }
                Ir1Op::Label { .. } | Ir1Op::Jump { .. } => {}
                Ir1Op::TemplateLiteral { quasi_count } => {
                    let count = if *quasi_count == 0 {
                        0
                    } else {
                        (*quasi_count as usize).checked_mul(2)?.checked_sub(1)?
                    };
                    for _ in 0..count {
                        graph.users.connect(stack.pop()?, index);
                    }
                    stack.push(index);
                }
                // These exact routes have only the shared result-contract
                // transfer. No callbacks, crypto lifecycle state, stream
                // summaries, dynamic delegation, or authenticated releases
                // are admitted here. Their operation annotations are still
                // produced by the general simulator, including sink checks.
                Ir1Op::HostCall {
                    capability,
                    arg_count,
                } if matches!(
                    capability.as_str(),
                    "random_read"
                        | "env:read"
                        | crate::capability::ENV_MODE_READ_CAPABILITY
                        | crate::capability::ENV_MODE_HAS_CAPABILITY
                        | crate::capability::ENV_SETTING_READ_CAPABILITY
                        | crate::capability::ENV_SETTING_HAS_CAPABILITY
                        | "console:log"
                        | "console:error"
                        | "console:warn"
                        | "console:info"
                        | "builtin:ConsoleLog"
                        | "builtin:ConsoleError"
                        | "builtin:ConsoleWarn"
                        | "builtin:ConsoleInfo"
                ) =>
                {
                    use crate::capability::HostcallResultContract;
                    graph.labels[index] = match hostcall_result_contract(capability) {
                        HostcallResultContract::JoinInputs => Label::Public,
                        HostcallResultContract::SourceFloor(floor) => floor,
                        // A future registry change must not silently turn a
                        // release, delegation, or fail-high result into a join.
                        _ => return None,
                    };
                    for _ in 0..*arg_count {
                        graph.users.connect(stack.pop()?, index);
                    }
                    stack.push(index);
                }
                _ => return None,
            }
        }
        Some(graph)
    }

    fn propagate(mut self, cell_labels: &mut CellLabels) {
        for (&binding_id, &node) in &self.bindings {
            self.labels[node] = cell_labels
                .get(&(0, binding_id))
                .cloned()
                .unwrap_or(Label::Internal);
        }
        self.users.propagate(&mut self.labels);
        for (binding_id, node) in self.bindings {
            // A read-only unresolved binding must remain absent. Every
            // written binding is already present after the simulator's seed
            // passes; no speculative binding is introduced by the solver.
            if let Some(label) = cell_labels.get_mut(&(0, binding_id)) {
                *label = label.join(&self.labels[node]);
            }
        }
    }
}

/// Sparse monotone def-use graph over canonical `(scope_index, binding_id)`
/// cells across root and nested scopes (`RC-1210-5A`).
///
/// Unlike [`ScalarFlowGraph`], this graph tolerates arbitrary non-scalar ops
/// (`DeclareFunction`, `CreateFunction`, `Call`, `GetProperty`, etc.) by
/// tracking opaque stack slots as `None` (and clearing the expression stack on
/// any unrecognized op). Every edge added is a strict subset of the exact
/// monotone join transitions executed by `simulate_ir2_flow_labels_inner`, so
/// descending-label flooding is guaranteed to stay at or below the least fixed
/// point while collapsing arbitrarily long reverse binding/capture chains in
/// `O(V log V + V + E)` time.
struct DirectBindingFlowGraph {
    labels: Vec<Label>,
    users: FlowUsers,
    cells: BTreeMap<CanonicalCell, usize>,
}

impl DirectBindingFlowGraph {
    fn new() -> Self {
        Self {
            labels: Vec::new(),
            users: FlowUsers::default(),
            cells: BTreeMap::new(),
        }
    }

    fn alloc_op_node(&mut self) -> usize {
        let node = self.labels.len();
        self.labels.push(Label::Public);
        self.users.add_node();
        node
    }

    fn cell_node(&mut self, cell: CanonicalCell) -> usize {
        if let Some(&node) = self.cells.get(&cell) {
            return node;
        }
        let node = self.labels.len();
        self.labels.push(Label::Public);
        self.users.add_node();
        self.cells.insert(cell, node);
        node
    }

    fn resolve_cell(
        scope_index: usize,
        capture_map: Option<&BTreeMap<BindingId, CanonicalCell>>,
        binding_id: BindingId,
    ) -> CanonicalCell {
        capture_map
            .and_then(|map| map.get(&binding_id).copied())
            .unwrap_or((scope_index, binding_id))
    }

    fn add_scope_ops<O: FlowOp>(
        &mut self,
        ops: &[O],
        scope_index: usize,
        capture_map: Option<&BTreeMap<BindingId, CanonicalCell>>,
    ) {
        let mut stack: Vec<Option<usize>> = Vec::new();
        for op in ops {
            match op.inner() {
                Ir1Op::LoadLiteral { .. } => {
                    stack.push(None);
                }
                Ir1Op::LoadBinding { binding_id } => {
                    let cell = Self::resolve_cell(scope_index, capture_map, *binding_id);
                    let node = self.cell_node(cell);
                    stack.push(Some(node));
                }
                Ir1Op::StoreBinding { binding_id } | Ir1Op::InitializeBinding { binding_id } => {
                    let Some(input) = stack.pop() else {
                        stack.clear();
                        continue;
                    };
                    let cell = Self::resolve_cell(scope_index, capture_map, *binding_id);
                    let dst = self.cell_node(cell);
                    if let Some(src) = input {
                        self.users.connect(src, dst);
                    }
                    // `simulate_ir2_flow_labels_inner` pushes the stored RHS
                    // `value` (not the binding's accumulated cell), so preserve
                    // `input` on the expression stack to avoid spurious
                    // over-tainting on `y = (x = public_val)` after `x = secret`.
                    stack.push(input);
                }
                Ir1Op::AssignOp {
                    binding_id,
                    operator,
                    ..
                } => {
                    if matches!(
                        operator,
                        AssignmentOperator::LogicalAndAssign
                            | AssignmentOperator::LogicalOrAssign
                            | AssignmentOperator::NullishCoalescingAssign
                    ) {
                        stack.clear();
                        continue;
                    }
                    let Some(input) = stack.pop() else {
                        stack.clear();
                        continue;
                    };
                    let cell = Self::resolve_cell(scope_index, capture_map, *binding_id);
                    let dst = self.cell_node(cell);
                    if let Some(src) = input {
                        self.users.connect(src, dst);
                    }
                    if matches!(operator, AssignmentOperator::Assign) {
                        stack.push(input);
                    } else {
                        stack.push(Some(dst));
                    }
                }
                Ir1Op::BinaryOp { operator } => {
                    if matches!(
                        operator,
                        BinaryOperator::LogicalAnd
                            | BinaryOperator::LogicalOr
                            | BinaryOperator::NullishCoalescing
                    ) {
                        stack.clear();
                        continue;
                    }
                    let (Some(right), Some(left)) = (stack.pop(), stack.pop()) else {
                        stack.clear();
                        continue;
                    };
                    match (left, right) {
                        (Some(l), Some(r)) => {
                            let node = self.alloc_op_node();
                            self.users.connect(l, node);
                            self.users.connect(r, node);
                            stack.push(Some(node));
                        }
                        (Some(only), None) | (None, Some(only)) => {
                            stack.push(Some(only));
                        }
                        (None, None) => stack.push(None),
                    }
                }
                Ir1Op::UnaryOp { operator } => {
                    if matches!(
                        operator,
                        UnaryOperator::Delete | UnaryOperator::StrictDelete
                    ) {
                        stack.clear();
                        continue;
                    }
                    let Some(input) = stack.pop() else {
                        stack.clear();
                        continue;
                    };
                    stack.push(input);
                }
                Ir1Op::TemplateLiteral { quasi_count } => {
                    let count = if *quasi_count == 0 {
                        0
                    } else {
                        (*quasi_count as usize).saturating_mul(2).saturating_sub(1)
                    };
                    if stack.len() < count {
                        stack.clear();
                        continue;
                    }
                    let mut inputs = Vec::new();
                    for _ in 0..count {
                        if let Some(Some(src)) = stack.pop() {
                            inputs.push(src);
                        }
                    }
                    if inputs.is_empty() {
                        stack.push(None);
                    } else if inputs.len() == 1 {
                        stack.push(Some(inputs[0]));
                    } else {
                        let node = self.alloc_op_node();
                        for src in inputs {
                            self.users.connect(src, node);
                        }
                        stack.push(Some(node));
                    }
                }
                Ir1Op::DeclareFunction { .. } | Ir1Op::CreateFunction { .. } => {
                    stack.push(None);
                }
                Ir1Op::Call { arg_count } => {
                    let needed = (*arg_count as usize).saturating_add(1);
                    if stack.len() >= needed {
                        stack.truncate(stack.len() - needed);
                        stack.push(None);
                    } else {
                        stack.clear();
                    }
                }
                Ir1Op::CallMethod { arg_count } => {
                    let needed = (*arg_count as usize).saturating_add(2);
                    if stack.len() >= needed {
                        stack.truncate(stack.len() - needed);
                        stack.push(None);
                    } else {
                        stack.clear();
                    }
                }
                Ir1Op::GetProperty { key } => {
                    let needed = if matches!(key, Ir1PropertyKey::Dynamic) {
                        2
                    } else {
                        1
                    };
                    if stack.len() >= needed {
                        stack.truncate(stack.len() - needed);
                        stack.push(None);
                    } else {
                        stack.clear();
                    }
                }
                Ir1Op::SetProperty { key, .. } => {
                    let needed = if matches!(key, Ir1PropertyKey::Dynamic) {
                        3
                    } else {
                        2
                    };
                    if stack.len() >= needed {
                        stack.truncate(stack.len() - needed);
                        stack.push(None);
                    } else {
                        stack.clear();
                    }
                }
                Ir1Op::NewArray { count } => {
                    let needed = *count as usize;
                    if stack.len() >= needed {
                        stack.truncate(stack.len() - needed);
                        stack.push(None);
                    } else {
                        stack.clear();
                    }
                }
                Ir1Op::NewObject { count } => {
                    let needed = (*count as usize).saturating_mul(2);
                    if stack.len() >= needed {
                        stack.truncate(stack.len() - needed);
                        stack.push(None);
                    } else {
                        stack.clear();
                    }
                }
                Ir1Op::Pop
                | Ir1Op::Discard
                | Ir1Op::JumpIfFalsyConsume { .. }
                | Ir1Op::JumpIfTruthy { .. }
                | Ir1Op::JumpIfNullish { .. } => {
                    stack.pop();
                }
                Ir1Op::Throw | Ir1Op::Return | Ir1Op::Label { .. } | Ir1Op::Jump { .. } => {
                    // Clear the expression stack across control-flow / catch /
                    // iterator-cleanup boundaries so misaligned stack slots can
                    // never inject a spurious def-use edge across basic blocks.
                    stack.clear();
                }
                Ir1Op::Nop
                | Ir1Op::ExportBinding { .. }
                | Ir1Op::JumpIfFalsy { .. }
                | Ir1Op::CreatePerIterationBinding { .. } => {}
                _ => {
                    stack.clear();
                }
            }
        }
    }

    fn propagate(mut self, cell_labels: &mut CellLabels) -> usize {
        for (&cell, &node) in &self.cells {
            if let Some(label) = cell_labels.get(&cell) {
                self.labels[node] = label.clone();
            }
        }
        self.users.propagate(&mut self.labels);
        let mut raised = 0usize;
        for (cell, node) in self.cells {
            if let Some(label) = cell_labels.get_mut(&cell) {
                let joined = label.join(&self.labels[node]);
                if joined != *label {
                    *label = joined;
                    raised = raised.saturating_add(1);
                }
            }
        }
        raised
    }
}

pub(super) fn ir2_ops_contain_nested_functions(ops: &[Ir2Op]) -> bool {
    ops.iter().any(|op| {
        matches!(
            op.inner,
            Ir1Op::DeclareFunction { .. } | Ir1Op::CreateFunction { .. }
        )
    })
}

fn unique_param_binding_count(param_names: &[String]) -> u32 {
    let mut seen = BTreeSet::<&str>::new();
    for name in param_names {
        seen.insert(name.as_str());
    }
    seen.len() as u32
}

/// Bindings directly referenced (or bridged for child captures) in `body_ops`
/// that enter from outside `body_ops`: function parameters (`0..unique_params`),
/// explicit `free_var_ids`, and any binding read without a local declaration
/// (`InitializeBinding`, `StoreBinding`, or `DeclareFunction`). Does not descend
/// into nested function `body_ops` because child `BindingId`s live in their own
/// detached namespace (bd-cx8gb).
pub(super) fn own_external_binding_reads(
    body_ops: &[Ir1Op],
    param_names: &[String],
    free_var_ids: &[BindingId],
    child_captured_locals: &[(String, BindingId)],
) -> BTreeSet<BindingId> {
    let mut reads = BTreeSet::new();
    for op in body_ops {
        match op {
            Ir1Op::LoadBinding { binding_id }
            | Ir1Op::AssignOp { binding_id, .. }
            | Ir1Op::CreatePerIterationBinding { binding_id, .. } => {
                reads.insert(*binding_id);
            }
            _ => {}
        }
    }
    reads.extend(free_var_ids.iter().copied());
    reads.extend(child_captured_locals.iter().map(|(_, id)| *id));
    for op in body_ops {
        match op {
            Ir1Op::InitializeBinding { binding_id }
            | Ir1Op::StoreBinding { binding_id }
            | Ir1Op::DeclareFunction { binding_id, .. } => {
                reads.remove(binding_id);
            }
            _ => {}
        }
    }
    let unique_params = unique_param_binding_count(param_names);
    for param_id in 0..unique_params {
        reads.insert(param_id);
    }
    reads.extend(free_var_ids.iter().copied());
    reads
}

type BodySliceKey = (usize, usize);

struct NestedFunctionScope<'a> {
    scope_index: usize,
    key: BodySliceKey,
    body_ops: &'a [Ir1Op],
    param_names: &'a [String],
    names: CaptureNames<'a>,
    capture_map: BTreeMap<BindingId, CanonicalCell>,
    catch_region_events: CatchRegionEvents,
}

type ScopeSimulationResult = (Vec<Label>, BTreeSet<usize>, BTreeSet<usize>);

/// Converged whole-program flow simulation across a module's top-level ops and
/// every nested function body (bd-cx8gb). Captured bindings share canonical
/// cells across scopes so stores and heap mutations performed inside any
/// closure flow back to the enclosing scope and every sibling closure, while
/// uncaptured parameters and unmapped externals remain seeded at
/// `program_label_ceiling` (or at `Internal` in a [`CertainFlowScope`]).
pub(super) struct WholeProgramFlowFixpoint {
    root_result: ScopeSimulationResult,
    // Both consumers use the same converged annotation. Proofs visit children
    // before parents, while IR3 emits deferred bodies in its own order.
    nested_bodies: BTreeMap<BodySliceKey, (usize, std::ops::Range<usize>)>,
    nested_flows: Vec<NestedFlow>,
}

struct NestedFlow {
    // Relative to the end of the root ops. Include unannotated instructions
    // in the numbering even though we store only real annotations.
    op_index: usize,
    flow: FlowAnnotation,
    required_capability: Option<CapabilityTag>,
}

pub(super) struct NestedBodyFlows<'a> {
    first_op: usize,
    entries: &'a [NestedFlow],
}

impl NestedBodyFlows<'_> {
    pub(super) fn at(&self, index: usize) -> Option<&FlowAnnotation> {
        let op_index = self.first_op + index;
        self.entries
            .binary_search_by_key(&op_index, |entry| entry.op_index)
            .ok()
            .map(|pos| &self.entries[pos].flow)
    }
}

impl WholeProgramFlowFixpoint {
    pub(super) fn body_flows(
        &self,
        body: &[Ir1Op],
    ) -> Result<NestedBodyFlows<'_>, LoweringPipelineError> {
        // Empty Vecs may all have the same dangling pointer. They have no
        // operations or guards, so never use their addresses as identities.
        if body.is_empty() {
            return Ok(NestedBodyFlows {
                first_op: 0,
                entries: &[],
            });
        }
        let key = (body.as_ptr() as usize, body.len());
        let (first_op, range) =
            self.nested_bodies
                .get(&key)
                .ok_or(LoweringPipelineError::InvariantViolation {
                    detail: "deferred function body absent from whole-program flow inference",
                })?;
        Ok(NestedBodyFlows {
            first_op: *first_op,
            entries: &self.nested_flows[range.clone()],
        })
    }

    pub(super) fn proof_flows(
        &self,
        root_len: usize,
    ) -> impl Iterator<Item = (usize, &FlowAnnotation, Option<&CapabilityTag>)> {
        self.nested_flows.iter().map(move |entry| {
            (
                root_len + entry.op_index,
                &entry.flow,
                entry.required_capability.as_ref(),
            )
        })
    }
}

fn resolve_nested_capture_map(
    parent: Option<&NestedFunctionScope<'_>>,
    root_defined_bindings: &BTreeSet<BindingId>,
    child_free_vars: &[String],
    child_free_var_ids: &[BindingId],
) -> BTreeMap<BindingId, CanonicalCell> {
    let mut map = BTreeMap::new();
    if child_free_vars.len() != child_free_var_ids.len() {
        return map;
    }
    let mut seen_body_ids = BTreeSet::new();
    let mut duplicate_body_ids = BTreeSet::new();
    for (runtime_name, &body_id) in child_free_vars.iter().zip(child_free_var_ids) {
        if !seen_body_ids.insert(body_id) {
            duplicate_body_ids.insert(body_id);
            continue;
        }
        if global_object_capture_name(runtime_name).is_some() || runtime_name == "arguments" {
            continue;
        }
        let resolved = if let Some(parent) = parent {
            parent.names.lookup(runtime_name).map(|id| {
                parent
                    .capture_map
                    .get(&id)
                    .copied()
                    .unwrap_or((parent.scope_index, id))
            })
        } else {
            parse_capture_cell_name(runtime_name)
                .or_else(|| parse_class_expression_self_capture_name(runtime_name))
                .and_then(|(origin_id, _)| {
                    root_defined_bindings
                        .contains(&origin_id)
                        .then_some((0usize, origin_id))
                })
        };
        if let Some(cell) = resolved {
            map.insert(body_id, cell);
        }
    }
    for dup in duplicate_body_ids {
        map.remove(&dup);
    }
    map
}

fn collect_nested_function_scopes<'a, O: FlowOp>(
    ops: &'a [O],
    parent_index: Option<usize>,
    root_defined_bindings: &BTreeSet<BindingId>,
    scopes: &mut Vec<NestedFunctionScope<'a>>,
    postorder: &mut Vec<usize>,
) -> Result<(), LoweringPipelineError> {
    for op in ops {
        let (body_ops, param_names, free_vars, free_var_ids, child_captured_locals) =
            match op.inner() {
                Ir1Op::DeclareFunction {
                    body_ops,
                    param_names,
                    free_vars,
                    free_var_ids,
                    child_captured_locals,
                    ..
                }
                | Ir1Op::CreateFunction {
                    body_ops,
                    param_names,
                    free_vars,
                    free_var_ids,
                    child_captured_locals,
                    ..
                } => (
                    body_ops.as_slice(),
                    param_names.as_slice(),
                    free_vars.as_slice(),
                    free_var_ids.as_slice(),
                    child_captured_locals.as_slice(),
                ),
                _ => continue,
            };
        if body_ops.is_empty() {
            continue;
        }
        // The vector grows in lexical traversal order. Borrow its parent
        // only for resolution, so recursion needs no copies of capture maps.
        let index = scopes.len();
        let scope_index = index + 1;
        let capture_map = resolve_nested_capture_map(
            parent_index.map(|parent| &scopes[parent]),
            root_defined_bindings,
            free_vars,
            free_var_ids,
        );
        let catch_region_events = ir2_catch_region_events(body_ops)?;
        let key = (body_ops.as_ptr() as usize, body_ops.len());
        scopes.push(NestedFunctionScope {
            scope_index,
            key,
            body_ops,
            param_names,
            names: CaptureNames::new(child_captured_locals, free_vars, free_var_ids),
            capture_map,
            catch_region_events,
        });
        collect_nested_function_scopes(
            body_ops,
            Some(index),
            root_defined_bindings,
            scopes,
            postorder,
        )?;
        postorder.push(index);
    }
    Ok(())
}

pub(super) fn compute_whole_program_flow_fixpoint(
    ops: &[Ir2Op],
    host_io_exception_provenance: HostIoExceptionProvenance,
    program_label_ceiling: &Label,
    allow_legacy_string_hostcall_markers: bool,
) -> Result<WholeProgramFlowFixpoint, LoweringPipelineError> {
    let bounded_imports = ops_assume_bounded_imports(ops);
    let root_catch_events = ir2_catch_region_events(ops)?;
    let root_defined_bindings = ops
        .iter()
        .filter_map(|op| match &op.inner {
            Ir1Op::InitializeBinding { binding_id }
            | Ir1Op::StoreBinding { binding_id }
            | Ir1Op::AssignOp { binding_id, .. }
            | Ir1Op::DeclareFunction { binding_id, .. }
            | Ir1Op::CreatePerIterationBinding { binding_id, .. } => Some(*binding_id),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut scopes = Vec::<NestedFunctionScope<'_>>::new();
    let mut postorder = Vec::new();
    collect_nested_function_scopes(
        ops,
        None,
        &root_defined_bindings,
        &mut scopes,
        &mut postorder,
    )?;

    let mut cell_labels = CellLabels::default();
    for scope in &scopes {
        for binding_id in own_external_binding_reads(
            scope.body_ops,
            scope.param_names,
            scope.names.free_ids,
            scope.names.locals,
        ) {
            if !scope.capture_map.contains_key(&binding_id) {
                cell_labels.insert(
                    (scope.scope_index, binding_id),
                    unknown_flow_label().meet(program_label_ceiling),
                );
            }
        }
    }

    let mut alias_graph = CellAliasGraph::default();
    let mut opaque_external_cells = BTreeSet::<CanonicalCell>::new();
    let mut global_root_cells = ops
        .iter()
        .filter_map(|op| match &op.inner {
            Ir1Op::LoadBinding { binding_id } if !root_defined_bindings.contains(binding_id) => {
                Some((0usize, *binding_id))
            }
            _ => None,
        })
        .collect::<BTreeSet<CanonicalCell>>();
    for scope in &scopes {
        for (runtime_name, &body_id) in scope.names.free.iter().zip(scope.names.free_ids) {
            if global_object_capture_name(runtime_name).is_some() {
                global_root_cells.insert((scope.scope_index, body_id));
            }
        }
    }
    let mut global_mutation_label = Label::Public;
    let mut global_surface_mutated = false;
    let memo_scope = FunctionSummaryMemoScope::enter(
        host_io_exception_provenance,
        allow_legacy_string_hostcall_markers,
    );
    let mut fixed_point: Option<(ScopeSimulationResult, Vec<ScopeSimulationResult>)> = None;

    for pass in 0..=MAX_FLOW_INFERENCE_PASSES {
        if pass == 2 || pass == MAX_FLOW_INFERENCE_PASSES {
            let mut graph = DirectBindingFlowGraph::new();
            graph.add_scope_ops(ops, 0, None);
            for scope in &scopes {
                graph.add_scope_ops(scope.body_ops, scope.scope_index, Some(&scope.capture_map));
            }
            let raised = graph.propagate(&mut cell_labels);
            if pass == MAX_FLOW_INFERENCE_PASSES && raised == 0 {
                break;
            }
        }
        let mut any_changed = false;
        let root_result = {
            let mut env = FlowSimEnv {
                scope_index: 0,
                capture_map: None,
                propagate_heap_mutations: true,
                capture_names: None,
                cell_labels: &mut cell_labels,
                alias_graph: &mut alias_graph,
                opaque_external_cells: &mut opaque_external_cells,
                global_root_cells: &mut global_root_cells,
                global_mutation_label: &mut global_mutation_label,
                global_surface_mutated: &mut global_surface_mutated,
                bounded_imports,
                allow_legacy_string_hostcall_markers,
                program_label_ceiling,
                param_body_ids: None,
                param_mutation_label: None,
                summary_depth_tracker: None,
            };
            let (labels, changed, catch_stores, hmac_updates) = simulate_ir2_flow_labels_inner(
                ops,
                &mut env,
                &root_catch_events,
                host_io_exception_provenance,
                0,
            )?;
            any_changed |= changed;
            (labels, catch_stores, hmac_updates)
        };
        let mut nested_pass_results = Vec::with_capacity(scopes.len());
        for scope in &scopes {
            let mut env = FlowSimEnv {
                scope_index: scope.scope_index,
                capture_map: Some(&scope.capture_map),
                propagate_heap_mutations: true,
                capture_names: Some(&scope.names),
                cell_labels: &mut cell_labels,
                alias_graph: &mut alias_graph,
                opaque_external_cells: &mut opaque_external_cells,
                global_root_cells: &mut global_root_cells,
                global_mutation_label: &mut global_mutation_label,
                global_surface_mutated: &mut global_surface_mutated,
                bounded_imports,
                allow_legacy_string_hostcall_markers,
                program_label_ceiling,
                param_body_ids: None,
                param_mutation_label: None,
                summary_depth_tracker: None,
            };
            let (labels, changed, catch_stores, hmac_updates) = simulate_ir2_flow_labels_inner(
                scope.body_ops,
                &mut env,
                &scope.catch_region_events,
                host_io_exception_provenance,
                0,
            )?;
            any_changed |= changed;
            nested_pass_results.push((labels, catch_stores, hmac_updates));
        }
        if !any_changed {
            fixed_point = Some((root_result, nested_pass_results));
            break;
        }
    }

    let Some((root_result, mut nested_pass_results)) = fixed_point else {
        return Err(LoweringPipelineError::InvariantViolation {
            detail: "IR2 flow-label inference exceeded its pass budget",
        });
    };

    #[cfg(debug_assertions)]
    {
        let mut again_changed = false;
        let again_root = {
            let mut env = FlowSimEnv {
                scope_index: 0,
                capture_map: None,
                propagate_heap_mutations: true,
                capture_names: None,
                cell_labels: &mut cell_labels,
                alias_graph: &mut alias_graph,
                opaque_external_cells: &mut opaque_external_cells,
                global_root_cells: &mut global_root_cells,
                global_mutation_label: &mut global_mutation_label,
                global_surface_mutated: &mut global_surface_mutated,
                bounded_imports,
                allow_legacy_string_hostcall_markers,
                program_label_ceiling,
                param_body_ids: None,
                param_mutation_label: None,
                summary_depth_tracker: None,
            };
            let (labels, changed, catch_stores, hmac_updates) = simulate_ir2_flow_labels_inner(
                ops,
                &mut env,
                &root_catch_events,
                host_io_exception_provenance,
                0,
            )?;
            again_changed |= changed;
            (labels, catch_stores, hmac_updates)
        };
        debug_assert!(
            !again_changed && again_root == root_result,
            "whole-program IR2 flow-label root fixed point changed after convergence"
        );
        for (scope, expected) in scopes.iter().zip(nested_pass_results.iter()) {
            let mut env = FlowSimEnv {
                scope_index: scope.scope_index,
                capture_map: Some(&scope.capture_map),
                propagate_heap_mutations: true,
                capture_names: Some(&scope.names),
                cell_labels: &mut cell_labels,
                alias_graph: &mut alias_graph,
                opaque_external_cells: &mut opaque_external_cells,
                global_root_cells: &mut global_root_cells,
                global_mutation_label: &mut global_mutation_label,
                global_surface_mutated: &mut global_surface_mutated,
                bounded_imports,
                allow_legacy_string_hostcall_markers,
                program_label_ceiling,
                param_body_ids: None,
                param_mutation_label: None,
                summary_depth_tracker: None,
            };
            let (labels, changed, catch_stores, hmac_updates) = simulate_ir2_flow_labels_inner(
                scope.body_ops,
                &mut env,
                &scope.catch_region_events,
                host_io_exception_provenance,
                0,
            )?;
            debug_assert!(
                !changed && (labels, catch_stores, hmac_updates) == *expected,
                "whole-program IR2 flow-label nested fixed point changed after convergence"
            );
        }
    }

    drop(memo_scope);
    drop(alias_graph);
    drop(cell_labels);
    let mut nested_bodies = BTreeMap::new();
    let mut nested_flows = Vec::new();
    let mut first_op = 0;
    for index in postorder {
        let scope = &scopes[index];
        let start = nested_flows.len();
        project_nested_flows(
            scope,
            std::mem::take(&mut nested_pass_results[index]),
            program_label_ceiling,
            allow_legacy_string_hostcall_markers,
            first_op,
            &mut nested_flows,
        )?;
        nested_bodies.insert(scope.key, (first_op, start..nested_flows.len()));
        first_op += scope.body_ops.len();
    }
    Ok(WholeProgramFlowFixpoint {
        root_result,
        nested_bodies,
        nested_flows,
    })
}

fn apply_ir2_flow_annotations(
    ops: &mut [Ir2Op],
    catch_region_events: &CatchRegionEvents,
    flow_label_ceiling: &Label,
    inferred_labels: Vec<Label>,
    catch_entry_store_indexes: &BTreeSet<usize>,
    hmac_update_indexes: &BTreeSet<usize>,
) -> Result<FlowInferenceMetrics, LoweringPipelineError> {
    let mut metrics = FlowInferenceMetrics {
        total_flow_ops: 0,
        static_proven_ops: 0,
        runtime_check_ops: 0,
    };
    let (catch_region_starts, catch_region_ends, _) = catch_region_events;
    let mut active_catch_regions = Vec::<u32>::new();

    for (op_index, (op, simulated_data_label)) in ops.iter_mut().zip(inferred_labels).enumerate() {
        // No operation can hold information above what the program is able
        // to introduce (see `ir2_flow_label_ceiling`); fail-high defaults stop
        // at that bound instead of at `TopSecret`.
        let inferred_data_label = simulated_data_label.meet(flow_label_ceiling);
        if let Some(ending) = catch_region_ends.get(&op_index) {
            for catch_label in ending {
                if active_catch_regions.pop().as_ref() != Some(catch_label) {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "catch annotation region termination is not properly nested",
                    });
                }
            }
        }
        if let Some(starting) = catch_region_starts.get(&op_index) {
            active_catch_regions.extend(starting.iter().copied());
        }
        let inferred_sink_clearance = if matches!(op.inner, Ir1Op::Throw)
            && !active_catch_regions.is_empty()
            && op.required_capability.is_none()
        {
            // A statically enclosed throw transfers its value to another
            // local binding; it is not host egress. Keep the exact label,
            // already joined into the innermost catch by flow simulation.
            // Releasing that caught value still checks the real sink. Throws
            // without a local catch (including finally-only regions) retain
            // the normal boundary clearance and fail closed when necessary.
            inferred_data_label.clone()
        } else if hmac_update_indexes.contains(&op_index) {
            // bd-vw7s1: authenticated HMAC message ingress shares `createHmac`'s
            // finite `Internal` clearance so un-declassified `Secret` payloads
            // cannot be converted into keyed tags via `hmac.update(...)`.
            Label::Internal
        } else {
            infer_sink_clearance(
                &op.effect,
                op.required_capability.as_ref(),
                &inferred_data_label,
            )
        };
        let requires_declassification = !inferred_data_label.can_flow_to(&inferred_sink_clearance);
        let runtime_guard_needed = op.required_capability.as_ref().is_some_and(|capability| {
            flow_requires_runtime_check(
                Some(&FlowAnnotation {
                    data_label: inferred_data_label.clone(),
                    sink_clearance: inferred_sink_clearance.clone(),
                    declassification_required: requires_declassification,
                }),
                capability,
            )
        });
        // bd-pafik: a catch-parameter binding store is where caught exception
        // provenance becomes observable to source code, so it materializes an
        // annotation; every other Pure, statically-unannotated op stays bare.
        let should_annotate = op.flow.is_some()
            || !matches!(op.effect, EffectBoundary::Pure)
            || catch_entry_store_indexes.contains(&op_index);
        if should_annotate {
            metrics.total_flow_ops = metrics.total_flow_ops.saturating_add(1);
            if requires_declassification || runtime_guard_needed {
                metrics.runtime_check_ops = metrics.runtime_check_ops.saturating_add(1);
            } else {
                metrics.static_proven_ops = metrics.static_proven_ops.saturating_add(1);
            }
            op.flow = Some(FlowAnnotation {
                data_label: inferred_data_label.clone(),
                sink_clearance: inferred_sink_clearance,
                declassification_required: requires_declassification,
            });
        } else {
            op.flow = None;
        }
    }

    Ok(metrics)
}

#[cfg(test)]
pub(super) fn infer_ir2_flow_annotations(
    ir2: &mut Ir2Module,
    host_io_exception_provenance: HostIoExceptionProvenance,
    allow_legacy_string_hostcall_markers: bool,
) -> Result<FlowInferenceMetrics, LoweringPipelineError> {
    infer_ir2_flow_annotations_returning_fixpoint(
        ir2,
        host_io_exception_provenance,
        allow_legacy_string_hostcall_markers,
    )
    .map(|(metrics, _)| metrics)
}

pub(super) fn infer_ir2_flow_annotations_returning_fixpoint(
    ir2: &mut Ir2Module,
    host_io_exception_provenance: HostIoExceptionProvenance,
    allow_legacy_string_hostcall_markers: bool,
) -> Result<(FlowInferenceMetrics, Option<WholeProgramFlowFixpoint>), LoweringPipelineError> {
    let flow_label_ceiling = ir2_flow_label_ceiling_with_legacy_markers(
        &ir2.ops,
        host_io_exception_provenance,
        allow_legacy_string_hostcall_markers,
    );
    if ir2_ops_contain_nested_functions(&ir2.ops) {
        let catch_region_events = ir2_catch_region_events(&ir2.ops)?;
        let mut fixpoint = compute_whole_program_flow_fixpoint(
            &ir2.ops,
            host_io_exception_provenance,
            &flow_label_ceiling,
            allow_legacy_string_hostcall_markers,
        )?;
        let (inferred_labels, catch_entry_store_indexes, hmac_update_indexes) =
            std::mem::take(&mut fixpoint.root_result);
        let metrics = apply_ir2_flow_annotations(
            &mut ir2.ops,
            &catch_region_events,
            &flow_label_ceiling,
            inferred_labels,
            &catch_entry_store_indexes,
            &hmac_update_indexes,
        )?;
        return Ok((metrics, Some(fixpoint)));
    }
    let metrics = infer_ir2_flow_annotations_bounded(
        ir2,
        host_io_exception_provenance,
        &flow_label_ceiling,
        BTreeMap::new(),
        allow_legacy_string_hostcall_markers,
        false,
    )?;
    Ok((metrics, None))
}

/// Flow-annotate `ir2` with every annotation clamped to `flow_label_ceiling`,
/// starting from `binding_labels` for bindings whose values enter from outside
/// `ir2.ops` (see [`annotate_nested_body_ops`]).
pub(super) fn infer_ir2_flow_annotations_bounded(
    ir2: &mut Ir2Module,
    host_io_exception_provenance: HostIoExceptionProvenance,
    flow_label_ceiling: &Label,
    binding_labels: BTreeMap<BindingId, Label>,
    allow_legacy_string_hostcall_markers: bool,
    initial_global_surface_mutated: bool,
) -> Result<FlowInferenceMetrics, LoweringPipelineError> {
    let bounded_imports = ops_assume_bounded_imports(&ir2.ops);
    let catch_region_events = ir2_catch_region_events(&ir2.ops)?;
    let memo_scope = FunctionSummaryMemoScope::enter(
        host_io_exception_provenance,
        allow_legacy_string_hostcall_markers,
    );
    let mut cell_labels = CellLabels::default();
    for (binding, label) in binding_labels {
        cell_labels.insert((0, binding), label);
    }
    let mut alias_graph = CellAliasGraph::default();
    let mut opaque_external_cells = BTreeSet::new();
    let mut global_root_cells = BTreeSet::new();
    let mut global_mutation_label = Label::Public;
    let mut global_surface_mutated = initial_global_surface_mutated;
    // A reverse binding-dependency chain can otherwise force one complete IR2
    // rescan per binding. Keep the strict pass limit for general operations;
    // an exact scalar worklist can finish long direct-binding chains in bounded
    // work, followed by one authoritative simulator pass. No graph is built
    // for programs that converge within the existing limit.
    // The pass that changes no binding label read the fixed point throughout,
    // so its labels are the converged ones: a further pass recomputed exactly
    // them (debug builds still check that).
    let mut fixed_point = None;
    for pass in 0..=MAX_FLOW_INFERENCE_PASSES {
        if pass == 2 || pass == MAX_FLOW_INFERENCE_PASSES {
            if let Some(graph) =
                ScalarFlowGraph::build(&ir2.ops, allow_legacy_string_hostcall_markers)
            {
                graph.propagate(&mut cell_labels);
            } else {
                let mut graph = DirectBindingFlowGraph::new();
                graph.add_scope_ops(&ir2.ops, 0, None);
                let raised = graph.propagate(&mut cell_labels);
                if pass == MAX_FLOW_INFERENCE_PASSES && raised == 0 {
                    break;
                }
            }
        }
        let mut env = FlowSimEnv {
            scope_index: 0,
            capture_map: None,
            propagate_heap_mutations: false,
            capture_names: None,
            cell_labels: &mut cell_labels,
            alias_graph: &mut alias_graph,
            opaque_external_cells: &mut opaque_external_cells,
            global_root_cells: &mut global_root_cells,
            global_mutation_label: &mut global_mutation_label,
            global_surface_mutated: &mut global_surface_mutated,
            bounded_imports,
            allow_legacy_string_hostcall_markers,
            program_label_ceiling: flow_label_ceiling,
            param_body_ids: None,
            param_mutation_label: None,
            summary_depth_tracker: None,
        };
        let (labels, changed, catch_entry_store_indexes, hmac_update_indexes) =
            simulate_ir2_flow_labels_inner(
                &ir2.ops,
                &mut env,
                &catch_region_events,
                host_io_exception_provenance,
                0,
            )?;
        if !changed {
            fixed_point = Some((labels, catch_entry_store_indexes, hmac_update_indexes));
            break;
        }
    }
    let Some((inferred_labels, catch_entry_store_indexes, hmac_update_indexes)) = fixed_point
    else {
        return Err(LoweringPipelineError::InvariantViolation {
            detail: "IR2 flow-label inference exceeded its pass budget",
        });
    };
    #[cfg(debug_assertions)]
    {
        let mut env = FlowSimEnv {
            scope_index: 0,
            capture_map: None,
            propagate_heap_mutations: false,
            capture_names: None,
            cell_labels: &mut cell_labels,
            alias_graph: &mut alias_graph,
            opaque_external_cells: &mut opaque_external_cells,
            global_root_cells: &mut global_root_cells,
            global_mutation_label: &mut global_mutation_label,
            global_surface_mutated: &mut global_surface_mutated,
            bounded_imports,
            allow_legacy_string_hostcall_markers,
            program_label_ceiling: flow_label_ceiling,
            param_body_ids: None,
            param_mutation_label: None,
            summary_depth_tracker: None,
        };
        let again = simulate_ir2_flow_labels_inner(
            &ir2.ops,
            &mut env,
            &catch_region_events,
            host_io_exception_provenance,
            0,
        )?;
        debug_assert!(
            !again.1
                && again.0 == inferred_labels
                && again.2 == catch_entry_store_indexes
                && again.3 == hmac_update_indexes,
            "IR2 flow-label binding fixed point changed after convergence"
        );
    }
    drop(memo_scope);

    apply_ir2_flow_annotations(
        &mut ir2.ops,
        &catch_region_events,
        flow_label_ceiling,
        inferred_labels,
        &catch_entry_store_indexes,
        &hmac_update_indexes,
    )
}

pub(super) fn infer_data_label_for_op(
    op: &Ir1Op,
    binding_labels: &BTreeMap<BindingId, Label>,
    last_label: Label,
) -> Label {
    match op {
        // bd-9vouw.19: a literal is Public whatever its text. Labelling string
        // literals that merely CONTAIN "secret", "token", "api_key",
        // "password" or "credential" refused benign programs at compile time
        // ("Unexpected token" messages, password prompts, a lexer's `tokens`
        // array, semver's `tokens` key) while the same text assembled at run
        // time stayed Public, so it was no boundary. Secret data enters through
        // HostCall result contracts (entropy, key material), which label it.
        //
        // The one exception is a legacy `hostcall<"cap"> payload` marker: it
        // is not program data but a modeled hostcall whose argument is the
        // payload text, and it takes no operands, so the payload's keywords
        // are its only way to model a secret argument (the orchestrator's
        // declassification-receipt fixtures rely on it).
        Ir1Op::LoadLiteral {
            value: Ir1Literal::String(raw),
        } if extract_hostcall_capability(raw).is_some() => {
            let lowered = raw.to_ascii_lowercase();
            if ["secret", "token", "api_key", "password", "credential"]
                .iter()
                .any(|keyword| lowered.contains(keyword))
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
        Ir1Op::StoreBinding { .. } | Ir1Op::InitializeBinding { .. } => last_label,
        Ir1Op::ImportModule { .. } | Ir1Op::Await | Ir1Op::Yield { .. } => Label::Internal,
        Ir1Op::Call { .. } => last_label,
        Ir1Op::ExportBinding { .. } => last_label,
        Ir1Op::Return | Ir1Op::Nop => last_label,
        // New IR1 ops (binary/unary/assign/control-flow) — propagate last label
        _ => last_label,
    }
}

pub(super) fn infer_sink_clearance(
    effect: &EffectBoundary,
    required_capability: Option<&CapabilityTag>,
    data_label: &Label,
) -> Label {
    if let Some(capability) = required_capability {
        return sink_clearance_from_capability(&capability.0);
    }

    match effect {
        EffectBoundary::NetworkEffect => Label::Public,
        EffectBoundary::FsEffect => Label::Internal,
        EffectBoundary::ReadEffect | EffectBoundary::WriteEffect => Label::Internal,
        EffectBoundary::HostcallEffect => Label::Internal,
        EffectBoundary::Pure => data_label.clone(),
    }
}

pub(crate) fn sink_clearance_from_capability(capability: &str) -> Label {
    // Staged arguments cross the same boundary as a direct hostcall. Only an
    // immutable, registry-accepted target carries that contract: the dynamic
    // ApplyHostCall builtin and malformed/nested wrappers retain their own
    // conservative clearance.
    let capability =
        crate::capability::authenticated_apply_hostcall_target(capability).unwrap_or(capability);
    // Canonicalizing a property name is internal computation, not disclosure
    // to a sink whose name happens to contain "key". Guest conversion hooks
    // keep their own hostcall gates; operand, callback and exception labels
    // must still reach the subsequent read/write or actual egress operation.
    // Deliberately exact: unauthenticated names must not inherit this contract.
    if crate::capability::constructor_guard_name(capability).is_some()
        || matches!(
            capability,
            "builtin:ToPropertyKey"
                | "builtin:IsConsoleIntrinsic"
                | "builtin:LiteralMethodReceiver"
                | "builtin:ReflectGet"
                | "builtin:ReflectSet"
                | "builtin:ReflectDefineProperty"
                | "builtin:ReflectHas"
                | "builtin:ReflectDeleteProperty"
                | "builtin:ReflectGetPrototypeOf"
                | "builtin:ReflectSetPrototypeOf"
                | "builtin:ReflectIsExtensible"
                | "builtin:ReflectPreventExtensions"
                | "builtin:ObjectCreate"
                | "builtin:ObjectDefineProperty"
                | "builtin:ObjectGetPrototypeOf"
                | "builtin:ObjectSetPrototypeOf"
                | "builtin:ObjectIsExtensible"
                | "builtin:ObjectPreventExtensions"
                | "builtin:ArrayPrototypeSome"
                | "builtin:StringPrototypeCharAt"
                | "builtin:RequireObjectCoercible"
        )
    {
        return Label::TopSecret;
    }
    // Proxy factories allocate only interpreter-owned target/handler carriers.
    // The result retains both argument labels; later traps and actual effects
    // still check their own boundaries. A high captured callback is not itself
    // disclosed merely by creating a Proxy. No future name inherits this rule.
    if matches!(capability, "builtin:Proxy" | "builtin:ProxyRevocable") {
        return Label::TopSecret;
    }
    // Answering "not set" to a fixed name asks the host nothing. With the
    // env_read grant the runtime checks the env:read boundary instead.
    if matches!(
        capability,
        crate::capability::ENV_MODE_READ_CAPABILITY | crate::capability::ENV_MODE_HAS_CAPABILITY
    ) {
        return Label::TopSecret;
    }
    // Authenticated builtin prototype membership is internal observation, not
    // egress. Share the runtime's exact finite-name recognizer rather than
    // allowing an unaudited future `instanceof:*` hostcall by prefix. The
    // boolean keeps its operand label; printing or exporting it still checks
    // the actual sink's clearance.
    if crate::baseline_interpreter::builtin_instanceof_capability_name(capability).is_some() {
        return Label::TopSecret;
    }
    let normalized = capability.to_ascii_lowercase();
    if normalized == "hostcall.invoke" {
        return Label::Internal;
    }
    // These four exact compiler intrinsics only manipulate interpreter-owned
    // iterator records. They are not sinks: operands and observed callback,
    // result-property and backing-storage labels remain on their outputs.
    // Future intrinsic names do not inherit this clearance implicitly.
    if matches!(
        normalized.as_str(),
        "builtin:destructureiteratorinit"
            | "builtin:destructureiteratornext"
            | "builtin:destructureiteratorelide"
            | "builtin:destructureiteratordone"
    ) {
        return Label::TopSecret;
    }
    // `builtin:Net*` / `builtin:Tls*` are authenticated, engine-owned
    // hermetic loopback facades. Callback registration and in-memory
    // socket/certificate state are not public network egress and may
    // retain values at any lattice level. Actual host network operations
    // use `net.*` capabilities and remain Public below.
    if normalized.starts_with("builtin:net") || normalized.starts_with("builtin:tls") {
        return Label::TopSecret;
    }
    // Authenticated crypto lifecycle calls only mutate/read the engine-private
    // side table. They are not egress: their result and exception labels retain
    // the receiver lifecycle joined with direct operands, so high inputs may
    // flow into the private state but cannot later cross a lower sink.
    if normalized.starts_with("builtin:cryptoobject") {
        return Label::TopSecret;
    }
    // Exact private-brand Buffer observations are internal computation, not
    // egress. Keep this allowlist finite so a future BufferObject method does
    // not silently inherit TopSecret clearance without its own provenance
    // audit.
    if matches!(
        normalized.as_str(),
        "builtin:bufferobjecttostring"
            | "builtin:bufferobjectreaduint32le"
            // bd-dign3 follow-up: equality over authenticated Buffer bytes is
            // a boolean oracle on possibly-secret content, so it carries the
            // same TopSecret clearance as the other byte-observing methods.
            | "builtin:bufferobjectequals"
            // bd-53l89: key generation and sign/verify allocate/read the
            // engine-private key table and return derived values whose labels
            // already ride the operands (contract §6) — the call site itself
            // is internal computation over that private state, not egress
            // (its name contains "key", so without this exact match it would
            // fall into the generic Secret keyword heuristic below). Real
            // sinks still see the Secret-floor handle/signature label.
            | "builtin:cryptogeneratekeypairsync"
            | "builtin:cryptorandomfillsync"
            | "builtin:cryptorandomfill"
            | "builtin:cryptosign"
            | "builtin:cryptoverify"
    ) {
        return Label::TopSecret;
    }
    if normalized.starts_with("net:")
        || normalized.contains("net.")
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
    if normalized.starts_with("console:") || normalized == "console" {
        return Label::Internal;
    }
    if normalized.contains("declassify") {
        return Label::Public;
    }
    Label::Internal
}

/// Operand-aware flow annotations for a nested `DeclareFunction` /
/// `CreateFunction` body (bd-wyazf). Top-level IR1→IR2 only classifies the
/// function *value* op; body HostCalls otherwise reach IR3 without
/// `infer_ir2_flow_annotations` and skip the `ifc.check_flow` seam.
///
/// A body is annotated in isolation, but its parameters and captured
/// bindings carry values computed by the enclosing program. They therefore
/// start at `program_label_ceiling` (the bound for the whole lowering unit, see
/// [`ir2_flow_label_ceiling`]), and every annotation is clamped to that same
/// bound rather than to a ceiling derived from the body's own operations
/// (bd-9vouw.1): a body-local bound let a secret passed in as an argument or
/// captured from the outer scope be clamped below its label.
#[cfg(test)]
pub(super) fn annotate_nested_body_ops(
    body_ops: &[Ir1Op],
    host_io_exception_provenance: HostIoExceptionProvenance,
    program_label_ceiling: &Label,
    allow_legacy_string_hostcall_markers: bool,
) -> Result<Vec<Ir2Op>, LoweringPipelineError> {
    let mut ir2 = Ir2Module::new(
        ContentHash::compute(b"nested-function-body"),
        "nested_function_body",
    );
    for op in body_ops {
        let (effect, required_capability, flow) =
            classify_ir1_op_with_legacy_markers(op, allow_legacy_string_hostcall_markers);
        ir2.ops.push(Ir2Op {
            inner: op.clone(),
            effect,
            required_capability,
            flow,
            span: None,
        });
    }
    let external_bindings = nested_body_external_binding_reads(body_ops)
        .into_iter()
        .map(|binding_id| (binding_id, program_label_ceiling.clone()))
        .collect();
    infer_ir2_flow_annotations_bounded(
        &mut ir2,
        host_io_exception_provenance,
        program_label_ceiling,
        external_bindings,
        allow_legacy_string_hostcall_markers,
        true,
    )?;
    Ok(ir2.ops)
}

/// Bindings a nested function body reads (directly, through inner function
/// bodies, or as inner-function captures) without declaring them itself:
/// parameters, captured outer bindings, and hoisted `var`s.
#[cfg(test)]
fn nested_body_external_binding_reads(body_ops: &[Ir1Op]) -> BTreeSet<BindingId> {
    fn collect_reads(ops: &[Ir1Op], reads: &mut BTreeSet<BindingId>) {
        for op in ops {
            match op {
                Ir1Op::LoadBinding { binding_id }
                | Ir1Op::AssignOp { binding_id, .. }
                | Ir1Op::CreatePerIterationBinding { binding_id, .. } => {
                    reads.insert(*binding_id);
                }
                Ir1Op::DeclareFunction {
                    free_var_ids,
                    body_ops,
                    ..
                }
                | Ir1Op::CreateFunction {
                    free_var_ids,
                    body_ops,
                    ..
                } => {
                    reads.extend(free_var_ids.iter().copied());
                    collect_reads(body_ops, reads);
                }
                _ => {}
            }
        }
    }

    let mut reads = BTreeSet::new();
    collect_reads(body_ops, &mut reads);
    for op in body_ops {
        if let Ir1Op::InitializeBinding { binding_id } = op {
            reads.remove(binding_id);
        }
    }
    reads
}

#[cfg(test)]
pub(super) fn nested_function_body_ops(op: &Ir1Op) -> Option<&[Ir1Op]> {
    match op {
        Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
            Some(body_ops.as_slice())
        }
        _ => None,
    }
}

/// Use the same capture fixpoint for standalone IR2 inputs as for the full
/// lowering pipeline. A module with no nested bodies needs no extra simulation.
pub(super) fn standalone_nested_flow(
    ops: &[Ir2Op],
    provenance: HostIoExceptionProvenance,
    allow_legacy: bool,
) -> Result<Option<WholeProgramFlowFixpoint>, LoweringPipelineError> {
    if !ir2_ops_contain_nested_functions(ops) {
        return Ok(None);
    }
    let ceiling = ir2_flow_label_ceiling_with_legacy_markers(ops, provenance, allow_legacy);
    compute_whole_program_flow_fixpoint(ops, provenance, &ceiling, allow_legacy).map(Some)
}

/// Retain only the annotations consumed by the proof and IR3. Cloning the
/// IR1 operations here would also copy a child's entire subtree per ancestor.
fn project_nested_flows(
    scope: &NestedFunctionScope<'_>,
    result: ScopeSimulationResult,
    program_label_ceiling: &Label,
    allow_legacy_string_hostcall_markers: bool,
    first_op: usize,
    out: &mut Vec<NestedFlow>,
) -> Result<(), LoweringPipelineError> {
    let (inferred_labels, catch_entry_store_indexes, hmac_update_indexes) = result;
    if scope.body_ops.len() != inferred_labels.len() {
        return Err(LoweringPipelineError::InvariantViolation {
            detail: "annotated function body does not match its IR1 ops",
        });
    }
    let (catch_region_starts, catch_region_ends, _) = &scope.catch_region_events;
    let mut active_catch_regions = Vec::<u32>::new();
    for (op_index, (op, simulated_data_label)) in
        scope.body_ops.iter().zip(inferred_labels).enumerate()
    {
        if let Some(ending) = catch_region_ends.get(&op_index) {
            for catch_label in ending {
                if active_catch_regions.pop().as_ref() != Some(catch_label) {
                    return Err(LoweringPipelineError::InvariantViolation {
                        detail: "catch annotation region termination is not properly nested",
                    });
                }
            }
        }
        if let Some(starting) = catch_region_starts.get(&op_index) {
            active_catch_regions.extend(starting.iter().copied());
        }
        let (effect, required_capability, initial_flow) =
            classify_ir1_op_with_legacy_markers(op, allow_legacy_string_hostcall_markers);
        if initial_flow.is_none()
            && matches!(effect, EffectBoundary::Pure)
            && !catch_entry_store_indexes.contains(&op_index)
        {
            continue;
        }
        let data_label = simulated_data_label.meet(program_label_ceiling);
        let sink_clearance = if matches!(op, Ir1Op::Throw)
            && !active_catch_regions.is_empty()
            && required_capability.is_none()
        {
            data_label.clone()
        } else if hmac_update_indexes.contains(&op_index) {
            Label::Internal
        } else {
            infer_sink_clearance(&effect, required_capability.as_ref(), &data_label)
        };
        let declassification_required = !data_label.can_flow_to(&sink_clearance);
        out.push(NestedFlow {
            op_index: first_op + op_index,
            flow: FlowAnnotation {
                data_label,
                sink_clearance,
                declassification_required,
            },
            required_capability,
        });
    }
    Ok(())
}

pub(super) fn flow_requires_runtime_check(
    flow: Option<&FlowAnnotation>,
    capability: &CapabilityTag,
) -> bool {
    let capability_is_dynamic = capability.0 == "hostcall.invoke";
    let flow_is_ambiguous = flow.is_some_and(|annotation| {
        matches!(annotation.data_label, Label::Custom { .. })
            || matches!(annotation.sink_clearance, Label::Custom { .. })
    });
    let flow_requires_declassification =
        flow.is_some_and(|annotation| annotation.declassification_required);
    capability_is_dynamic || flow_is_ambiguous || flow_requires_declassification
}

pub(super) fn extract_hostcall_capability(raw: &str) -> Option<String> {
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

/// bd-9vouw.491: `[]`'s `length` store. NewArray allocates an array with no
/// own `length` property; an element definition (CreateDataProperty of an
/// index) creates it, so only a literal with no element needs the store.
pub(super) fn emit_empty_array_length_store(
    instructions: &mut Vec<Ir3Instruction>,
    constant_pool: &mut ConstantPool,
    register_cursor: &mut Reg,
    array_reg: Reg,
) {
    let key_pool_index = push_constant_optimized(constant_pool, "length");
    let length_reg = alloc_register(register_cursor);
    instructions.push(Ir3Instruction::LoadInt {
        dst: length_reg,
        value: 0,
    });
    instructions.push(Ir3Instruction::SetPropertyStatic {
        obj: array_reg,
        key_pool_index,
        val: length_reg,
    });
}

/// bd-9vouw.496: the most constants one loop hoists, each into a register
/// pinned for the rest of the body.
pub(super) const MAX_HOISTED_LOOP_CONSTANTS: usize = 16;

/// bd-9vouw.496: the literals and static property keys an outermost loop
/// reads, loaded once into pinned registers at `insert_at` (before the
/// loop's entry `Jump` to its bottom test, or before the body label of a
/// loop entered by falling into it) instead of on every iteration.
pub(super) struct LoopConstantHoist {
    pub(super) insert_at: usize,
    pub(super) end: usize,
    pub(super) constants: Vec<Ir1Literal>,
}

/// bd-9vouw.496: plan the loop-invariant constant loads of a body. A loop is
/// a back edge, a `JumpIfTruthy` to an earlier label (while, do-while and
/// for loops test at the bottom, bd-9vouw.486); only outermost loops are
/// planned, so a constant of an inner loop is loaded before the outer one.
/// A loop is skipped when anything outside it, other than its own entry
/// jump, targets a label inside it (the loads could be bypassed). The loop's
/// `++`/`--` operand literal is not hoisted: no instruction loads it
/// (update_assignment_ignores_operand). BigInt literals are not hoisted.
/// The emitter applies a plan only when the value stack is empty at
/// `insert_at` (a statement boundary).
pub(super) fn plan_loop_constant_hoists(ops: &[impl FlowOp]) -> Vec<LoopConstantHoist> {
    let mut label_at = BTreeMap::<u32, usize>::new();
    for (index, op) in ops.iter().enumerate() {
        if let Ir1Op::Label { id } = op.inner() {
            label_at.insert(*id, index);
        }
    }
    let targets = |op: &Ir1Op| -> Vec<u32> {
        match op {
            Ir1Op::Jump { label_id }
            | Ir1Op::JumpIfFalsy { label_id }
            | Ir1Op::JumpIfFalsyConsume { label_id }
            | Ir1Op::JumpIfTruthy { label_id }
            | Ir1Op::JumpIfNullish { label_id } => vec![*label_id],
            Ir1Op::BeginTry {
                catch_label,
                finally_label,
            } => std::iter::once(*catch_label)
                .chain(finally_label.iter().copied())
                .collect(),
            Ir1Op::ForInNext { done_label } | Ir1Op::ForOfNext { done_label } => {
                vec![*done_label]
            }
            _ => Vec::new(),
        }
    };
    let mut loop_ends = BTreeMap::<usize, usize>::new();
    for (index, op) in ops.iter().enumerate() {
        if let Ir1Op::JumpIfTruthy { label_id } | Ir1Op::Jump { label_id } = op.inner()
            && let Some(&body) = label_at.get(label_id)
            && body < index
        {
            loop_ends
                .entry(body)
                .and_modify(|end| *end = (*end).max(index))
                .or_insert(index);
        }
    }
    let loops: Vec<(usize, usize)> = loop_ends.into_iter().collect();
    let mut outermost: Vec<(usize, usize)> = Vec::new();
    for (body, end) in loops {
        if outermost
            .last()
            .is_some_and(|&(outer_body, outer_end)| body >= outer_body && end <= outer_end)
        {
            continue;
        }
        outermost.push((body, end));
    }
    outermost
        .into_iter()
        .filter_map(|(body, end)| {
            let insert_at = match body.checked_sub(1).map(|index| ops[index].inner()) {
                Some(Ir1Op::Jump { label_id })
                    if label_at
                        .get(label_id)
                        .is_some_and(|&test| test > body && test <= end) =>
                {
                    body - 1
                }
                _ => body,
            };
            let entered_only_at_its_head = ops.iter().enumerate().all(|(index, op)| {
                (index >= insert_at && index <= end)
                    || targets(op.inner()).iter().all(|label| {
                        label_at
                            .get(label)
                            .is_none_or(|&target| target <= insert_at || target > end)
                    })
            });
            if !entered_only_at_its_head {
                return None;
            }
            let mut constants: Vec<Ir1Literal> = Vec::new();
            for index in body..=end {
                let literal = match ops[index].inner() {
                    Ir1Op::LoadLiteral { value }
                        if !update_assignment_ignores_operand(
                            ops.get(index + 1).map(FlowOp::inner),
                        ) && !(matches!(value, Ir1Literal::Undefined)
                            && matches!(
                                ops.get(index + 1).map(FlowOp::inner),
                                Some(Ir1Op::Return)
                            )) =>
                    {
                        Some(value.clone())
                    }
                    _ => None,
                };
                if let Some(literal) = literal
                    && !matches!(literal, Ir1Literal::BigInt(_))
                    && !constants.contains(&literal)
                    && constants.len() < MAX_HOISTED_LOOP_CONSTANTS
                {
                    constants.push(literal);
                }
            }
            (!constants.is_empty()).then_some(LoopConstantHoist {
                insert_at,
                end,
                constants,
            })
        })
        .collect()
}

pub(super) fn lower_literal_to_ir3_optimized(
    value: &Ir1Literal,
    dst: Reg,
    instructions: &mut Vec<Ir3Instruction>,
    constant_pool: &mut ConstantPool,
) {
    match value {
        Ir1Literal::String(text) => {
            let pool_index = push_constant_optimized(constant_pool, text.clone());
            instructions.push(Ir3Instruction::LoadStr { dst, pool_index });
        }
        Ir1Literal::Integer(value) => {
            instructions.push(Ir3Instruction::LoadInt { dst, value: *value })
        }
        Ir1Literal::BigInt(value) => instructions.push(Ir3Instruction::LoadBigInt {
            dst,
            value: value.clone(),
        }),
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

pub(super) fn push_constant_optimized(
    constant_pool: &mut ConstantPool,
    value: impl Into<JsString>,
) -> u32 {
    constant_pool.push(value)
}

/// ES2020 9.2.10 FunctionDeclarationInstantiation / 15.1.11
/// GlobalDeclarationInstantiation: a scope's function declarations are
/// instantiated before any of its statements run, so they lower first (in
/// source order), then every other statement in source order (bd-9vouw.43).
pub(super) fn hoisted_statement_order(body: &[Statement]) -> impl Iterator<Item = &Statement> {
    let is_function_declaration = |statement: &&Statement| {
        matches!(
            statement_without_labels(statement),
            Statement::FunctionDeclaration(_)
        )
    };
    body.iter().filter(is_function_declaration).chain(
        body.iter()
            .filter(move |statement| !is_function_declaration(statement)),
    )
}

/// A module's top-level statements in evaluation order: function
/// declarations first (hoisted), then the exports of those functions and
/// every module request (`import`, `export ... from`), then the rest in
/// source order. ES2020 15.2.1.16.4 InitializeEnvironment creates a module's
/// function declarations and its exports of them before any module code
/// runs, and InnerModuleEvaluation evaluates every requested module before
/// the body (bd-9vouw.388): a dependency in a cycle can call an exported
/// function of the module that imported it, and a binding imported by a
/// statement at the end of the module is usable from its first line.
pub(super) fn module_statement_order(body: &[Statement]) -> std::vec::IntoIter<&Statement> {
    let function_names: BTreeSet<&str> = body
        .iter()
        .filter_map(|statement| match statement_without_labels(statement) {
            Statement::FunctionDeclaration(function) => function.name.as_deref(),
            _ => None,
        })
        .collect();
    // A top-level `var` is initialized (undefined) when the module is
    // instantiated, before any import runs, as a function is: its export is
    // published there too, so a module in a cycle reads undefined, not a
    // binding in its temporal dead zone (bd-1lsy.4.10.1).
    let var_names: BTreeSet<&str> = body
        .iter()
        .filter_map(|statement| match statement {
            Statement::VariableDeclaration(declaration)
                if declaration.kind == VariableDeclarationKind::Var =>
            {
                Some(declaration.declarations.iter())
            }
            _ => None,
        })
        .flatten()
        .filter_map(|declarator| match &declarator.pattern {
            BindingPattern::Identifier(name) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let rank = |statement: &Statement| match statement_without_labels(statement) {
        Statement::FunctionDeclaration(_) => 0u8,
        // `export default function () {}` (also a generator or async
        // function) is a hoistable declaration whose binding is *default*
        // (ES2020 15.2.3): it exists before any module request runs, so a
        // module in a cycle can call it (bd-9vouw.412). Its evaluation has
        // no side effect. A parenthesized `export default (function () {})`
        // has the same tree and is moved too, where the specification would
        // leave *default* uninitialized until the statement runs.
        Statement::Export(ExportDeclaration {
            kind: ExportKind::Default(Expression::Function { .. }),
            ..
        }) => 1,
        Statement::Export(ExportDeclaration {
            kind: ExportKind::NamedClause(clause),
            ..
        }) if clause.source().is_none() => {
            let locals = parse_named_export_clause_bindings(clause.canonical_head());
            if !locals.is_empty()
                && locals.iter().all(|(local, _)| {
                    function_names.contains(local.as_str()) || var_names.contains(local.as_str())
                })
            {
                1
            } else {
                3
            }
        }
        Statement::Import(_) => 2,
        Statement::Export(ExportDeclaration {
            kind: ExportKind::NamedClause(clause),
            ..
        }) if clause.source().is_some() => 2,
        _ => 3,
    };
    let mut ordered: Vec<&Statement> = body.iter().collect();
    ordered.sort_by_key(|statement| rank(statement));
    ordered.into_iter()
}

pub(super) fn alloc_register(cursor: &mut Reg) -> Reg {
    let register = *cursor;
    *cursor = cursor.checked_add(1).unwrap_or(u32::MAX);
    register
}

/// bd-9vouw.23: root-scope `let`/`const`/`var` bindings kept in frame
/// registers; the rest of a larger body's live in the runtime scope. Leaves
/// half of the 256-register QuickJS-lane frame for `var`/function bindings and
/// statement temporaries.
pub(super) const MAX_REGISTER_RESIDENT_ROOT_LEXICALS: usize = 128;

/// bd-9vouw.23: register-resident function-body locals. A body with more
/// spills the rest to its function-entry runtime scope. Within the budget a
/// lazily pinned local costs up to two registers (it lands above its own
/// initializer temporary), so 96 of them plus parameters and temporaries fit
/// the 256-register QuickJS-lane frame.
pub(super) const MAX_REGISTER_RESIDENT_FUNCTION_LOCALS: usize = 96;

/// bd-9vouw.23: array/object literals with more entries than this build
/// incrementally (NewArray/NewObject of zero, then one entry at a time) so
/// their entries' temporaries are reused. Smaller literals keep the batch
/// lowering unchanged.
pub(super) const MAX_BATCH_LITERAL_ENTRIES: usize = 64;

/// Sets an incrementally built object literal's prototype for its
/// `__proto__: v` entry and returns the literal (Annex B.3.1).
pub(super) const OBJECT_LITERAL_PROTOTYPE_CAPABILITY: &str = "builtin:ObjectLiteralPrototype";

/// An object literal entry `[key]: <anonymous function definition>`:
/// `(key, value)` to the one-entry object `{ [key]: value }` with the
/// function named by the key (ES2020 12.2.6.8, 9.2.11 SetFunctionName;
/// bd-9vouw.237). The literal spreads it in as any other entry.
pub(super) const OBJECT_LITERAL_NAMED_ENTRY_CAPABILITY: &str = "builtin:ObjectLiteralNamedEntry";
/// `export * from m` (bd-332pq): one argument, m's namespace object.
pub(crate) const MODULE_EXPORT_STAR_HOSTCALL: &str = "builtin:ModuleExportStar";

/// bd-j8f7q: marks a lowering unit whose static flow check assumed that each
/// local file or package it imports ([`is_bounded_import_specifier`]) yields
/// values labelled at most [`IFC_BOUNDED_IMPORT_LABEL`]. The interpreter
/// enforces the assumption at every such import edge before the imported
/// module runs. Lowering adds the marker only when the unit is refused
/// without it, so units that pass today are unchanged. At run time the
/// marker itself is a no-op.
pub(crate) const IFC_BOUNDED_IMPORTS_CONTRACT: &str = "builtin:IfcBoundedImportsContract";

/// The highest label a bounded unit assumes for a local import.
pub(crate) const IFC_BOUNDED_IMPORT_LABEL: Label = Label::Internal;

/// A specifier naming a local file (`./x.mjs`, `../x.mjs`, `/abs/x.mjs`), as
/// opposed to a package or builtin module name.
pub(crate) fn is_local_module_specifier(specifier: &str) -> bool {
    specifier.starts_with("./") || specifier.starts_with("../") || specifier.starts_with('/')
}

/// A specifier the bounded-imports contract covers (bd-j8f7q): a local file,
/// a package, or an engine-owned native provider. Source modules are lowered
/// and checked before execution. Native providers must authenticate their
/// exact descriptor and check their live exported state on every import;
/// all other core modules remain opaque.
pub(crate) fn is_bounded_import_specifier(specifier: &str) -> bool {
    is_local_module_specifier(specifier)
        || !crate::baseline_interpreter::is_node_core_module_specifier(specifier)
        || crate::module_resolver::NativeBuiltinModule::from_specifier(specifier).is_some()
}

pub(super) fn ops_assume_bounded_imports(ops: &[Ir2Op]) -> bool {
    ops.iter().any(|op| {
        matches!(&op.inner, Ir1Op::HostCall { capability, .. }
            if capability == IFC_BOUNDED_IMPORTS_CONTRACT)
    })
}

/// The flow label ceiling of a lowered unit, as its static check computed it
/// (bd-j8f7q): every value the unit can produce is at most this label.
pub(crate) fn lowered_unit_flow_label_ceiling(
    ir2: &Ir2Module,
    host_io_exception_provenance: HostIoExceptionProvenance,
) -> Label {
    ir2_flow_label_ceiling(&ir2.ops, host_io_exception_provenance)
}

/// bd-j8f7q: whether every module-loading op in `ops` is a top-level static
/// `ImportModule` covered by [`is_bounded_import_specifier`], with no dynamic
/// `import()` anywhere (top-level or nested) and no nested `ImportModule`.
fn ir2_ops_support_static_bounded_ceiling(ops: &[Ir2Op]) -> bool {
    let mut nested_worklist = Vec::<&[Ir1Op]>::new();
    for op in ops {
        match &op.inner {
            Ir1Op::ImportModule { specifier, .. } => {
                if !specifier.as_str().is_some_and(is_bounded_import_specifier) {
                    return false;
                }
            }
            Ir1Op::HostCall { capability, .. }
                if capability == crate::capability::DYNAMIC_IMPORT_CAPABILITY =>
            {
                return false;
            }
            Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
                nested_worklist.push(body_ops);
            }
            _ => {}
        }
    }
    while let Some(body_ops) = nested_worklist.pop() {
        for op in body_ops {
            match op {
                Ir1Op::ImportModule { .. } => return false,
                Ir1Op::HostCall { capability, .. }
                    if capability == crate::capability::DYNAMIC_IMPORT_CAPABILITY =>
                {
                    return false;
                }
                Ir1Op::DeclareFunction { body_ops, .. }
                | Ir1Op::CreateFunction { body_ops, .. } => {
                    nested_worklist.push(body_ops);
                }
                _ => {}
            }
        }
    }
    true
}

/// bd-j8f7q: if a static ESM unit has no dynamic `import()`, no nested
/// `ImportModule`, and every top-level static `ImportModule` satisfies
/// [`is_bounded_import_specifier`], return the flow label ceiling it would
/// have when every static dependency yields at most [`IFC_BOUNDED_IMPORT_LABEL`].
/// Used only when an already-loaded unbounded ESM module is later imported by
/// a bounded importer, and only after verifying transitively that every static
/// dependency in the module graph satisfies the bound.
pub(crate) fn lowered_unit_static_bounded_flow_label_ceiling(
    ir2: &Ir2Module,
    host_io_exception_provenance: HostIoExceptionProvenance,
) -> Option<Label> {
    if !ir2_ops_support_static_bounded_ceiling(&ir2.ops) {
        return None;
    }
    Some(ir2_flow_label_ceiling_impl(
        &ir2.ops,
        host_io_exception_provenance,
        true,
        true,
    ))
}

/// Source-name slot of a spilled non-lexical function-body local's
/// identity-qualified runtime name (lexical ones keep their source name, as
/// TDZ locals do). Only the binding id distinguishes them: nothing resolves a
/// spilled local by its source name (captured locals take the child-capture
/// route instead).
pub(super) const SPILLED_FUNCTION_LOCAL_NAME: &str = "spilled-local";

/// Upper bound on dataflow passes in `short_lived_local_release_points`;
/// past it every local keeps its pinned register.
pub(super) const MAX_LOCAL_ASSIGNMENT_PASSES: usize = 64;

/// bd-9vouw.23: function locals that need a register only while they are in
/// use. Each candidate (register resident, reached only through
/// Load/Store/InitializeBinding) qualifies when every read follows a write on
/// every path from function entry. That is a forward must-analysis over the
/// body's labels and jumps; `BeginTry` passes its entry state to the catch
/// and finally handlers, since every protected op's state contains it.
/// A qualifying local never reads the frame's initial `undefined`, so a
/// reusable statement register serves it. The register stays reserved from
/// the first reference to the last. It is also reserved through the back
/// edge of every loop that starts after the first reference and before the
/// last, because a value written before such a loop is read inside it.
/// A loop that starts after the first reference cannot carry a value from
/// one iteration to the next: the loop head does not have the local
/// assigned, so each iteration writes it before reading it.
/// Returns the release point of each qualifying local: the op index after
/// which its register is free. `body_ops` is walked once per pass, so callers
/// pass a cheap iterator (the top-level body's ops are IR2-annotated).
pub(super) fn short_lived_local_release_points<'a>(
    body_ops: impl Iterator<Item = &'a Ir1Op> + Clone,
    candidates: &BTreeSet<BindingId>,
) -> BTreeMap<BindingId, usize> {
    fn flow_into(states: &mut BTreeMap<u32, Vec<u64>>, label: u32, state: &[u64]) -> bool {
        match states.get_mut(&label) {
            None => {
                states.insert(label, state.to_vec());
                true
            }
            Some(existing) => {
                let mut changed = false;
                for (word, incoming) in existing.iter_mut().zip(state) {
                    let met = *word & incoming;
                    changed |= met != *word;
                    *word = met;
                }
                changed
            }
        }
    }
    fn has(state: &[u64], index: usize) -> bool {
        state[index / 64] & (1 << (index % 64)) != 0
    }

    if candidates.is_empty() {
        return BTreeMap::new();
    }
    let index_of = candidates
        .iter()
        .enumerate()
        .map(|(index, binding_id)| (*binding_id, index))
        .collect::<BTreeMap<_, _>>();
    let words = candidates.len().div_ceil(64);
    let label_positions = body_ops
        .clone()
        .enumerate()
        .filter_map(|(index, op)| match op {
            Ir1Op::Label { id } => Some((*id, index)),
            _ => None,
        })
        .collect::<BTreeMap<u32, usize>>();

    let mut label_states = BTreeMap::<u32, Vec<u64>>::new();
    let mut read_before_write = vec![0u64; words];
    let mut converged = false;
    for _ in 0..MAX_LOCAL_ASSIGNMENT_PASSES {
        let mut changed = false;
        // `None`: unreachable by fallthrough (after a jump, return or throw).
        let mut state = Some(vec![0u64; words]);
        for op in body_ops.clone() {
            match op {
                Ir1Op::Label { id } => {
                    state = match (state, label_states.get(id)) {
                        (Some(mut current), Some(incoming)) => {
                            for (word, other) in current.iter_mut().zip(incoming) {
                                *word &= other;
                            }
                            Some(current)
                        }
                        (current, None) => current,
                        (None, Some(incoming)) => Some(incoming.clone()),
                    };
                }
                Ir1Op::LoadBinding { binding_id } => {
                    if let (Some(current), Some(&index)) = (&state, index_of.get(binding_id))
                        && !has(current, index)
                    {
                        read_before_write[index / 64] |= 1 << (index % 64);
                    }
                }
                Ir1Op::StoreBinding { binding_id } | Ir1Op::InitializeBinding { binding_id } => {
                    if let (Some(current), Some(&index)) = (&mut state, index_of.get(binding_id)) {
                        current[index / 64] |= 1 << (index % 64);
                    }
                }
                Ir1Op::Jump { label_id } => {
                    if let Some(current) = &state {
                        changed |= flow_into(&mut label_states, *label_id, current);
                    }
                    state = None;
                }
                Ir1Op::JumpIfFalsy { label_id }
                | Ir1Op::JumpIfFalsyConsume { label_id }
                | Ir1Op::JumpIfTruthy { label_id }
                | Ir1Op::JumpIfNullish { label_id }
                | Ir1Op::ForInNext {
                    done_label: label_id,
                }
                | Ir1Op::ForOfNext {
                    done_label: label_id,
                } => {
                    if let Some(current) = &state {
                        changed |= flow_into(&mut label_states, *label_id, current);
                    }
                }
                Ir1Op::BeginTry {
                    catch_label,
                    finally_label,
                } => {
                    if let Some(current) = &state {
                        changed |= flow_into(&mut label_states, *catch_label, current);
                        if let Some(finally_label) = finally_label {
                            changed |= flow_into(&mut label_states, *finally_label, current);
                        }
                    }
                }
                Ir1Op::Return | Ir1Op::Throw => state = None,
                _ => {}
            }
        }
        if !changed {
            converged = true;
            break;
        }
    }
    if !converged {
        return BTreeMap::new();
    }

    let mut back_edges = Vec::<(usize, usize)>::new();
    let mut reference_spans = BTreeMap::<BindingId, (usize, usize)>::new();
    for (index, op) in body_ops.enumerate() {
        match op {
            Ir1Op::Jump { label_id }
            | Ir1Op::JumpIfFalsy { label_id }
            | Ir1Op::JumpIfFalsyConsume { label_id }
            | Ir1Op::JumpIfTruthy { label_id }
            | Ir1Op::JumpIfNullish { label_id }
            | Ir1Op::ForInNext {
                done_label: label_id,
            }
            | Ir1Op::ForOfNext {
                done_label: label_id,
            } => match label_positions.get(label_id) {
                Some(&target) if target < index => back_edges.push((target, index)),
                Some(_) => {}
                // A jump out of the body: no sound loop structure to reason
                // about, so keep every local pinned.
                None => return BTreeMap::new(),
            },
            Ir1Op::LoadBinding { binding_id }
            | Ir1Op::StoreBinding { binding_id }
            | Ir1Op::InitializeBinding { binding_id }
                if index_of.contains_key(binding_id) =>
            {
                reference_spans
                    .entry(*binding_id)
                    .and_modify(|(_, last)| *last = index)
                    .or_insert((index, index));
            }
            _ => {}
        }
    }

    reference_spans
        .into_iter()
        .filter(|(binding_id, _)| {
            let index = index_of[binding_id];
            read_before_write[index / 64] & (1 << (index % 64)) == 0
        })
        .map(|(binding_id, (first, mut last))| {
            loop {
                let mut widened = false;
                for &(loop_head, back_edge) in &back_edges {
                    if first < loop_head && loop_head <= last && back_edge > last {
                        last = back_edge;
                        widened = true;
                    }
                }
                if !widened {
                    break (binding_id, last);
                }
            }
        })
        .collect()
}

/// bd-9vouw.214: the short-lived locals (`releases`: release point of each)
/// that must take the spill route so that at most `capacity` of them hold a
/// register at once. A local holds its register from its first reference
/// through its release point. Scanning first references in order, a local
/// that would exceed the capacity evicts the live one released last
/// (possibly itself), which spills the fewest locals an interval schedule
/// allows.
pub(super) fn short_lived_overlap_spills(
    body_ops: &[Ir1Op],
    releases: &BTreeMap<BindingId, usize>,
    capacity: usize,
) -> BTreeSet<BindingId> {
    if releases.len() <= capacity {
        return BTreeSet::new();
    }
    let mut first_reference = BTreeMap::<BindingId, usize>::new();
    for (index, op) in body_ops.iter().enumerate() {
        if let Ir1Op::LoadBinding { binding_id }
        | Ir1Op::StoreBinding { binding_id }
        | Ir1Op::InitializeBinding { binding_id } = op
            && releases.contains_key(binding_id)
        {
            first_reference.entry(*binding_id).or_insert(index);
        }
    }
    let mut ranges = first_reference
        .into_iter()
        .map(|(binding_id, first)| (first, releases[&binding_id], binding_id))
        .collect::<Vec<_>>();
    ranges.sort_unstable();
    let mut live = BTreeSet::<(usize, BindingId)>::new();
    let mut spilled = BTreeSet::new();
    for (first, release, binding_id) in ranges {
        while let Some(&(live_release, live_id)) = live.first()
            && live_release < first
        {
            live.remove(&(live_release, live_id));
        }
        live.insert((release, binding_id));
        if live.len() > capacity
            && let Some(latest) = live.pop_last()
        {
            spilled.insert(latest.1);
        }
    }
    spilled
}

/// bd-9vouw.23: register of a register-resident function local, allocated at
/// its first reference. A short-lived local takes the lowest register above
/// the pinned region that holds nothing live (not in the live set, not on the
/// value stack) and stays in the live set, which statement-boundary rewinds
/// never go below, until its release point. Taking the next statement
/// register instead placed each local above its own statement's temporaries,
/// so locals live across many statements (a `var` in an inlined `finally`
/// copy) ratcheted the frame by a statement's width each. Every other local
/// pins a fresh register for the rest of the body. The top-level body's
/// lowering-internal temporaries take the same route (bd-9vouw.255).
#[allow(clippy::too_many_arguments)]
pub(super) fn function_local_register(
    binding_id: BindingId,
    binding_registers: &mut BTreeMap<BindingId, Reg>,
    short_lived_locals: &BTreeMap<BindingId, usize>,
    live_registers: &mut BTreeSet<Reg>,
    value_stack: &[Reg],
    cursor: &mut Reg,
    pinned_high: &mut Reg,
    high_water: &mut Reg,
) -> Reg {
    *binding_registers.entry(binding_id).or_insert_with(|| {
        if short_lived_locals.contains_key(&binding_id) {
            let register = (*pinned_high..*cursor)
                .find(|register| {
                    !live_registers.contains(register) && !value_stack.contains(register)
                })
                .unwrap_or_else(|| alloc_register(cursor));
            live_registers.insert(register);
            register
        } else {
            alloc_pinned_register(cursor, pinned_high, high_water)
        }
    })
}

/// Whether a store-retarget runs in top-level code (where registers may carry
/// pre-seeded `set_register_label` entries) or in a deferred function body
/// (where `register_base >= module_frame_size`, strictly above any top-level
/// seeds, so `write_reg` and `GetProperty` never inherit a seeded label).
#[derive(Debug, Clone, Copy)]
pub(super) enum StoreRetargetScope {
    TopLevel,
    FunctionBody { first_index: usize },
}

/// bd-9vouw.494: `x = <expr>` and `let x = <expr>` for a register-resident
/// binding computed the value into a temporary and copied it, `Add t, a, b;
/// Move x, t`. When the instruction just emitted wrote that temporary, it
/// writes the binding's register instead and the copy is not emitted.
///
/// Sound only when nothing else can observe the temporary or the order of the
/// two writes, which the caller establishes:
/// - `src` is a dead temporary: above the statement floor and the pinned
///   bindings, not a live slot or an iterator anchor, and not on the value
///   stack once the stored value is popped;
/// - no label is bound at the end of the stream (`label_at_end`), so no jump
///   lands between the producer and the copy (a conditional expression's
///   arms each write the temporary and join there);
/// - the producer sits in the current function (`scope`).
///
/// The producer kinds read every operand before they write their destination
/// (a call writes it when it returns, a throwing producer never), and each
/// writes a label computed from its operands with `write_reg_with_label`,
/// which the copy reproduced exactly (`Move` writes the source's label the
/// same way). At top level, kinds whose destination label consults
/// `seeded_register_labels` (`write_reg` literal loads/allocations and
/// `GetProperty`) are excluded; in a deferred function body
/// (`StoreRetargetScope::FunctionBody`), physical registers sit above all
/// top-level seeds so those producers are exact too.
pub(super) fn retarget_store_producer(
    instructions: &mut [Ir3Instruction],
    scope: StoreRetargetScope,
    src: Reg,
    dst: Reg,
    src_is_dead_temporary: bool,
    label_at_end: bool,
) -> bool {
    if src == dst {
        return true;
    }
    let (first_index, allow_unseeded_producers) = match scope {
        StoreRetargetScope::TopLevel => (0, false),
        StoreRetargetScope::FunctionBody { first_index } => (first_index, true),
    };
    if label_at_end || instructions.len() <= first_index {
        return false;
    }
    let Some(last) = instructions.last_mut() else {
        return false;
    };
    if !src_is_dead_temporary {
        return false;
    }
    // `Call`, `CallMethod`, `Construct`, `GetProperty`, and `GetPropertyStatic`
    // read all operand values and IFC labels up front and write `dst` only upon
    // normal completion (leaving the binding unchanged on throw; register-resident
    // locals are private to the caller frame and never observable by callees).
    // Keep `TemplateLiteral` conservative when it reads `dst` as a part.
    let in_range = |range: &RegRange| dst >= range.start && dst - range.start < range.count;
    let reads_dst = match &*last {
        Ir3Instruction::TemplateLiteral { parts, .. } => in_range(parts),
        _ => false,
    };
    if reads_dst {
        return false;
    }
    let written = match last {
        Ir3Instruction::Add { dst, .. }
        | Ir3Instruction::Sub { dst, .. }
        | Ir3Instruction::Mul { dst, .. }
        | Ir3Instruction::Div { dst, .. }
        | Ir3Instruction::Mod { dst, .. }
        | Ir3Instruction::Exp { dst, .. }
        | Ir3Instruction::UnaryNeg { dst, .. }
        | Ir3Instruction::UnaryPlus { dst, .. }
        | Ir3Instruction::LogicalNot { dst, .. }
        | Ir3Instruction::BitNot { dst, .. }
        | Ir3Instruction::TypeOf { dst, .. }
        | Ir3Instruction::Lt { dst, .. }
        | Ir3Instruction::Lte { dst, .. }
        | Ir3Instruction::Gt { dst, .. }
        | Ir3Instruction::Gte { dst, .. }
        | Ir3Instruction::Eq { dst, .. }
        | Ir3Instruction::StrictEq { dst, .. }
        | Ir3Instruction::NotEq { dst, .. }
        | Ir3Instruction::StrictNotEq { dst, .. }
        | Ir3Instruction::BitAnd { dst, .. }
        | Ir3Instruction::BitOr { dst, .. }
        | Ir3Instruction::BitXor { dst, .. }
        | Ir3Instruction::Shl { dst, .. }
        | Ir3Instruction::Shr { dst, .. }
        | Ir3Instruction::Ushr { dst, .. }
        | Ir3Instruction::Move { dst, .. }
        | Ir3Instruction::Call { dst, .. }
        | Ir3Instruction::CallMethod { dst, .. }
        | Ir3Instruction::Construct { dst, .. }
        | Ir3Instruction::LoadScoped { dst, .. }
        | Ir3Instruction::LoadThis { dst }
        | Ir3Instruction::LoadNewTarget { dst }
        | Ir3Instruction::TemplateLiteral { dst, .. } => dst,
        Ir3Instruction::LoadInt { dst, .. }
        | Ir3Instruction::LoadFloat { dst, .. }
        | Ir3Instruction::LoadBool { dst, .. }
        | Ir3Instruction::LoadNull { dst }
        | Ir3Instruction::LoadUndefined { dst }
        | Ir3Instruction::LoadStr { dst, .. }
        | Ir3Instruction::LoadBigInt { dst, .. }
        | Ir3Instruction::NewObject { dst }
        | Ir3Instruction::NewArray { dst }
        | Ir3Instruction::LoadName { dst, .. }
        | Ir3Instruction::CreateClosure { dst, .. }
        | Ir3Instruction::ForInInit { dst, .. }
        | Ir3Instruction::ForOfInit { dst, .. }
        | Ir3Instruction::GetProperty { dst, .. }
        | Ir3Instruction::GetPropertyStatic { dst, .. }
            if allow_unseeded_producers =>
        {
            dst
        }
        _ => return false,
    };
    if *written != src {
        return false;
    }
    *written = dst;
    true
}

/// Thread branch targets through unconditional `Jump` trampolines without
/// deleting or shifting instructions (preserving all PC, source-location,
/// exception-table, and function-entry indices).
pub(super) fn thread_ir3_jumps(instructions: &mut [Ir3Instruction]) {
    let jump_targets: Vec<Option<u32>> = instructions
        .iter()
        .map(|instruction| match instruction {
            Ir3Instruction::Jump { target } => Some(*target),
            _ => None,
        })
        .collect();
    let resolve = |mut target: u32| -> u32 {
        for _ in 0..16 {
            let Some(Some(next)) = jump_targets.get(target as usize) else {
                break;
            };
            if *next == target {
                break;
            }
            target = *next;
        }
        target
    };
    for instruction in instructions.iter_mut() {
        match instruction {
            Ir3Instruction::Jump { target }
            | Ir3Instruction::JumpIf { target, .. }
            | Ir3Instruction::JumpIfNot { target, .. }
            | Ir3Instruction::JumpIfNullish { target, .. } => {
                *target = resolve(*target);
            }
            Ir3Instruction::ForOfNext { done_target, .. }
            | Ir3Instruction::ForInNext { done_target, .. } => {
                *done_target = resolve(*done_target);
            }
            _ => {}
        }
    }
}

/// bd-9vouw.23: once a batch array or object literal is built, its element
/// and key registers are dead. When nothing live sits at or above the lowest
/// of them (no value-stack entry, and it is above the statement floor, pinned
/// bindings and live slots), move the literal to the first register above
/// the value stack's top and that floor, and rewind the cursor past it.
/// Without this, nested literals in one statement used
/// every register until the statement ended (Test262's
/// harness/byteConversionValues.js needed a 1295-register frame).
/// bd-9vouw.494: operands below the floor are binding registers a value read
/// in place (straight_line_consumer_reads_in_place), not temporaries; they
/// are left alone, and the temporaries among the rest are still reclaimed.
/// So are the registers of bindings a straight-line consumer read in place
/// above the floor (`bindings_read_in_place`): a short-lived local read in
/// place is not a temporary of the call or literal that consumes it, and
/// counting it made compaction give up below earlier results (the n68 gate:
/// top-level `[o.m(1), ...]` kept four registers per call).
#[allow(clippy::too_many_arguments)]
pub(super) fn compact_batch_literal(
    instructions: &mut Vec<Ir3Instruction>,
    literal: Reg,
    operands: &[Reg],
    value_stack: &[Reg],
    reserved_below: Reg,
    cursor: &mut Reg,
    high_water: &mut Reg,
    bindings_read_in_place: &BTreeSet<Reg>,
) -> Reg {
    let Some(&lowest_operand) = operands
        .iter()
        .filter(|&&operand| operand >= reserved_below && !bindings_read_in_place.contains(&operand))
        .min()
    else {
        return literal;
    };
    if lowest_operand >= literal
        || value_stack
            .iter()
            .any(|register| *register >= lowest_operand)
    {
        return literal;
    }
    // bd-9vouw.86: the temporaries between the value stack's top and the
    // lowest operand are dead as well: nothing names them but the stack,
    // pinned bindings and live slots, which the floor already excludes (a
    // member call's receiver copy and property key are consumed before the
    // call). So the result goes just above the stack top; taking the lowest
    // operand's register leaked two registers per top-level member call.
    let base = value_stack
        .iter()
        .max()
        .map_or(reserved_below, |top| top.saturating_add(1))
        .max(reserved_below);
    instructions.push(Ir3Instruction::Move {
        dst: base,
        src: literal,
    });
    *high_water = (*high_water).max(*cursor);
    *cursor = base.saturating_add(1);
    base
}

/// The value stack as call-result compaction sees it at the top level. The
/// binding registers a compound assignment reads in place
/// (compound_left_operand_reads_in_place) are pinned bindings, not
/// temporaries, so a stack holding only them compacts as an empty one does:
/// the result stays in its register.
pub(super) fn compaction_value_stack<'a>(
    value_stack: &'a [Reg],
    in_place: &BTreeSet<Reg>,
) -> &'a [Reg] {
    if value_stack
        .iter()
        .all(|register| in_place.contains(register))
    {
        &[]
    } else {
        value_stack
    }
}

/// bd-9vouw.23: once a call (Call, CallMethod, Construct, HostCall) has
/// produced `result`, its callee, receiver and argument registers and the
/// contiguous argument copies are dead. Reclaim the temporaries among them
/// as [`compact_batch_literal`] reclaims a built literal's operands; operands
/// below `reserved_below` (pinned bindings, live slots, the statement floor)
/// are not temporaries and are left alone. Without this each call held about
/// twice its arity plus two registers until its statement ended, so an array
/// literal or argument list of ~40 calls (`[f(1, 2), f(1, 2), ...]`)
/// overflowed the 256-register frame. A call that leaves the value stack
/// empty is left as it is: nothing accumulates above it, and the statement
/// boundary rewind reclaims its registers without an extra Move.
/// bd-9vouw.375: the argument window of a Call, CallMethod, or Construct. When
/// the arguments already sit in a contiguous range of allocated registers
/// (`first..=last`, `last < *cursor`), the call reads them directly in place;
/// otherwise each is copied into a fresh contiguous window above the cursor.
/// A call reads its arguments' values and labels from the window when it runs
/// and writes only its result (allocated at `*cursor`, strictly above `last`),
/// while `compact_call_result` protects `reserved_below`, `value_stack`, and
/// `bindings_read_in_place`.
pub(super) fn call_argument_window(
    args: &[Reg],
    cursor: &mut Reg,
    instructions: &mut Vec<Ir3Instruction>,
) -> RegRange {
    let count = u32::try_from(args.len()).unwrap_or(u32::MAX);
    if let (Some(&first), Some(&last)) = (args.first(), args.last())
        && args
            .iter()
            .zip(first..)
            .all(|(&arg, expected)| arg == expected)
        && last < *cursor
    {
        return RegRange {
            start: first,
            count,
        };
    }
    let start = *cursor;
    for &arg in args {
        let dst = alloc_register(cursor);
        instructions.push(Ir3Instruction::Move { dst, src: arg });
    }
    RegRange { start, count }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compact_call_result(
    instructions: &mut Vec<Ir3Instruction>,
    result: Reg,
    operands: &[Reg],
    copies: RegRange,
    value_stack: &[Reg],
    reserved_below: Reg,
    cursor: &mut Reg,
    high_water: &mut Reg,
    bindings_read_in_place: &BTreeSet<Reg>,
) -> Reg {
    if value_stack.is_empty() {
        return result;
    }
    let temporaries = operands
        .iter()
        .copied()
        .chain(copies.start..copies.start.saturating_add(copies.count))
        .filter(|register| *register >= reserved_below)
        .collect::<Vec<_>>();
    let Some(&lowest_operand) = temporaries
        .iter()
        .filter(|&&operand| operand >= reserved_below && !bindings_read_in_place.contains(&operand))
        .min()
    else {
        return result;
    };
    if lowest_operand >= result
        || value_stack
            .iter()
            .any(|register| *register >= lowest_operand)
    {
        return result;
    }
    let base = value_stack
        .iter()
        .max()
        .map_or(reserved_below, |top| top.saturating_add(1))
        .max(reserved_below);
    // Retarget the call's own destination register directly instead of emitting
    // a trailing Move: Call, CallMethod, Construct, and HostCall read every
    // operand and join IFC labels before writing `dst` only on normal return.
    let retargeted = match instructions.last_mut() {
        Some(
            Ir3Instruction::Call { dst, .. }
            | Ir3Instruction::CallMethod { dst, .. }
            | Ir3Instruction::Construct { dst, .. }
            | Ir3Instruction::HostCall { dst, .. },
        ) if *dst == result => {
            *dst = base;
            true
        }
        _ => false,
    };
    if !retargeted {
        instructions.push(Ir3Instruction::Move {
            dst: base,
            src: result,
        });
    }
    *high_water = (*high_water).max(*cursor);
    *cursor = base.saturating_add(1);
    base
}

/// bd-9vouw.23: lowest register a statement-boundary rewind may return to
/// while name-status slots or short-lived locals are live (a status slot is
/// resolved before an assignment's RHS and consumed by its put). Pinning
/// them instead cost one register per assignment to an undeclared name, or
/// per expression temporary, for the rest of the body.
pub(super) fn live_status_register_ceiling(live: &BTreeSet<Reg>) -> Reg {
    live.last().map_or(0, |register| register.saturating_add(1))
}

/// bd-9vouw.494: whether `register` is an expression temporary that nothing
/// names once it has left the value stack: at or above the statement floor,
/// the pinned bindings and the innermost loop iterator's body floor, not a
/// live slot (a name status or a short-lived local, which may sit above it:
/// a method call's receiver local takes the register after its object's
/// copy), and not on the stack.
pub(super) fn is_dead_expression_temporary(
    register: Reg,
    value_stack: &[Reg],
    anchors: &[IteratorAnchor],
    floor: Reg,
    pinned_high: Reg,
    live: &BTreeSet<Reg>,
) -> bool {
    let reserved = floor.max(pinned_high);
    let reserved = anchors
        .last()
        .map_or(reserved, |anchor| reserved.max(anchor.body_floor));
    register >= reserved && !live.contains(&register) && !value_stack.contains(&register)
}

/// bd-9vouw.23: a for-in/for-of iterator that stays on the lowering value
/// stack for its loop's whole body: its stack slot, its register, and the
/// lowest register the body's statements may reuse (the loop head's
/// per-iteration value register, dead once the loop variable is stored).
#[derive(Debug, Clone, Copy)]
pub(super) struct IteratorAnchor {
    pub(super) depth: usize,
    pub(super) iterator: Reg,
    pub(super) body_floor: Reg,
}

/// bd-9vouw.23: where a statement-ending op (Pop, Discard, Return, Throw) may
/// rewind the cursor, if anywhere. An empty value stack ends a statement:
/// rewind to the statement floor. Inside a for-in/for-of body the loop's
/// iterator stays on the stack, so no statement there ever emptied it and a
/// body of ~40 statements overflowed the 256-register frame; when exactly the
/// innermost loop's iterator (and entries below it) remains, rewind to that
/// body's floor instead. Never below pinned bindings or live slots.
pub(super) fn statement_rewind_target(
    value_stack: &[Reg],
    anchors: &[IteratorAnchor],
    floor: Reg,
    pinned_high: Reg,
    live: &BTreeSet<Reg>,
) -> Option<Reg> {
    let base = match (value_stack.last(), anchors.last()) {
        (None, _) => floor,
        (Some(&top), Some(anchor))
            if value_stack.len() == anchor.depth.saturating_add(1)
                && top == anchor.iterator
                && value_stack
                    .iter()
                    .all(|register| *register < anchor.body_floor) =>
        {
            anchor.body_floor.max(floor)
        }
        _ => return None,
    };
    Some(
        base.max(pinned_high)
            .max(live_status_register_ceiling(live)),
    )
}

/// bd-9vouw.202: where the cursor may rewind after an op that consumed the
/// values above the stack's highest live register inside an expression (a
/// member definition leaving its target object, a Discard that did not end
/// the statement). Registers above every live stack value hold dead
/// temporaries: values that cross a label travel through bindings, which
/// `pinned_high` protects, as do live slots and an enclosing loop body's
/// floor. Only an emptied stack used to rewind, so an object or class
/// literal whose expression kept an assignment target on the stack
/// (`internals.Base = class { ... }`, joi's 70-method Base) took fresh
/// registers for every member and overflowed the 256-register frame.
pub(super) fn expression_rewind_target(
    value_stack: &[Reg],
    anchors: &[IteratorAnchor],
    floor: Reg,
    pinned_high: Reg,
    live: &BTreeSet<Reg>,
) -> Option<Reg> {
    let top = value_stack.iter().max()?;
    let target = top
        .saturating_add(1)
        .max(floor)
        .max(pinned_high)
        .max(live_status_register_ceiling(live));
    Some(
        anchors
            .last()
            .map_or(target, |anchor| target.max(anchor.body_floor)),
    )
}

/// bd-9vouw.23: forget loops whose iterator has left the value stack.
/// Whether the value a store into a register-resident binding leaves on the
/// value stack must be read from a copy of the binding's register. The
/// stack entry was the binding's register itself, so when the expression
/// went on to use the value, a later write to the same binding inside that
/// expression changed it: `[i = 2, i = 3]` was [3, 3], `f(++i, ++i)` passed
/// i's final value twice and `(j = 1) + (j = 2)` was 4. A value the next op
/// discards or stores again needs no copy (the statement form, and the
/// method-call chains of bd-9vouw.246, keep their register reuse), and one
/// carried into a jump or label, or expected at an iterator-cleanup label,
/// keeps its register because join points name it.
pub(super) fn store_result_needs_copy(
    next: Option<&Ir1Op>,
    stored: Reg,
    iterator_cleanup_labels: &BTreeMap<u32, Reg>,
) -> bool {
    // bd-9vouw.494: an op that pops the value at once (an operator, a
    // property read, a return) reads the binding's register before anything
    // can write the binding again, so it needs no copy either: a method
    // call's receiver store feeds its method lookup directly. Operator and
    // property-read results never reuse a binding's register, which sits
    // below every reusable temporary (pure_op_result_register).
    !matches!(
        next,
        None | Some(
            Ir1Op::Pop
                | Ir1Op::Discard
                | Ir1Op::StoreBinding { .. }
                | Ir1Op::InitializeBinding { .. }
                | Ir1Op::Label { .. }
                | Ir1Op::Jump { .. }
                | Ir1Op::JumpIfFalsy { .. }
                | Ir1Op::JumpIfFalsyConsume { .. }
                | Ir1Op::JumpIfTruthy { .. }
                | Ir1Op::JumpIfNullish { .. }
                | Ir1Op::BinaryOp { .. }
                | Ir1Op::UnaryOp { .. }
                | Ir1Op::GetProperty { .. }
                | Ir1Op::Return
        )
    ) && !iterator_cleanup_labels
        .values()
        .any(|register| *register == stored)
}

/// Whether the read of a pinned register binding at `ops[index]` may push the
/// binding's register itself instead of a copy: the op that consumes it comes
/// next (or after one pure literal/binding load for a binary op) and reads it
/// before anything can write the binding:
/// - an operator, unary op, Return, or static/dynamic property read
///   (bd-9vouw.330), whose result register is never a pinned binding;
/// - a statement-position `SetProperty` (followed immediately by `Pop`/`Discard`);
/// - a 0/1-argument `Call`/`Construct` or 1-argument `CallMethod` (where
///   `call_argument_window` passes the single pinned register directly as
///   `RegRange { start, count: 1 }`);
/// - the right operand of an arithmetic or bitwise compound assignment
///   (`s += i`), which pushes the target's value or a fresh register, never
///   its operand (bd-9vouw.486).
///
/// Any other read is a copy, as an assignment may follow it (`x + (x = 5)`).
pub(super) fn pinned_read_consumed_in_place(ops: &[impl FlowOp], index: usize) -> bool {
    let op_at = |offset: usize| ops.get(index + offset).map(FlowOp::inner);
    let operator = |op: Option<&Ir1Op>| matches!(op, Some(Ir1Op::BinaryOp { .. }));
    let stmt_drop = |op: Option<&Ir1Op>| matches!(op, Some(Ir1Op::Pop | Ir1Op::Discard));
    operator(op_at(1))
        || matches!(
            op_at(1),
            Some(
                Ir1Op::GetProperty { .. }
                    | Ir1Op::UnaryOp { .. }
                    | Ir1Op::Return
                    | Ir1Op::Throw
                    | Ir1Op::Call { arg_count: 0 | 1 }
                    | Ir1Op::CallMethod { arg_count: 1 }
                    | Ir1Op::Construct { arg_count: 0 | 1 }
                    | Ir1Op::JumpIfTruthy { .. }
                    | Ir1Op::JumpIfFalsyConsume { .. }
                    | Ir1Op::JumpIfNullish { .. }
                    | Ir1Op::ForInInit
                    | Ir1Op::ForOfInit
                    | Ir1Op::IteratorClose { .. }
            )
        )
        || (matches!(op_at(1), Some(Ir1Op::JumpIfFalsy { .. })) && stmt_drop(op_at(2)))
        || (matches!(
            op_at(1),
            Some(
                Ir1Op::SetProperty { .. }
                    | Ir1Op::InitializeBinding { .. }
                    | Ir1Op::StoreBinding { .. }
                    | Ir1Op::AssignOp {
                        operator: AssignmentOperator::Assign,
                        ..
                    }
            )
        ) && stmt_drop(op_at(2)))
        || compound_assignment_consumes_operand(op_at(1))
        || (matches!(
            op_at(1),
            Some(Ir1Op::LoadLiteral { .. } | Ir1Op::LoadBinding { .. })
        ) && operator(op_at(2)))
}

/// The operator whose result is exactly the negation of `operator`'s, with
/// the same evaluation (`a != b` is `!(a == b)`, ES2020 13.11.1), for an
/// (in)equality; `None` for every other operator (a relational one is false
/// both ways on NaN).
pub(super) fn negated_equality(operator: BinaryOperator) -> Option<BinaryOperator> {
    match operator {
        BinaryOperator::Equal => Some(BinaryOperator::NotEqual),
        BinaryOperator::NotEqual => Some(BinaryOperator::Equal),
        BinaryOperator::StrictEqual => Some(BinaryOperator::StrictNotEqual),
        BinaryOperator::StrictNotEqual => Some(BinaryOperator::StrictEqual),
        _ => None,
    }
}

/// Whether `next` is an arithmetic or bitwise compound assignment to a
/// binding, which takes the IR1 stack top as its right operand.
pub(super) fn compound_assignment_consumes_operand(next: Option<&Ir1Op>) -> bool {
    matches!(
        next,
        Some(Ir1Op::AssignOp { operator, .. }) if matches!(
            operator,
            AssignmentOperator::AddAssign
                | AssignmentOperator::SubtractAssign
                | AssignmentOperator::MultiplyAssign
                | AssignmentOperator::DivideAssign
                | AssignmentOperator::RemainderAssign
                | AssignmentOperator::ExponentiateAssign
                | AssignmentOperator::LeftShiftAssign
                | AssignmentOperator::RightShiftAssign
                | AssignmentOperator::UnsignedRightShiftAssign
                | AssignmentOperator::BitwiseAndAssign
                | AssignmentOperator::BitwiseOrAssign
                | AssignmentOperator::BitwiseXorAssign
        )
    )
}

/// Whether `next` is a `++`/`--` of a binding, whose IR1 right operand (the
/// literal 1) no lowering reads: each steps the target's own value
/// (lower_assign_op_to_ir3, lower_postfix_update_to_ir3, the register arms'
/// `Inc`/`Dec`), so the literal needs a stack slot but no instruction
/// (bd-9vouw.486).
pub(super) fn update_assignment_ignores_operand(next: Option<&Ir1Op>) -> bool {
    matches!(
        next,
        Some(Ir1Op::AssignOp { operator, .. }) if matches!(
            operator,
            AssignmentOperator::IncrementAssign
                | AssignmentOperator::DecrementAssign
                | AssignmentOperator::PostIncrementAssign
                | AssignmentOperator::PostDecrementAssign
        )
    )
}

/// How far the in-place scans below look ahead: every read scans, so an
/// unbounded scan of nested right sides or argument lists was quadratic.
pub(super) const STRAIGHT_LINE_SCAN_LIMIT: usize = 64;

/// The (pops, pushes) of an op that runs no branch and does not write
/// `binding_id`, for the in-place scans below; `None` for every other op
/// (a jump, a label, a write of the binding, an op whose effect is not
/// listed), which ends a scan with a copy.
pub(super) fn straight_line_stack_effect(
    op: &Ir1Op,
    binding_id: BindingId,
) -> Option<(usize, usize)> {
    Some(match op {
        Ir1Op::LoadLiteral { .. }
        | Ir1Op::LoadName { .. }
        | Ir1Op::LoadBinding { .. }
        | Ir1Op::LoadThis
        | Ir1Op::CreateFunction { .. } => (0, 1),
        Ir1Op::StoreBinding { binding_id: other }
        | Ir1Op::AssignOp {
            binding_id: other, ..
        } if *other != binding_id => (1, 1),
        Ir1Op::GetProperty {
            key: Ir1PropertyKey::Static(_),
        }
        | Ir1Op::UnaryOp { .. } => (1, 1),
        Ir1Op::GetProperty {
            key: Ir1PropertyKey::Dynamic,
        }
        | Ir1Op::BinaryOp { .. } => (2, 1),
        Ir1Op::Call { arg_count } | Ir1Op::Construct { arg_count } => {
            ((*arg_count as usize).saturating_add(1), 1)
        }
        Ir1Op::CallMethod { arg_count } => ((*arg_count as usize).saturating_add(2), 1),
        Ir1Op::NewArray { count } => (*count as usize, 1),
        Ir1Op::NewObject { count } => ((*count as usize).saturating_mul(2), 1),
        Ir1Op::SetProperty {
            key: Ir1PropertyKey::Static(_),
            ..
        } => (2, 1),
        Ir1Op::SetProperty {
            key: Ir1PropertyKey::Dynamic,
            ..
        } => (3, 1),
        _ => return None,
    })
}

/// bd-9vouw.494: whether the read of register binding `binding_id` at
/// `ops[index]` reaches the op that consumes it across straight-line code
/// only, and that op reads it in place when it runs: scanning forward over
/// ops whose stack effect is known, with no op in between writing the
/// binding or branching, the consumer is
/// - a Call taking it as its callee, or a CallMethod taking it as its
///   receiver (the method value sits below it): a call reads both when it
///   runs;
/// - a batch array or object literal taking it as an element, key or value:
///   the literal's CreateDataProperty instructions read their registers when
///   they run, after every operand is evaluated, and write only the fresh
///   object;
/// - an operator or a property read taking it as an operand (bd-9vouw.330's
///   rule when the consumer comes next, now across straight-line code too:
///   `arr[i]`, `i < arr.length`), whose result register is never a
///   binding's (pure_op_result_register's floor, or a fresh register);
/// - a property write taking it as its object or key (`o.n = o.n + 1`).
///
/// A register binding is written only by its own ops (a closure's is
/// scoped), so the register still holds the value read: a method call's
/// receiver local (stored once, before the method lookup), `f(x)` of a local
/// `f` and `{ x: x, y: y }` need no copies. `f(f = g)` and
/// `[x, x = 5]` still read copies.
pub(super) fn straight_line_consumer_reads_in_place(
    ops: &[impl FlowOp],
    index: usize,
    binding_id: BindingId,
) -> bool {
    let mut above = 0usize;
    for op in ops
        .iter()
        .skip(index.saturating_add(1))
        .take(STRAIGHT_LINE_SCAN_LIMIT)
    {
        let Some((pops, pushes)) = straight_line_stack_effect(op.inner(), binding_id) else {
            return false;
        };
        if pops > above {
            return match op.inner() {
                Ir1Op::Call { arg_count } | Ir1Op::Construct { arg_count } => {
                    *arg_count as usize == above && pops == above.saturating_add(1)
                }
                Ir1Op::CallMethod { arg_count } => {
                    *arg_count as usize == above && pops == above.saturating_add(2)
                }
                Ir1Op::NewArray { .. }
                | Ir1Op::NewObject { .. }
                | Ir1Op::BinaryOp { .. }
                | Ir1Op::UnaryOp { .. }
                | Ir1Op::GetProperty { .. } => true,
                // Its object or key, not its value: the property write
                // leaves the value's register on the stack as the
                // assignment's result, which a later op may read after the
                // binding changed (`f(o.p = x, x = 5)`).
                Ir1Op::SetProperty { .. } => above >= 1,
                _ => false,
            };
        }
        above = above - pops + pushes;
    }
    false
}

/// Whether `ops[index]` is an argument of an immediately following `Call`,
/// `CallMethod`, or `Construct` whose every argument is a single-op
/// register-resident `LoadBinding` or hoisted `LoadLiteral`.
///
/// Reading every argument in place avoids redundant `Move`s whenever the
/// argument registers are contiguous (e.g. `sl(text, start, lf)` -> 0 Moves)
/// or mixed with hoisted loop constants (e.g. `idx(text, '\n', start)` -> `N`
/// Moves instead of `P + N`), and is never worse than copying each binding.
pub(super) fn call_arg_all_in_place(
    ops: &[impl FlowOp],
    index: usize,
    is_register_binding: impl Fn(BindingId) -> bool,
    hoisted: &[(Ir1Literal, Reg)],
) -> bool {
    let is_pure_arg = |op: &Ir1Op| -> bool {
        match op {
            Ir1Op::LoadBinding { binding_id } => is_register_binding(*binding_id),
            Ir1Op::LoadLiteral { value } => hoisted.iter().any(|(lit, _)| lit == value),
            _ => false,
        }
    };
    if !is_pure_arg(ops[index].inner()) {
        return false;
    }
    let mut call_index = index + 1;
    while call_index < ops.len()
        && call_index - index <= STRAIGHT_LINE_SCAN_LIMIT
        && is_pure_arg(ops[call_index].inner())
    {
        call_index += 1;
    }
    let Some(call_op) = ops.get(call_index).map(FlowOp::inner) else {
        return false;
    };
    let arg_count = match call_op {
        Ir1Op::Call { arg_count }
        | Ir1Op::CallMethod { arg_count }
        | Ir1Op::Construct { arg_count } => *arg_count as usize,
        _ => return false,
    };
    if arg_count == 0 || call_index < arg_count {
        return false;
    }
    let first_arg = call_index - arg_count;
    index >= first_arg && (first_arg..index).all(|i| is_pure_arg(ops[i].inner()))
}

/// Whether the read of register binding `binding_id` at `ops[index]` is the
/// left operand of a compound assignment that straight-line code alone
/// separates from its operator: scanning forward over ops whose stack effect
/// is known, the op that consumes the read is a BinaryOp taking it as its
/// left operand, the next op assigns the result to the same binding, and no
/// op in between writes the binding or branches. `x op= rhs` reads x before
/// rhs (bd-9vouw.327), but a register binding is written only by its own
/// ops (a closure's binding is scoped instead), so after such an rhs the
/// register still holds the value read and the operator can read it in
/// place. Any other op, or a right side longer than
/// [`STRAIGHT_LINE_SCAN_LIMIT`] ops, ends the scan with a copy.
pub(super) fn compound_left_operand_reads_in_place(
    ops: &[impl FlowOp],
    index: usize,
    binding_id: BindingId,
) -> bool {
    // Values pushed above the read and not yet consumed.
    let mut above = 0usize;
    for (offset, op) in ops
        .iter()
        .enumerate()
        .skip(index.saturating_add(1))
        .take(STRAIGHT_LINE_SCAN_LIMIT)
    {
        let Some((pops, pushes)) = straight_line_stack_effect(op.inner(), binding_id) else {
            return false;
        };
        if pops > above {
            return above == 1
                && matches!(op.inner(), Ir1Op::BinaryOp { .. })
                && matches!(
                    ops.get(offset + 1).map(FlowOp::inner),
                    Some(Ir1Op::AssignOp {
                        binding_id: assigned,
                        operator: AssignmentOperator::Assign,
                        ..
                    }) if *assigned == binding_id
                );
        }
        above = above - pops + pushes;
    }
    false
}

pub(super) fn prune_iterator_anchors(anchors: &mut Vec<IteratorAnchor>, value_stack: &[Reg]) {
    while anchors
        .last()
        .is_some_and(|anchor| value_stack.get(anchor.depth) != Some(&anchor.iterator))
    {
        anchors.pop();
    }
}

/// bd-9vouw.23: record a loop head's iterator (the stack top) as an anchor for
/// its body, unless the same loop head already did.
pub(super) fn anchor_loop_iterator(
    anchors: &mut Vec<IteratorAnchor>,
    value_stack: &[Reg],
    iterator: Reg,
    body_floor: Reg,
) {
    let depth = value_stack.len().saturating_sub(1);
    if anchors
        .last()
        .is_some_and(|anchor| anchor.depth == depth && anchor.iterator == iterator)
    {
        return;
    }
    anchors.push(IteratorAnchor {
        depth,
        iterator,
        body_floor,
    });
}

/// bd-9vouw.23: allocate a register that must outlive the current statement
/// (a binding or a name-status slot) and raise the floor below which
/// statement-boundary reuse never rewinds the cursor.
pub(super) fn alloc_pinned_register(
    cursor: &mut Reg,
    pinned_high: &mut Reg,
    high_water: &mut Reg,
) -> Reg {
    // Never hand a pinned slot a register that held a rewound statement
    // temporary: a binding read before its first write (a hoisted `var`, a
    // use before a function declaration) must observe the frame's initial
    // `undefined`, not a leftover temporary.
    let register = (*cursor).max(*high_water);
    *cursor = register.saturating_add(1);
    *pinned_high = (*pinned_high).max(*cursor);
    *high_water = (*high_water).max(*cursor);
    register
}

/// bd-9vouw.23: the destination register of a pure operation (a binary or
/// unary operator). Its lowest operand that is a dead statement temporary
/// takes the result, and the registers above it are released: every such
/// IR3 operation reads its operands before it writes its destination. A
/// chain `c0 + c1 + ... + cN` then needs one temporary instead of N, which
/// is what overflowed the 256-register frame in large functions. A popped
/// operand is a dead temporary when it sits at or above `reserved_below`
/// (the statement floor, pinned bindings and live name-status slots) and no
/// value still on the stack sits at or above it.
pub(super) fn pure_op_result_register(
    operands: &[Reg],
    value_stack: &[Reg],
    reserved_below: Reg,
    cursor: &mut Reg,
    high_water: &mut Reg,
) -> Reg {
    let reusable = operands
        .iter()
        .copied()
        .filter(|&operand| {
            operand >= reserved_below && value_stack.iter().all(|&live| live < operand)
        })
        .min();
    match reusable {
        Some(register) => {
            *high_water = (*high_water).max(*cursor);
            *cursor = (*cursor).min(register.saturating_add(1));
            register
        }
        None => alloc_register(cursor),
    }
}

pub(super) fn scope_binding_ids_are_unique(scopes: &[ScopeNode]) -> bool {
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

pub(super) fn hash_string(hash: &ContentHash) -> String {
    format!("sha256:{}", hex::encode(hash.as_bytes()))
}

/// The hash a [`hash_string`] spells, or `None` for any other text.
pub(super) fn content_hash_from_hash_string(text: &str) -> Option<ContentHash> {
    let digits = text.strip_prefix("sha256:")?;
    let mut bytes = [0_u8; 32];
    hex::decode_to_slice(digits, &mut bytes).ok()?;
    Some(ContentHash::from_bytes(bytes))
}

pub(super) fn lowering_error_from_ir_error(error: IrError) -> LoweringPipelineError {
    LoweringPipelineError::IrContractValidation {
        code: error.code.as_str().to_string(),
        level: error.level,
        message: error.message,
    }
}

pub(super) fn ensure_checks_pass(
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

pub(super) fn success_event(context: &LoweringContext, event: &str) -> LoweringEvent {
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

pub(super) fn failure_event(
    context: &LoweringContext,
    event: &str,
    error_code: &str,
) -> LoweringEvent {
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

/// ES2020 IsAnonymousFunctionDefinition (14.1.12): an anonymous function,
/// arrow or class expression.
pub(super) fn is_anonymous_function_definition(expression: &Expression) -> bool {
    matches!(
        expression,
        Expression::Function { name: None, .. }
            | Expression::ArrowFunction { .. }
            | Expression::ClassExpression { name: None, .. }
    )
}

/// ES2020 NamedEvaluation: an anonymous function, arrow or class definition
/// bound directly to a name takes that name, so `var f = function () {}` has
/// `f.name === "f"`. Call it after `expression` was lowered into
/// `ops[start..]`.
///
/// Only the descriptor's display name changes. Unlike a named function
/// expression the definition gets no self binding, so its body keeps
/// resolving the outer binding. IR3 picks the self binding by matching the
/// name against the free variables, so the name is left off when it would
/// coincide with one.
pub(super) fn name_anonymous_function_definition(
    ops: &mut [Ir1Op],
    start: usize,
    expression: &Expression,
    name: &str,
) {
    if !is_anonymous_function_definition(expression) {
        return;
    }
    let Some(emitted) = ops.get_mut(start..) else {
        return;
    };
    if matches!(expression, Expression::ClassExpression { .. }) {
        // The class lowering declares the constructor before any other
        // function (heritage and members come after it).
        if let Some(Ir1Op::DeclareFunction {
            name: constructor_name,
            free_vars,
            ..
        }) = emitted
            .iter_mut()
            .find(|op| matches!(op, Ir1Op::DeclareFunction { .. }))
            && !free_vars.iter().any(|free_var| free_var == name)
        {
            *constructor_name = name.to_string();
        }
    } else if let Some(Ir1Op::CreateFunction {
        name: function_name @ None,
        free_vars,
        ..
    }) = emitted.last_mut()
        && !free_vars.iter().any(|free_var| free_var == name)
    {
        *function_name = Some(name.to_string());
    }
}

/// ES2022 15.7.10 ClassFieldDefinitionEvaluation: an anonymous function,
/// arrow or class initializer of a non-computed field takes the field's name
/// (`handler = () => {}` has `name === "handler"`). The initializer body is
/// `return <initializer>;`, so its definition ends right before the Return.
pub(super) fn name_class_field_initializer(
    field: &crate::ast::MethodDefinition,
    body_ops: &mut [Ir1Op],
    name: &str,
) {
    if field.kind != MethodKind::Field || (field.computed && field.private_name().is_none()) {
        return;
    }
    let [
        crate::ast::Statement::Return(crate::ast::ReturnStatement {
            argument: Some(initializer),
            ..
        }),
    ] = field.body.body.as_slice()
    else {
        return;
    };
    if let Some((Ir1Op::Return, definition)) = body_ops.split_last_mut() {
        name_anonymous_function_definition(definition, 0, initializer, name);
    }
}

/// Keep nested arrow bodies out of the generic expression lowerer's large
/// recursive frame. A callback can retain several local bindings while its
/// body creates more callbacks; lowering those children through the same
/// monolithic match kept every parent's large frame live and could exhaust a
/// normal test-thread stack for otherwise shallow source.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lower_arrow_expression_to_ir1(
    expression: &Expression,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut LoweringBindings,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    span_table: &mut Ir1SpanCollector,
) -> Result<bool, LoweringPipelineError> {
    let Expression::ArrowFunction {
        params,
        body,
        is_async,
        source_text,
    } = expression
    else {
        return Ok(false);
    };

    let mut body_ops = Vec::new();
    let mut body_bindings = LoweringBindings::default();
    let mut body_lookup = BTreeMap::new();
    seed_timers_module_alias_sentinels(&mut body_lookup, binding_lookup);
    seed_zlib_module_alias_sentinels(&mut body_lookup, binding_lookup);
    seed_cluster_module_alias_sentinels(&mut body_lookup, binding_lookup);
    seed_child_process_module_alias_sentinels(&mut body_lookup, binding_lookup);
    seed_fs_module_alias_sentinels(&mut body_lookup, binding_lookup);
    seed_events_module_sentinels(&mut body_lookup, binding_lookup);
    seed_stream_module_sentinels(&mut body_lookup, binding_lookup);
    seed_net_module_alias_sentinels(&mut body_lookup, binding_lookup);
    seed_tls_module_alias_sentinels(&mut body_lookup, binding_lookup);
    let mut body_binding_index: BindingId = 0;
    let body_scope = ScopeId { depth: 0, index: 0 };
    let mut body_label_counter: u32 = 0;
    let mut param_names: Vec<String> = Vec::with_capacity(params.len());
    let mut destructure_params: Vec<(String, &BindingPattern)> = Vec::with_capacity(params.len());
    for (index, param) in params.iter().enumerate() {
        push_param_slot(index, param, &mut param_names, &mut destructure_params);
    }
    let rest_param_index = rest_param_index_of(params);
    for pname in &param_names {
        let _ = alloc_binding(
            &mut body_bindings,
            &mut body_lookup,
            &mut body_binding_index,
            body_scope,
            pname,
            BindingKind::Parameter,
        )
        .map_err(LoweringPipelineError::SemanticViolation)?;
        suppress_stream_module_sentinel(&mut body_lookup, pname);
        suppress_net_module_sentinel(&mut body_lookup, pname);
        suppress_zlib_module_sentinel(&mut body_lookup, pname);
        suppress_cluster_module_sentinel(&mut body_lookup, pname);
        suppress_child_process_module_sentinel(&mut body_lookup, pname);
        suppress_events_module_sentinel(&mut body_lookup, pname);
    }
    allocate_destructure_param_bindings(
        &destructure_params,
        &mut body_bindings,
        &mut body_lookup,
        &mut body_binding_index,
        body_scope,
    )?;
    let mut body_spans = span_table.nested();
    let parameter_prologue = lower_function_parameter_prologue(
        &destructure_params,
        None,
        true,
        binding_lookup,
        &mut body_ops,
        &mut body_bindings,
        &body_lookup,
        &mut body_binding_index,
        body_scope,
        &mut body_label_counter,
        &mut body_spans,
    )?;
    let body_statements = match body {
        ArrowBody::Block(block) => Some(block.body.as_slice()),
        ArrowBody::Expression(_) => None,
    };
    separate_body_vars_from_parameters(
        &parameter_prologue,
        body_statements,
        &mut body_lookup,
        &mut body_binding_index,
        &mut body_ops,
    );
    let pre_lower_names = prepare_function_body_bindings(
        body_statements,
        None,
        true,
        &MentionedNames::of_arrow(params, body),
        binding_lookup,
        &mut body_lookup,
        &mut body_binding_index,
    );
    merge_parameter_prologue_state(&parameter_prologue, &mut body_lookup, &mut body_ops);
    match body {
        ArrowBody::Expression(expr) => lower_expression_to_ir1(
            expr,
            &mut body_ops,
            &mut body_bindings,
            &mut body_lookup,
            &mut body_binding_index,
            body_scope,
            &mut body_label_counter,
            &mut body_spans,
        )?,
        ArrowBody::Block(block) => {
            // Function declarations are hoisted (ES2020 14.1.22
            // FunctionDeclarationInstantiation), as in function bodies: a
            // helper declared after the arrow's `return` was undefined.
            BranchLowerCtx {
                ops: &mut body_ops,
                bindings: &mut body_bindings,
                binding_lookup: &mut body_lookup,
                binding_index: &mut body_binding_index,
                scope_id: body_scope,
                label_counter: &mut body_label_counter,
                span_table: &mut body_spans,
            }
            .lower_function_body(&block.body)?;
        }
    }
    if !matches!(body_ops.last(), Some(Ir1Op::Return)) {
        if matches!(body, ArrowBody::Block(_)) {
            body_ops.push(Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined,
            });
        }
        body_ops.push(Ir1Op::Return);
    }
    let (mut arrow_free_vars, mut arrow_free_var_ids) = collect_free_vars(
        &body_lookup,
        &pre_lower_names,
        bindings,
        binding_lookup,
        binding_index,
        root_scope_id,
    );
    append_parameter_prologue_captures(
        &parameter_prologue,
        None,
        &mut arrow_free_vars,
        &mut arrow_free_var_ids,
        bindings,
        binding_lookup,
        binding_index,
        root_scope_id,
    );
    let arrow_runtime_global_loads = rewrite_unresolved_function_body_loads(
        &mut body_ops,
        &body_lookup,
        &pre_lower_names,
        binding_lookup,
        &parameter_prologue,
        None,
        &mut body_spans.diagnostic_locations,
    );
    let arrow_child_captured_locals =
        collect_child_captured_locals(&body_lookup, &arrow_free_vars, &arrow_free_var_ids);
    let arrow_local_lexical_bindings = collect_function_local_lexical_bindings(
        &body_bindings,
        &arrow_free_var_ids,
        &arrow_runtime_global_loads,
        &destructure_params,
    );
    ops.push(Ir1Op::CreateFunction {
        name: None,
        param_names,
        body_ops,
        free_vars: arrow_free_vars,
        free_var_ids: arrow_free_var_ids,
        runtime_global_loads: arrow_runtime_global_loads,
        child_captured_locals: arrow_child_captured_locals,
        local_lexical_bindings: arrow_local_lexical_bindings,
        is_generator: false,
        is_async: *is_async,
        is_arrow: true,
        rest_param_index,
        source_text: source_text.clone(),
        sloppy: false,
    });
    if !body_spans.diagnostic_locations.is_empty() {
        span_table
            .diagnostic_locations
            .nested_functions
            .insert(ops.len() - 1, body_spans.diagnostic_locations);
    }
    Ok(true)
}

/// Lower ordinary binary-expression trees without retaining the generic
/// expression lowerer's large match frame at every tree depth. Parser output
/// represents a concatenation such as `a + b + c + d` as a left-associated
/// binary tree; keeping one monolithic frame per node can exhaust a normal
/// test-thread stack even though the source expression itself is shallow.
///
/// `instanceof` remains in the generic lowerer because that arm owns the
/// authenticated Array/net/cluster special cases. All other binary operators
/// have the uniform left/right/BinaryOp lowering below.
/// Match the synthetic comma/sequence IIFE emitted by the parser's
/// `build_sequence_expression` (`((__seq_0, ..., __seq_K) => __seq_K)(e0, ..., eK)`).
pub(super) fn sequence_iife_operands(expression: &Expression) -> Option<&[Expression]> {
    let Expression::Call {
        callee, arguments, ..
    } = expression
    else {
        return None;
    };
    if arguments.len() < 2
        || arguments
            .iter()
            .any(|arg| matches!(arg, Expression::SpreadElement(_)))
    {
        return None;
    }
    let Expression::ArrowFunction {
        params,
        body: ArrowBody::Expression(body_expr),
        is_async: false,
        source_text: None,
    } = callee.as_ref()
    else {
        return None;
    };
    if params.len() != arguments.len() {
        return None;
    }
    for (idx, param) in params.iter().enumerate() {
        let BindingPattern::Identifier(name) = &param.pattern else {
            return None;
        };
        if !name
            .strip_prefix("__seq_")
            .and_then(|rest| rest.parse::<usize>().ok())
            .is_some_and(|parsed| parsed == idx)
        {
            return None;
        }
    }
    let Expression::Identifier(ret_name) = body_expr.as_ref() else {
        return None;
    };
    if !ret_name
        .strip_prefix("__seq_")
        .and_then(|rest| rest.parse::<usize>().ok())
        .is_some_and(|parsed| parsed + 1 == params.len())
    {
        return None;
    }
    Some(arguments.as_slice())
}

/// Lower parser-synthesized comma sequences iteratively with `Ir1Op::Discard`
/// between operands instead of materializing nested 64-argument arrow calls
/// (bd-9vouw.85). Keeps stack depth and register usage O(1) for 10,000-term
/// comma sequences on both top-level and fixed 256-register lanes.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lower_sequence_iife_to_ir1(
    expression: &Expression,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut LoweringBindings,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
    span_table: &mut Ir1SpanCollector,
) -> Result<bool, LoweringPipelineError> {
    if sequence_iife_operands(expression).is_none() {
        return Ok(false);
    }
    let mut chunks: Vec<&[Expression]> = Vec::new();
    let mut current = expression;
    while let Some(args) = sequence_iife_operands(current) {
        if sequence_iife_operands(&args[0]).is_some() {
            chunks.push(&args[1..]);
            current = &args[0];
        } else {
            chunks.push(args);
            break;
        }
    }
    let total_operands: usize = chunks.iter().map(|chunk| chunk.len()).sum();
    let mut lowered = 0usize;
    for chunk in chunks.into_iter().rev() {
        for operand in chunk {
            lower_expression_to_ir1(
                operand,
                ops,
                bindings,
                binding_lookup,
                binding_index,
                root_scope_id,
                label_counter,
                span_table,
            )?;
            lowered += 1;
            if lowered < total_operands {
                ops.push(Ir1Op::Discard);
            }
        }
    }
    Ok(true)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lower_simple_binary_expression_to_ir1(
    expression: &Expression,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut LoweringBindings,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
    span_table: &mut Ir1SpanCollector,
) -> Result<bool, LoweringPipelineError> {
    let Expression::Binary { operator, .. } = expression else {
        return Ok(false);
    };
    if matches!(
        *operator,
        BinaryOperator::Instanceof
            | BinaryOperator::LogicalAnd
            | BinaryOperator::LogicalOr
            | BinaryOperator::NullishCoalescing
    ) {
        // Logical operators must keep their short-circuit Jump form
        // (`try_lower_logical_expression_to_ir1`). Emitting a BinaryOp
        // here made nested `Array.isArray(value) && value.length`
        // bodies fail IR2/IR3 with "logical operators must be
        // short-circuit lowered before IR3" (bd-jux2l).
        return Ok(false);
    }
    let mut steps: Vec<(BinaryOperator, &Expression)> = Vec::new();
    let mut current = expression;
    while let Expression::Binary {
        operator,
        left,
        right,
    } = current
    {
        if matches!(
            *operator,
            BinaryOperator::Instanceof
                | BinaryOperator::LogicalAnd
                | BinaryOperator::LogicalOr
                | BinaryOperator::NullishCoalescing
        ) {
            break;
        }
        steps.push((*operator, right.as_ref()));
        current = left.as_ref();
    }
    lower_expression_to_ir1(
        current,
        ops,
        bindings,
        binding_lookup,
        binding_index,
        root_scope_id,
        label_counter,
        span_table,
    )?;
    for (operator, right) in steps.into_iter().rev() {
        lower_expression_to_ir1(
            right,
            ops,
            bindings,
            binding_lookup,
            binding_index,
            root_scope_id,
            label_counter,
            span_table,
        )?;
        ops.push(Ir1Op::BinaryOp { operator });
    }
    Ok(true)
}

/// bd-7qwej / bd-d0n7u: keep net/http call/constructor branches out of
/// [`lower_expression_to_ir1_inner`]'s already-large recursive stack frame.
/// Debug builds do not reliably optimize that frame, and even a small branch
/// added enough spills to push nested callback sources over the fixed 2 MiB
/// test-thread stack. The span-recording wrapper invokes this helper before the
/// generic recursive match, so recognized net expressions retain ordinary span
/// accounting without enlarging every recursive inner frame.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lower_net_expression_to_ir1(
    expression: &Expression,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut LoweringBindings,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
    span_table: &mut Ir1SpanCollector,
) -> Result<bool, LoweringPipelineError> {
    let (arguments, capability) = match expression {
        Expression::Call {
            callee, arguments, ..
        } => {
            let capability = if let Some(capability) =
                net_builtin_call_capability(callee, binding_lookup)
                    .or_else(|| tls_builtin_call_capability(callee, binding_lookup))
            {
                capability
            } else {
                let Some(capability) = http_builtin_call_capability(callee, binding_lookup)
                    .or_else(|| https_external_call_capability(callee, binding_lookup))
                    .or_else(|| http_named_import_call_capability(callee, binding_lookup))
                else {
                    return Ok(false);
                };
                if arguments.is_empty() && capability != "builtin:HttpCreateServer" {
                    return Ok(false);
                }
                capability
            };
            (arguments.as_slice(), capability)
        }
        Expression::New {
            callee, arguments, ..
        } if net_socket_constructor_capability(callee, binding_lookup).is_some() => {
            (arguments.as_slice(), "builtin:NetSocket")
        }
        Expression::New {
            callee, arguments, ..
        } if http_agent_constructor_capability(callee, binding_lookup).is_some() => {
            (arguments.as_slice(), "builtin:HttpAgent")
        }
        _ => return Ok(false),
    };
    let arg_count = arguments.len();
    if arg_count > u32::MAX as usize {
        return Err(LoweringPipelineError::TooManyArguments {
            count: arg_count,
            max: u32::MAX as usize,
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
            span_table,
        )?;
    }
    ops.push(Ir1Op::HostCall {
        capability: capability.to_string(),
        arg_count: arg_count as u32,
    });
    Ok(true)
}

/// Keep recursively nested short-circuit expressions out of
/// [`lower_expression_to_ir1_inner`]'s large debug-build stack frame.
///
/// A generated-function containment predicate with eight ordinary `&&`
/// operands exhausted Rust's fixed 2 MiB test-thread stack while the same AST
/// lowered successfully with a larger stack. Routing logical nodes through
/// this smaller frame preserves the existing IR exactly and bounds each
/// recursive step to the state actually needed for short-circuit lowering.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lower_logical_expression_to_ir1(
    expression: &Expression,
    ops: &mut Vec<Ir1Op>,
    bindings: &mut LoweringBindings,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    root_scope_id: ScopeId,
    label_counter: &mut u32,
    span_table: &mut Ir1SpanCollector,
) -> Result<bool, LoweringPipelineError> {
    let Expression::Binary { operator, .. } = expression else {
        return Ok(false);
    };
    let chain_op = *operator;
    if !matches!(
        chain_op,
        BinaryOperator::LogicalAnd | BinaryOperator::LogicalOr | BinaryOperator::NullishCoalescing
    ) {
        return Ok(false);
    }

    // Flatten a left-associative chain of the same short-circuit operator
    // (`a && b && ... && z`, `a || b || ... || z`, `a ?? b ?? ... ?? z`) so
    // the entire chain shares one short-lived internal binding, one end label,
    // and O(1) Rust stack depth + O(1) registers (bd-9vouw.85).
    let mut operands: Vec<&Expression> = Vec::new();
    let mut current = expression;
    while let Expression::Binary {
        operator,
        left,
        right,
    } = current
    {
        if *operator != chain_op {
            break;
        }
        operands.push(right.as_ref());
        current = left.as_ref();
    }
    operands.push(current);
    operands.reverse();

    let temp_binding = alloc_internal_binding(
        bindings,
        binding_lookup,
        binding_index,
        root_scope_id,
        "short_circuit",
    )?;
    let end_label = alloc_label(label_counter);

    lower_expression_to_ir1(
        operands[0],
        ops,
        bindings,
        binding_lookup,
        binding_index,
        root_scope_id,
        label_counter,
        span_table,
    )?;
    ops.push(Ir1Op::StoreBinding {
        binding_id: temp_binding,
    });
    ops.push(Ir1Op::Discard);

    for rhs in &operands[1..] {
        ops.push(Ir1Op::LoadBinding {
            binding_id: temp_binding,
        });

        match chain_op {
            BinaryOperator::LogicalAnd => {
                ops.push(Ir1Op::JumpIfFalsyConsume {
                    label_id: end_label,
                });
            }
            BinaryOperator::LogicalOr => {
                ops.push(Ir1Op::JumpIfTruthy {
                    label_id: end_label,
                });
            }
            BinaryOperator::NullishCoalescing => {
                let eval_rhs_label = alloc_label(label_counter);
                ops.push(Ir1Op::JumpIfNullish {
                    label_id: eval_rhs_label,
                });
                ops.push(Ir1Op::Jump {
                    label_id: end_label,
                });
                ops.push(Ir1Op::Label { id: eval_rhs_label });
            }
            _ => {
                return Err(LoweringPipelineError::InvariantViolation {
                    detail: "unexpected operator in logical expression helper",
                });
            }
        }
        lower_expression_to_ir1(
            rhs,
            ops,
            bindings,
            binding_lookup,
            binding_index,
            root_scope_id,
            label_counter,
            span_table,
        )?;
        ops.push(Ir1Op::StoreBinding {
            binding_id: temp_binding,
        });
        ops.push(Ir1Op::Discard);
    }

    ops.push(Ir1Op::Label { id: end_label });
    ops.push(Ir1Op::LoadBinding {
        binding_id: temp_binding,
    });
    Ok(true)
}

const MAX_SHORT_CIRCUIT_BRANCH_DEPTH: usize = 64;

/// Context for lowering boolean control-flow conditions (`if`, `while`, `for`,
/// `do-while`, `?:`) directly into short-circuit branch jumps.
pub(super) struct BranchLowerCtx<'a> {
    pub(super) ops: &'a mut Vec<Ir1Op>,
    pub(super) bindings: &'a mut LoweringBindings,
    pub(super) binding_lookup: &'a mut BTreeMap<String, BindingId>,
    pub(super) binding_index: &'a mut BindingId,
    pub(super) scope_id: ScopeId,
    pub(super) label_counter: &'a mut u32,
    pub(super) span_table: &'a mut Ir1SpanCollector,
}

fn flatten_logical_chain(expression: &Expression, chain_op: BinaryOperator) -> Vec<&Expression> {
    let mut operands = Vec::new();
    let mut current = expression;
    while let Expression::Binary {
        operator,
        left,
        right,
    } = current
    {
        if *operator != chain_op {
            break;
        }
        operands.push(right.as_ref());
        current = left.as_ref();
    }
    operands.push(current);
    operands.reverse();
    operands
}

/// Lower `expression` so control jumps to `false_label` when falsy and falls
/// through when truthy, without materializing intermediate `&&`/`||` values or
/// synthetic `short_circuit` bindings.
pub(super) fn lower_branch_if_false(
    ctx: &mut BranchLowerCtx<'_>,
    expression: &Expression,
    false_label: u32,
) -> Result<(), LoweringPipelineError> {
    lower_branch_condition(ctx, expression, false_label, false, 0)
}

/// Lower `expression` so control jumps to `true_label` when truthy and falls
/// through when falsy. Every branch targeting `true_label` uses `JumpIfTruthy`,
/// preserving loop back-edge detection and constant hoisting.
pub(super) fn lower_branch_if_true(
    ctx: &mut BranchLowerCtx<'_>,
    expression: &Expression,
    true_label: u32,
) -> Result<(), LoweringPipelineError> {
    lower_branch_condition(ctx, expression, true_label, true, 0)
}

fn lower_branch_condition(
    ctx: &mut BranchLowerCtx<'_>,
    mut expression: &Expression,
    target_label: u32,
    mut jump_on_true: bool,
    depth: usize,
) -> Result<(), LoweringPipelineError> {
    // Strip leading `!` iteratively (O(1) Rust stack depth on `!!!!...x`),
    // while keeping a single `!leaf` in a `jump_on_true` position intact so
    // `true_label` is always reached via `JumpIfTruthy`.
    let mut negated = false;
    while let Expression::Unary {
        operator: UnaryOperator::LogicalNot,
        argument,
    } = expression
    {
        expression = argument.as_ref();
        negated = !negated;
    }
    if negated {
        if !jump_on_true {
            // `!(expr)` falsy  <=>  `expr` truthy (saves LogicalNot + Jump).
            jump_on_true = true;
            negated = false;
        } else {
            // `!(expr)` truthy: rewrite exact (in)equalities so they lower
            // directly with `JumpIfTruthy` (zero `LogicalNot`).
            let can_invert_inner = matches!(
                expression,
                Expression::Binary {
                    operator: BinaryOperator::Equal
                        | BinaryOperator::NotEqual
                        | BinaryOperator::StrictEqual
                        | BinaryOperator::StrictNotEqual,
                    ..
                }
            );
            if can_invert_inner {
                jump_on_true = false;
                negated = false;
            }
        }
    }

    if !negated
        && depth < MAX_SHORT_CIRCUIT_BRANCH_DEPTH
        && let Expression::Binary { operator, .. } = expression
        && matches!(
            operator,
            BinaryOperator::LogicalAnd | BinaryOperator::LogicalOr
        )
    {
        let chain_op = *operator;
        let operands = flatten_logical_chain(expression, chain_op);
        match (chain_op, jump_on_true) {
            // `a && b && ...` jumps to `false_label` as soon as any operand is falsy.
            (BinaryOperator::LogicalAnd, false) => {
                for operand in operands {
                    lower_branch_condition(ctx, operand, target_label, false, depth + 1)?;
                }
                return Ok(());
            }
            // `a || b || ...` jumps to `true_label` as soon as any operand is truthy.
            (BinaryOperator::LogicalOr, true) => {
                for operand in operands {
                    lower_branch_condition(ctx, operand, target_label, true, depth + 1)?;
                }
                return Ok(());
            }
            // `a || b || ...` falls through when any earlier operand is truthy;
            // only the final operand branches to `false_label`.
            (BinaryOperator::LogicalOr, false) => {
                let fallthrough_true_label = alloc_label(ctx.label_counter);
                let (last, earlier) = operands
                    .split_last()
                    .expect("flattened logical chain is non-empty");
                for &operand in earlier {
                    lower_branch_condition(ctx, operand, fallthrough_true_label, true, depth + 1)?;
                }
                lower_branch_condition(ctx, last, target_label, false, depth + 1)?;
                ctx.ops.push(Ir1Op::Label {
                    id: fallthrough_true_label,
                });
                return Ok(());
            }
            // `a && b && ...` falls through when any earlier operand is falsy;
            // only the final operand branches to `true_label` via `JumpIfTruthy`.
            (BinaryOperator::LogicalAnd, true) => {
                let fallthrough_false_label = alloc_label(ctx.label_counter);
                let (last, earlier) = operands
                    .split_last()
                    .expect("flattened logical chain is non-empty");
                for &operand in earlier {
                    lower_branch_condition(
                        ctx,
                        operand,
                        fallthrough_false_label,
                        false,
                        depth + 1,
                    )?;
                }
                lower_branch_condition(ctx, last, target_label, true, depth + 1)?;
                ctx.ops.push(Ir1Op::Label {
                    id: fallthrough_false_label,
                });
                return Ok(());
            }
            _ => {}
        }
    }

    // Feature detection in boolean position only. The injected environment
    // is an empty object even when the embedder supplies a named snapshot.
    // Use the same lookup as typeof and consume its result here, before
    // any binding, return, property access or argument can observe the object.
    // A subsequent named read still emits its own EnvRead host call.
    if let Expression::Member { span, .. } = expression
        && is_environment_object(expression, ctx.binding_lookup)
    {
        let op_start = ctx.ops.len();
        if lower_typeof_operand_suppressing_ambient(
            expression,
            ctx.ops,
            ctx.bindings,
            ctx.binding_lookup,
            ctx.binding_index,
            ctx.scope_id,
            ctx.label_counter,
            ctx.span_table,
        )? {
            if let Some(span) = span {
                ctx.span_table.op_spans.push(Ir1OpSpanEntry {
                    op_start,
                    op_end: ctx.ops.len(),
                    span: *span,
                });
            }
            if negated {
                ctx.ops.push(Ir1Op::UnaryOp {
                    operator: UnaryOperator::LogicalNot,
                });
            }
            ctx.ops.push(if jump_on_true {
                Ir1Op::JumpIfTruthy {
                    label_id: target_label,
                }
            } else {
                Ir1Op::JumpIfFalsyConsume {
                    label_id: target_label,
                }
            });
            return Ok(());
        }
    }

    if negated {
        // Single `!leaf` in a `jump_on_true` position: evaluate `leaf`, apply
        // `LogicalNot`, and branch with a single `JumpIfTruthy`.
        lower_expression_to_ir1(
            expression,
            ctx.ops,
            ctx.bindings,
            ctx.binding_lookup,
            ctx.binding_index,
            ctx.scope_id,
            ctx.label_counter,
            ctx.span_table,
        )?;
        ctx.ops.push(Ir1Op::UnaryOp {
            operator: UnaryOperator::LogicalNot,
        });
        ctx.ops.push(Ir1Op::JumpIfTruthy {
            label_id: target_label,
        });
        return Ok(());
    }

    if jump_on_true {
        lower_expression_to_ir1(
            expression,
            ctx.ops,
            ctx.bindings,
            ctx.binding_lookup,
            ctx.binding_index,
            ctx.scope_id,
            ctx.label_counter,
            ctx.span_table,
        )?;
        ctx.ops.push(Ir1Op::JumpIfTruthy {
            label_id: target_label,
        });
        return Ok(());
    }

    // `jump_on_true == false`: invert exact (in)equalities so we jump with one
    // `JumpIfTruthy` instead of `JumpIfFalsy`'s `JumpIf` over a `Jump`.
    if let Expression::Binary {
        operator,
        left,
        right,
    } = expression
        && let Some(neg_op) = negated_equality(*operator)
    {
        let inverted = Expression::Binary {
            operator: neg_op,
            left: left.clone(),
            right: right.clone(),
        };
        lower_expression_to_ir1(
            &inverted,
            ctx.ops,
            ctx.bindings,
            ctx.binding_lookup,
            ctx.binding_index,
            ctx.scope_id,
            ctx.label_counter,
            ctx.span_table,
        )?;
        ctx.ops.push(Ir1Op::JumpIfTruthy {
            label_id: target_label,
        });
        return Ok(());
    }

    lower_expression_to_ir1(
        expression,
        ctx.ops,
        ctx.bindings,
        ctx.binding_lookup,
        ctx.binding_index,
        ctx.scope_id,
        ctx.label_counter,
        ctx.span_table,
    )?;
    if depth == 0 {
        ctx.ops.push(Ir1Op::JumpIfFalsy {
            label_id: target_label,
        });
        ctx.ops.push(Ir1Op::Pop);
    } else {
        ctx.ops.push(Ir1Op::JumpIfFalsyConsume {
            label_id: target_label,
        });
    }
    Ok(())
}

/// Whether a function body reads `arguments`, directly or through nested
/// arrow functions (which have no `arguments` of their own).
/// Whether a function body reads a non-strict `this` (bd-9vouw.118): a
/// [`SLOPPY_THIS_CAPABILITY`] conversion in it or in an arrow function it
/// contains, whose `this` is this function's.
pub(super) fn function_reads_sloppy_this(body_ops: &[Ir1Op]) -> bool {
    body_ops.iter().any(|op| match op {
        Ir1Op::HostCall { capability, .. } => capability == SLOPPY_THIS_CAPABILITY,
        Ir1Op::CreateFunction {
            is_arrow: true,
            body_ops,
            ..
        } => function_reads_sloppy_this(body_ops),
        _ => false,
    })
}

/// Scope binding holding a function's new.target for the arrow functions in
/// it (bd-9vouw.317); no identifier can spell this name.
pub(super) const ARROW_NEW_TARGET_BINDING: &str = "new.target";

/// Whether an arrow function in this body (through arrows only, whose
/// new.target is this function's) reads new.target (bd-9vouw.317).
pub(super) fn arrows_read_new_target(body_ops: &[Ir1Op]) -> bool {
    body_ops.iter().any(|op| match op {
        Ir1Op::CreateFunction {
            is_arrow: true,
            body_ops,
            ..
        } => arrow_reads_new_target(body_ops),
        _ => false,
    })
}

pub(super) fn arrow_reads_new_target(body_ops: &[Ir1Op]) -> bool {
    body_ops.iter().any(|op| match op {
        Ir1Op::LoadNewTarget => true,
        Ir1Op::CreateFunction {
            is_arrow: true,
            body_ops,
            ..
        } => arrow_reads_new_target(body_ops),
        _ => false,
    })
}

pub(super) fn function_reads_arguments(
    runtime_global_loads: &[(String, BindingId)],
    body_ops: &[Ir1Op],
) -> bool {
    runtime_global_loads
        .iter()
        .any(|(name, _)| name == "arguments")
        || body_ops.iter().any(|op| match op {
            Ir1Op::LoadName { name, .. } => name == "arguments",
            Ir1Op::CreateFunction {
                is_arrow: true,
                runtime_global_loads,
                body_ops,
                ..
            } => function_reads_arguments(runtime_global_loads, body_ops),
            _ => false,
        })
}

/// Whether a simple parameter list can remain exclusively in registers.
/// Resolved binding loads/stores do not read the legacy source-name mirror;
/// captured outer bindings have their own exact IDs and scope-cell names.
///
/// Check nested bodies for dynamic name lookups as well. Except for direct
/// next-tick queue writes, hostcalls and suspension keep the environment.
/// An unrecognized hostcall may inspect the caller's names.
pub(super) fn function_parameter_names_are_unobserved(
    body_ops: &[Ir1Op],
    param_names: &[String],
) -> bool {
    fn check(ops: &[Ir1Op], param_names: &[String], depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        for op in ops {
            match op {
                Ir1Op::LoadName { name, .. } => {
                    if name == "eval"
                        || name == "arguments"
                        || param_names.iter().any(|param| param == name)
                    {
                        return false;
                    }
                }
                Ir1Op::DeclareFunction { body_ops, .. }
                | Ir1Op::CreateFunction { body_ops, .. } => {
                    if !check(body_ops, param_names, depth + 1) {
                        return false;
                    }
                }
                // Both intrinsics construct a NextTickTask from the callback,
                // forwarded registers and their joined label. They neither
                // run guest code now nor pass a caller scope to the drainer.
                // A closure that needs a parameter still forces its cell via
                // param_captured_by_child at the IR3 emission site.
                Ir1Op::HostCall {
                    capability,
                    arg_count: 1..,
                } if depth == 0
                    && matches!(
                        capability.as_str(),
                        "builtin:ProcessNextTick" | "builtin:UtilCallbackifyNextTick"
                    ) => {}
                Ir1Op::ResolveNameStatus { .. }
                | Ir1Op::DeleteName { .. }
                | Ir1Op::PutName { .. }
                | Ir1Op::PutNameWithStatus { .. }
                | Ir1Op::HostCall { .. }
                | Ir1Op::Await
                | Ir1Op::Yield { .. } => return false,
                _ => {}
            }
        }
        true
    }
    check(body_ops, param_names, 0)
}

/// Positional arguments a call lowers into registers. A longer list (a
/// minified UMD export sequence, generated code) is built as an array and
/// passed like a spread, whose arguments past the 256-register frame are
/// staged out of band (bd-9vouw.50): `f(a0, ..., a299)` failed with
/// "register 256 out of bounds".
///
/// A register call holds each argument and its contiguous copy, about
/// 2N + 2 registers, so the limit was too high at 128: 128 arguments
/// needed 258, and from about 120 a function with live locals overflowed.
/// babel standalone's regenerate tables (`regenerateExports(...125
/// code points)`) failed at load (bd-9vouw.254). At 64, a call takes at
/// most about 130 registers.
pub(super) const POSITIONAL_ARGUMENT_LIMIT: usize = 64;

/// Whether a call's argument list goes through the argument-array path: it
/// has a spread element, or more than [`POSITIONAL_ARGUMENT_LIMIT`]
/// arguments.
pub(super) fn stages_argument_array(arguments: &[Expression]) -> bool {
    arguments.len() > POSITIONAL_ARGUMENT_LIMIT
        || arguments
            .iter()
            .any(|argument| matches!(argument, Expression::SpreadElement(_)))
}

/// Internal intrinsic that clears `enumerable` on a class's own members.
pub(crate) const CLASS_MEMBERS_NON_ENUMERABLE_CAPABILITY: &str =
    "builtin:ClassMembersNonEnumerable";
/// Internal hostcall linking a derived class's prototype object to its
/// superclass prototype (args: prototype, parent prototype); see
/// `builtin:ClassPrototypeLink` in the interpreter.
pub(crate) const CLASS_PROTOTYPE_LINK_CAPABILITY: &str = "builtin:ClassPrototypeLink";

/// Internal hostcall recording a class element that is installed later
/// (args: target, key, function, kind): a field (its initializer), a private
/// method or accessor half, or a static block. It is recorded on the class
/// prototype for an instance element, on the constructor for a static one,
/// and the function gets the target as its [[HomeObject]]. `kind` is one of
/// the `CLASS_ELEMENT_*` values.
pub(crate) const CLASS_DEFINE_FIELD_CAPABILITY: &str = "builtin:ClassDefineField";
/// Internal hostcall installing a class's static elements once its body is
/// defined (arg: the class): private methods first, then fields and static
/// blocks in order.
pub(crate) const CLASS_INIT_STATIC_FIELDS_CAPABILITY: &str = "builtin:ClassInitStaticFields";
/// Internal hostcall creating a new class private name (arg: its
/// description `#x`) each time a class definition is evaluated.
pub(crate) const PRIVATE_NAME_CREATE_CAPABILITY: &str = "builtin:PrivateNameCreate";

/// `kind` operands of `builtin:ClassDefineField`.
pub(crate) const CLASS_ELEMENT_FIELD: i64 = 0;
pub(crate) const CLASS_ELEMENT_PRIVATE_METHOD: i64 = 1;
pub(crate) const CLASS_ELEMENT_PRIVATE_GETTER: i64 = 2;
pub(crate) const CLASS_ELEMENT_PRIVATE_SETTER: i64 = 3;
pub(crate) const CLASS_ELEMENT_STATIC_BLOCK: i64 = 4;
/// A public field with a computed key whose initializer is an anonymous
/// function, arrow or class definition: the value is named by the key's value
/// when the field is defined (ES2022 15.7.10 NamedEvaluation; bd-9vouw.237).
/// `name_class_field_initializer` names the non-computed ones at lowering.
pub(crate) const CLASS_ELEMENT_NAMED_FIELD: i64 = 5;

/// The `builtin:ClassDefineField` kind of a class element that is recorded
/// rather than defined as a property when the class body is evaluated.
pub(super) fn class_element_record_kind(method: &crate::ast::MethodDefinition) -> Option<i64> {
    match method.kind {
        MethodKind::Field if field_initializer_named_at_run_time(method) => {
            Some(CLASS_ELEMENT_NAMED_FIELD)
        }
        MethodKind::Field => Some(CLASS_ELEMENT_FIELD),
        MethodKind::StaticBlock => Some(CLASS_ELEMENT_STATIC_BLOCK),
        _ if method.private_name().is_none() => None,
        MethodKind::Get => Some(CLASS_ELEMENT_PRIVATE_GETTER),
        MethodKind::Set => Some(CLASS_ELEMENT_PRIVATE_SETTER),
        _ => Some(CLASS_ELEMENT_PRIVATE_METHOD),
    }
}

/// Whether `field` is a public field with a computed key whose initializer
/// (its body is `return <initializer>;`) is an anonymous function definition.
pub(super) fn field_initializer_named_at_run_time(field: &crate::ast::MethodDefinition) -> bool {
    field.computed
        && field.private_name().is_none()
        && matches!(
            field.body.body.as_slice(),
            [crate::ast::Statement::Return(crate::ast::ReturnStatement {
                argument: Some(initializer),
                ..
            })] if is_anonymous_function_definition(initializer)
        )
}

/// Record the element whose [target, key, function] are on the stack.
pub(super) fn push_class_element_record(ops: &mut Vec<Ir1Op>, kind: i64) {
    ops.push(Ir1Op::LoadLiteral {
        value: Ir1Literal::Integer(kind),
    });
    ops.push(Ir1Op::HostCall {
        capability: CLASS_DEFINE_FIELD_CAPABILITY.to_string(),
        arg_count: 4,
    });
}

/// The lookup entries a class body's private names shadowed while it was
/// lowered: a private name is visible only inside its class body.
pub(super) struct ShadowedPrivateNames(Vec<(String, Option<BindingId>)>);

/// ES2022 15.7.14 steps 6-7: every evaluation of a class definition creates
/// a new Private Name for each private name its body declares. The name is
/// held by a hidden binding `#x` of the scope the class is evaluated in
/// (source code cannot spell that identifier), so the class's methods,
/// initializers and nested functions reach it through the ordinary capture
/// machinery, and `o.#x` evaluates as the computed member `o[#x]`.
pub(super) fn declare_class_private_names(
    body: &[crate::ast::MethodDefinition],
    ops: &mut Vec<Ir1Op>,
    bindings: &mut LoweringBindings,
    binding_lookup: &mut BTreeMap<String, BindingId>,
    binding_index: &mut BindingId,
    scope_id: ScopeId,
) -> Result<ShadowedPrivateNames, LoweringPipelineError> {
    let mut shadowed = Vec::new();
    let mut declared = BTreeSet::new();
    for name in body
        .iter()
        .filter_map(crate::ast::MethodDefinition::private_name)
    {
        if !declared.insert(name) {
            continue;
        }
        for key in [
            name.to_string(),
            lexical_binding_sentinel(name),
            capture_origin_sentinel(name),
        ] {
            let previous = binding_lookup.remove(&key);
            shadowed.push((key, previous));
        }
        binding_lookup.insert(lexical_binding_sentinel(name), 0);
        let binding_id = alloc_binding(
            bindings,
            binding_lookup,
            binding_index,
            scope_id,
            name,
            BindingKind::Let,
        )
        .map_err(LoweringPipelineError::SemanticViolation)?;
        binding_lookup.insert(capture_origin_sentinel(name), binding_id);
        ops.push(Ir1Op::LoadLiteral {
            value: Ir1Literal::String(name.to_string().into()),
        });
        ops.push(Ir1Op::HostCall {
            capability: PRIVATE_NAME_CREATE_CAPABILITY.to_string(),
            arg_count: 1,
        });
        ops.push(Ir1Op::StoreBinding { binding_id });
        ops.push(Ir1Op::Discard);
    }
    Ok(ShadowedPrivateNames(shadowed))
}

pub(super) fn restore_shadowed_private_names(
    binding_lookup: &mut BTreeMap<String, BindingId>,
    shadowed: ShadowedPrivateNames,
) {
    for (key, previous) in shadowed.0.into_iter().rev() {
        match previous {
            Some(binding_id) => {
                binding_lookup.insert(key, binding_id);
            }
            None => {
                binding_lookup.remove(&key);
            }
        }
    }
}

/// ES2022 15.7.14 steps 31-35: static private methods are installed on the
/// class, then static fields and static blocks run in order, after every
/// method (so after the members became non-enumerable; fields stay
/// enumerable).
pub(super) fn push_class_static_field_initialization(
    ops: &mut Vec<Ir1Op>,
    body: &[crate::ast::MethodDefinition],
    class_binding: BindingId,
) {
    if !body
        .iter()
        .any(|method| method.is_static && class_element_record_kind(method).is_some())
    {
        return;
    }
    ops.push(Ir1Op::LoadBinding {
        binding_id: class_binding,
    });
    ops.push(Ir1Op::HostCall {
        capability: CLASS_INIT_STATIC_FIELDS_CAPABILITY.to_string(),
        arg_count: 1,
    });
    ops.push(Ir1Op::Discard);
}

/// ES2020 14.6.13 ClassDefinitionEvaluation defines class methods and
/// accessors with `enumerable: false`. They are installed by the same
/// DefineMethod/DefineAccessor ops as object-literal members (which are
/// enumerable), so once the members exist the class clears the flag on the
/// own properties of its prototype and constructor in one step.
pub(super) fn push_class_members_non_enumerable(
    ops: &mut Vec<Ir1Op>,
    body: &[crate::ast::MethodDefinition],
    class_binding: BindingId,
) {
    if body.iter().all(|method| {
        method.kind == MethodKind::Constructor || class_element_record_kind(method).is_some()
    }) {
        return;
    }
    push_class_constructor_attributes(ops, class_binding);
}

/// MakeConstructor(F, false, prototype) makes the class's prototype readonly
/// before computed members or static initializers can observe the constructor.
/// The same intrinsic later clears enumerable on newly installed methods.
pub(super) fn push_class_constructor_attributes(ops: &mut Vec<Ir1Op>, class_binding: BindingId) {
    ops.push(Ir1Op::LoadBinding {
        binding_id: class_binding,
    });
    ops.push(Ir1Op::LoadBinding {
        binding_id: class_binding,
    });
    ops.push(Ir1Op::GetProperty {
        key: Ir1PropertyKey::Static("prototype".into()),
    });
    ops.push(Ir1Op::HostCall {
        capability: CLASS_MEMBERS_NON_ENUMERABLE_CAPABILITY.to_string(),
        arg_count: 2,
    });
    ops.push(Ir1Op::Discard);
}

/// Return a UTF-8-exact static name without projecting an unpaired UTF-16
/// unit through the lossy `JsString` display view.
pub(super) fn well_formed_static_name(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::Identifier(name) => Some(name.as_str()),
        Expression::StringLiteral(name) => name.as_str(),
        _ => None,
    }
}

pub(super) fn well_formed_string_literal(expression: &Expression) -> Option<&str> {
    match expression {
        Expression::StringLiteral(value) => value.as_str(),
        _ => None,
    }
}

pub(super) fn canonical_static_object_property_key(
    key: &Expression,
) -> Result<JsString, LoweringPipelineError> {
    match key {
        Expression::Identifier(name) => Ok(name.clone().into()),
        Expression::StringLiteral(value) => Ok(value.clone()),
        // The parser retains literal AST nodes for these valid IdentifierName
        // keys. In a noncomputed property position they name string keys.
        Expression::BooleanLiteral(value) => Ok(value.to_string().into()),
        Expression::NullLiteral => Ok("null".into()),
        Expression::UndefinedLiteral => Ok("undefined".into()),
        // The integer AST carrier can retain bits that a JavaScript Number
        // rounds away. Property keys use the Number's shortest decimal form.
        Expression::NumericLiteral(value) => Ok(ryu_js::Buffer::new().format(*value as f64).into()),
        Expression::BigIntLiteral(value) => Ok(value.clone().into()),
        Expression::FloatLiteral(bits) => {
            let mut buffer = ryu_js::Buffer::new();
            Ok(buffer.format(f64::from_bits(*bits)).into())
        }
        _ => Err(unsupported_frontier_expression_error(
            "object_literal_static_property_key",
            "FE-LOWER-UNSUPPORTED-STATIC-OBJECT-KEY-0001",
            "engine.object_literal_static_property_key",
            "static object property keys require a canonical property-name AST form",
            None,
        )),
    }
}

/// Produce the legacy UTF-8 function-name carrier without reusing it as the
/// property identity. Exact property keys use an unambiguous code-unit label
/// for display metadata while the IR key retains its original `JsString`.
pub(super) fn property_key_function_display_name(key: &JsString) -> String {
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

/// Recognize static and quoted well-known Symbol properties, but never
/// reinterpret a lexically shadowed Symbol binding as an intrinsic.
pub(super) fn well_known_symbol_member(
    object: &Expression,
    property: &Expression,
    computed: bool,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<crate::object_model::WellKnownSymbol> {
    if !matches!(object, Expression::Identifier(name) if name == "Symbol")
        || is_lexically_shadowed(binding_lookup, "Symbol")
    {
        return None;
    }
    let name = if computed {
        well_formed_string_literal(property)
    } else {
        well_formed_static_name(property)
    }?;
    crate::object_model::WellKnownSymbol::from_property_name(name)
}

pub(super) fn builtin_prototype_capability(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<String> {
    // Prototype identity does not imply support for boxed construction. Keep
    // these explicit reads separate from construct/extends/instanceof routing,
    // particularly for the non-constructible Symbol and BigInt functions.
    if let Expression::Identifier(name) = expression
        && matches!(
            name.as_str(),
            "BigInt" | "Number" | "String" | "Boolean" | "Symbol" | "Function"
        )
        && !is_lexically_shadowed(binding_lookup, name)
    {
        return Some(format!("builtin:proto:{name}"));
    }
    builtin_constructor_name(expression, binding_lookup).map(|name| format!("builtin:proto:{name}"))
}

pub(super) fn builtin_instanceof_capability(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<String> {
    builtin_constructor_name(expression, binding_lookup).and_then(|name| {
        if name == "Array" {
            None
        } else {
            Some(format!("builtin:instanceof:{name}"))
        }
    })
}

pub(super) fn builtin_constructor_name(
    expression: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Identifier(name) = expression else {
        return None;
    };
    if is_lexically_shadowed(binding_lookup, name) {
        return None;
    }
    match name.as_str() {
        "Object" => Some("Object"),
        "Array" => Some("Array"),
        "Map" => Some("Map"),
        "Set" => Some("Set"),
        "Error" => Some("Error"),
        "TypeError" => Some("TypeError"),
        "RangeError" => Some("RangeError"),
        "ReferenceError" => Some("ReferenceError"),
        "SyntaxError" => Some("SyntaxError"),
        "EvalError" => Some("EvalError"),
        "URIError" => Some("URIError"),
        "AggregateError" => Some("AggregateError"),
        _ => None,
    }
}

pub(super) fn console_builtin_call_capability(
    callee: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> Option<&'static str> {
    let Expression::Member {
        object,
        property,
        computed,
        ..
    } = callee
    else {
        return None;
    };
    if !matches!(object.as_ref(), Expression::Identifier(name) if name == "console")
        || is_lexically_shadowed(binding_lookup, "console")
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
        // The other Node console methods (bd-9vouw.158): the same sink,
        // label checks and output channel as log.
        "debug" => Some("console:debug"),
        "trace" => Some("console:trace"),
        "dir" => Some("console:dir"),
        "dirxml" => Some("console:dirxml"),
        "time" => Some("console:time"),
        "timeEnd" => Some("console:timeEnd"),
        "timeLog" => Some("console:timeLog"),
        "count" => Some("console:count"),
        "countReset" => Some("console:countReset"),
        "group" => Some("console:group"),
        "groupCollapsed" => Some("console:groupCollapsed"),
        "groupEnd" => Some("console:groupEnd"),
        "assert" => Some("console:assert"),
        "clear" => Some("console:clear"),
        "table" => Some("console:table"),
        _ => None,
    }
}

/// Apply a UTF-8 module recognizer only when the AST source has an exact
/// scalar view. Lone UTF-16 units must continue through ordinary module
/// loading rather than aliasing a built-in through their lossy projection.
pub(super) fn module_source_matches(source: &JsString, predicate: fn(&str) -> bool) -> bool {
    source.as_str().is_some_and(predicate)
}

/// True when `specifier` names the Node filesystem module — `fs` or `node:fs`
/// (bd-1xl17.a/.b). Shared by every fs recognizer (require initializer, ESM
/// import clauses, inline member call) so the accepted specifier set stays
/// identical across all idiomatic shapes.
pub(super) fn is_fs_module_specifier(specifier: &str) -> bool {
    specifier == "fs" || specifier == "node:fs"
}

/// Sentinel key recording that `name` is bound to the `fs`/`node:fs` module via
/// `const <name> = require('fs')` (bd-1xl17.a). It is stored in the lowering
/// `binding_lookup`; the leading NUL byte cannot occur in a JS identifier, so the
/// sentinel never collides with or shadows a real binding lookup. This lets the
/// syntactic fs lowering recognize the *binding* form `fs.readFileSync(path)` in
/// addition to the *inline* form `require('fs').readFileSync(path)` without
/// threading a new provenance map through the entire IR1 lowering recursion.
pub(super) fn fs_module_alias_sentinel(name: &str) -> String {
    format!("\0fsmod\0{name}")
}

/// True when `expr` is exactly `require('fs')` / `require('node:fs')` with an
/// unshadowed `require` — the initializer shape that aliases the fs module in
/// `const fs = require('fs')` (bd-1xl17.a).
pub(super) fn is_require_fs_module_initializer(
    expr: &Expression,
    binding_lookup: &BTreeMap<String, BindingId>,
) -> bool {
    // A real CommonJS require returns the shared mutable native object. Its
    // methods and constants must be read at runtime, including after another
    // module replaces them; only script-only facades may bypass that object.
    if require_is_commonjs_wrapper(binding_lookup) {
        return false;
    }
    let Expression::Call {
        callee, arguments, ..
    } = expr
    else {
        return false;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name)
        if is_builtin_require_callee(binding_lookup, name))
    {
        return false;
    }
    matches!(arguments.as_slice(), [spec]
        if well_formed_string_literal(spec).is_some_and(is_fs_module_specifier))
}

/// True when `callee` is a non-computed member access `<obj>.readFileSync` /
/// `.writeFileSync` (sync, bd-1xl17.a) or `<obj>.readFile` / `.writeFile`
/// (async callback form, bd-201vt) whose object identifier is in `alias_names` —
/// i.e. a recognized fs host method call on a `const fs = require('fs')` alias.
/// This is the *usage gate*: matching any of these records the alias sentinel so
/// the per-call-site recognizers (`fs_builtin_call_capability` for sync,
/// `fs_callback_builtin_call_capability` for callbacks) can fire. Recording the
/// sentinel for callback-only usage is correct and benign — each call site still
/// dispatches on its own method name.
pub(super) fn is_fs_alias_method_callee(
    callee: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = callee
    else {
        return false;
    };
    let Some(method) = well_formed_static_name(property) else {
        return false;
    };
    match object.as_ref() {
        Expression::Identifier(obj) if alias_names.contains(obj) => {
            fs_sync_builtin_spec(method).is_some() || matches!(method, "readFile" | "writeFile")
        }
        Expression::Member {
            object: fs_object,
            property: promises_property,
            computed: false,
            ..
        } if matches!(fs_object.as_ref(), Expression::Identifier(obj) if alias_names.contains(obj))
            && well_formed_static_name(promises_property)
                .is_some_and(|name| name == "promises") =>
        {
            matches!(method, "readFile" | "writeFile" | "mkdir" | "readdir")
        }
        _ => false,
    }
}

pub(super) fn is_fs_alias_constant_member(
    expr: &Expression,
    alias_names: &BTreeSet<String>,
) -> bool {
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = expr
    else {
        return false;
    };
    let Some(constant) = well_formed_static_name(property) else {
        return false;
    };
    if !matches!(constant, "F_OK" | "R_OK" | "W_OK" | "X_OK") {
        return false;
    }
    matches!(object.as_ref(), Expression::Member {
        object: fs_object,
        property: constants_property,
        computed: false,
        ..
    } if matches!(fs_object.as_ref(), Expression::Identifier(alias) if alias_names.contains(alias))
        && well_formed_static_name(constants_property).is_some_and(|name| name == "constants"))
}

/// Recursively scan `expr` for a call whose callee satisfies `is_target` — the
/// shared fs usage-lookahead walker (bd-1xl17.a/.b). Function/arrow and class
/// bodies and object literals are treated as opaque: a usage buried inside one is
/// conservatively NOT detected, so the corresponding fs binding/import falls
/// through to its existing behavior (ambient-authority rejection for the
/// `require` binding form, or the runtime module load for ESM imports). This is
/// fail-closed by design — it never widens authority, it only declines to
/// recognize the fs form in less common syntactic positions.
pub(super) fn expr_contains_matching_call<F: Fn(&Expression) -> bool>(
    expr: &Expression,
    is_target: &F,
) -> bool {
    match expr {
        Expression::New {
            callee, arguments, ..
        } => {
            expr_contains_matching_call(callee, is_target)
                || arguments
                    .iter()
                    .any(|a| expr_contains_matching_call(a, is_target))
        }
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
                        if is_target(callee) {
                            return true;
                        }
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
            expr_contains_matching_call(current, is_target)
                || side_nodes
                    .into_iter()
                    .rev()
                    .any(|node| expr_contains_matching_call(node, is_target))
        }
        Expression::Binary { left, right, .. } => {
            let mut right_nodes: Vec<&Expression> = vec![right.as_ref()];
            let mut current = left.as_ref();
            while let Expression::Binary { left, right, .. } = current {
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            expr_contains_matching_call(current, is_target)
                || right_nodes
                    .into_iter()
                    .rev()
                    .any(|node| expr_contains_matching_call(node, is_target))
        }
        Expression::Assignment { left, right, .. } => {
            expr_contains_matching_call(left, is_target)
                || expr_contains_matching_call(right, is_target)
        }
        Expression::Unary { argument, .. }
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

/// Return `true` when `ops[op_index]` is a top-level expression-statement `Pop`
/// that records a script completion value into register 0 (i.e. not a condition
/// cleanup immediately after `JumpIfFalsy`).
pub(super) fn is_completion_value_pop(ops: &[crate::ir_contract::Ir2Op], op_index: usize) -> bool {
    if !matches!(ops.get(op_index).map(|op| &op.inner), Some(Ir1Op::Pop)) {
        return false;
    }
    !op_index
        .checked_sub(1)
        .and_then(|previous| ops.get(previous))
        .is_some_and(|previous| matches!(previous.inner, Ir1Op::JumpIfFalsy { .. }))
}

/// Backward 1-bit liveness for the top-level script completion register (`r0`).
///
/// `live_out[i]` is `true` iff some path after `ops[i]` can reach script exit
/// (`Halt`/`Return`) or a try/catch/finally/abrupt boundary before another
/// completion-value `Pop` overwrites `r0`. When `live_out[i]` is `false` at a
/// completion-value `Pop`, emitting `Move { dst: 0, src }` is a dead store and
/// can be omitted without changing ES2020 completion values or IFC labels.
pub(super) fn compute_completion_register_liveness(ops: &[crate::ir_contract::Ir2Op]) -> Vec<bool> {
    let n = ops.len();
    if n == 0 {
        return Vec::new();
    }

    let mut label_positions = BTreeMap::<u32, usize>::new();
    let mut try_depth = vec![0usize; n];
    let mut current_try_depth = 0usize;
    for (idx, op) in ops.iter().enumerate() {
        match op.inner {
            Ir1Op::Label { id } => {
                label_positions.insert(id, idx);
            }
            Ir1Op::BeginTry { .. } => {
                current_try_depth = current_try_depth.saturating_add(1);
            }
            Ir1Op::EndTry => {
                current_try_depth = current_try_depth.saturating_sub(1);
            }
            _ => {}
        }
        try_depth[idx] = current_try_depth;
    }

    let mut live_in = vec![false; n];
    let mut live_out = vec![false; n];
    let mut changed = true;
    while changed {
        changed = false;
        for idx in (0..n).rev() {
            let fallthrough_live = if idx + 1 < n { live_in[idx + 1] } else { true };
            let target_live = |label_id: u32, live_in: &[bool]| -> bool {
                label_positions
                    .get(&label_id)
                    .is_none_or(|&pos| live_in[pos])
            };

            let out = if try_depth[idx] > 0 {
                true
            } else {
                match &ops[idx].inner {
                    Ir1Op::Jump { label_id } => target_live(*label_id, &live_in),
                    Ir1Op::JumpIfFalsy { label_id }
                    | Ir1Op::JumpIfFalsyConsume { label_id }
                    | Ir1Op::JumpIfTruthy { label_id }
                    | Ir1Op::JumpIfNullish { label_id }
                    | Ir1Op::ForInNext {
                        done_label: label_id,
                    }
                    | Ir1Op::ForOfNext {
                        done_label: label_id,
                    } => fallthrough_live || target_live(*label_id, &live_in),
                    Ir1Op::Return
                    | Ir1Op::Throw
                    | Ir1Op::Yield { .. }
                    | Ir1Op::Await
                    | Ir1Op::BeginTry { .. }
                    | Ir1Op::EndTry
                    | Ir1Op::EnterFinally
                    | Ir1Op::EndFinally
                    | Ir1Op::DiscardAbruptCompletion
                    | Ir1Op::IteratorClose { .. } => true,
                    _ => fallthrough_live,
                }
            };

            let in_val = if try_depth[idx] > 0 {
                true
            } else if is_completion_value_pop(ops, idx) {
                false
            } else {
                out
            };

            if out != live_out[idx] || in_val != live_in[idx] {
                live_out[idx] = out;
                live_in[idx] = in_val;
                changed = true;
            }
        }
    }

    live_out
}

#[cfg(test)]
mod nested_projection_tests {
    use super::*;

    #[test]
    fn nested_projection_matches_dense_ir2_for_catch_hmac_and_clamping_bd_gl81a() {
        let body = [
            Ir1Op::BeginTry {
                catch_label: 7,
                finally_label: None,
            },
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(3),
            },
            Ir1Op::Throw,
            Ir1Op::EndTry,
            Ir1Op::Jump { label_id: 8 },
            Ir1Op::Label { id: 7 },
            Ir1Op::StoreBinding { binding_id: 1 },
            Ir1Op::Pop,
            Ir1Op::Label { id: 8 },
            Ir1Op::LoadLiteral {
                value: Ir1Literal::String("hostcall<\"net.write\">".into()),
            },
            Ir1Op::HostCall {
                capability: "builtin:CryptoObjectUpdate".to_owned(),
                arg_count: 2,
            },
            Ir1Op::HostCall {
                capability: "net.write".to_owned(),
                arg_count: 1,
            },
            Ir1Op::Return,
        ];
        let scope = NestedFunctionScope {
            scope_index: 1,
            key: (body.as_ptr() as usize, body.len()),
            body_ops: &body,
            param_names: &[],
            names: CaptureNames::new(&[], &[], &[]),
            capture_map: BTreeMap::new(),
            catch_region_events: ir2_catch_region_events(&body).unwrap(),
        };
        let stores = BTreeSet::from([6]);
        let hmac = BTreeSet::from([10]);
        for legacy in [true, false] {
            for ceiling in [Label::Internal, Label::Secret, Label::TopSecret] {
                let mut dense: Vec<_> = body
                    .iter()
                    .map(|op| {
                        let (effect, required_capability, flow) =
                            classify_ir1_op_with_legacy_markers(op, legacy);
                        Ir2Op {
                            inner: op.clone(),
                            effect,
                            required_capability,
                            flow,
                            span: None,
                        }
                    })
                    .collect();
                let mut labels = vec![Label::TopSecret; body.len()];
                labels[11] = Label::Custom {
                    name: "work".to_owned(),
                    level: 2,
                };
                let events = ir2_catch_region_events(&dense).unwrap();
                apply_ir2_flow_annotations(
                    &mut dense,
                    &events,
                    &ceiling,
                    labels.clone(),
                    &stores,
                    &hmac,
                )
                .unwrap();
                let mut sparse = Vec::new();
                project_nested_flows(
                    &scope,
                    (labels, stores.clone(), hmac.clone()),
                    &ceiling,
                    legacy,
                    37,
                    &mut sparse,
                )
                .unwrap();
                let view = NestedBodyFlows {
                    first_op: 37,
                    entries: &sparse,
                };
                let expected: Vec<_> = dense
                    .iter()
                    .enumerate()
                    .filter_map(|(i, op)| {
                        Some((37 + i, op.flow.as_ref()?, op.required_capability.as_ref()))
                    })
                    .collect();
                let actual: Vec<_> = sparse
                    .iter()
                    .map(|entry| {
                        (
                            entry.op_index,
                            &entry.flow,
                            entry.required_capability.as_ref(),
                        )
                    })
                    .collect();
                assert_eq!(actual, expected);
                for (i, op) in dense.iter().enumerate() {
                    assert_eq!(view.at(i), op.flow.as_ref(), "op {i}, legacy {legacy}");
                }
                assert_eq!(view.at(2).unwrap().sink_clearance, ceiling);
                assert!(view.at(6).is_some());
                assert_eq!(view.at(10).unwrap().sink_clearance, Label::Internal);
            }
        }
        let mut out = Vec::new();
        assert!(
            project_nested_flows(
                &scope,
                ScopeSimulationResult::default(),
                &Label::Internal,
                false,
                0,
                &mut out,
            )
            .is_err()
        );
        assert!(out.is_empty());
    }
}

#[cfg(test)]
mod cell_alias_graph_tests {
    use super::*;

    #[test]
    fn child_capture_labels_follow_live_cells_in_child_order_with_and_without_streams() {
        let child = [
            capture_cell_name("grandparent", 71),
            class_expression_self_capture_name("C", 3),
            capture_cell_name("local", 55),
            capture_cell_name("unresolved", 6),
            capture_cell_name("ambiguous", 8),
        ];
        let locals = [
            (child[1].clone(), 5),
            (child[2].clone(), 6),
            (child[4].clone(), 7),
            (child[4].clone(), 8),
        ];
        let inherited = [child[0].clone(), child[2].clone()];
        let names = CaptureNames::new(&locals, &inherited, &[27, 28]);
        let parent = BTreeMap::from([(27, (2, 1)), (28, (1, 5))]);
        let mut labels = CellLabels::default();
        labels.insert((2, 1), Label::Confidential);
        labels.insert((1, 5), Label::TopSecret);
        labels.insert((9, 5), Label::Public);
        labels.insert((9, 7), Label::Secret);
        let mut env = FlowSimEnv {
            scope_index: 9,
            capture_map: Some(&parent),
            propagate_heap_mutations: true,
            capture_names: Some(&names),
            cell_labels: &mut labels,
            alias_graph: &mut CellAliasGraph::default(),
            opaque_external_cells: &mut BTreeSet::new(),
            global_root_cells: &mut BTreeSet::new(),
            global_mutation_label: &mut Label::Public,
            global_surface_mutated: &mut false,
            bounded_imports: false,
            allow_legacy_string_hostcall_markers: false,
            program_label_ceiling: &Label::TopSecret,
            param_body_ids: None,
            param_mutation_label: None,
            summary_depth_tracker: None,
        };
        let ids = [12, 41, 5, 6, 8];
        for current in [Label::Internal, Label::Secret] {
            for streams in [false, true] {
                let view = env.build_child_capture_view(&child, &ids, streams);
                assert_eq!(
                    view.labels,
                    [
                        Label::Confidential,
                        Label::Public,
                        current.clone(),
                        Label::Internal,
                        Label::Internal
                    ]
                );
                assert_eq!(view.cells, BTreeSet::from([(2, 1), (9, 5), (9, 6)]));
                let expected = if streams {
                    BTreeMap::from([
                        (71, Label::Confidential),
                        (3, Label::Public),
                        (55, current.clone()),
                    ])
                } else {
                    BTreeMap::new()
                };
                assert_eq!(view.stream_labels, expected);
            }
            env.join_label(6, &Label::Secret);
        }
        let short = env.build_child_capture_view(&child, &ids[..1], true);
        assert_eq!(short.cells, BTreeSet::from([(2, 1)]));
        assert_eq!(
            short.stream_labels,
            BTreeMap::from([(71, Label::Confidential)])
        );
    }

    #[test]
    fn child_capture_summary_memo_keeps_labels_and_mapping_validity_separate() {
        let body = [Ir1Op::LoadBinding { binding_id: 17 }, Ir1Op::Return];
        let names = [capture_cell_name("x", 4), capture_cell_name("y", 9)];
        let invalid = [names[0].clone(), capture_cell_name("other", 4)];
        let unknown = [names[0].clone(), "unmapped".to_owned()];
        let ids = [17, 18];
        let provenance = HostIoExceptionProvenance::Unknown;
        let _scope = FunctionSummaryMemoScope::enter(provenance, true);
        let summary = |vars: &[String], ids: &[BindingId], labels: Vec<Label>| {
            summarize_function_body_with_params_tracked(
                FunctionBodySummaryInput {
                    param_names: &[],
                    free_vars: vars,
                    free_var_ids: ids,
                    child_captured_locals: &[],
                    body_ops: &body,
                },
                labels,
                provenance,
                true,
                1,
            )
        };
        let public = || vec![Label::Public, Label::Public];
        assert_eq!(summary(&names, &ids, public()), (Label::Public, 0, false));
        assert_eq!(
            summary(&names, &ids, vec![Label::Internal, Label::Secret]).0,
            Label::Secret
        );
        for bad in [&invalid, &unknown] {
            assert_eq!(summary(bad, &ids, public()).0, Label::TopSecret);
        }
        assert_eq!(summary(&names, &[17, 17], public()).0, Label::TopSecret);
        assert_eq!(summary(&names, &ids[..1], public()).0, Label::TopSecret);
        assert_eq!(
            summary(&names, &ids, vec![Label::Public]).0,
            Label::TopSecret
        );
        assert_eq!(summary(&names, &ids, public()), (Label::Public, 0, false));
    }

    #[test]
    fn capture_names_match_local_first_resolution_on_both_sides_of_the_index_cutoff() {
        let free = ["shared", "outer", "dup", "dup", "ambiguous", "unpaired"].map(String::from);
        let ids = [91, 92, 93, 93, 94];
        for extra in [0, 7, 8, 41, 2048] {
            let mut locals = vec![
                ("local".to_owned(), 3),
                ("shared".to_owned(), 4),
                ("ambiguous".to_owned(), 5),
                ("ambiguous".to_owned(), 6),
            ];
            locals.extend((0..extra).rev().map(|n| (format!("λ\0{n}"), 100 + n)));
            let names = CaptureNames::new(&locals, &free, &ids);
            assert!(names.index.get().is_none());
            for name in locals.iter().map(|(name, _)| name).chain(&free) {
                let mut matches: Vec<_> = locals
                    .iter()
                    .filter(|(k, _)| k == name)
                    .map(|(_, id)| *id)
                    .collect();
                if matches.is_empty() {
                    matches.extend(
                        free.iter()
                            .zip(ids)
                            .filter(|(k, _)| *k == name)
                            .map(|(_, id)| id),
                    );
                }
                let expected = match matches.as_slice() {
                    [id] => Some(*id),
                    _ => None,
                };
                assert_eq!(names.lookup(name), expected, "{extra} {name:?}");
            }
            assert_eq!(names.lookup("missing"), None);
            assert_eq!(names.index.get().is_some(), extra >= 8);
        }
    }

    #[test]
    fn capture_names_preserve_transitive_cells_and_exclude_duplicate_and_global_ids() {
        let locals: Vec<_> = (0..32).map(|i| (format!("v{i}"), i)).collect();
        let free = ["v4", "outer", "arguments"].map(String::from);
        let parent = NestedFunctionScope {
            scope_index: 7,
            key: (0, 0),
            body_ops: &[],
            param_names: &[],
            names: CaptureNames::new(&locals, &free, &[100, 101, 102]),
            capture_map: BTreeMap::from([(100, (1, 2)), (101, (2, 8))]),
            catch_region_events: ir2_catch_region_events::<Ir1Op>(&[]).unwrap(),
        };
        let child = ["v4", "outer", "arguments", "v2", "v31", "absent", "v7"].map(String::from);
        let root = BTreeSet::from([5]);
        let map = resolve_nested_capture_map(Some(&parent), &root, &child, &[1, 2, 3, 4, 4, 5, 6]);
        assert_eq!(map, BTreeMap::from([(1, (7, 4)), (2, (2, 8)), (6, (7, 7))]));
        assert!(resolve_nested_capture_map(Some(&parent), &root, &child, &[1]).is_empty());
        let names = [
            capture_cell_name("captured", 5),
            capture_cell_name("absent", 17),
        ];
        assert_eq!(
            resolve_nested_capture_map(None, &root, &names, &[11, 12]),
            BTreeMap::from([(11, (0, 5))])
        );
    }

    #[test]
    fn cell_alias_label_joins_preserve_absence_and_scope_across_the_index_boundary() {
        let mut labels = CellLabels::default();
        let mut reference = BTreeMap::<CanonicalCell, Label>::new();
        let sparse = [(0, 128), (0, 129), (0, u32::MAX), (1, 0), (usize::MAX, 127)];
        let direct = [
            (0, 127),
            (0, 0),
            (0, 63),
            (0, 64),
            (0, 1),
            (0, 15),
            (0, 126),
        ];
        for cell in sparse {
            assert!(join_cell_label(&mut labels, cell, &Label::Public));
            reference.insert(cell, Label::Public);
        }
        assert!(labels.root.is_empty());
        assert!(join_cell_label(&mut labels, direct[0], &Label::Internal));
        reference.insert(direct[0], Label::Internal);
        assert_eq!(labels.get(&(0, 0)), None);
        assert_eq!(labels.get(&(1, 0)), Some(&Label::Public));
        assert_eq!(labels.get(&(usize::MAX, 127)), Some(&Label::Public));
        let palette = [
            Label::Public,
            Label::Custom {
                name: "beta".to_owned(),
                level: 2,
            },
            Label::Confidential,
            Label::Custom {
                name: "alpha".to_owned(),
                level: 2,
            },
            Label::Secret,
            Label::Internal,
            Label::TopSecret,
        ];
        for round in 0..palette.len() {
            for (index, cell) in direct.into_iter().chain(sparse).enumerate() {
                let incoming = &palette[(round + index) % palette.len()];
                let expected = reference
                    .get(&cell)
                    .map_or_else(|| incoming.clone(), |old| old.join(incoming));
                let changed = reference.get(&cell) != Some(&expected);
                reference.insert(cell, expected);
                assert_eq!(join_cell_label(&mut labels, cell, incoming), changed);
                assert_eq!(labels.get(&cell), reference.get(&cell));
                assert_eq!(labels.ordered(), reference);
            }
        }
        assert_eq!(labels.root.len(), 128);
        assert_eq!(labels.sparse.len(), sparse.len());
        assert_eq!(labels.get(&(0, 62)), None);
    }

    #[test]
    fn cell_alias_indexes_preserve_sparse_scope_and_ordered_directed_edges() {
        let mut graph = CellAliasGraph::default();
        let labels = CellLabels::default();
        let mut cells = vec![
            (usize::MAX, u32::MAX),
            (0, 127),
            (0, 128),
            (0, u32::MAX),
            (3, 0),
            (3, 127),
        ];
        cells.extend((0..127).rev().map(|binding| (0, binding)));
        cells.extend((0..19).map(|binding| (1, binding)));
        for (index, &cell) in cells.iter().enumerate() {
            assert_eq!(graph.cell_id(cell), None);
            assert_eq!(graph.intern(cell, &labels) as usize, index);
        }
        assert_eq!(graph.id_to_cell, cells);
        assert_eq!(graph.root_ids.len(), 128);
        assert_eq!(graph.sparse_ids.len(), cells.len() - 128);

        // A separate ordered set models membership. A permuted visit order
        // catches changes to traversal, including both 127 -> 128 and its
        // reverse, and sparse bindings interned *before* low-numbered ones.
        let mut seen = BTreeSet::new();
        let mut forward = vec![Vec::new(); cells.len()];
        let mut reverse = forward.clone();
        for pass in 0..2 {
            for i in 0..cells.len() {
                for step in 0..cells.len() {
                    let j = (i + step * 53 + pass) % cells.len();
                    let expected = i != j && seen.insert((i, j));
                    assert_eq!(
                        graph.add_contains(cells[i], cells[j], &labels),
                        expected,
                        "pass {pass}, arc {i} -> {j}"
                    );
                    if expected {
                        forward[i].push(u32::try_from(j).unwrap());
                        reverse[j].push(u32::try_from(i).unwrap());
                    }
                }
            }
        }
        assert_eq!(graph.edge_rows.len(), 128);
        assert_eq!(graph.sparse_edges.len(), seen.len() - 128 * 127);
        assert_eq!(graph.contains, forward);
        assert_eq!(graph.contained_by, reverse);
        assert_eq!(graph.id_to_cell, cells);
    }

    #[test]
    fn sparse_cell_growth_keeps_directed_visit_order_and_mutation_floors() {
        let parent = (usize::MAX, u32::MAX);
        let external = (0, 5);
        let mut expected = vec![parent];
        expected.extend((0..513_u32).map(|id| (3 + id as usize % 5, u32::MAX - id * 103)));
        expected.push(external);
        let root = BTreeSet::from([parent]);
        let empty = BTreeSet::new();
        // Change growth and rehash points while the same cells cross the
        // dense limit. The reverse arc goes up to the external observer.
        for capacity in [0, 29, 1_024] {
            let mut labels = CellLabels::default();
            let mut graph = CellAliasGraph::default();
            labels.sparse.reserve(capacity);
            graph.sparse_edges.reserve(capacity);
            graph.sparse_ids.reserve(capacity);
            for &child in &expected[1..expected.len() - 1] {
                assert!(join_cell_label(&mut labels, child, &Label::Internal));
                assert!(graph.add_contains(parent, child, &labels));
            }
            assert!(graph.add_contains(external, expected[11], &labels));
            for &child in expected[1..expected.len() - 1].iter().rev() {
                assert!(!graph.add_contains(parent, child, &labels));
            }
            let mut visits = Vec::new();
            assert!(!graph.reachable_for_mutation_any(&root, &empty, |cell| {
                visits.push(cell);
                false
            }));
            assert_eq!(visits, expected);
            let secret = Label::Custom {
                name: "restricted".to_owned(),
                level: 8,
            };
            assert!(graph.taint_mutated_pair(&root, &empty, &secret, &mut labels));
            assert!(!graph.taint_mutated_pair(&root, &empty, &secret, &mut labels));
            assert_eq!(
                labels.ordered(),
                expected
                    .iter()
                    .map(|&cell| (cell, secret.clone()))
                    .collect()
            );
            assert_eq!(labels.get(&(0, u32::MAX)), None);
        }
    }

    #[test]
    fn cell_alias_cross_index_mutations_reach_ancestors_but_not_siblings() {
        let mut graph = CellAliasGraph::default();
        let mut labels = CellLabels::default();
        let none = BTreeSet::new();
        let container = (0, 127);
        let sibling = (0, 128);
        let alias = (usize::MAX, 127);
        let child = (0, u32::MAX);
        let observer = (3, 0);
        for id in 0..125 {
            graph.intern((2, id), &labels);
        }
        assert!(graph.add_contains(container, sibling, &labels));
        assert!(graph.add_exact_alias(alias, child, &labels));
        assert_eq!(graph.cell_id(alias), Some(127));
        assert_eq!(graph.cell_id(child), Some(128));
        assert!(graph.add_contains(container, child, &labels));
        assert!(!graph.add_exact_alias(child, alias, &labels));
        let target = BTreeSet::from([alias]);
        let mut visited = BTreeSet::new();
        assert!(!graph.reachable_for_mutation_any(&target, &none, |cell| {
            visited.insert(cell);
            false
        }));
        assert_eq!(visited, BTreeSet::from([container, child, alias]));
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Public, &mut labels));
        assert!(!graph.taint_mutated_pair(&target, &none, &Label::Public, &mut labels));
        assert!(graph.add_contains(observer, alias, &labels));
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Public, &mut labels));
        assert!(graph.taint_mutated_pair(&none, &target, &Label::Secret, &mut labels));
        assert_eq!(
            labels.ordered(),
            BTreeMap::from([
                (container, Label::Secret),
                (alias, Label::Secret),
                (child, Label::Secret),
                (observer, Label::Secret),
            ])
        );
    }

    #[test]
    fn cell_alias_graph_joining_initialized_aliases_preserves_the_component_floor() {
        let mut graph = CellAliasGraph::default();
        let root = (0, 0);
        let mut labels = CellLabels::default();
        labels.insert(root, Label::Internal);
        let none = BTreeSet::new();
        let mut previous = root;
        // Model InitializeBinding, add_exact_alias, SetProperty for a chain
        // of bindings to the same object. No earlier member needs a revisit.
        for id in 1..=4096 {
            let alias = (1, id);
            assert!(join_cell_label(&mut labels, alias, &Label::Internal));
            assert!(graph.add_exact_alias(alias, previous, &labels));
            let target = BTreeSet::from([alias]);
            assert!(!graph.taint_mutated_pair(&target, &none, &Label::Internal, &mut labels));
            previous = alias;
        }
        assert_eq!(
            graph.visit_stamp, 0,
            "an equal write rewalked the component"
        );
        assert_eq!(graph.clamp_generation, 0);

        // A newly attached, uninitialized observer really does need a
        // write, and a later stronger label must still reach every alias.
        let observer = (2, 0);
        assert!(graph.add_contains(observer, previous, &labels));
        let target = BTreeSet::from([root]);
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Internal, &mut labels));
        assert_eq!(labels.get(&observer), Some(&Label::Internal));
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Confidential, &mut labels));
        let labels = labels.ordered();
        assert_eq!(labels.len(), 4098);
        assert!(labels.values().all(|l| *l == Label::Confidential));
    }

    #[test]
    fn cell_alias_graph_clamp_rollover_after_an_unchanged_write() {
        let mut graph = CellAliasGraph::default();
        let (a, b, parent, later) = ((0, 0), (0, 1), (1, 0), (2, 0));
        let target = BTreeSet::from([a]);
        let none = BTreeSet::new();
        let mut labels = CellLabels::default();
        // A separate store raises this existing cell without establishing
        // a mutation floor. A freshly interned parent would already have one.
        graph.intern(parent, &labels);
        labels.insert(parent, Label::Internal);
        assert!(graph.add_exact_alias(a, b, &labels));
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Internal, &mut labels));
        assert!(graph.add_contains(parent, b, &labels));
        let a_id = graph.cell_id(a).expect("interned alias") as usize;
        assert_eq!(graph.clamp_marks[a_id], 1);
        assert_eq!(graph.propagated_taint[a_id], None);

        // Simulate an old generation-one mark surviving until wraparound.
        // A write can restore a floor even when all labels already match.
        graph.clamp_generation = u32::MAX;
        assert!(!graph.taint_mutated_pair(&target, &none, &Label::Internal, &mut labels));
        assert_eq!(graph.propagated_taint[a_id], Some(Label::Internal));
        assert!(graph.add_contains(later, b, &labels));
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Internal, &mut labels));
        assert_eq!(labels.get(&later), Some(&Label::Internal));
    }

    #[test]
    fn cell_alias_graph_shared_component_gains_a_labelled_descendant() {
        let mut graph = CellAliasGraph::default();
        let (left, right, child, peer) = ((0, 0), (0, 1), (1, 0), (1, 1));
        let target = BTreeSet::from([child]);
        let none = BTreeSet::new();
        let mut labels = CellLabels::default();
        assert!(graph.add_exact_alias(left, right, &labels));
        assert!(graph.add_exact_alias(child, peer, &labels));
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Secret, &mut labels));
        for owner in 2..130 {
            assert!(graph.add_contains((owner, 0), left, &labels));
        }
        assert!(graph.add_contains(right, peer, &labels));
        assert!(graph.add_contains((130, 0), right, &labels));
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Secret, &mut labels));
        for owner in 2..=130 {
            assert_eq!(labels.get(&(owner, 0)), Some(&Label::Secret));
        }
        assert!(graph.add_contains((131, 0), left, &labels));
        assert!(graph.taint_mutated_pair(&target, &none, &Label::Secret, &mut labels));
        assert_eq!(labels.get(&(131, 0)), Some(&Label::Secret));
    }
}

#[cfg(test)]
mod scalar_flow_graph_tests {
    use super::*;

    #[test]
    fn sparse_flow_visits_each_reachable_edge_once_and_matches_repeated_joins() {
        // Include parallel edges, a self-loop, cycles with competing sources,
        // and a disconnected Public component that requires no propagation.
        let links = [
            (0, 1),
            (1, 0),
            (1, 2),
            (1, 2),
            (2, 2),
            (2, 3),
            (3, 4),
            (4, 2),
            (5, 3),
            (5, 6),
            (7, 6),
            (7, 8),
            (9, 10),
            (10, 9),
        ];
        let custom = |name: &str, level| Label::Custom {
            name: name.into(),
            level,
        };
        for (root, left, right) in [
            (Label::Internal, Label::Secret, Label::Confidential),
            (Label::Secret, Label::Confidential, Label::TopSecret),
            (custom("a", 3), Label::Secret, custom("z", 3)),
            (custom("x", 0), custom("z", 0), Label::Internal),
            (
                Label::TopSecret,
                custom("a", u32::MAX),
                custom("b", u32::MAX),
            ),
        ] {
            let mut initial = vec![Label::Public; 11];
            initial[0] = root;
            initial[5] = left;
            initial[7] = right;
            let mut expected = initial.clone();
            for _ in 0..initial.len() {
                for (src, dst) in links {
                    expected[dst] = expected[dst].join(&expected[src]);
                }
            }
            for reverse in [false, true] {
                let mut graph = FlowUsers::default();
                for _ in &initial {
                    graph.add_node();
                }
                let mut order = links;
                if reverse {
                    order.reverse();
                }
                for (src, dst) in order {
                    graph.connect(src, dst);
                }
                let mut actual = initial.clone();
                assert_eq!(graph.propagate(&mut actual), links.len() - 2);
                assert_eq!(actual, expected);
                assert_eq!(graph.propagate(&mut actual), links.len() - 2);
                assert_eq!(actual, expected);
            }
        }
    }

    fn module(ops: Vec<Ir1Op>) -> Ir2Module {
        let mut module = Ir2Module::new(ContentHash::compute(b"scalar-flow"), "scalar_flow.js");
        module.ops = ops
            .into_iter()
            .map(|inner| {
                let (effect, required_capability, flow) = classify_ir1_op(&inner);
                Ir2Op {
                    inner,
                    effect,
                    required_capability,
                    flow,
                    span: None,
                }
            })
            .collect();
        module
    }

    // The original simulator is the oracle. Its larger test-only pass limit
    // allows a direct comparison with exact convergence, not a second copy of
    // the worklist's transfer implementation.
    fn reference(
        ops: &[Ir2Op],
        initial: BTreeMap<BindingId, Label>,
        accelerated: bool,
        legacy: bool,
    ) -> (Vec<Label>, BTreeMap<CanonicalCell, Label>) {
        let catch_events = ir2_catch_region_events(ops).expect("catch metadata");
        let mut cell_labels = CellLabels::default();
        for (binding, label) in initial {
            cell_labels.insert((0, binding), label);
        }
        let mut alias_graph = CellAliasGraph::default();
        let mut opaque_external_cells = BTreeSet::new();
        let mut global_root_cells = BTreeSet::new();
        let mut global_mutation_label = Label::Public;
        let mut global_surface_mutated = false;
        let ceiling = Label::TopSecret;
        for pass in 0..ops.len().saturating_mul(5).saturating_add(2) {
            if accelerated && pass == 1 {
                ScalarFlowGraph::build(ops, legacy)
                    .expect("supported scalar graph")
                    .propagate(&mut cell_labels);
            }
            let mut env = FlowSimEnv {
                scope_index: 0,
                capture_map: None,
                propagate_heap_mutations: false,
                capture_names: None,
                cell_labels: &mut cell_labels,
                alias_graph: &mut alias_graph,
                opaque_external_cells: &mut opaque_external_cells,
                global_root_cells: &mut global_root_cells,
                global_mutation_label: &mut global_mutation_label,
                global_surface_mutated: &mut global_surface_mutated,
                bounded_imports: false,
                allow_legacy_string_hostcall_markers: legacy,
                program_label_ceiling: &ceiling,
                param_body_ids: None,
                param_mutation_label: None,
                summary_depth_tracker: None,
            };
            let (labels, changed, catches, hmacs) = simulate_ir2_flow_labels_inner(
                ops,
                &mut env,
                &catch_events,
                HostIoExceptionProvenance::Unknown,
                0,
            )
            .expect("reference flow simulation");
            assert!(catches.is_empty() && hmacs.is_empty());
            if !changed {
                return (labels, cell_labels.ordered());
            }
        }
        panic!("scalar reference failed to converge");
    }

    #[test]
    fn computed_property_labels_preserve_names_and_the_assignment_value() {
        let tenant = |name: &str| Label::Custom {
            name: name.into(),
            level: 3,
        };
        let assignment = module(vec![
            Ir1Op::LoadBinding { binding_id: 0 },
            Ir1Op::LoadBinding { binding_id: 1 },
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Integer(7),
            },
            Ir1Op::SetProperty {
                key: Ir1PropertyKey::Dynamic,
                strict: false,
            },
            Ir1Op::Return,
        ]);
        let deletion = module(vec![
            Ir1Op::LoadBinding { binding_id: 0 },
            Ir1Op::LoadBinding { binding_id: 1 },
            Ir1Op::DeleteProperty {
                key: Ir1PropertyKey::Dynamic,
            },
            Ir1Op::Return,
        ]);
        for (object, key) in [
            (Label::Secret, tenant("z")),
            (tenant("z"), Label::Secret),
            (tenant("a"), tenant("z")),
            (tenant("z"), tenant("a")),
        ] {
            let labels = BTreeMap::from([(0, object), (1, key)]);
            let (store, _) = reference(&assignment.ops, labels.clone(), false, false);
            assert_eq!(store[3], tenant("z"));
            assert_eq!(store[4], Label::Public);
            let (delete, _) = reference(&deletion.ops, labels, false, false);
            assert_eq!(delete[2], tenant("z"));
            assert_eq!(delete[3], tenant("z"));
        }
    }

    #[test]
    fn scalar_worklist_preserves_first_pass_unresolved_read_floor() {
        let module = module(vec![
            Ir1Op::LoadBinding { binding_id: 1 },
            Ir1Op::StoreBinding { binding_id: 0 },
            Ir1Op::Pop,
            Ir1Op::LoadLiteral {
                value: Ir1Literal::Undefined,
            },
            Ir1Op::InitializeBinding { binding_id: 1 },
            Ir1Op::Pop,
            Ir1Op::LoadBinding { binding_id: 0 },
            Ir1Op::Return,
        ]);
        let expected = reference(&module.ops, BTreeMap::new(), false, false);
        assert_eq!(expected.1[&(0, 0)], Label::Internal);
        assert_eq!(expected.1[&(0, 1)], Label::Public);
        assert_eq!(expected.0[0], Label::Public);
        assert_eq!(
            reference(&module.ops, BTreeMap::new(), true, false),
            expected
        );
    }

    #[test]
    fn scalar_worklist_matches_reference_cycles_redefinitions_and_source_contracts() {
        let labels = [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
            Label::TopSecret,
            Label::Custom {
                name: "a".to_string(),
                level: 3,
            },
            Label::Custom {
                name: "z".to_string(),
                level: 3,
            },
            Label::Custom {
                name: "above_builtin".to_string(),
                level: 12,
            },
        ];
        let mut state = 0x7e57_5ca1_u64;
        for case in 0..64 {
            let mut ops = Vec::new();
            for binding_id in 0..24 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                ops.extend([
                    Ir1Op::LoadBinding {
                        binding_id: ((state >> 32) % 28) as u32,
                    },
                    Ir1Op::LoadLiteral {
                        value: Ir1Literal::Undefined,
                    },
                    Ir1Op::BinaryOp {
                        operator: BinaryOperator::Add,
                    },
                    Ir1Op::UnaryOp {
                        operator: UnaryOperator::LogicalNot,
                    },
                    Ir1Op::AssignOp {
                        binding_id,
                        operator: if binding_id % 2 == 0 {
                            AssignmentOperator::Assign
                        } else {
                            AssignmentOperator::AddAssign
                        },
                        strict: None,
                    },
                    Ir1Op::Pop,
                ]);
            }
            // Redefine one cell after building cyclic and forward references.
            ops.extend([
                Ir1Op::HostCall {
                    capability: "random_read".to_string(),
                    arg_count: 0,
                },
                Ir1Op::StoreBinding {
                    binding_id: case % 24,
                },
                Ir1Op::Pop,
                Ir1Op::LoadLiteral {
                    value: Ir1Literal::String("hostcall<\"fs.read\"> secret".into()),
                },
                Ir1Op::StoreBinding { binding_id: 23 },
                Ir1Op::Pop,
                Ir1Op::LoadBinding { binding_id: 0 },
                Ir1Op::JumpIfFalsy { label_id: 1 },
                Ir1Op::Nop,
                Ir1Op::JumpIfTruthy { label_id: 1 },
                Ir1Op::Label { id: 1 },
                Ir1Op::LoadBinding { binding_id: 3 },
                Ir1Op::HostCall {
                    capability: "console:log".to_string(),
                    arg_count: 1,
                },
                Ir1Op::Return,
            ]);
            let initial = (24..28)
                .map(|id| {
                    (
                        id,
                        labels[(id as usize + case as usize) % labels.len()].clone(),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let module = module(ops);
            for legacy in [false, true] {
                assert_eq!(
                    reference(&module.ops, initial.clone(), true, legacy),
                    reference(&module.ops, initial.clone(), false, legacy),
                    "case={case}, legacy={legacy}"
                );
            }
        }
    }

    #[test]
    fn scalar_worklist_lowers_twenty_thousand_binding_chain_without_releasing_secret() {
        const BINDINGS: u32 = 20_000;
        let mut ops = Vec::new();
        for binding_id in 0..BINDINGS {
            ops.extend([
                Ir1Op::LoadBinding {
                    binding_id: binding_id + 1,
                },
                Ir1Op::StoreBinding { binding_id },
                Ir1Op::Pop,
            ]);
        }
        ops.extend([
            Ir1Op::HostCall {
                capability: "random_read".to_string(),
                arg_count: 0,
            },
            Ir1Op::StoreBinding {
                binding_id: BINDINGS,
            },
            Ir1Op::Pop,
            Ir1Op::LoadBinding { binding_id: 0 },
            Ir1Op::HostCall {
                capability: "console:log".to_string(),
                arg_count: 1,
            },
            Ir1Op::Return,
        ]);
        let mut module = module(ops);
        infer_ir2_flow_annotations(&mut module, HostIoExceptionProvenance::Unknown, false)
            .expect("long scalar chains converge without widening the general pass budget");
        let source = module.ops[BINDINGS as usize * 3]
            .flow
            .as_ref()
            .expect("source annotation");
        assert_eq!(source.data_label, Label::Public);
        let sink = module.ops[module.ops.len() - 2]
            .flow
            .as_ref()
            .expect("sink annotation");
        assert_eq!(sink.data_label, Label::Secret);
        assert!(sink.declassification_required);
        assert!(!sink.data_label.can_flow_to(&sink.sink_clearance));
    }

    #[test]
    fn scalar_worklist_defers_unsupported_semantics_and_malformed_stacks() {
        for ops in [
            vec![Ir1Op::Await],
            vec![Ir1Op::Call { arg_count: 0 }],
            vec![Ir1Op::BeginTry {
                catch_label: 1,
                finally_label: None,
            }],
            vec![Ir1Op::HostCall {
                capability: "declassify.audit".to_string(),
                arg_count: 0,
            }],
            vec![Ir1Op::HostCall {
                capability: "builtin:CryptoObjectDigest".to_string(),
                arg_count: 0,
            }],
            vec![Ir1Op::BinaryOp {
                operator: BinaryOperator::Add,
            }],
            vec![Ir1Op::Nop],
        ] {
            assert!(ScalarFlowGraph::build(&module(ops).ops, false).is_none());
        }
    }
}
