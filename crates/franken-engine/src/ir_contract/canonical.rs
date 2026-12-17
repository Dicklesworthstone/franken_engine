//! Borrowed canonical IR1 through IR4 encoding. The owned `canonical_value` representation
//! remains the reference for byte-for-byte differential tests.
//!
//! Bundle profiles in bd-9vouw.382 attributed 20.5% of a run to canonical IR
//! hashing. Reusing pass hashes removed redundant hashes; this removes the
//! remaining whole-module tree of owned maps, strings and arrays per hash.

use super::{
    Ir1Literal, Ir1Module, Ir1Op, Ir1PropertyKey, Ir2Module, Ir3FunctionDesc, Ir3Instruction,
    Ir3Module, Ir4Module, RegRange, ResolvedBinding, ScopeId, ScopeNode,
};
use crate::deterministic_serde::{CanonicalSink, CanonicalValue, CanonicalWriter};
use crate::hash_tiers::ContentHash;
use crate::import_attributes::ImportAttributes;
use crate::js_string::JsString;

#[derive(Clone, Copy)]
enum Field<'a> {
    U64(u64),
    I64(i64),
    Bool(bool),
    Str(&'a str),
    Js(&'a JsString),
    Property(&'a Ir1PropertyKey),
    Range(RegRange),
    ImportAttributes(&'a ImportAttributes),
    Null,
}

impl From<u64> for Field<'_> {
    fn from(value: u64) -> Self {
        Self::U64(value)
    }
}

impl From<u32> for Field<'_> {
    fn from(value: u32) -> Self {
        Self::U64(u64::from(value))
    }
}

impl From<u8> for Field<'_> {
    fn from(value: u8) -> Self {
        Self::U64(u64::from(value))
    }
}

impl From<i64> for Field<'_> {
    fn from(value: i64) -> Self {
        Self::I64(value)
    }
}

impl From<bool> for Field<'_> {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<RegRange> for Field<'_> {
    fn from(value: RegRange) -> Self {
        Self::Range(value)
    }
}

impl<'a> From<&'a str> for Field<'a> {
    fn from(value: &'a str) -> Self {
        Self::Str(value)
    }
}

impl From<Option<u32>> for Field<'_> {
    fn from(value: Option<u32>) -> Self {
        value.map_or(Self::Null, |value| Self::U64(u64::from(value)))
    }
}

// Opcode keys are literals. Keep the payloads in operand order and compute
// the same bytewise ordering as a canonical map once, at compile time.
const fn ordered_fields<const N: usize>(keys: [&'static str; N]) -> [(&'static str, usize); N] {
    let mut fields = [("", 0); N];
    let mut i = 0;
    while i < N {
        let key = keys[i].as_bytes();
        let mut j = i;
        while j > 0 {
            let prev = fields[j - 1].0.as_bytes();
            let mut k = 0;
            while k < key.len() && k < prev.len() && key[k] == prev[k] {
                k += 1;
            }
            if k == prev.len() {
                assert!(k < key.len(), "duplicate canonical field");
                break;
            }
            if k < key.len() && prev[k] < key[k] {
                break;
            }
            fields[j] = fields[j - 1];
            j -= 1;
        }
        fields[j] = (keys[i], i);
        i += 1;
    }
    fields
}

macro_rules! fields {
    ($writer:expr, [$(($key:expr, $value:expr $(,)?)),+ $(,)?] $(,)?) => {{
        const KEYS: &[(&str, usize)] = &ordered_fields([$($key),+]);
        write_fields($writer, KEYS, &[$($value),+])
    }};
}

fn write_fields<S: CanonicalSink>(
    writer: &mut CanonicalWriter<S>,
    keys: &[(&str, usize)],
    values: &[Field<'_>],
) {
    let count = writer.map_header(keys.len());
    for &(key, index) in keys.iter().take(count) {
        writer.key(key);
        match values[index] {
            Field::U64(value) => writer.u64(value),
            Field::I64(value) => writer.i64(value),
            Field::Bool(value) => writer.boolean(value),
            Field::Str(value) => writer.string(value),
            Field::Js(value) => string(writer, value),
            Field::Property(Ir1PropertyKey::Dynamic) => {
                fields!(writer, [("kind", Field::Str("dynamic"))]);
            }
            Field::Property(Ir1PropertyKey::Static(value)) => fields!(
                writer,
                [("kind", Field::Str("static")), ("value", Field::Js(value))],
            ),
            Field::Null => writer.null(),
            Field::ImportAttributes(attributes) => {
                let count = writer.map_header(attributes.len());
                for (key, value) in attributes.iter().take(count) {
                    writer.key(key);
                    writer.string(value);
                }
            }
            Field::Range(value) => fields!(
                writer,
                [
                    ("count", Field::from(value.count)),
                    ("start", Field::from(value.start)),
                ],
            ),
        }
    }
}

fn instruction<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, instruction: &Ir3Instruction) {
    use Ir3Instruction::*;

    macro_rules! emit {
        ($op:literal $(, $key:ident = $value:expr)* $(,)?) => {
            fields!(writer, [
                ("op", Field::Str($op)),
                $((stringify!($key), Field::from($value)),)*
            ])
        };
    }
    macro_rules! copied {
        ($op:literal $(, $key:ident)* $(,)?) => {
            emit!($op $(, $key = *$key)*)
        };
    }

    // Exhaustive: adding an opcode requires deciding its canonical encoding.
    // Raw float bits deliberately remain U64, including NaN payloads and -0.
    match instruction {
        LoadInt { dst, value } => copied!("load_int", dst, value),
        LoadBigInt { dst, value } => emit!("load_bigint", dst = *dst, value = value.as_str()),
        LoadFloat { dst, bits } => copied!("load_float", dst, bits),
        LoadStr { dst, pool_index } => copied!("load_str", dst, pool_index),
        LoadBool { dst, value } => copied!("load_bool", dst, value),
        LoadNull { dst } => copied!("load_null", dst),
        LoadUndefined { dst } => copied!("load_undefined", dst),
        Add { dst, lhs, rhs } => copied!("add", dst, lhs, rhs),
        Sub { dst, lhs, rhs } => copied!("sub", dst, lhs, rhs),
        Mul { dst, lhs, rhs } => copied!("mul", dst, lhs, rhs),
        Div { dst, lhs, rhs } => copied!("div", dst, lhs, rhs),
        Mod { dst, lhs, rhs } => copied!("mod", dst, lhs, rhs),
        Exp { dst, lhs, rhs } => copied!("exp", dst, lhs, rhs),
        UnaryNeg { dst, src } => copied!("unary_neg", dst, src),
        UnaryPlus { dst, src } => copied!("unary_plus", dst, src),
        LogicalNot { dst, src } => copied!("logical_not", dst, src),
        BitNot { dst, src } => copied!("bit_not", dst, src),
        TypeOf { dst, src } => copied!("typeof", dst, src),
        Void { dst, src } => copied!("void", dst, src),
        Lt { dst, lhs, rhs } => copied!("lt", dst, lhs, rhs),
        Lte { dst, lhs, rhs } => copied!("lte", dst, lhs, rhs),
        Gt { dst, lhs, rhs } => copied!("gt", dst, lhs, rhs),
        Gte { dst, lhs, rhs } => copied!("gte", dst, lhs, rhs),
        Eq { dst, lhs, rhs } => copied!("eq", dst, lhs, rhs),
        StrictEq { dst, lhs, rhs } => copied!("strict_eq", dst, lhs, rhs),
        NotEq { dst, lhs, rhs } => copied!("not_eq", dst, lhs, rhs),
        StrictNotEq { dst, lhs, rhs } => copied!("strict_not_eq", dst, lhs, rhs),
        BitAnd { dst, lhs, rhs } => copied!("bit_and", dst, lhs, rhs),
        BitOr { dst, lhs, rhs } => copied!("bit_or", dst, lhs, rhs),
        BitXor { dst, lhs, rhs } => copied!("bit_xor", dst, lhs, rhs),
        Shl { dst, lhs, rhs } => copied!("shl", dst, lhs, rhs),
        Shr { dst, lhs, rhs } => copied!("shr", dst, lhs, rhs),
        Ushr { dst, lhs, rhs } => copied!("ushr", dst, lhs, rhs),
        InstanceOf { dst, lhs, rhs } => copied!("instance_of", dst, lhs, rhs),
        InOp { dst, lhs, rhs } => copied!("in_op", dst, lhs, rhs),
        Construct { callee, args, dst } => copied!("construct", callee, args, dst),
        ConstructWithNewTarget {
            callee,
            new_target,
            args,
            dst,
        } => {
            copied!("construct_with_new_target", callee, new_target, args, dst)
        }
        ConstructSuper { args, dst } => copied!("construct_super", args, dst),
        RegisterDerivedConstructor {
            constructor,
            parent,
            default_constructor,
        } => {
            copied!(
                "register_derived_constructor",
                constructor,
                parent,
                default_constructor
            )
        }
        ForInInit { src, dst } => copied!("for_in_init", src, dst),
        ForInNext {
            iterator,
            value_dst,
            done_target,
        } => {
            copied!("for_in_next", iterator, value_dst, done_target)
        }
        ForOfInit { src, dst } => copied!("for_of_init", src, dst),
        ForOfNext {
            iterator,
            value_dst,
            done_target,
        } => {
            copied!("for_of_next", iterator, value_dst, done_target)
        }
        IteratorClose { iterator, reason } => {
            emit!(
                "iterator_close",
                iterator = *iterator,
                reason = reason.as_str()
            )
        }
        Move { dst, src } => copied!("move", dst, src),
        Jump { target } => copied!("jump", target),
        JumpIf { cond, target } => copied!("jump_if", cond, target),
        JumpIfNot { cond, target } => copied!("jump_if_not", cond, target),
        JumpIfNullish { cond, target } => copied!("jump_if_nullish", cond, target),
        Call { callee, args, dst } => copied!("call", callee, args, dst),
        CallMethod {
            receiver,
            callee,
            args,
            dst,
        } => {
            copied!("call_method", receiver, callee, args, dst)
        }
        Return { value } => copied!("return", value),
        ReturnUndefined => copied!("return_undefined"),
        HostCall {
            capability,
            args,
            dst,
        } => {
            emit!(
                "hostcall",
                capability = capability.0.as_str(),
                args = *args,
                dst = *dst
            )
        }
        GetProperty { obj, key, dst } => copied!("get_property", obj, key, dst),
        GetPropertyStatic {
            obj,
            key_pool_index,
            dst,
        } => copied!("get_property_static", obj, key_pool_index, dst),
        SetProperty { obj, key, val } => copied!("set_property", obj, key, val),
        SetPropertyStatic {
            obj,
            key_pool_index,
            val,
        } => copied!("set_property_static", obj, key_pool_index, val),
        SetPropertySloppy { obj, key, val } => copied!("set_property_sloppy", obj, key, val),
        SetPropertySloppyStatic {
            obj,
            key_pool_index,
            val,
        } => copied!("set_property_sloppy_static", obj, key_pool_index, val),
        CreateDataProperty { obj, key, val } => copied!("create_data_property", obj, key, val),
        DefineAccessor {
            obj,
            key,
            func,
            kind,
        } => {
            emit!(
                "define_accessor",
                obj = *obj,
                key = *key,
                func = *func,
                kind = kind.as_str()
            )
        }
        DefineMethod { obj, key, func } => copied!("define_method", obj, key, func),
        DeleteProperty { obj, key, dst } => copied!("delete_property", obj, key, dst),
        NewObject { dst } => copied!("new_object", dst),
        NewArray { dst } => copied!("new_array", dst),
        ArrayPush { array, element } => copied!("array_push", array, element),
        ArraySlice { array, start, dst } => copied!("array_slice", array, start, dst),
        SpreadIntoArray { array, iterable } => copied!("spread_into_array", array, iterable),
        SpreadIntoObject { target, source } => copied!("spread_into_object", target, source),
        TemplateLiteral { parts, dst } => copied!("template_literal", parts, dst),
        Halt => copied!("halt"),
        LoadThis { dst } => copied!("load_this", dst),
        LoadNewTarget { dst } => copied!("load_new_target", dst),
        LoadSuper { dst } => copied!("load_super", dst),
        BeginTry {
            catch_target,
            finally_target,
        } => copied!("begin_try", catch_target, finally_target),
        EndTry => copied!("end_try"),
        Throw { value } => copied!("throw", value),
        EnterCatch { dst } => copied!("enter_catch", dst),
        EnterFinally => copied!("enter_finally"),
        EndFinally => copied!("end_finally"),
        DiscardAbruptCompletion => copied!("discard_abrupt_completion"),
        CreateClosure {
            dst,
            function_index,
            capture_count,
        } => {
            copied!("create_closure", dst, function_index, capture_count)
        }
        CreateArrowClosure {
            dst,
            function_index,
            capture_count,
        } => {
            copied!("create_arrow_closure", dst, function_index, capture_count)
        }
        PushCapture { name_pool_index } => copied!("push_capture", name_pool_index),
        PushScope => copied!("push_scope"),
        PopScope => copied!("pop_scope"),
        DeclareBinding {
            name_pool_index,
            kind,
        } => copied!("declare_binding", name_pool_index, kind),
        LoadScoped {
            dst,
            name_pool_index,
        } => copied!("load_scoped", dst, name_pool_index),
        LoadName {
            dst,
            name_pool_index,
            allow_missing,
        } => {
            copied!("load_name", dst, name_pool_index, allow_missing)
        }
        ResolveNameStatus {
            dst,
            name_pool_index,
        } => copied!("resolve_name_status", dst, name_pool_index),
        DeleteName {
            dst,
            name_pool_index,
        } => copied!("delete_name", dst, name_pool_index),
        StoreScoped {
            src,
            name_pool_index,
        } => copied!("store_scoped", src, name_pool_index),
        PutName {
            src,
            name_pool_index,
            strict,
        } => copied!("put_name", src, name_pool_index, strict),
        PutNameWithStatus {
            src,
            status,
            name_pool_index,
            strict,
        } => {
            copied!("put_name_with_status", src, status, name_pool_index, strict)
        }
        InitBinding {
            name_pool_index,
            src,
        } => copied!("init_binding", name_pool_index, src),
        CreatePerIterationBinding {
            name_pool_index,
            kind,
            preserve_state,
        } => {
            copied!(
                "create_per_iteration_binding",
                name_pool_index,
                kind,
                preserve_state
            )
        }
        ImportModule {
            specifier,
            dst,
            import_attributes,
        } => {
            if import_attributes.is_empty() {
                copied!("import_module", specifier, dst);
            } else {
                fields!(
                    writer,
                    [
                        ("op", Field::Str("import_module")),
                        ("specifier", Field::from(*specifier)),
                        ("dst", Field::from(*dst)),
                        (
                            "import_attributes",
                            Field::ImportAttributes(import_attributes),
                        ),
                    ],
                );
            }
        }
        ExportBinding {
            name_pool_index,
            src,
            local_name_pool_index,
            namespace_reexport,
        } => match (local_name_pool_index, namespace_reexport) {
            (None, false) => copied!("export_binding", name_pool_index, src),
            (Some(local), false) => emit!(
                "export_binding",
                name_pool_index = *name_pool_index,
                src = *src,
                local_name_pool_index = *local
            ),
            (None, true) => copied!("export_binding", name_pool_index, src, namespace_reexport),
            (Some(local), true) => emit!(
                "export_binding",
                name_pool_index = *name_pool_index,
                src = *src,
                local_name_pool_index = *local,
                namespace_reexport = true
            ),
        },
        CreateGenerator {
            dst,
            function_index,
            capture_count,
        } => {
            copied!("create_generator", dst, function_index, capture_count)
        }
        Yield {
            value,
            delegate,
            resume_dst,
        } => copied!("yield", value, delegate, resume_dst),
        CreateAsyncFunction {
            dst,
            function_index,
            capture_count,
        } => {
            copied!("create_async_function", dst, function_index, capture_count)
        }
        CreateAsyncArrowClosure {
            dst,
            function_index,
            capture_count,
        } => {
            copied!(
                "create_async_arrow_closure",
                dst,
                function_index,
                capture_count
            )
        }
        AwaitValue { promise_reg } => copied!("await_value", promise_reg),
        AsyncReturn { value_reg } => copied!("async_return", value_reg),
        AsyncThrow { error_reg } => copied!("async_throw", error_reg),
        CreateAsyncGenerator {
            dst,
            function_index,
            capture_count,
        } => {
            copied!("create_async_generator", dst, function_index, capture_count)
        }
        ModuleAwaitValue { promise_reg } => copied!("module_await_value", promise_reg),
        Inc { dst, src } => copied!("inc", dst, src),
        Dec { dst, src } => copied!("dec", dst, src),
    }
}

fn string<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, value: &JsString) {
    if let Some(text) = value.as_str() {
        writer.string(text);
    } else {
        writer.map_header(1);
        writer.key("$wtf16");
        let count = writer.array_header(value.utf16_len());
        for unit in value.encode_utf16().take(count) {
            writer.u64(u64::from(unit));
        }
    }
}

fn function<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, value: &Ir3FunctionDesc) {
    // rest_param_index is intentionally excluded by the existing contract.
    fields!(
        writer,
        [
            ("arity", Field::from(value.arity)),
            ("entry", Field::from(value.entry)),
            ("frame_size", Field::from(value.frame_size)),
            ("is_generator", Field::from(value.is_generator)),
            (
                "name",
                value.name.as_deref().map_or(Field::Null, Field::Str),
            ),
        ],
    );
}

fn ir1_op<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, op: &Ir1Op) {
    use Ir1Op::*;

    // Both IR1 and IR2 hash these operands. Borrow names and keys directly
    // and let the same fixed-size field encoder as IR3 order their maps.
    macro_rules! emit {
        ($op:literal $(, $key:ident = $value:expr)* $(,)?) => {
            fields!(writer, [
                ("op", Field::Str($op)),
                $((stringify!($key), Field::from($value)),)*
            ])
        };
    }

    match op {
        LoadLiteral { value } => {
            writer.map_header(2);
            writer.key("op");
            writer.string("load_literal");
            writer.key("value");
            let mut operand = |kind, value| {
                fields!(writer, [("kind", Field::Str(kind)), ("value", value)]);
            };
            match value {
                Ir1Literal::Null => fields!(writer, [("kind", Field::Str("null"))]),
                Ir1Literal::Undefined => fields!(writer, [("kind", Field::Str("undefined"))]),
                Ir1Literal::Float(bits) => fields!(
                    writer,
                    [("bits", Field::U64(*bits)), ("kind", Field::Str("float"))],
                ),
                Ir1Literal::Integer(n) => operand("integer", Field::I64(*n)),
                Ir1Literal::String(text) => operand("string", Field::Js(text)),
                Ir1Literal::BigInt(text) => operand("bigint", Field::Str(text)),
                Ir1Literal::Boolean(flag) => operand("boolean", Field::Bool(*flag)),
            }
        }
        LoadBinding { binding_id } => emit!("load_binding", binding_id = *binding_id),
        StoreBinding { binding_id } => emit!("store_binding", binding_id = *binding_id),
        InitializeBinding { binding_id } => emit!("initialize_binding", binding_id = *binding_id),
        LoadName {
            name,
            allow_missing,
        } => {
            emit!(
                "load_name",
                name = name.as_str(),
                allow_missing = *allow_missing
            )
        }
        ResolveNameStatus { name, status_id } => {
            emit!(
                "resolve_name_status",
                name = name.as_str(),
                status_id = *status_id
            )
        }
        DeleteName { name } => emit!("delete_name", name = name.as_str()),
        PutName { name, strict } => emit!("put_name", name = name.as_str(), strict = *strict),
        PutNameWithStatus {
            name,
            status_id,
            strict,
        } => emit!(
            "put_name_with_status",
            name = name.as_str(),
            status_id = *status_id,
            strict = *strict,
        ),
        CreatePerIterationBinding {
            binding_id,
            kind,
            preserve_state,
        } => emit!(
            "create_per_iteration_binding",
            binding_id = *binding_id,
            kind = kind.as_str(),
            preserve_state = *preserve_state,
        ),
        Call { arg_count } => emit!("call", arg_count = *arg_count),
        CallMethod { arg_count } => emit!("call_method", arg_count = *arg_count),
        Construct { arg_count } => emit!("construct", arg_count = *arg_count),
        ConstructSuper { arg_count } => emit!("construct_super", arg_count = *arg_count),
        RegisterDerivedConstructor {
            default_constructor,
        } => emit!(
            "register_derived_constructor",
            default_constructor = *default_constructor,
        ),
        Return => emit!("return"),
        ImportModule {
            specifier,
            import_attributes,
        } => {
            if import_attributes.is_empty() {
                emit!("import_module", specifier = Field::Js(specifier))
            } else {
                emit!(
                    "import_module",
                    specifier = Field::Js(specifier),
                    import_attributes = Field::ImportAttributes(import_attributes),
                )
            }
        }
        ExportBinding { name, binding_id } => {
            emit!(
                "export_binding",
                name = name.as_str(),
                binding_id = *binding_id
            )
        }
        Await => emit!("await"),
        Yield { delegate } => emit!("yield", delegate = *delegate),
        Nop => emit!("nop"),
        BinaryOp { operator } => emit!("binary_op", operator = operator.as_str()),
        UnaryOp { operator } => emit!("unary_op", operator = operator.as_str()),
        AssignOp {
            binding_id,
            operator,
            strict,
        } => match strict {
            Some(flag) => emit!(
                "assign_op",
                binding_id = *binding_id,
                operator = operator.as_str(),
                strict = *flag,
            ),
            None => emit!(
                "assign_op",
                binding_id = *binding_id,
                operator = operator.as_str()
            ),
        },
        Label { id } => emit!("label", id = *id),
        Jump { label_id } => emit!("jump", label_id = *label_id),
        JumpIfFalsy { label_id } => emit!("jump_if_falsy", label_id = *label_id),
        JumpIfFalsyConsume { label_id } => emit!("jump_if_falsy_consume", label_id = *label_id),
        JumpIfTruthy { label_id } => emit!("jump_if_truthy", label_id = *label_id),
        JumpIfNullish { label_id } => emit!("jump_if_nullish", label_id = *label_id),
        GetProperty { key } => emit!("get_property", key = Field::Property(key)),
        SetProperty { key, strict: true } => emit!("set_property", key = Field::Property(key)),
        SetProperty { key, strict: false } => {
            emit!("set_property", key = Field::Property(key), sloppy = true)
        }
        DefineAccessor { key, kind } => {
            emit!(
                "define_accessor",
                key = Field::Property(key),
                kind = kind.as_str()
            )
        }
        DefineMethod { key } => emit!("define_method", key = Field::Property(key)),
        DeleteProperty { key } => emit!("delete_property", key = Field::Property(key)),
        NewArray { count } => emit!("new_array", count = *count),
        NewObject { count } => emit!("new_object", count = *count),
        ArrayPush => emit!("array_push"),
        ArraySlice => emit!("array_slice"),
        SpreadIntoArray => emit!("spread_into_array"),
        SpreadIntoObject => emit!("spread_into_object"),
        Throw => emit!("throw"),
        LoadThis => emit!("load_this"),
        LoadNewTarget => emit!("load_new_target"),
        LoadSuper => emit!("load_super"),
        BeginTry {
            catch_label,
            finally_label,
        } => {
            emit!(
                "begin_try",
                catch_label = *catch_label,
                finally_label = *finally_label
            )
        }
        EndTry => emit!("end_try"),
        EnterFinally => emit!("enter_finally"),
        EndFinally => emit!("end_finally"),
        DiscardAbruptCompletion => emit!("discard_abrupt_completion"),
        Pop => emit!("pop"),
        Discard => emit!("discard"),
        ForInInit => emit!("for_in_init"),
        ForInNext { done_label } => emit!("for_in_next", done_label = *done_label),
        ForOfInit => emit!("for_of_init"),
        ForOfNext { done_label } => emit!("for_of_next", done_label = *done_label),
        IteratorClose { reason } => emit!("iterator_close", reason = reason.as_str()),
        TemplateLiteral { quasi_count } => emit!("template_literal", quasi_count = *quasi_count),
        HostCall {
            capability,
            arg_count,
        } => {
            emit!(
                "host_call",
                capability = capability.as_str(),
                arg_count = *arg_count
            )
        }
        DeclareFunction {
            body_ops,
            local_lexical_bindings,
            ..
        }
        | CreateFunction {
            body_ops,
            local_lexical_bindings,
            ..
        } => {
            ir1_function(writer, op, body_ops, local_lexical_bindings);
        }
    }
}

fn ir1_function<S: CanonicalSink>(
    writer: &mut CanonicalWriter<S>,
    op: &Ir1Op,
    body_ops: &[Ir1Op],
    local_lexical_bindings: &[ResolvedBinding],
) {
    // Function bodies are themselves op streams. Building a canonical value
    // for even one outer factory can otherwise materialize an entire bundle.
    let CanonicalValue::Map(fields) =
        op.canonical_value_with_children(|_| CanonicalValue::Null, |_| CanonicalValue::Null)
    else {
        unreachable!("canonical function operations are maps");
    };
    let count = writer.map_header(fields.len());
    for (key, value) in fields.into_iter().take(count) {
        writer.key(&key);
        match key.as_str() {
            "body_ops" => write_array(writer, body_ops, ir1_op),
            "local_lexical_bindings" => bindings(writer, local_lexical_bindings),
            _ => writer.value(&value),
        }
    }
}

fn write_array<S: CanonicalSink, T>(
    writer: &mut CanonicalWriter<S>,
    items: &[T],
    mut item: impl FnMut(&mut CanonicalWriter<S>, &T),
) {
    let count = writer.array_header(items.len());
    for value in &items[..count] {
        item(writer, value);
    }
}

fn scope_id<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, id: ScopeId) {
    writer.map_header(2);
    writer.key("depth");
    writer.u64(u64::from(id.depth));
    writer.key("index");
    writer.u64(u64::from(id.index));
}

fn binding<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, binding: &ResolvedBinding) {
    writer.map_header(4);
    writer.key("binding_id");
    writer.u64(u64::from(binding.binding_id));
    writer.key("kind");
    writer.string(binding.kind.as_str());
    writer.key("name");
    writer.string(&binding.name);
    writer.key("scope");
    scope_id(writer, binding.scope);
}

fn bindings<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, bindings: &[ResolvedBinding]) {
    let count = writer.array_header(bindings.len());
    if bindings
        .iter()
        .is_sorted_by(|a, b| a.canonical_order(b).is_le())
    {
        for entry in &bindings[..count] {
            binding(writer, entry);
        }
    } else {
        // Deserialized IR can arrive in arbitrary order. Sort references to
        // the complete table before clamping, preserving canonical tie breaks.
        let mut sorted: Vec<_> = bindings.iter().collect();
        sorted.sort_unstable_by(|a, b| a.canonical_order(b));
        for entry in sorted.into_iter().take(count) {
            binding(writer, entry);
        }
    }
}

fn scopes<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, scopes: &[ScopeNode]) {
    writer.key("scopes");
    write_array(writer, scopes, |w, scope| {
        w.map_header(4);
        w.key("bindings");
        bindings(w, &scope.bindings);
        w.key("kind");
        w.string(scope.kind.as_str());
        w.key("parent");
        if let Some(parent) = scope.parent {
            scope_id(w, parent);
        } else {
            w.null();
        }
        w.key("scope_id");
        scope_id(w, scope.scope_id);
    });
}

// The witness pipeline only needs the digest. Give both sinks the same
// borrowed module traversal so it never needs an owned module-sized tree.
fn write_ir1<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, module: &Ir1Module) {
    writer.map_header(3);
    writer.key("header");
    writer.value(&module.header.canonical_value());
    writer.key("ops");
    write_array(writer, &module.ops, ir1_op);
    scopes(writer, &module.scopes);
}

pub(super) fn ir1_bytes(module: &Ir1Module) -> Vec<u8> {
    let mut writer = CanonicalWriter::new();
    write_ir1(&mut writer, module);
    writer.finish()
}

pub(super) fn ir1_hash(module: &Ir1Module) -> ContentHash {
    let mut writer = CanonicalWriter::hasher();
    write_ir1(&mut writer, module);
    writer.finish_hash()
}

fn write_ir2<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, module: &Ir2Module) {
    writer.map_header(4);
    writer.key("header");
    writer.value(&module.header.canonical_value());
    writer.key("ops");
    write_array(writer, &module.ops, |w, op| {
        w.map_header(4);
        w.key("effect");
        w.string(op.effect.as_str());
        w.key("flow");
        if let Some(flow) = &op.flow {
            w.value(&flow.canonical_value());
        } else {
            w.null();
        }
        w.key("inner");
        ir1_op(w, &op.inner);
        w.key("required_capability");
        if let Some(capability) = &op.required_capability {
            w.string(&capability.0);
        } else {
            w.null();
        }
    });
    writer.key("required_capabilities");
    write_array(writer, &module.required_capabilities, |w, cap| {
        w.string(&cap.0)
    });
    scopes(writer, &module.scopes);
}

pub(super) fn ir2_bytes(module: &Ir2Module) -> Vec<u8> {
    let mut writer = CanonicalWriter::new();
    write_ir2(&mut writer, module);
    writer.finish()
}

pub(super) fn ir2_hash(module: &Ir2Module) -> ContentHash {
    let mut writer = CanonicalWriter::hasher();
    write_ir2(&mut writer, module);
    writer.finish_hash()
}

fn write_module<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, module: &Ir3Module) {
    let has_lengths = !module.function_lengths.is_empty();
    let has_sources = !module.function_sources.is_empty();
    let has_sloppy = !module.sloppy_functions.is_empty();
    writer.map_header(
        6 + usize::from(has_lengths) + usize::from(has_sources) + usize::from(has_sloppy),
    );

    // Keep the module's fixed field set lexicographic; optional fields occupy
    // the same positions as in the reference BTreeMap.
    writer.key("constant_pool");
    let count = writer.array_header(module.constant_pool.len());
    for value in module.constant_pool.iter().take(count) {
        string(writer, value);
    }
    if has_lengths {
        writer.key("function_lengths");
        let count = writer.array_header(module.function_lengths.len());
        for (function, length) in module.function_lengths.iter().take(count) {
            writer.array_header(2);
            writer.u64(u64::from(*function));
            writer.u64(u64::from(*length));
        }
    }
    if has_sources {
        writer.key("function_sources");
        let count = writer.array_header(module.function_sources.len());
        for (function, text) in module.function_sources.iter().take(count) {
            writer.array_header(2);
            writer.u64(u64::from(*function));
            writer.bytes(ContentHash::compute(text.as_str().as_bytes()).as_bytes());
        }
    }
    writer.key("function_table");
    let count = writer.array_header(module.function_table.len());
    for value in module.function_table.iter().take(count) {
        function(writer, value);
    }
    writer.key("header");
    writer.value(&module.header.canonical_value());
    writer.key("instructions");
    let count = writer.array_header(module.instructions.len());
    for value in module.instructions.iter().take(count) {
        instruction(writer, value);
    }
    writer.key("required_capabilities");
    let count = writer.array_header(module.required_capabilities.len());
    for value in module.required_capabilities.iter().take(count) {
        writer.string(&value.0);
    }
    if has_sloppy {
        writer.key("sloppy_functions");
        let count = writer.array_header(module.sloppy_functions.len());
        for (function, simple_parameters) in module.sloppy_functions.iter().take(count) {
            writer.array_header(2);
            writer.u64(u64::from(*function));
            writer.boolean(*simple_parameters);
        }
    }
    writer.key("specialization");
    if let Some(value) = &module.specialization {
        writer.value(&value.canonical_value());
    } else {
        writer.null();
    }
}

pub(super) fn module_bytes(module: &Ir3Module) -> Vec<u8> {
    let mut writer = CanonicalWriter::new();
    write_module(&mut writer, module);
    writer.finish()
}

pub(super) fn module_hash(module: &Ir3Module) -> ContentHash {
    let mut writer = CanonicalWriter::hasher();
    write_module(&mut writer, module);
    writer.finish_hash()
}

// A trace can contain many more events than the source has instructions.
// Stream them in capture order, with each map in canonical key order.
fn write_ir4<S: CanonicalSink>(writer: &mut CanonicalWriter<S>, module: &Ir4Module) {
    writer.map_header(8);
    writer.key("active_specialization_ids");
    write_array(writer, &module.active_specialization_ids, |w, id| {
        w.string(id)
    });
    writer.key("duration_ticks");
    writer.u64(module.duration_ticks);
    writer.key("events");
    write_array(writer, &module.events, |w, event| {
        w.map_header(5);
        w.key("instruction_index");
        w.u64(u64::from(event.instruction_index));
        w.key("kind");
        w.string(event.kind.as_str());
        w.key("payload_hash");
        w.bytes(event.payload_hash.as_bytes());
        w.key("seq");
        w.u64(event.seq);
        w.key("timestamp_tick");
        w.u64(event.timestamp_tick);
    });
    writer.key("executed_ir3_hash");
    writer.bytes(module.executed_ir3_hash.as_bytes());
    writer.key("header");
    writer.value(&module.header.canonical_value());
    writer.key("hostcall_decisions");
    write_array(writer, &module.hostcall_decisions, |w, decision| {
        w.map_header(4);
        w.key("allowed");
        w.boolean(decision.allowed);
        w.key("capability");
        w.string(&decision.capability.0);
        w.key("instruction_index");
        w.u64(u64::from(decision.instruction_index));
        w.key("seq");
        w.u64(decision.seq);
    });
    writer.key("instructions_executed");
    writer.u64(module.instructions_executed);
    writer.key("outcome");
    writer.string(module.outcome.as_str());
}

pub(super) fn ir4_bytes(module: &Ir4Module) -> Vec<u8> {
    let mut writer = CanonicalWriter::new();
    write_ir4(&mut writer, module);
    writer.finish()
}

pub(super) fn ir4_hash(module: &Ir4Module) -> ContentHash {
    let mut writer = CanonicalWriter::hasher();
    write_ir4(&mut writer, module);
    writer.finish_hash()
}

#[cfg(test)]
mod tests;
