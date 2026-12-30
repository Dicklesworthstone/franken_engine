//! What a labelled operand can decide besides its own result
//! (bd-rc-2026-12-14-bridge-kbhh6.63).
//!
//! A result label records data flow. It cannot record that a secret chose
//! which function ran, which slot was written or whether an exception was
//! caught. `run_label` records those: it is the join of every label that has
//! steered this run, it never goes down, and every sink checks it.
//!
//! Each operation with a labelled operand has one default outcome that does
//! not depend on the operand, and raises `run_label` on any other outcome:
//!
//! - No default: a branch, choosing a callee, choosing the object or key of a
//!   write, a loop count, and a builtin that changes state. These always raise.
//! - Default "no fault": raise when the instruction throws, when a promise is
//!   rejected and when a request gets no answer.
//! - Default "no guest code": raise when native code enters a getter, trap,
//!   conversion method, iterator method or callback.
//! - Default "a new promise, settled in one step": raise when the value is
//!   another promise or a thenable. The settlement keeps the value's label, and
//!   the promise itself is public.
//! - Default "a started child process that ends, says nothing and does not
//!   fail": raise when it writes to a stream someone listens to, when it cannot
//!   be started or waited for, and when its callback was chosen by a label.
//! - Default "no error": raise when an I/O callback receives one.
//! - Everything else labels its result with the join of its inputs.
//!
//! A callback that runs in every case gets its labelled arguments as they are
//! (`invoke_callback_with_labels`). Any other caller of guest code runs it with
//! the label on everything it touches, which raises `run_label` at once.
//!
//! Two runs that differ only in labelled data therefore stay equal, apart from
//! the contents of labelled slots, until one of them raises `run_label`. What
//! an observer below that label has seen by then is a prefix of one fixed
//! sequence. A guest that swallows a refusal gains nothing, because the label
//! stays up.
//!
//! Not covered here: the instruction-count clock, resource exhaustion and real
//! time (kbhh6.43 and kbhh6.44).

use super::*;

type Reg = u32;

/// How one instruction uses the registers it reads.
enum OperandUse<'a> {
    /// `steers` decides something no result label records. `feeds` reaches
    /// only labelled results.
    Registers {
        steers: [Option<Reg>; 2],
        feeds: [Option<Reg>; 3],
    },
    /// Every argument reaches only the labelled result.
    Arguments(RegRange),
    Call {
        callee: Reg,
        receiver: Option<Reg>,
        args: RegRange,
    },
    Construct {
        callee: Reg,
        new_target: Option<Reg>,
        args: RegRange,
    },
    HostCall {
        tag: &'a str,
        args: RegRange,
    },
    Store {
        object: Reg,
        key: StoreKey,
        value: Reg,
    },
    /// Settling from a promise or thenable takes longer than from any other
    /// value, and other jobs run meanwhile.
    Settle(Reg),
}

#[derive(Clone, Copy)]
enum StoreKey {
    Register(Reg),
    Pool(u32),
}

/// What a builtin does with labelled operands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BuiltinUse {
    /// Its only effect is a result labelled with the join of its inputs.
    Derives,
    /// A sink: it checks its arguments' labels before any effect, and leaves
    /// nothing behind that the guest can read back as public.
    Checked,
    /// Starts a child process. As `Checked`, but the function it is given
    /// counts when the child has ended and that function runs.
    Launches,
    /// Changes the receiver's shape in a way that does not depend on
    /// arguments from this index on; those keep their label in storage.
    Stores(u32),
    /// Changes state with every argument but this one, which reaches only the
    /// result or keeps its label in storage.
    Except(u32),
    /// Settles a promise. Only an object can delay or redirect it.
    Settles,
    /// Ends a request. Its first argument is the last of the body, or like
    /// the others a function to call once the request is sent.
    EndsRequest,
    /// Assigns to a property: object, key, value.
    Assigns,
    /// Calls its receiver with the arguments (`call`).
    Calls,
    /// Calls its receiver with a list (`apply`): the list's length counts.
    Applies,
    /// Constructs a target with a list (`Reflect.construct`, `new C(...list)`,
    /// `super(...list)`). What is in the list reaches the constructor with its
    /// own labels.
    Constructs,
    /// Moves `lastIndex` on a global or sticky expression.
    Matches,
    /// As `Matches`, for a search that takes the expression as its argument
    /// and leaves a global one at 0 whatever it finds.
    Searches,
    /// Changes state, order or identity using its operands. The answer for
    /// everything not listed.
    Acts,
}

const NONE: [Option<Reg>; 2] = [None, None];

fn feeds<'a>(registers: [Option<Reg>; 3]) -> OperandUse<'a> {
    OperandUse::Registers {
        steers: NONE,
        feeds: registers,
    }
}

fn steers<'a>(first: Reg, second: Option<Reg>) -> OperandUse<'a> {
    OperandUse::Registers {
        steers: [Some(first), second],
        feeds: [None; 3],
    }
}

/// There is no wildcard arm on purpose: a new instruction does not compile
/// until someone decides what its operands can steer.
fn operand_use(instruction: &Ir3Instruction) -> OperandUse<'_> {
    use Ir3Instruction as I;
    match *instruction {
        // Reads no operand register.
        I::LoadInt { .. }
        | I::LoadBigInt { .. }
        | I::LoadFloat { .. }
        | I::LoadStr { .. }
        | I::LoadBool { .. }
        | I::LoadNull { .. }
        | I::LoadUndefined { .. }
        | I::Jump { .. }
        | I::ReturnUndefined
        | I::NewObject { .. }
        | I::NewArray { .. }
        | I::Halt
        | I::LoadThis { .. }
        | I::LoadNewTarget { .. }
        | I::LoadSuper { .. }
        | I::BeginTry { .. }
        | I::EndTry
        | I::EnterCatch { .. }
        | I::EnterFinally
        | I::EndFinally
        | I::DiscardAbruptCompletion
        | I::CreateClosure { .. }
        | I::CreateArrowClosure { .. }
        | I::PushCapture { .. }
        | I::PushScope
        | I::PopScope
        | I::DeclareBinding { .. }
        | I::LoadScoped { .. }
        | I::LoadName { .. }
        | I::ResolveNameStatus { .. }
        | I::DeleteName { .. }
        | I::CreatePerIterationBinding { .. }
        | I::CreateGenerator { .. }
        | I::CreateAsyncFunction { .. }
        | I::CreateAsyncArrowClosure { .. }
        | I::CreateAsyncGenerator { .. } => feeds([None; 3]),

        // The result carries the join of both labels. An object operand can
        // run conversion code, which the guest-entry check sees.
        I::Add { lhs, rhs, .. }
        | I::Sub { lhs, rhs, .. }
        | I::Mul { lhs, rhs, .. }
        | I::Div { lhs, rhs, .. }
        | I::Mod { lhs, rhs, .. }
        | I::Exp { lhs, rhs, .. }
        | I::Lt { lhs, rhs, .. }
        | I::Lte { lhs, rhs, .. }
        | I::Gt { lhs, rhs, .. }
        | I::Gte { lhs, rhs, .. }
        | I::Eq { lhs, rhs, .. }
        | I::StrictEq { lhs, rhs, .. }
        | I::NotEq { lhs, rhs, .. }
        | I::StrictNotEq { lhs, rhs, .. }
        | I::BitAnd { lhs, rhs, .. }
        | I::BitOr { lhs, rhs, .. }
        | I::BitXor { lhs, rhs, .. }
        | I::Shl { lhs, rhs, .. }
        | I::Shr { lhs, rhs, .. }
        | I::Ushr { lhs, rhs, .. }
        | I::InstanceOf { lhs, rhs, .. }
        | I::InOp { lhs, rhs, .. } => feeds([Some(lhs), Some(rhs), None]),

        I::UnaryNeg { src, .. }
        | I::UnaryPlus { src, .. }
        | I::LogicalNot { src, .. }
        | I::BitNot { src, .. }
        | I::TypeOf { src, .. }
        | I::Void { src, .. }
        | I::Move { src, .. }
        | I::Inc { src, .. }
        | I::Dec { src, .. }
        | I::StoreScoped { src, .. }
        | I::PutName { src, .. }
        | I::InitBinding { src, .. }
        | I::ExportBinding { src, .. } => feeds([Some(src), None, None]),

        I::GetProperty { obj, key, .. } => feeds([Some(obj), Some(key), None]),
        I::GetPropertyStatic { obj, .. } => feeds([Some(obj), None, None]),

        I::Return { value } | I::Throw { value } | I::AsyncThrow { error_reg: value } => {
            feeds([Some(value), None, None])
        }

        // The initializer reads the iterable once. Each step decides whether
        // the body runs again.
        I::ForInInit { src, .. } | I::ForOfInit { src, .. } => feeds([Some(src), None, None]),
        I::IteratorClose { iterator, .. } => feeds([Some(iterator), None, None]),
        I::ForInNext { iterator, .. } | I::ForOfNext { iterator, .. } => steers(iterator, None),

        I::JumpIf { cond, .. } | I::JumpIfNot { cond, .. } | I::JumpIfNullish { cond, .. } => {
            steers(cond, None)
        }

        // The target is the literal being built, never a chosen object.
        I::CreateDataProperty { obj, key, val } => OperandUse::Registers {
            steers: [Some(key), None],
            feeds: [Some(obj), Some(val), None],
        },
        I::ArrayPush { array, element } => feeds([Some(array), Some(element), None]),
        I::ArraySlice { array, start, .. } => feeds([Some(array), Some(start), None]),
        I::SpreadIntoArray { array, iterable } => feeds([Some(array), Some(iterable), None]),
        I::SpreadIntoObject { target, source } => feeds([Some(target), Some(source), None]),
        I::TemplateLiteral { parts, .. } => OperandUse::Arguments(parts),
        I::ConstructSuper { args, .. } => OperandUse::Arguments(args),

        I::DefineAccessor { key, func, .. } | I::DefineMethod { key, func, .. } => {
            steers(key, Some(func))
        }
        I::DeleteProperty { obj, key, .. } => steers(obj, Some(key)),
        I::RegisterDerivedConstructor {
            constructor,
            parent,
            ..
        } => steers(constructor, Some(parent)),
        I::PutNameWithStatus { src, status, .. } => OperandUse::Registers {
            steers: [Some(status), None],
            feeds: [Some(src), None, None],
        },
        I::ImportModule { specifier, .. } => steers(specifier, None),

        // `yield*` runs the iterable; a plain yield passes the value on.
        I::Yield {
            value, delegate, ..
        } => {
            if delegate {
                steers(value, None)
            } else {
                feeds([Some(value), None, None])
            }
        }
        I::AwaitValue { promise_reg: value }
        | I::ModuleAwaitValue { promise_reg: value }
        | I::AsyncReturn { value_reg: value } => OperandUse::Settle(value),

        I::SetProperty { obj, key, val } | I::SetPropertySloppy { obj, key, val } => {
            OperandUse::Store {
                object: obj,
                key: StoreKey::Register(key),
                value: val,
            }
        }
        I::SetPropertyStatic {
            obj,
            key_pool_index,
            val,
        }
        | I::SetPropertySloppyStatic {
            obj,
            key_pool_index,
            val,
        } => OperandUse::Store {
            object: obj,
            key: StoreKey::Pool(key_pool_index),
            value: val,
        },

        I::Call { callee, args, .. } => OperandUse::Call {
            callee,
            receiver: None,
            args,
        },
        I::CallMethod {
            receiver,
            callee,
            args,
            ..
        } => OperandUse::Call {
            callee,
            receiver: Some(receiver),
            args,
        },
        I::Construct { callee, args, .. } => OperandUse::Construct {
            callee,
            new_target: None,
            args,
        },
        I::ConstructWithNewTarget {
            callee,
            new_target,
            args,
            ..
        } => OperandUse::Construct {
            callee,
            new_target: Some(new_target),
            args,
        },
        I::HostCall {
            ref capability,
            args,
            ..
        } => OperandUse::HostCall {
            tag: &capability.0,
            args,
        },
    }
}

/// Hostcalls whose only effect is a labelled result. Anything absent acts.
fn hostcall_derives_result(tag: &str) -> bool {
    // These families are pure in the language itself. A replacer callback is
    // guest code, which the guest-entry check sees.
    if [
        "builtin:Math",
        "builtin:Number",
        "builtin:StringPrototype",
        "builtin:proto:",
        "builtin:instanceof:",
        "builtin:constructor-is:",
        "number:",
    ]
    .iter()
    .any(|family| tag.starts_with(family))
    {
        return true;
    }
    matches!(
        tag,
        "builtin:typeof"
            | "builtin:String"
            | "builtin:StringRaw"
            | "builtin:StringFromCharCode"
            | "builtin:StringFromCodePoint"
            | "builtin:Boolean"
            | "builtin:Symbol"
            | "builtin:SymbolFor"
            | "builtin:SymbolKeyFor"
            | "builtin:parseInt"
            | "builtin:parseFloat"
            | "builtin:ParseFloat"
            | "builtin:isNaN"
            | "builtin:isFinite"
            | "builtin:EncodeURI"
            | "builtin:EncodeURIComponent"
            | "builtin:DecodeURI"
            | "builtin:DecodeURIComponent"
            | "builtin:Escape"
            | "builtin:Unescape"
            | "builtin:Atob"
            | "builtin:Btoa"
            | "builtin:JsonParse"
            | "builtin:JsonStringify"
            | "builtin:JsonRawJson"
            | "builtin:JsonIsRawJson"
            | "builtin:Date"
            | "builtin:DatePrototypeGetTime"
            | "builtin:DatePrototypeToLocaleDateString"
            | "builtin:DatePrototypeToLocaleString"
            | "builtin:DatePrototypeToLocaleTimeString"
            | "builtin:DatePrototypeToString"
            | "builtin:BigInt"
            | "builtin:Error"
            | "builtin:TypeError"
            | "builtin:RangeError"
            | "builtin:SyntaxError"
            | "builtin:ReferenceError"
            | "builtin:EvalError"
            | "builtin:URIError"
            | "builtin:AggregateError"
            | "builtin:RegExp"
            | "builtin:Map"
            | "builtin:Set"
            | "builtin:MapPrototypeGet"
            | "builtin:MapPrototypeHas"
            | "builtin:SetPrototypeHas"
            | "builtin:WeakMapPrototypeGet"
            | "builtin:WeakMapPrototypeHas"
            | "builtin:DataView"
            | "builtin:BufferValidateBytes"
            | "builtin:Uint8Array"
            | "builtin:Uint8ClampedArray"
            | "builtin:Int8Array"
            | "builtin:Uint16Array"
            | "builtin:Int16Array"
            | "builtin:Uint32Array"
            | "builtin:Int32Array"
            | "builtin:Float16Array"
            | "builtin:Float32Array"
            | "builtin:Float64Array"
            | "builtin:BigInt64Array"
            | "builtin:BigUint64Array"
            | "builtin:TextEncoder"
            | "builtin:TextDecoder"
            | "builtin:URL"
            | "builtin:URLSearchParams"
            | "builtin:UrlDomainToAscii"
            | "builtin:UrlDomainToUnicode"
            | "builtin:UrlFileUrlToPath"
            | "builtin:FsStreamPath"
            | "builtin:UrlFormat"
            | "builtin:UrlParse"
            | "builtin:UrlPathToFileUrl"
            | "builtin:UrlResolve"
            | "builtin:UrlResolveObject"
            | "builtin:UrlToHttpOptions"
            | "builtin:ZlibBrotliCompressSync"
            | "builtin:ZlibBrotliDecompressSync"
            | "builtin:ZlibCrc32"
            | "builtin:ZlibDeflateRawSync"
            | "builtin:ZlibDeflateSync"
            | "builtin:ZlibGunzipSync"
            | "builtin:ZlibGzipSync"
            | "builtin:ZlibInflateRawSync"
            | "builtin:ZlibInflateSync"
            | "builtin:ZlibStreamOpen"
            | "builtin:ZlibUnzipSync"
            | "builtin:ArrayFrom"
            | "builtin:ArrayOf"
            | "builtin:ArrayIsArray"
            | "builtin:ArrayPrototypeAt"
            | "builtin:ArrayPrototypeConcat"
            | "builtin:ArrayPrototypeEntries"
            | "builtin:ArrayPrototypeEvery"
            | "builtin:ArrayPrototypeFilter"
            | "builtin:ArrayPrototypeFind"
            | "builtin:ArrayPrototypeFindIndex"
            | "builtin:ArrayPrototypeFlat"
            | "builtin:ArrayPrototypeFlatMap"
            | "builtin:ArrayPrototypeForEach"
            | "builtin:ArrayPrototypeIncludes"
            | "builtin:ArrayPrototypeIndexOf"
            | "builtin:ArrayPrototypeJoin"
            | "builtin:ArrayPrototypeKeys"
            | "builtin:ArrayPrototypeLastIndexOf"
            | "builtin:ArrayPrototypeMap"
            | "builtin:ArrayPrototypeReduce"
            | "builtin:ArrayPrototypeReduceRight"
            | "builtin:ArrayPrototypeSlice"
            | "builtin:ArrayPrototypeSome"
            | "builtin:ArrayPrototypeToReversed"
            | "builtin:ArrayPrototypeToSorted"
            | "builtin:ArrayPrototypeToSpliced"
            | "builtin:ArrayPrototypeValues"
            | "builtin:ArrayPrototypeWith"
            | "builtin:ObjectKeys"
            | "builtin:ObjectValues"
            | "builtin:ObjectEntries"
            | "builtin:ObjectFromEntries"
            | "builtin:ObjectGetOwnPropertyNames"
            | "builtin:ObjectGetOwnPropertySymbols"
            | "builtin:ObjectGetOwnPropertyDescriptor"
            | "builtin:ObjectGetOwnPropertyDescriptors"
            | "builtin:ObjectGetPrototypeOf"
            | "builtin:ObjectHasOwn"
            | "builtin:ObjectHasOwnProperty"
            | "builtin:ObjectIs"
            | "builtin:ObjectIsExtensible"
            | "builtin:ObjectIsFrozen"
            | "builtin:ObjectIsSealed"
            | "builtin:ObjectPrototypePropertyIsEnumerable"
            | "builtin:ObjectPrototypeToString"
            | "builtin:ObjectPrototypeValueOf"
            | "builtin:ObjectRest"
            | "builtin:ReflectGet"
            | "builtin:ReflectGetOwnPropertyDescriptor"
            | "builtin:ReflectGetPrototypeOf"
            | "builtin:ReflectHas"
            | "builtin:ReflectIsExtensible"
            | "builtin:ReflectOwnKeys"
            | "builtin:RequireObjectCoercible"
            | "builtin:StrictDeleteResult"
            | "builtin:ToPropertyKey"
            | "builtin:DestructureIteratorInit"
            | "builtin:DestructureIteratorNext"
            | "builtin:DestructureIteratorElide"
            | "builtin:DestructureIteratorDone"
            | "builtin:LiteralMethodReceiver"
            | "builtin:SloppyThis"
            | "builtin:BufferFrom"
            | "builtin:BufferAlloc"
            | "builtin:BufferAllocUnsafe"
            | "builtin:BufferAllocUnsafeSlow"
            | "builtin:BufferOf"
            | "builtin:BufferCopyBytesFrom"
            | "builtin:BufferObjectEquals"
            | "builtin:BufferObjectReadUInt32LE"
            | "builtin:BufferConcat"
            | "builtin:BufferCompare"
            | "builtin:BufferByteLength"
            | "builtin:BufferIsBuffer"
            | "builtin:BufferIsEncoding"
            | "builtin:BufferObjectToString"
            | "builtin:AssertCallExpression"
            | "builtin:AssertLineDiff"
            | "builtin:UtilFormat"
            | "builtin:UtilInspect"
            | "builtin:PathBasename"
            | "builtin:PathDirname"
            | "builtin:PathExtname"
            | "builtin:PathIsAbsolute"
            | "builtin:PathJoin"
            | "builtin:PathNormalize"
            | "builtin:PathParse"
            | "builtin:PathRelative"
            | "builtin:PathResolve"
            | "builtin:QuerystringEscape"
            | "builtin:QuerystringUnescape"
            | "builtin:QuerystringParse"
            | "builtin:QuerystringStringify"
            | "builtin:CryptoCreateHash"
            | "builtin:CryptoCreateHmac"
            | "builtin:CryptoCreateCipheriv"
            | "builtin:CryptoCreateDecipheriv"
            | "builtin:CryptoCreateSign"
            | "builtin:CryptoCreateVerify"
            | "builtin:CryptoObjectCopy"
            | "builtin:CryptoSign"
            | "builtin:CryptoVerify"
            | "builtin:CryptoTimingSafeEqual"
            | "builtin:CryptoGetCipherInfo"
            | "builtin:CryptoHash"
            | "builtin:CryptoPbkdf2Sync"
            | "builtin:CryptoScryptSync"
            | "builtin:CryptoHkdfSync"
            | "builtin:CryptoCreateSecretKey"
            | "builtin:CryptoCreatePrivateKey"
            | "builtin:CryptoCreatePublicKey"
    )
}

/// The arguments of a new object that are data: a key and the initialization
/// vector of a crypto object, the message of an error. The object keeps their
/// label with them, and so does a copied hash. The others decide which or what
/// kind of object it is. A buffer of random bytes keeps the label of those, and
/// no argument is one of them. `None` for any other host call.
fn data_arguments(tag: &str) -> Option<std::ops::Range<u32>> {
    match tag {
        "builtin:CryptoCreateHmac" => Some(1..2),
        "builtin:CryptoCreateCipheriv" | "builtin:CryptoCreateDecipheriv" => Some(1..3),
        "builtin:CryptoCreateSecretKey"
        | "builtin:CryptoCreatePrivateKey"
        | "builtin:CryptoCreatePublicKey" => Some(0..1),
        "builtin:CryptoObjectCopy"
        | "builtin:CryptoRandomBytes"
        | "builtin:CryptoRandomFillSync" => Some(0..0),
        "builtin:ArrayOf" => Some(0..u32::MAX),
        _ => error_data_arguments(tag.strip_prefix("builtin:")?),
    }
}

/// The same for an Array method that returns an Array which labels each of its
/// elements, or how many there are now.
fn list_data_arguments(kind: BuiltinFunctionKind) -> Option<std::ops::Range<u32>> {
    use BuiltinFunctionKind as K;
    match kind {
        K::ArrayPush | K::ArrayUnshift => Some(0..u32::MAX),
        K::ArrayFill => Some(0..1),
        K::ArrayWith => Some(1..2),
        K::ArraySplice | K::ArrayToSpliced => Some(2..u32::MAX),
        _ => None,
    }
}

/// The same for the error constructor `name`. The options after the message
/// decide whether there is a `cause`.
fn error_data_arguments(name: &str) -> Option<std::ops::Range<u32>> {
    match name {
        "Error" | "TypeError" | "RangeError" | "SyntaxError" | "ReferenceError" | "EvalError"
        | "URIError" => Some(0..1),
        "AggregateError" => Some(0..2),
        _ => None,
    }
}

/// The name of a builtin constructor. A class's builtin parent is known by
/// that alone.
fn standard_constructor(constructor: &Value) -> Option<&str> {
    match constructor {
        Value::Str(name) => name.as_str(),
        Value::BuiltinFunction(builtin)
            if builtin.kind == BuiltinFunctionKind::StandardConstructor =>
        {
            Some(&builtin.module_specifier)
        }
        _ => None,
    }
}

/// Whether the operation `tag` is work of the engine itself, whose result and
/// whose changes keep the labels of its operands. No data leaves the program
/// there: the sinks that follow decide.
pub(super) fn stays_in_the_program(tag: &str) -> bool {
    tag.starts_with("builtin:")
        && !matches!(
            hostcall_use(tag),
            BuiltinUse::Checked | BuiltinUse::Launches | BuiltinUse::EndsRequest | BuiltinUse::Acts
        )
}

fn hostcall_use(tag: &str) -> BuiltinUse {
    use HostcallDispatchBinding as Binding;
    let Some(row) = hostcall_registry_row(tag) else {
        return BuiltinUse::Acts;
    };
    match row.dispatch {
        // These see every operand's label at the boundary, before the effect.
        Binding::Console | Binding::HostIo => BuiltinUse::Checked,
        Binding::ProcessSpawn => BuiltinUse::Launches,
        Binding::Internal | Binding::DeterministicNoop => BuiltinUse::Checked,
        Binding::Number => BuiltinUse::Derives,
        Binding::Promise => match tag {
            "promise:resolve" | "promise:reject" => BuiltinUse::Settles,
            _ => BuiltinUse::Acts,
        },
        // The callback gets the arguments after the delay with their labels.
        Binding::Timer => BuiltinUse::Stores(u32::MAX),
        Binding::ModuleRequire | Binding::ModuleImport | Binding::ClientRequest => BuiltinUse::Acts,
        Binding::Builtin => match tag {
            "builtin:ConsoleLog"
            | "builtin:ConsoleError"
            | "builtin:ConsoleWarn"
            | "builtin:ConsoleInfo"
            | "builtin:ProcessExit" => BuiltinUse::Checked,
            "builtin:PromiseResolve" | "builtin:PromiseReject" => BuiltinUse::Settles,
            "builtin:ReflectApply" => BuiltinUse::Applies,
            "builtin:ReflectConstruct" | "builtin:ConstructSuperSpread" => BuiltinUse::Constructs,
            "builtin:RegExpPrototypeTest" => BuiltinUse::Matches,
            // Argument 0 is the receiver. Which slots move depends on the
            // positions given, never on what is in them.
            "builtin:ArrayPrototypePush"
            | "builtin:ArrayPrototypeUnshift"
            | "builtin:ArrayPrototypePop"
            | "builtin:ArrayPrototypeShift"
            | "builtin:ArrayPrototypeReverse" => BuiltinUse::Stores(1),
            "builtin:ArrayPrototypeSplice" => BuiltinUse::Stores(3),
            "builtin:ArrayPrototypeCopyWithin" => BuiltinUse::Stores(4),
            "builtin:ArrayPrototypeFill" => BuiltinUse::Except(1),
            // The object, and a key or a prototype.
            "builtin:MapPrototypeSet"
            | "builtin:MapPrototypeDelete"
            | "builtin:SetPrototypeAdd"
            | "builtin:SetPrototypeDelete"
            | "builtin:ReflectDeleteProperty"
            | "builtin:ObjectSetPrototypeOf"
            | "builtin:ReflectSetPrototypeOf"
            // An error that a module of the engine has just made, and a code.
            | "builtin:NodeError"
            | "builtin:ClassDefineField"
            | "builtin:ObjectLiteralNamedEntry" => BuiltinUse::Stores(2),
            "builtin:SetPrototypeClear"
            | "builtin:ObjectFreeze"
            | "builtin:ObjectSeal"
            | "builtin:ObjectPreventExtensions"
            | "builtin:ReflectPreventExtensions" => BuiltinUse::Stores(1),
            // A Proxy or weak reference is a new object that leads to the
            // given ones; it reads nothing in them. What a source or descriptor
            // holds is counted where it is read (`raise_for_definition`,
            // `copy_data_property_write`).
            // `Array.fromAsync` counts by itself what decides how it goes on.
            "builtin:ArrayFromAsync"
            | "builtin:Proxy"
            | "builtin:ProxyRevocable"
            | "builtin:WeakRef"
            | "builtin:ObjectAssign"
            | "builtin:ObjectCreate"
            | "builtin:ObjectDefineProperties"
            | "builtin:ObjectDefineProperty"
            | "builtin:ReflectDefineProperty" => BuiltinUse::Stores(u32::MAX),
            // The others name buffers to detach.
            "builtin:StructuredClone" => BuiltinUse::Except(0),
            "builtin:ReflectSet" => BuiltinUse::Assigns,
            // What a crypto object has been fed keeps its label inside it, and
            // every output joins that label. Whether it is finished depends
            // only on which calls were made.
            "builtin:CryptoObjectUpdate"
            | "builtin:CryptoObjectDigest"
            | "builtin:CryptoObjectFinal"
            | "builtin:CryptoObjectGetAuthTag"
            | "builtin:CryptoObjectSetAuthTag"
            | "builtin:CryptoObjectSetAAD"
            | "builtin:CryptoObjectSetAutoPadding"
            | "builtin:CryptoObjectSign"
            | "builtin:CryptoObjectVerify"
            | "builtin:CryptoObjectEnd"
            // The same holds for a stream of `node:zlib`. How much it gives
            // back depends on the data, and so does the size of that Buffer:
            // `zlib_module.js` branches on it with its label.
            | "builtin:ZlibStreamWrite"
            | "builtin:ZlibStreamLeft"
            | "builtin:ZlibStreamParams"
            | "builtin:ZlibStreamReset"
            | "builtin:ZlibStreamClose" => BuiltinUse::Stores(1),
            _ => match tag.strip_prefix(APPLY_HOSTCALL_TARGET_PREFIX) {
                Some(target) if hostcall_derives_result(target) => BuiltinUse::Derives,
                Some(_) => BuiltinUse::Acts,
                None if hostcall_derives_result(tag) => BuiltinUse::Derives,
                None => BuiltinUse::Acts,
            },
        },
    }
}

/// `target.call(...)` or `target.apply(...)`.
fn calls_its_receiver(builtin: &BuiltinFunction) -> bool {
    matches!(
        builtin.kind,
        BuiltinFunctionKind::FunctionPrototypeCall | BuiltinFunctionKind::FunctionPrototypeApply
    )
}

/// `Reflect.apply` as a value: held in a variable or called on another
/// object. The engine's own modules keep it that way.
fn is_reflect_apply(builtin: &BuiltinFunction, args: RegRange) -> bool {
    builtin.kind == BuiltinFunctionKind::StaticHostcall
        && args.count == 3
        && hostcall_use(&builtin.module_specifier) == BuiltinUse::Applies
}

/// Builtin functions held as values. Anything absent acts on its operands.
fn builtin_use(builtin: &BuiltinFunction) -> BuiltinUse {
    use BuiltinFunctionKind as K;
    match builtin.kind {
        K::StaticHostcall => hostcall_use(&builtin.module_specifier),
        K::StandardConstructor => {
            if hostcall_derives_result(&format!("builtin:{}", &*builtin.module_specifier)) {
                BuiltinUse::Derives
            } else {
                BuiltinUse::Acts
            }
        }
        K::FunctionPrototypeCall => BuiltinUse::Calls,
        K::FunctionPrototypeApply => BuiltinUse::Applies,
        // The new function keeps the label of everything bound to it.
        K::FunctionPrototypeBind => BuiltinUse::Derives,
        K::NativeChildProcessFunction => BuiltinUse::Launches,
        K::ChildProcessKill | K::ChildProcessStdinWrite | K::ChildProcessStdinEnd => {
            BuiltinUse::Checked
        }
        K::ConsoleLog | K::ConsoleError | K::ConsoleWarn | K::ConsoleInfo | K::ConsoleMethod => {
            BuiltinUse::Checked
        }
        K::PromiseResolve | K::PromiseReject => BuiltinUse::Settles,
        // Every input keeps its own label. `dispatch_promise_combinator`
        // counts those that decide when the result settles, and
        // `promise_combinator_call` all of them if it runs code between them.
        K::PromiseAll | K::PromiseAllSettled | K::PromiseRace | K::PromiseAny => {
            BuiltinUse::Stores(1)
        }
        K::RegExpTest | K::RegExpPrototypeExec => BuiltinUse::Matches,
        K::StringMatch => BuiltinUse::Searches,
        // The request keeps the label of its body and is checked when sent.
        K::HttpClientRequestWrite | K::ClientRequestWrite => BuiltinUse::Stores(0),
        K::HttpClientRequestEnd | K::ClientRequestEnd => BuiltinUse::EndsRequest,
        // As the host calls of the same names.
        K::ArrayPush | K::ArrayUnshift | K::ArrayPop | K::ArrayShift | K::ArrayReverse => {
            BuiltinUse::Stores(0)
        }
        K::ArraySplice => BuiltinUse::Stores(2),
        // `stack` keeps the label of the text. The second argument selects
        // the frames.
        K::ErrorCaptureStackTrace => BuiltinUse::Stores(2),
        K::ErrorStackSetter | K::CommonJsParentSetter => BuiltinUse::Stores(0),
        // The first read of a date keeps it on the answer that was asked.
        K::FsStatsDateSetter => BuiltinUse::Stores(0),
        K::FsClassMember if fs_classes::reads_a_date(builtin) => BuiltinUse::Stores(0),
        K::ArrayCopyWithin => BuiltinUse::Stores(3),
        K::ArrayFill => BuiltinUse::Except(0),
        K::MapDelete | K::SetAdd | K::SetDelete => BuiltinUse::Stores(1),
        K::MapClear | K::SetClear => BuiltinUse::Stores(0),
        K::WeakMapMethod | K::WeakSetMethod => match &*builtin.module_specifier {
            "get" | "has" => BuiltinUse::Derives,
            _ => BuiltinUse::Stores(1),
        },
        // It moves on by one, whatever it returns.
        K::IteratorNext => BuiltinUse::Stores(0),
        // The next step of the call. As `builtin:ArrayFromAsync`, it counts by
        // itself what decides how it goes on.
        K::ArrayFromAsyncFulfilled | K::ArrayFromAsyncRejected => BuiltinUse::Stores(0),
        K::IntlMethod if &*builtin.module_specifier == "Segments.next" => BuiltinUse::Stores(0),
        // The bytes of a buffer share one label, and so do the parameters of
        // a query: every write joins it, every read reports it.
        K::DataViewSetUint8
        | K::DataViewSetInt32
        | K::DataViewSetUint32
        | K::TypedArraySet
        | K::TypedArrayFill
        | K::TypedArrayCopyWithin
        | K::BufferWriteUInt8
        | K::BufferWriteUInt16Le
        | K::BufferWriteUInt16Be
        | K::BufferWriteInt32Le
        | K::BufferWriteInt32Be
        | K::BufferWriteUInt32Le
        | K::BufferWriteUInt32Be
        | K::BufferSwap16
        | K::BufferSwap32
        | K::BufferSwap64
        | K::UrlSearchParamsAppend
        | K::UrlSearchParamsSet
        | K::UrlSearchParamsDelete
        | K::UrlSearchParamsSort => BuiltinUse::Stores(0),
        // Its first argument is the buffer to write to.
        K::BufferCopy => BuiltinUse::Stores(1),
        K::DataViewMethod if builtin.module_specifier.starts_with("set") => BuiltinUse::Stores(0),
        K::BufferNumericMethod if buffer_method_stores(&builtin.module_specifier) => {
            BuiltinUse::Stores(0)
        }
        K::TypedArrayMethod if matches!(&*builtin.module_specifier, "reverse" | "sort") => {
            BuiltinUse::Stores(0)
        }
        K::DataViewMethod | K::BufferNumericMethod | K::TypedArrayMethod => BuiltinUse::Derives,
        K::TextCodecMethod => match &*builtin.module_specifier {
            "encode" => BuiltinUse::Derives,
            // The second argument is a buffer to write to, or says whether to
            // keep bytes for the next call. Either keeps the first's label.
            _ => BuiltinUse::Except(0),
        },
        // A date has no label of its own, so a setter needs a public one.
        K::DatePrototypeMethod if builtin.module_specifier.starts_with("set") => BuiltinUse::Acts,
        K::DatePrototypeMethod => BuiltinUse::Derives,
        K::CryptoUpdate
        | K::CryptoDigest
        | K::CryptoCipherUpdate
        | K::CryptoCipherFinal
        | K::CryptoGetAuthTag
        | K::CryptoSetAuthTag
        | K::CryptoSetAAD
        | K::CryptoSetAutoPadding
        | K::CryptoObjectSign
        | K::CryptoObjectVerify
        | K::CryptoObjectEnd
        | K::CryptoSignFinal
        | K::CryptoVerifyFinal => BuiltinUse::Stores(0),
        // The key decides the size and order of the collection, and the event
        // name decides which listeners run.
        K::MapSet | K::EmitterEmit => BuiltinUse::Stores(1),
        // The event name and the function decide what runs later. What the
        // emitter has received so far decides nothing.
        K::EmitterOn
        | K::EmitterOnce
        | K::EmitterPrependListener
        | K::EmitterPrependOnceListener
        | K::EmitterOff
        | K::EmitterRemoveAllListeners => BuiltinUse::Stores(2),
        K::EmitterSetMaxListeners => BuiltinUse::Stores(1),
        // The listeners alone answer these.
        K::EmitterGetMaxListeners
        | K::EmitterListenerCount
        | K::EmitterEventNames
        | K::EmitterListeners
        | K::EmitterRawListeners => BuiltinUse::Derives,
        K::IteratorSelf
        | K::GeneratorIteratorSelf
        | K::StringSearch
        | K::StringMatchAll
        | K::DataViewGetUint8
        | K::DataViewGetInt32
        | K::DataViewGetUint32
        | K::TypedArraySubarray
        | K::TypedArraySlice
        | K::TypedArrayEntries
        | K::TypedArrayKeys
        | K::TypedArrayValues
        | K::TypedArrayStaticMethod
        | K::ArrayBufferSlice
        | K::BufferSubarray
        | K::BufferSharedSlice
        | K::UrlSearchParamsGet
        | K::UrlSearchParamsHas
        | K::UrlSearchParamsGetAll
        | K::UrlSearchParamsToString
        | K::UrlSearchParamsKeys
        | K::UrlSearchParamsValues
        | K::UrlSearchParamsEntries
        | K::UrlSearchParamsForEach
        | K::UrlMethod
        | K::UrlStatic
        | K::IntlConstructor
        | K::IntlMethod
        | K::IntlGetCanonicalLocales
        | K::IntlSupportedValuesOf
        | K::ObjectPrototypeToLocaleString
        | K::ArrayToLocaleString
        | K::BigIntToLocaleString
        | K::SymbolPrototypeToPrimitive
        | K::DatePrototypeToPrimitive
        | K::MathAcosh
        | K::MathAsinh
        | K::MathAtanh
        | K::MathSinh
        | K::MathCosh
        | K::MathTanh
        | K::MathExpm1
        | K::MathLog1p
        | K::MathF16round
        | K::RegExpEscape
        | K::Uint8ToBase64
        | K::Uint8ToHex
        | K::Uint8FromBase64
        | K::Uint8FromHex
        | K::ErrorIsError
        | K::StringCharAt
        | K::StringCharCodeAt
        | K::StringAt
        | K::StringToUpperCase
        | K::StringToLowerCase
        | K::StringTrim
        | K::StringSplit
        | K::StringIncludes
        | K::StringStartsWith
        | K::StringEndsWith
        | K::StringIndexOf
        | K::StringLastIndexOf
        | K::StringSlice
        | K::StringSubstring
        | K::StringSubstr
        | K::StringReplace
        | K::StringReplaceAll
        | K::StringRepeat
        | K::StringPadStart
        | K::StringPadEnd
        | K::StringTrimStart
        | K::StringTrimEnd
        | K::StringCodePointAt
        | K::StringLocaleCompare
        | K::StringNormalize
        | K::StringIsWellFormed
        | K::StringToWellFormed
        | K::StringToString
        | K::StringValueOf
        | K::StringPrototypeConcat
        | K::StringIterator
        | K::StringHtmlMethod
        | K::NumberToFixed
        | K::NumberToString
        | K::NumberValueOf
        | K::NumberToPrecision
        | K::NumberToExponential
        | K::NumberToLocaleString
        | K::BooleanPrototypeToString
        | K::BooleanPrototypeValueOf
        | K::BigIntToString
        | K::BigIntValueOf
        | K::BigIntAsUintN
        | K::BigIntAsIntN
        | K::ArrayIndexOf
        | K::ArrayIncludes
        | K::ArrayAt
        | K::ArrayFlat
        | K::ArrayJoin
        | K::ArrayToString
        | K::ArrayForEach
        | K::ArrayMap
        | K::ArrayFilter
        | K::ArrayFind
        | K::ArrayFindIndex
        | K::ArrayFindLast
        | K::ArrayFindLastIndex
        | K::ArrayFlatMap
        | K::ArraySome
        | K::ArrayEvery
        | K::ArrayReduce
        | K::ArrayReduceRight
        | K::ArrayConcat
        | K::ArraySliceMethod
        | K::ArrayLastIndexOf
        | K::ArrayToReversed
        | K::ArrayToSorted
        | K::ArrayWith
        | K::ArrayToSpliced
        | K::ArrayEntries
        | K::ArrayKeys
        | K::ArrayValues
        | K::ArrayIsArray
        | K::MapGet
        | K::MapHas
        | K::SetHas
        | K::MapForEach
        | K::SetForEach
        | K::MapKeys
        | K::MapValues
        | K::MapEntries
        | K::SetValues
        | K::SetEntries
        | K::ObjectHasOwnProperty
        | K::ObjectPrototypePropertyIsEnumerable
        | K::ObjectPrototypeValueOf
        | K::ObjectPrototypeToString
        | K::ObjectPrototypeIsPrototypeOf
        | K::ErrorPrototypeToString
        | K::NodeErrorToString
        | K::FunctionPrototypeToString
        | K::RegExpPrototypeToString
        | K::SymbolPrototypeToString
        | K::SymbolPrototypeValueOf
        | K::DateConstructor
        | K::DateGetTime
        | K::DateUtc
        | K::DateParse
        | K::BufferToString
        | K::BufferIndexOf
        | K::BufferIncludes
        | K::BufferEquals
        | K::BufferCompare
        | K::BufferReadUInt8
        | K::BufferReadUInt16Le
        | K::BufferReadUInt16Be
        | K::BufferReadInt32Le
        | K::BufferReadInt32Be
        | K::BufferReadUInt32Le
        | K::BufferReadUInt32Be
        | K::BufferToJson
        | K::CryptoCopy
        | K::KeyObjectMethod
        | K::FsStatsIsFile
        | K::FsStatsIsDirectory
        | K::FsEntryIsSymbolicLink
        | K::FsDirentIsFile
        | K::FsDirentIsDirectory
        | K::FsClassMember
        | K::CryptoStreamGetter
        | K::ErrorStackGetter
        | K::CommonJsParentGetter
        | K::CallSiteMethod
        | K::MathAbs
        | K::MathCeil
        | K::MathFloor
        | K::MathRound
        | K::MathMax
        | K::MathMin
        | K::MathPow
        | K::MathSqrt
        | K::MathSin
        | K::MathCos
        | K::MathLog
        | K::MathExp
        | K::MathTan
        | K::MathTrunc
        | K::MathSign
        | K::MathAtan2
        | K::MathAsin
        | K::MathAcos
        | K::MathHypot
        | K::MathImul
        | K::MathAtan
        | K::MathLog10
        | K::MathLog2
        | K::MathCbrt
        | K::MathClz32
        | K::MathFround => BuiltinUse::Derives,
        _ => BuiltinUse::Acts,
    }
}

/// Builtins that only keep or return what a callback gives them. The others
/// decide something with it: whether to go on, what to keep, in what order.
fn builtin_keeps_callback_result(builtin: &BuiltinFunction) -> bool {
    use BuiltinFunctionKind as K;
    match builtin.kind {
        K::ArrayForEach
        | K::ArrayMap
        | K::ArrayFlatMap
        | K::ArrayReduce
        | K::ArrayReduceRight
        | K::MapForEach
        | K::SetForEach
        | K::StringReplace
        | K::StringReplaceAll
        | K::EmitterEmit
        | K::FunctionPrototypeCall
        | K::FunctionPrototypeApply => true,
        K::StaticHostcall => hostcall_keeps_callback_result(&builtin.module_specifier),
        _ => false,
    }
}

fn hostcall_keeps_callback_result(tag: &str) -> bool {
    matches!(
        tag,
        "builtin:ArrayFrom"
            | "builtin:ArrayPrototypeForEach"
            | "builtin:ArrayPrototypeMap"
            | "builtin:ArrayPrototypeReduce"
            | "builtin:ArrayPrototypeReduceRight"
            | "builtin:StringPrototypeReplace"
            | "builtin:StringPrototypeReplaceAll"
            | "builtin:ReflectApply"
            | "builtin:FunctionPrototypeCall"
            | "builtin:FunctionPrototypeApply"
    )
}

/// What native code does with the value a callback returned.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CallbackResult {
    /// The builtin or operator that is running says. Outside of one, the value
    /// decides something.
    ByInstruction,
    /// Nothing, or it hands the value on with its label.
    Unused,
    /// It is the next result of an iterator that is being stepped. Otherwise
    /// like `ByInstruction`.
    Steps,
    /// It settles a promise, which keeps the label. Only another promise or a
    /// thenable changes when that happens.
    Settles,
    /// It is the result of the current instruction, which only calls its
    /// target through `call`, `apply`, `bind` or `Reflect`. The instruction's
    /// own operands covered the choice of the target.
    Forwarded,
    /// A getter returned it, and it goes into the result with its own label
    /// whatever it is. The pending label says what the choice of the getter
    /// depended on.
    Copied,
}

/// What the current instruction runs.
enum Running<'a> {
    Guest,
    Builtin(BuiltinFunction),
    HostCall(&'a str),
    /// A built-in constructor for a class that has none of its own.
    NativeParent,
    Operator(&'a Ir3Instruction),
    Unknown,
}

/// Instructions that decide something with what a trap, conversion or
/// iterator method returned. The rest put it in their labelled result.
fn operator_decides_on_callback(instruction: &Ir3Instruction) -> bool {
    use Ir3Instruction as I;
    matches!(
        instruction,
        I::InstanceOf { .. }
            | I::InOp { .. }
            | I::DeleteProperty { .. }
            | I::SetProperty { .. }
            | I::SetPropertySloppy { .. }
            | I::SetPropertyStatic { .. }
            | I::SetPropertySloppyStatic { .. }
            | I::CreateDataProperty { .. }
            | I::DefineAccessor { .. }
            | I::DefineMethod { .. }
            | I::ForInInit { .. }
            | I::ForInNext { .. }
            | I::ForOfInit { .. }
            | I::ForOfNext { .. }
            | I::IteratorClose { .. }
            | I::ArraySlice { .. }
            | I::SpreadIntoArray { .. }
            | I::SpreadIntoObject { .. }
            | I::ConstructSuper { .. }
            | I::ImportModule { .. }
            | I::Yield { .. }
    )
}

/// Builtins that return a promise they have just made. Which promise it is says
/// nothing about the labelled values it will settle with.
fn makes_promise(builtin: &BuiltinFunction) -> bool {
    use BuiltinFunctionKind as K;
    match builtin.kind {
        // With a bound promise these are its resolving functions.
        K::PromiseResolve | K::PromiseReject => builtin.bound_object.is_none(),
        K::PromiseConstructor
        | K::PromiseThen
        | K::PromiseCatch
        | K::PromiseFinally
        | K::PromiseAll
        | K::PromiseAllSettled
        | K::PromiseRace
        | K::PromiseAny
        | K::PromiseTry => true,
        _ => false,
    }
}

fn higher<'a>(current: Option<&'a Label>, next: &'a Label) -> Option<&'a Label> {
    match current {
        Some(label) if label >= next => Some(label),
        _ if *next == Label::Public => current,
        _ => Some(next),
    }
}

/// A slot of an ordinary object that says how the object itself behaves.
fn shaping_key(key: &str) -> bool {
    matches!(key, "length" | "lastIndex" | "__proto__")
}

impl InterpreterCore {
    /// The join of every label that has steered this run (see the module
    /// documentation). Each sink checks it beside the label of its operands.
    pub fn run_label(&self) -> &Label {
        &self.run_label
    }

    /// Record that data with this label steered the run.
    pub(super) fn raise_run_label(&mut self, label: &Label) -> Result<(), InterpreterError> {
        if *label <= self.run_label {
            return Ok(());
        }
        let old = Self::estimate_label_bytes(&self.run_label);
        let new = Self::estimate_label_bytes(label);
        if old != 0 || new != 0 {
            self.apply_memory_component_delta(old, new)?;
        }
        self.run_label = label.clone();
        Ok(())
    }

    /// A host call that answers through a promise or a child process returns
    /// that object whatever the host says. The answer labels the settlement and
    /// the events, so the object itself carries only the labels of the request.
    /// The same holds for `import()` and the module it loads.
    pub(super) fn answers_later(&self, tag: &str, result: &Value) -> bool {
        let tag = tag
            .strip_prefix(APPLY_HOSTCALL_TARGET_PREFIX)
            .unwrap_or(tag);
        let Some(row) = hostcall_registry_row(tag) else {
            return false;
        };
        match row.dispatch {
            HostcallDispatchBinding::HostIo => matches!(result, Value::Promise(_)),
            HostcallDispatchBinding::ProcessSpawn => self.is_child_process(result),
            HostcallDispatchBinding::ModuleImport => {
                tag == crate::capability::DYNAMIC_IMPORT_CAPABILITY
                    && matches!(result, Value::Promise(_))
            }
            _ => false,
        }
    }

    /// False only when no operand can carry a label. Registers past the frame
    /// window and labels kept with objects are outside the register summary.
    #[inline(always)]
    pub(super) fn may_have_labeled_operands(&self) -> bool {
        !self.all_register_labels_public
            || !self.object_mutation_labels.is_empty()
            || !self.argument_overflow.is_empty()
    }

    fn higher_registers<'a>(
        &'a self,
        mut current: Option<&'a Label>,
        registers: impl IntoIterator<Item = Option<Reg>>,
    ) -> Result<Option<&'a Label>, InterpreterError> {
        for register in registers.into_iter().flatten() {
            current = higher(current, self.get_register_label(register)?);
        }
        Ok(current)
    }

    fn higher_range<'a>(
        &'a self,
        current: Option<&'a Label>,
        args: RegRange,
    ) -> Result<Option<&'a Label>, InterpreterError> {
        self.higher_registers(
            current,
            (0..args.count).map(|offset| args.start.checked_add(offset)),
        )
    }

    /// The label an object holds for what was stored in it.
    fn higher_contents<'a>(
        &'a self,
        current: Option<&'a Label>,
        register: Reg,
    ) -> Result<Option<&'a Label>, InterpreterError> {
        if self.object_mutation_labels.is_empty() {
            return Ok(current);
        }
        Ok(match self.read_reg(register)? {
            Value::Object(id) => match self.object_mutation_labels.get(&id) {
                Some(label) => higher(current, label),
                None => current,
            },
            _ => current,
        })
    }

    /// Before an instruction runs, raise the run label by every operand that
    /// decides something its result cannot record.
    pub(super) fn raise_for_steering_operands(
        &mut self,
        module: &Ir3Module,
        instruction: &Ir3Instruction,
    ) -> Result<(), InterpreterError> {
        let label = self.steering_label(module, instruction)?.cloned();
        match label {
            Some(label) => self.raise_run_label(&label),
            None => Ok(()),
        }
    }

    fn steering_label(
        &self,
        module: &Ir3Module,
        instruction: &Ir3Instruction,
    ) -> Result<Option<&Label>, InterpreterError> {
        match operand_use(instruction) {
            OperandUse::Registers { steers, .. } => self.higher_registers(None, steers),
            OperandUse::Arguments(_) => Ok(None),
            OperandUse::Settle(register) => {
                if self.may_settle_later(&self.read_reg(register)?) {
                    self.higher_registers(None, [Some(register)])
                } else {
                    Ok(None)
                }
            }
            OperandUse::Store { object, key, value } => {
                self.store_label(module, None, object, key, value)
            }
            OperandUse::Construct {
                callee,
                new_target,
                args,
            } => {
                if let Value::BuiltinFunction(builtin) = self.read_reg(callee)? {
                    return match builtin_use(&builtin) {
                        BuiltinUse::Derives => Ok(None),
                        BuiltinUse::Launches => {
                            self.higher_registers(None, [Some(callee), new_target])
                        }
                        BuiltinUse::Acts if builtin.kind == BuiltinFunctionKind::BoundFunction => {
                            self.bound_label(
                                &builtin,
                                self.higher_registers(None, [Some(callee), new_target])?,
                                args,
                            )
                        }
                        _ => self.higher_range(
                            self.higher_registers(None, [Some(callee), new_target])?,
                            args,
                        ),
                    };
                }
                self.higher_registers(None, [Some(callee), new_target])
            }
            OperandUse::HostCall { tag, args } => match hostcall_use(tag) {
                BuiltinUse::Applies if args.count == 3 => self.reflect_apply_label(args),
                usage => self.builtin_steering_label(module, usage, None, None, args),
            },
            OperandUse::Call {
                callee,
                receiver,
                args,
            } => match self.read_reg(callee)? {
                Value::BuiltinFunction(builtin) => {
                    let usage = builtin_use(&builtin);
                    if is_reflect_apply(&builtin, args) {
                        let chosen = self.higher_registers(None, [Some(callee)])?;
                        return Ok(match self.reflect_apply_label(args)? {
                            Some(label) => higher(chosen, label),
                            None => chosen,
                        });
                    }
                    if calls_its_receiver(&builtin)
                        && let Some(target) = receiver
                    {
                        // `target.call(thisArgument, ...)`
                        let applies = usage == BuiltinUse::Applies;
                        let this_argument = (args.count > 0).then_some(args.start);
                        let rest = RegRange {
                            start: args.start.saturating_add(1),
                            count: args.count.saturating_sub(1),
                        };
                        let target_value = self.read_reg(target)?;
                        return self.applied_label(
                            &target_value,
                            target,
                            this_argument,
                            rest,
                            applies,
                        );
                    }
                    if builtin.kind == BuiltinFunctionKind::BoundFunction {
                        let chosen = self.higher_registers(None, [Some(callee)])?;
                        return self.bound_label(&builtin, chosen, args);
                    }
                    self.builtin_steering_label(module, usage, Some(callee), receiver, args)
                }
                // The choice of function is the only thing a guest call adds:
                // its parameters keep their labels.
                _ => self.higher_registers(None, [Some(callee)]),
            },
        }
    }

    /// A call or construction through a bound function. `this` and the bound
    /// arguments share one label with the choice of the target.
    fn bound_label<'a>(
        &'a self,
        bound: &BuiltinFunction,
        chosen: Option<&'a Label>,
        args: RegRange,
    ) -> Result<Option<&'a Label>, InterpreterError> {
        let (mut target, mut this, _, state) = self.bound_function_parts(bound)?;
        // `Function.prototype.call.bind(f)` calls `f`.
        if matches!(&target, Value::BuiltinFunction(call)
            if call.kind == BuiltinFunctionKind::FunctionPrototypeCall)
        {
            target = std::mem::replace(&mut this, Value::Undefined);
        }
        let chosen = match self.object_mutation_labels.get(&state) {
            Some(label) => higher(chosen, label),
            None => chosen,
        };
        match &target {
            Value::BuiltinFunction(builtin) => match builtin_use(builtin) {
                BuiltinUse::Derives => Ok(None),
                BuiltinUse::Checked | BuiltinUse::Launches => Ok(chosen),
                _ => {
                    let mut label = self.higher_range(chosen, args)?;
                    for register in
                        (0..args.count).filter_map(|offset| args.start.checked_add(offset))
                    {
                        label = self.higher_contents(label, register)?;
                    }
                    Ok(label)
                }
            },
            _ => Ok(chosen),
        }
    }

    /// `Reflect.apply(target, thisArgument, list)`
    fn reflect_apply_label(&self, args: RegRange) -> Result<Option<&Label>, InterpreterError> {
        let target = self.read_reg(args.start)?;
        self.applied_label(
            &target,
            args.start,
            args.start.checked_add(1),
            RegRange {
                start: args.start.saturating_add(2),
                count: 1,
            },
            true,
        )
    }

    /// A call through `call`, `apply` or `Reflect.apply`.
    fn applied_label(
        &self,
        target: &Value,
        target_register: Reg,
        this_argument: Option<Reg>,
        rest: RegRange,
        rest_is_list: bool,
    ) -> Result<Option<&Label>, InterpreterError> {
        match target {
            Value::BuiltinFunction(builtin) => match builtin_use(builtin) {
                BuiltinUse::Derives => Ok(None),
                BuiltinUse::Checked | BuiltinUse::Launches => {
                    self.higher_registers(None, [Some(target_register)])
                }
                _ => self.higher_range(
                    self.higher_registers(None, [Some(target_register), this_argument])?,
                    rest,
                ),
            },
            _ => {
                let chosen = self.higher_registers(None, [Some(target_register)])?;
                if rest_is_list {
                    // `arguments.length` is not labelled.
                    self.higher_range(chosen, rest)
                } else {
                    Ok(chosen)
                }
            }
        }
    }

    fn builtin_steering_label(
        &self,
        module: &Ir3Module,
        usage: BuiltinUse,
        callee: Option<Reg>,
        receiver: Option<Reg>,
        args: RegRange,
    ) -> Result<Option<&Label>, InterpreterError> {
        match usage {
            BuiltinUse::Derives => Ok(None),
            BuiltinUse::Launches => self.higher_registers(None, [callee, receiver]),
            // The check covers the arguments, not the choice of this sink or
            // of the callback it will run.
            BuiltinUse::Checked => {
                let mut label = self.higher_registers(None, [callee, receiver])?;
                if self.may_have_labeled_operands() {
                    for register in
                        (0..args.count).filter_map(|offset| args.start.checked_add(offset))
                    {
                        if self.read_reg_ref(register)?.is_callable() {
                            label = self.higher_registers(label, [Some(register)])?;
                        }
                    }
                }
                Ok(label)
            }
            BuiltinUse::Stores(keys) => self.higher_range(
                self.higher_registers(None, [callee, receiver])?,
                RegRange {
                    start: args.start,
                    count: args.count.min(keys),
                },
            ),
            BuiltinUse::Except(kept) => {
                let mut label = self.higher_registers(None, [callee, receiver])?;
                for offset in (0..args.count).filter(|offset| *offset != kept) {
                    if let Some(register) = args.start.checked_add(offset) {
                        label = self.higher_registers(label, [Some(register)])?;
                        label = self.higher_contents(label, register)?;
                    }
                }
                Ok(label)
            }
            BuiltinUse::Settles => {
                let chosen = self.higher_registers(None, [callee, receiver])?;
                if args.count > 0 && self.may_settle_later(&self.read_reg(args.start)?) {
                    return self.higher_registers(chosen, [Some(args.start)]);
                }
                Ok(chosen)
            }
            BuiltinUse::EndsRequest => {
                let body = args.count > 0 && !self.may_settle_later(&self.read_reg(args.start)?);
                let skipped = u32::from(body);
                self.higher_range(
                    self.higher_registers(None, [callee, receiver])?,
                    RegRange {
                        start: args.start.saturating_add(skipped),
                        count: args.count - skipped,
                    },
                )
            }
            BuiltinUse::Constructs => {
                self.higher_range(self.higher_registers(None, [callee, receiver])?, args)
            }
            BuiltinUse::Matches => {
                let expression = receiver.or((args.count > 0).then_some(args.start));
                let keeps_position = match expression {
                    Some(register) => self
                        .regexp_source_flags_from_value(&self.read_reg(register)?)
                        .is_none_or(|(_, flags)| flags.contains(['g', 'y'])),
                    None => true,
                };
                if !keeps_position {
                    return Ok(None);
                }
                self.higher_range(self.higher_registers(None, [callee, receiver])?, args)
            }
            BuiltinUse::Searches => {
                let keeps_position = match self.first_argument(args)? {
                    None | Some(Value::Str(_)) => false,
                    Some(expression) => self
                        .regexp_source_flags_from_value(&expression)
                        .is_none_or(|(_, flags)| flags.contains('y') && !flags.contains('g')),
                };
                if !keeps_position {
                    return Ok(None);
                }
                self.higher_range(self.higher_registers(None, [callee, receiver])?, args)
            }
            // A fourth argument is another object to write to.
            BuiltinUse::Assigns if args.count == 3 => self.store_label(
                module,
                self.higher_registers(None, [callee, receiver])?,
                args.start,
                StoreKey::Register(args.start.saturating_add(1)),
                args.start.saturating_add(2),
            ),
            BuiltinUse::Assigns | BuiltinUse::Calls | BuiltinUse::Applies | BuiltinUse::Acts => {
                let mut label =
                    self.higher_range(self.higher_registers(None, [callee, receiver])?, args)?;
                // Sorting or splicing an array of secrets moves public slots
                // by what is inside, even through a public reference.
                for register in receiver
                    .into_iter()
                    .chain((0..args.count).filter_map(|offset| args.start.checked_add(offset)))
                {
                    label = self.higher_contents(label, register)?;
                }
                Ok(label)
            }
        }
    }

    fn first_argument(&self, args: RegRange) -> Result<Option<Value>, InterpreterError> {
        (args.count > 0)
            .then(|| self.read_reg(args.start))
            .transpose()
    }

    /// The object and key of an assignment decide which slot changes. The value
    /// keeps its label in that slot, unless it changes more than that.
    fn store_label<'a>(
        &'a self,
        module: &Ir3Module,
        chosen: Option<&'a Label>,
        object: Reg,
        key: StoreKey,
        value: Reg,
    ) -> Result<Option<&'a Label>, InterpreterError> {
        let key_register = match key {
            StoreKey::Register(register) => Some(register),
            StoreKey::Pool(_) => None,
        };
        let chosen = self.higher_registers(chosen, [Some(object), key_register])?;
        if *self.get_register_label(value)? != Label::Public
            && self.store_shapes_object(module, object, key)?
        {
            return self.higher_registers(chosen, [Some(value)]);
        }
        Ok(chosen)
    }

    /// Whether storing a value changes more than the slot that is written: an
    /// array's length, a match position, a prototype link (a function's
    /// `prototype` becomes that of its instances), or a Proxy trap that
    /// receives the value without its label.
    fn store_shapes_object(
        &self,
        module: &Ir3Module,
        object: Reg,
        key: StoreKey,
    ) -> Result<bool, InterpreterError> {
        let object = self.read_reg_ref(object)?;
        let callable = object.is_callable();
        let shapes = |key: &str| shaping_key(key) || (callable && key == "prototype");
        let special = match key {
            StoreKey::Pool(index) => module
                .constant_pool
                .get(index as usize)
                .is_none_or(|key| key.as_str().is_some_and(shapes)),
            StoreKey::Register(register) => match self.read_reg(register)? {
                Value::Str(key) => key.as_str().is_some_and(shapes),
                Value::Int(_) | Value::Float(_) | Value::Symbol(_) => false,
                _ => true,
            },
        };
        Ok(special || self.is_proxy(object)?)
    }

    /// Whether any use of this value goes through a handler.
    fn is_proxy(&self, value: &Value) -> Result<bool, InterpreterError> {
        match value {
            Value::Object(id) => Ok(self.proxy_record(*id)?.is_some()),
            Value::BuiltinFunction(builtin) => {
                Ok(builtin.kind == BuiltinFunctionKind::CallableProxy)
            }
            _ => Ok(false),
        }
    }

    /// A property definition decides how the object behaves from now on: which
    /// function an access runs, and what is listed, writable or removable. The
    /// value alone keeps its label in its slot, as in `store_label`.
    pub(super) fn raise_for_definition(
        &mut self,
        target: ObjectId,
        key: &RuntimePropertyKey,
        shape: &Label,
        value: &Label,
    ) -> Result<(), InterpreterError> {
        self.raise_run_label(shape)?;
        self.raise_for_shaping_value(target, key, value)
    }

    /// A setter is about to get a labelled value. The object and the key of an
    /// assignment have counted; the label of the property itself is pending.
    /// Any other caller has what chose the property in its observation scope.
    pub(super) fn raise_for_setter(&mut self, module: &Ir3Module) -> Result<(), InterpreterError> {
        let mut label = self.pending_hostcall_result_label.as_ref();
        let assignment = matches!(
            self.running(module)?,
            Running::Operator(instruction)
                if matches!(operand_use(instruction), OperandUse::Store { .. })
        );
        if !assignment && let Some(observed) = self.active_execution_context_label() {
            label = higher(label, observed);
        }
        match label.cloned() {
            Some(label) => self.raise_run_label(&label),
            None => Ok(()),
        }
    }

    /// Native code is about to store a labelled value; see
    /// `store_shapes_object`.
    pub(super) fn raise_for_shaping_value(
        &mut self,
        target: ObjectId,
        key: &RuntimePropertyKey,
        value: &Label,
    ) -> Result<(), InterpreterError> {
        if *value == Label::Public {
            return Ok(());
        }
        let shapes = key
            .as_str()
            .is_some_and(|key| shaping_key(key) || key == "prototype");
        if shapes || self.proxy_record(target)?.is_some() {
            self.raise_run_label(value)?;
        }
        Ok(())
    }

    /// The label of a loaded module object. `selected` is what chose it.
    pub(super) fn module_load_label(
        capability: &str,
        loaded_from: LoadedFrom,
        selected: &Label,
    ) -> Label {
        match loaded_from {
            LoadedFrom::Host => hostcall_result_contract(capability).result_label(selected, None),
            LoadedFrom::Program | LoadedFrom::Engine | LoadedFrom::EngineEffects => {
                selected.clone()
            }
        }
    }

    /// The join of every label the current instruction reads. Outside the
    /// module's own code only a synthetic call site can be running, and its
    /// frame holds nothing but that call. A job that the event loop starts has
    /// no operands: the registers are what the last statement left in them.
    pub(super) fn active_operand_label(
        &self,
        module: &Ir3Module,
    ) -> Result<Option<&Label>, InterpreterError> {
        if self.gc_in_event_loop_phase() {
            return Ok(None);
        }
        let Some(instruction) = module.instructions.get(self.ip) else {
            let window = self
                .register_labels
                .len()
                .saturating_sub(self.register_base)
                .min(self.register_width)
                .min(self.config.max_registers as usize);
            return self.higher_registers(None, (0..window as u32).map(Some));
        };
        match operand_use(instruction) {
            OperandUse::Registers { steers, feeds } => {
                self.higher_registers(self.higher_registers(None, steers)?, feeds)
            }
            OperandUse::Arguments(args) | OperandUse::HostCall { args, .. } => {
                self.higher_range(None, args)
            }
            OperandUse::Settle(register) => self.higher_registers(None, [Some(register)]),
            OperandUse::Store { object, key, value } => {
                let key = match key {
                    StoreKey::Register(register) => Some(register),
                    StoreKey::Pool(_) => None,
                };
                self.higher_registers(None, [Some(object), key, Some(value)])
            }
            OperandUse::Construct {
                callee,
                new_target,
                args,
            } => self.higher_range(
                self.higher_registers(None, [Some(callee), new_target])?,
                args,
            ),
            OperandUse::Call {
                callee,
                receiver,
                args,
            } => self.higher_range(self.higher_registers(None, [Some(callee), receiver])?, args),
        }
    }

    /// Whether settling a promise with this value takes extra steps: it is a
    /// promise, or an object with a `then` to call. Reads no guest code.
    pub(super) fn may_settle_later(&self, value: &Value) -> bool {
        let Value::Object(id) = value else {
            return value.is_object_like();
        };
        let then = RuntimePropertyKey::String(JsString::from("then"));
        let mut current = Some(*id);
        // A longer chain is not worth walking here: treat it as a thenable.
        for _ in 0..64 {
            let Some(id) = current else {
                return false;
            };
            let Some(object) = self.heap.get(id.0 as usize) else {
                return true;
            };
            if object.brand() == Some(PROXY_TYPE_TAG) {
                return true;
            }
            if let Some(value) = object.own_runtime_property_value(&then) {
                return value.is_object_like();
            }
            current = self.observable_prototype_link(object, id);
        }
        true
    }

    /// The highest label anywhere inside the operands of the current
    /// instruction. A builtin that walks them (`JSON.stringify`, `join`) can
    /// throw or enter guest code because of what it finds there.
    fn active_contents_label(
        &self,
        module: &Ir3Module,
    ) -> Result<Option<&Label>, InterpreterError> {
        let Some(instruction) = module.instructions.get(self.ip) else {
            return Ok(None);
        };
        let none = RegRange { start: 0, count: 0 };
        let (single, args) = match operand_use(instruction) {
            OperandUse::Registers {
                steers: [a, b],
                feeds: [c, d, e],
            } => ([a, b, c, d, e], none),
            OperandUse::Arguments(args)
            | OperandUse::HostCall { args, .. }
            | OperandUse::Construct { args, .. } => ([None; 5], args),
            OperandUse::Settle(object) | OperandUse::Store { object, .. } => {
                ([Some(object), None, None, None, None], none)
            }
            OperandUse::Call { receiver, args, .. } => ([receiver, None, None, None, None], args),
        };
        let mut label = None;
        let mut visited = BTreeSet::new();
        for register in single
            .into_iter()
            .flatten()
            .chain((0..args.count).filter_map(|offset| args.start.checked_add(offset)))
        {
            if let Some(found) =
                self.process_dynamic_value_label_ref(self.read_reg_ref(register)?, &mut visited)
            {
                label = higher(label, found);
            }
        }
        Ok(label)
    }

    fn raise_for_operands(
        &mut self,
        module: &Ir3Module,
        contents: bool,
    ) -> Result<(), InterpreterError> {
        match self.operands_above_run(module, contents)? {
            Some(label) => self.raise_run_label(&label),
            None => Ok(()),
        }
    }

    /// What the operands, and what native code has read of them, would add to
    /// the run label.
    fn operands_above_run(
        &self,
        module: &Ir3Module,
        contents: bool,
    ) -> Result<Option<Label>, InterpreterError> {
        let mut label = self.active_operand_label(module)?;
        for found in [&self.pending_hostcall_result_label, &self.builtin_chosen_by]
            .into_iter()
            .flatten()
        {
            label = higher(label, found);
        }
        if contents
            && self.dynamic_labels_may_exceed(&self.run_label)
            && let Some(inside) = self.active_contents_label(module)?
        {
            label = higher(label, inside);
        }
        Ok(label.filter(|label| **label > self.run_label).cloned())
    }

    /// False only when nothing that native code works on can carry a label.
    fn may_work_on_labels(&self) -> bool {
        self.pending_hostcall_result_label.is_some()
            || self.builtin_chosen_by.is_some()
            || self.may_have_labeled_operands()
    }

    /// Run a built-in that `label` chose. `None` leaves what is known.
    pub(super) fn while_chosen_by<T>(
        &mut self,
        label: Option<Label>,
        run: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        let Some(label) = label else {
            return run(self);
        };
        let bytes = Self::estimate_label_bytes(&label);
        self.json_reserve_temporary(bytes)?;
        let before = self.builtin_chosen_by.replace(label);
        let outcome = run(self);
        self.builtin_chosen_by = before;
        self.json_release_temporary(bytes);
        outcome
    }

    /// Native code is about to change something the program keeps, such as the
    /// match position of an expression, by what it finds in its operands.
    /// `observed` is what it has read so far.
    pub(super) fn raise_for_kept_state(
        &mut self,
        module: Option<&Ir3Module>,
        observed: &Label,
    ) -> Result<(), InterpreterError> {
        self.raise_run_label(observed)?;
        match module {
            Some(module) if self.may_work_on_labels() => self.raise_for_operands(module, true),
            _ => Ok(()),
        }
    }

    /// Native code is about to use up an iterator that it was given. The
    /// program may go on with it, and what is left then shows that it was this
    /// one.
    pub(super) fn raise_for_drained_iterator(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<(), InterpreterError> {
        match module {
            Some(module) if self.may_work_on_labels() => self.raise_for_operands(module, false),
            _ => Ok(()),
        }
    }

    /// The current instruction threw. If it had a labelled operand, both the
    /// throw and the text of the engine's message can depend on it.
    pub(super) fn raise_for_fault(
        &mut self,
        module: &Ir3Module,
        error: &InterpreterError,
    ) -> Result<(), InterpreterError> {
        if !self.may_work_on_labels() {
            return Ok(());
        }
        if matches!(error, InterpreterError::UncaughtException { .. }) {
            // A guest `throw` happens whatever the thrown value is, and one
            // inside a called guest function is that function's own business.
            let guest_threw = matches!(
                module.instructions.get(self.ip),
                Some(Ir3Instruction::Throw { .. } | Ir3Instruction::AsyncThrow { .. })
            ) || matches!(self.running(module)?, Running::Guest);
            if guest_threw {
                return Ok(());
            }
        } else if Self::js_catchable_error_name(error).is_none() {
            // The guest cannot observe it: the run ends here.
            return Ok(());
        }
        // Reading or calling a public member of an object says nothing about
        // the labelled values next to it. Builtins and conversions look inside.
        let looks_inside = match self.running(module)? {
            Running::Guest | Running::Unknown => false,
            Running::Builtin(_) | Running::HostCall(_) | Running::NativeParent => true,
            Running::Operator(instruction) => self.operator_looks_inside(instruction)?,
        };
        self.raise_for_operands(module, looks_inside)
    }

    /// Native code is about to run a function while it works on labelled
    /// operands. That it got this far depends on them. A direct call of a
    /// guest function is not such a case: `steering_label` covers its callee.
    ///
    /// A built-in is not the program's code. What chose it is handed back for
    /// `while_chosen_by`, in case it enters some itself, or fails.
    pub(super) fn raise_for_guest_entry(
        &mut self,
        module: &Ir3Module,
        entered: &Value,
        result: CallbackResult,
    ) -> Result<Option<Label>, InterpreterError> {
        if result == CallbackResult::Forwarded || !self.may_work_on_labels() {
            return Ok(None);
        }
        // The first read of an error's `stack` runs the program's hook for this
        // error, if one was set, and a later read shows that it ran.
        if let Value::BuiltinFunction(builtin) = entered
            && builtin.kind == BuiltinFunctionKind::ErrorStackGetter
            && self.error_stack_waits_for_hook(builtin)
        {
            self.raise_for_operands(module, false)?;
            return Ok(None);
        }
        // A native iterator that is stepped moves on, which only shows when the
        // program had it before: then it returned itself first.
        let steps = matches!(entered, Value::BuiltinFunction(builtin)
            if builtin.kind == BuiltinFunctionKind::IteratorNext
                && matches!(result, CallbackResult::Steps | CallbackResult::Unused));
        let derives = matches!(entered, Value::BuiltinFunction(builtin)
            if !matches!(
                builtin.kind,
                BuiltinFunctionKind::IteratorNext
                    | BuiltinFunctionKind::IteratorSelf
                    | BuiltinFunctionKind::GeneratorIteratorSelf
            ) && builtin_use(builtin) == BuiltinUse::Derives);
        // A callback the program handed over runs whatever the operands hold.
        // A `toJSON`, conversion or iterator method was found inside them. An
        // emitter's listeners were counted when they were added, and the
        // emitter and event name when `emit` was called.
        let found_inside = match self.running(module)? {
            Running::Guest => return Ok(None),
            Running::Builtin(builtin) if builtin.kind == BuiltinFunctionKind::EmitterEmit => {
                if let Some(observed) = self.pending_hostcall_result_label.clone() {
                    self.raise_run_label(&observed)?;
                }
                return Ok(None);
            }
            _ if result == CallbackResult::Copied => false,
            Running::Unknown => false,
            Running::HostCall(tag) if tag.starts_with("builtin:DestructureIterator") => {
                match module.instructions.get(self.ip) {
                    Some(Ir3Instruction::HostCall { args, .. }) => self.finds_methods_inside(
                        (0..args.count).filter_map(|offset| args.start.checked_add(offset)),
                    )?,
                    _ => true,
                }
            }
            Running::Builtin(_) | Running::HostCall(_) | Running::NativeParent => {
                !self.is_direct_argument(module, entered)?
            }
            Running::Operator(instruction) => self.operator_enters_inside(instruction)?,
        };
        if !steps && !derives {
            self.raise_for_operands(module, found_inside)?;
            return Ok(None);
        }
        // An operation that notes what it reads has noted what led it here.
        // One that does not says nothing better than all that is inside.
        let noted = self.active_inline_callback_context_label.is_some();
        let label = self.operands_above_run(module, found_inside && !steps && !noted)?;
        if !noted {
            return Ok(label);
        }
        let read = self.json_parse_context_label()?;
        let known = label.as_ref().unwrap_or(&self.run_label);
        Ok(if read > *known { Some(read) } else { label })
    }

    /// Whether the guest code that an operator enters comes from what its
    /// operands hold. Iterating or converting an ordinary object runs methods
    /// that a lookup on the object itself finds, and the label of that lookup
    /// is pending by then. What else the object holds does not count.
    fn operator_enters_inside(
        &self,
        instruction: &Ir3Instruction,
    ) -> Result<bool, InterpreterError> {
        use Ir3Instruction as I;
        let (registers, parts) = match *instruction {
            I::Add { lhs, rhs, .. }
            | I::Sub { lhs, rhs, .. }
            | I::Mul { lhs, rhs, .. }
            | I::Div { lhs, rhs, .. }
            | I::Mod { lhs, rhs, .. }
            | I::Exp { lhs, rhs, .. }
            | I::Lt { lhs, rhs, .. }
            | I::Lte { lhs, rhs, .. }
            | I::Gt { lhs, rhs, .. }
            | I::Gte { lhs, rhs, .. }
            | I::Eq { lhs, rhs, .. }
            | I::NotEq { lhs, rhs, .. }
            | I::BitAnd { lhs, rhs, .. }
            | I::BitOr { lhs, rhs, .. }
            | I::BitXor { lhs, rhs, .. }
            | I::Shl { lhs, rhs, .. }
            | I::Shr { lhs, rhs, .. }
            | I::Ushr { lhs, rhs, .. } => ([Some(lhs), Some(rhs)], None),
            I::UnaryNeg { src, .. }
            | I::UnaryPlus { src, .. }
            | I::BitNot { src, .. }
            | I::Inc { src, .. }
            | I::Dec { src, .. }
            | I::ForOfInit { src, .. }
            | I::SpreadIntoArray { iterable: src, .. }
            | I::ForOfNext { iterator: src, .. }
            | I::IteratorClose { iterator: src, .. } => ([Some(src), None], None),
            I::TemplateLiteral { parts, .. } => ([None, None], Some(parts)),
            _ => return self.operator_looks_inside(instruction),
        };
        let parts = parts
            .into_iter()
            .flat_map(|parts| (0..parts.count).filter_map(move |at| parts.start.checked_add(at)));
        self.finds_methods_inside(registers.into_iter().flatten().chain(parts))
    }

    /// Whether iterating or converting one of these values looks further than
    /// for a method of the value itself: a list converts its elements, and a
    /// Proxy asks its handler. An iterator stands for the object it steps.
    fn finds_methods_inside(
        &self,
        registers: impl Iterator<Item = Reg>,
    ) -> Result<bool, InterpreterError> {
        for register in registers {
            let mut value = self.read_reg_ref(register)?;
            if let Value::Iterator(handle) = value
                && let Some(RuntimeIteratorState::ForOf(state)) =
                    self.iterators.get(*handle as usize)
                && let Some(stepped) = &state.iterator_receiver
            {
                value = stepped;
            }
            let inside = match value {
                Value::Object(id) => {
                    self.heap
                        .get(id.0 as usize)
                        .is_some_and(|object| object.is_array)
                        || self.is_proxy(value)?
                }
                other => other.is_object_like(),
            };
            if inside {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the program itself is emitting an event, so that its listeners
    /// run whatever the emitted values are. The engine emits some events only
    /// because of what it read.
    pub(super) fn guest_is_emitting(&self, module: &Ir3Module) -> Result<bool, InterpreterError> {
        Ok(matches!(self.running(module)?, Running::Builtin(builtin)
            if builtin.kind == BuiltinFunctionKind::EmitterEmit))
    }

    /// Converting or iterating an object runs or fails on what it holds, and
    /// so does any use of a Proxy, through its handler. Another property
    /// access uses the object and the key alone: a getter was counted when it
    /// was defined.
    fn operator_looks_inside(
        &self,
        instruction: &Ir3Instruction,
    ) -> Result<bool, InterpreterError> {
        use Ir3Instruction as I;
        let object = match *instruction {
            I::GetProperty { obj, .. }
            | I::GetPropertyStatic { obj, .. }
            | I::SetProperty { obj, .. }
            | I::SetPropertySloppy { obj, .. }
            | I::SetPropertyStatic { obj, .. }
            | I::SetPropertySloppyStatic { obj, .. }
            | I::DeleteProperty { obj, .. }
            | I::InOp { rhs: obj, .. } => obj,
            _ => return Ok(true),
        };
        self.is_proxy(self.read_reg_ref(object)?)
    }

    /// Whether the current call passes this function itself as an argument.
    fn is_direct_argument(
        &self,
        module: &Ir3Module,
        entered: &Value,
    ) -> Result<bool, InterpreterError> {
        let Some(instruction) = module.instructions.get(self.ip) else {
            return Ok(false);
        };
        let args = match operand_use(instruction) {
            OperandUse::HostCall { args, .. }
            | OperandUse::Call { args, .. }
            | OperandUse::Construct { args, .. } => args,
            _ => return Ok(false),
        };
        for register in (0..args.count).filter_map(|offset| args.start.checked_add(offset)) {
            if self.read_reg_ref(register)? == entered {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Guest code returned a labelled value to native code that decides
    /// something with it.
    pub(super) fn raise_for_callback_result(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        label: &Label,
        result: CallbackResult,
    ) -> Result<(), InterpreterError> {
        if *label <= self.run_label
            || matches!(result, CallbackResult::Unused | CallbackResult::Forwarded)
        {
            return Ok(());
        }
        let decides = !matches!(result, CallbackResult::Settles | CallbackResult::Copied)
            && match self.running(module)? {
                Running::Guest => false,
                Running::Builtin(builtin) => !builtin_keeps_callback_result(&builtin),
                Running::HostCall(tag) => !hostcall_keeps_callback_result(tag),
                Running::Operator(instruction) => operator_decides_on_callback(instruction),
                Running::NativeParent | Running::Unknown => true,
            };
        if decides || self.may_settle_later(value) {
            self.raise_run_label(label)?;
        }
        Ok(())
    }

    /// The label of an object that a builtin has just returned and that keeps
    /// the label of its data itself, or `None` for any other result. `observed`
    /// is what the builtin read on the way.
    pub(super) fn builtin_object_label(
        &self,
        builtin: &BuiltinFunction,
        callee: Reg,
        receiver: Option<Reg>,
        args: RegRange,
        result: &Value,
        observed: &Label,
    ) -> Result<Option<Label>, InterpreterError> {
        if let Some(data) = list_data_arguments(builtin.kind) {
            if *observed == Label::Public && !self.may_have_labeled_operands() {
                return Ok(None);
            }
            // The length of a list is public. The elements that these methods
            // read on the way are in `observed` if they do not keep their own
            // labels.
            let chosen = self.higher_registers(None, [Some(callee), receiver])?;
            let label = self.higher_beside(higher(chosen, observed), &data, args)?;
            return Ok(Some(label.cloned().unwrap_or(Label::Public)));
        }
        if !self.may_label_object(result, observed) {
            return Ok(None);
        }
        if let Value::Iterator(handle) = result {
            if !self.steps_report_labels(builtin, *handle) {
                return Ok(None);
            }
            let chosen = self.higher_registers(None, [Some(callee), receiver])?;
            return Ok(Some(chosen.cloned().unwrap_or(Label::Public)));
        }
        if builtin.kind == BuiltinFunctionKind::IteratorNext {
            // A new object. What the iterator reported is on its properties.
            let chosen = self.higher_registers(None, [Some(callee), receiver])?;
            return Ok(Some(chosen.cloned().unwrap_or(Label::Public)));
        }
        let data = match builtin.kind {
            BuiltinFunctionKind::StaticHostcall => data_arguments(&builtin.module_specifier),
            BuiltinFunctionKind::StandardConstructor => {
                error_data_arguments(&builtin.module_specifier)
            }
            BuiltinFunctionKind::CryptoCopy => Some(0..0),
            _ => None,
        };
        // `Object.freeze(object)` changes its argument, not `Object`.
        let target = receiver.filter(|_| builtin.kind != BuiltinFunctionKind::StaticHostcall);
        let label = self.returned_object_label(
            builtin_use(builtin),
            data,
            [Some(callee), receiver],
            target,
            args,
            result,
        )?;
        if builtin.kind == BuiltinFunctionKind::StaticHostcall
            && &*builtin.module_specifier == "builtin:ArrayOf"
        {
            // Another constructor than `Array` runs its own code.
            return Ok(label.map(|label| label.join(observed)));
        }
        Ok(label)
    }

    /// The same for a host call.
    pub(super) fn hostcall_object_label(
        &self,
        tag: &str,
        args: RegRange,
        result: &Value,
        observed: &Label,
    ) -> Result<Option<Label>, InterpreterError> {
        // Whether a pattern's iterator has ended, not the value next to it. How
        // much a collection holds has the same label as what it holds.
        if matches!(result, Value::Bool(_)) && tag == "builtin:DestructureIteratorDone" {
            let mut label = self.higher_registers(None, [Some(args.start)])?;
            if let Value::Iterator(handle) = self.read_reg_ref(args.start)?
                && let Some(RuntimeIteratorState::ForOf(state)) =
                    self.iterators.get(*handle as usize)
                && let Some(walked) = &state.collection
                && let Some(held) = self.object_mutation_labels.get(&walked.collection)
            {
                label = higher(label, held);
            }
            return Ok(Some(label.cloned().unwrap_or(Label::Public)));
        }
        // The callback gets the random data. The call returns nothing.
        if matches!(result, Value::Undefined) && tag.starts_with("builtin:CryptoRandom") {
            return Ok(Some(Label::Public));
        }
        if !self.may_label_object(result, observed) {
            return Ok(None);
        }
        // The constructor has reported the list and the keys, which decide how
        // many entries there are. The map keeps the label of its values.
        if tag == "builtin:Map" {
            let label = self.higher_range(higher(None, observed), args)?;
            return Ok(Some(label.cloned().unwrap_or(Label::Public)));
        }
        // The target is in the list of the spread arguments.
        if tag.strip_prefix(APPLY_HOSTCALL_TARGET_PREFIX) == Some("builtin:ObjectAssign") {
            return self
                .join_arg_range_with_object_mutation_label(args)
                .map(Some);
        }
        self.returned_object_label(
            hostcall_use(tag),
            data_arguments(tag),
            NONE,
            None,
            args,
            result,
        )
    }

    /// Whether `constructor` makes errors.
    pub(super) fn constructs_error(constructor: &Value) -> bool {
        standard_constructor(constructor)
            .and_then(error_data_arguments)
            .is_some()
    }

    /// What `args` say about the reference to the error that `constructor` has
    /// just made from them, or `None` if it makes something else.
    pub(super) fn new_object_label(
        &self,
        constructor: &Value,
        args: RegRange,
    ) -> Result<Option<Label>, InterpreterError> {
        let Some(data) = standard_constructor(constructor).and_then(error_data_arguments) else {
            return Ok(None);
        };
        let label = self.higher_beside(None, &data, args)?;
        Ok(Some(label.cloned().unwrap_or(Label::Public)))
    }

    /// The labels of the arguments outside `data`.
    fn higher_beside<'a>(
        &'a self,
        current: Option<&'a Label>,
        data: &std::ops::Range<u32>,
        args: RegRange,
    ) -> Result<Option<&'a Label>, InterpreterError> {
        self.higher_registers(
            current,
            (0..args.count)
                .filter(|index| !data.contains(index))
                .map(|index| args.start.checked_add(index)),
        )
    }

    /// Most calls involve no label at all. Do not look those up.
    #[inline(always)]
    fn may_label_object(&self, result: &Value, observed: &Label) -> bool {
        matches!(result, Value::Object(_) | Value::Iterator(_))
            && (*observed != Label::Public || self.may_have_labeled_operands())
    }

    /// Whether this is the receiver itself or a new iterator over an array or
    /// collection. Each step of one reports what the collection holds, so the
    /// iterator says no more than which collection it walks.
    fn steps_report_labels(&self, builtin: &BuiltinFunction, handle: u32) -> bool {
        use BuiltinFunctionKind as K;
        match builtin.kind {
            K::IteratorSelf => true,
            K::ArrayValues
            | K::ArrayKeys
            | K::ArrayEntries
            | K::MapValues
            | K::MapKeys
            | K::MapEntries
            | K::SetValues
            | K::SetEntries
            | K::TypedArrayValues
            | K::TypedArrayKeys
            | K::TypedArrayEntries => matches!(
                self.iterators.get(handle as usize),
                Some(RuntimeIteratorState::ForOf(state))
                    if state.array.is_some()
                        || state.collection.is_some()
                        || state.typed_array.is_some()
            ),
            _ => false,
        }
    }

    /// A function that returns the `target` it stores in, or its first argument
    /// without one, returns it whatever was stored. A new object with `data`
    /// among its arguments is one whatever that is.
    fn returned_object_label(
        &self,
        usage: BuiltinUse,
        data: Option<std::ops::Range<u32>>,
        called: [Option<Reg>; 2],
        target: Option<Reg>,
        args: RegRange,
        result: &Value,
    ) -> Result<Option<Label>, InterpreterError> {
        let chosen = self.higher_registers(None, called)?;
        let label = match (usage, data) {
            (BuiltinUse::Stores(keys), _) => {
                let target = target.or((args.count > 0).then_some(args.start));
                if !matches!(target, Some(register) if self.read_reg_ref(register)? == result) {
                    return Ok(None);
                }
                self.higher_range(
                    chosen,
                    RegRange {
                        start: args.start,
                        count: args.count.min(keys),
                    },
                )?
            }
            (_, Some(data)) => self.higher_beside(chosen, &data, args)?,
            _ => return Ok(None),
        };
        Ok(Some(label.cloned().unwrap_or(Label::Public)))
    }

    /// The label of the promise a builtin has just returned, or `None` when it
    /// returned something else. `observed` is what the builtin read on the way.
    pub(super) fn made_promise_label(
        &mut self,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Reg>,
        callee: Reg,
        result: &Value,
        observed: &Label,
    ) -> Result<Option<Label>, InterpreterError> {
        use BuiltinFunctionKind as K;
        if !matches!(result, Value::Promise(_)) || !makes_promise(builtin) {
            return Ok(None);
        }
        if matches!(builtin.kind, K::PromiseResolve | K::PromiseReject) {
            // `Promise.resolve(promise)` returns its argument, and a subclass
            // runs its own constructor.
            let intrinsic = match receiver {
                Some(register) => {
                    Self::is_intrinsic_promise_constructor(self.read_reg_ref(register)?)
                }
                None => false,
            };
            if !intrinsic || (args.count > 0 && self.read_reg_ref(args.start)? == result) {
                return Ok(None);
            }
        } else {
            // A `constructor` or `then` it looked up, or an input it waits for,
            // decided which steps it took.
            self.raise_run_label(observed)?;
        }
        let label = self.higher_registers(None, [receiver, Some(callee)])?;
        Ok(Some(label.cloned().unwrap_or(Label::Public)))
    }

    /// What the current instruction runs, seen through one `call`, `apply` or
    /// `Reflect.apply`.
    fn running<'a>(&self, module: &'a Ir3Module) -> Result<Running<'a>, InterpreterError> {
        use Ir3Instruction as I;
        let forwarded = |target: Reg| -> Result<Running<'a>, InterpreterError> {
            Ok(match self.read_reg(target)? {
                Value::BuiltinFunction(builtin) => match builtin_use(&builtin) {
                    BuiltinUse::Calls | BuiltinUse::Applies => Running::Unknown,
                    _ => Running::Builtin(builtin),
                },
                _ => Running::Guest,
            })
        };
        if self.gc_in_event_loop_phase() {
            return Ok(Running::Unknown);
        }
        let Some(instruction) = module.instructions.get(self.ip) else {
            // A synthetic call site.
            return Ok(Running::Unknown);
        };
        let (callee, receiver, called) = match instruction {
            I::Construct { callee, .. } | I::ConstructWithNewTarget { callee, .. } => {
                (*callee, None, None)
            }
            I::Call { callee, args, .. } => (*callee, None, Some(*args)),
            I::CallMethod {
                callee,
                receiver,
                args,
                ..
            } => (*callee, Some(*receiver), Some(*args)),
            I::HostCall {
                capability, args, ..
            } => {
                let calls_first = match hostcall_use(&capability.0) {
                    BuiltinUse::Applies => args.count == 3,
                    // `super(...list)` has no other argument.
                    BuiltinUse::Constructs => args.count > 1,
                    _ => false,
                };
                return if calls_first {
                    forwarded(args.start)
                } else {
                    Ok(Running::HostCall(&capability.0))
                };
            }
            other => return Ok(Running::Operator(other)),
        };
        Ok(match (self.read_reg(callee)?, receiver, called) {
            (Value::BuiltinFunction(builtin), _, Some(args))
                if is_reflect_apply(&builtin, args) =>
            {
                forwarded(args.start)?
            }
            (Value::BuiltinFunction(builtin), Some(target), _) if calls_its_receiver(&builtin) => {
                forwarded(target)?
            }
            (Value::BuiltinFunction(builtin), ..) => Running::Builtin(builtin),
            (constructor, _, None) if self.leaves_construction(module, constructor.clone())? => {
                Running::NativeParent
            }
            _ => Running::Guest,
        })
    }

    /// Whether constructing a class runs a built-in at once: neither the class
    /// nor any parent before the built-in has a constructor (bd-3h36g).
    fn leaves_construction(
        &self,
        module: &Ir3Module,
        mut constructor: Value,
    ) -> Result<bool, InterpreterError> {
        for _ in 0..=self.config.max_call_depth {
            let owner = self.foreign_closure_module(&constructor, module)?;
            let owners = self.prototype_owner_ids(owner.as_deref().unwrap_or(module));
            let key = match &constructor {
                Value::Function(index) => (owners.function, *index),
                Value::Closure(id) => (owners.closure, *id),
                Value::BuiltinFunction(_) | Value::Str(_) => return Ok(true),
                _ => return Ok(false),
            };
            let Some(prototype) = self.function_prototypes.get(&key) else {
                return Ok(false);
            };
            let (_, has_none, parent, _) =
                self.derived_constructor_metadata_of_prototype(*prototype)?;
            if !has_none {
                return Ok(false);
            }
            constructor = parent;
        }
        Ok(false)
    }
}
