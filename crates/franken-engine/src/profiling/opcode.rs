//! Dense, allocation-free profiling keys. No serialized IR tags change.

use crate::ir_contract::Ir3Instruction;

// Keep the names, dense indices and exhaustive match in one declaration.
// Adding an IR opcode must extend this list; a wildcard would silently merge
// or drop new instructions in profiles. The private index is never serialized.
macro_rules! profiling_opcodes {
    (structured: [$($structured:ident),* $(,)?], unit: [$($unit:ident),* $(,)?]) => {
        #[repr(usize)]
        enum Opcode {
            $($structured,)*
            $($unit,)*
        }

        pub(super) const NAMES: &[&str] = &[
            $(stringify!($structured),)*
            $(stringify!($unit),)*
        ];

        #[inline]
        pub(super) fn index(instruction: &Ir3Instruction) -> usize {
            match instruction {
                $(Ir3Instruction::$structured { .. } => Opcode::$structured as usize,)*
                $(Ir3Instruction::$unit => Opcode::$unit as usize,)*
            }
        }
    };
}

profiling_opcodes! {
    structured: [
        LoadInt,
        LoadBigInt,
        LoadFloat,
        LoadStr,
        LoadBool,
        LoadNull,
        LoadUndefined,
        Add,
        Sub,
        Mul,
        Div,
        Mod,
        Exp,
        UnaryNeg,
        UnaryPlus,
        LogicalNot,
        BitNot,
        TypeOf,
        Void,
        Lt,
        Lte,
        Gt,
        Gte,
        Eq,
        StrictEq,
        NotEq,
        StrictNotEq,
        BitAnd,
        BitOr,
        BitXor,
        Shl,
        Shr,
        Ushr,
        InstanceOf,
        InOp,
        Construct,
        ConstructWithNewTarget,
        ConstructSuper,
        RegisterDerivedConstructor,
        ForInInit,
        ForInNext,
        ForOfInit,
        ForOfNext,
        IteratorClose,
        Move,
        Jump,
        JumpIf,
        JumpIfNot,
        JumpIfNullish,
        Call,
        CallMethod,
        Return,
        HostCall,
        GetProperty,
        GetPropertyStatic,
        SetProperty,
        SetPropertyStatic,
        SetPropertySloppy,
        SetPropertySloppyStatic,
        CreateDataProperty,
        DefineAccessor,
        DefineMethod,
        DeleteProperty,
        NewObject,
        NewArray,
        ArrayPush,
        ArraySlice,
        SpreadIntoArray,
        SpreadIntoObject,
        TemplateLiteral,
        LoadThis,
        LoadNewTarget,
        LoadSuper,
        BeginTry,
        Throw,
        EnterCatch,
        CreateClosure,
        CreateArrowClosure,
        PushCapture,
        DeclareBinding,
        LoadScoped,
        LoadName,
        ResolveNameStatus,
        DeleteName,
        StoreScoped,
        PutName,
        PutNameWithStatus,
        InitBinding,
        CreatePerIterationBinding,
        ImportModule,
        ExportBinding,
        CreateGenerator,
        Yield,
        CreateAsyncFunction,
        CreateAsyncArrowClosure,
        AwaitValue,
        AsyncReturn,
        AsyncThrow,
        CreateAsyncGenerator,
        ModuleAwaitValue,
        Inc,
        Dec,
    ],
    unit: [
        ReturnUndefined,
        Halt,
        EndTry,
        EnterFinally,
        EndFinally,
        DiscardAbruptCompletion,
        PushScope,
        PopScope,
    ]
}
