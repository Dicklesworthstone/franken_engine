use super::*;
use crate::ast::FunctionSourceText;
use crate::deterministic_serde::{decode_value, encode_value};
use crate::ir_contract::{AccessorKind, CapabilityTag, IteratorCloseReason, SpecializationLinkage};

fn opcode_corpus(seed: u32) -> Vec<Ir3Instruction> {
    use Ir3Instruction::*;
    let a = seed;
    let b = seed.wrapping_add(0x1020_3040);
    let c = seed.wrapping_add(0xfedc_ba98);
    let args = RegRange { start: a, count: b };
    let mut instructions = vec![
        LoadInt {
            dst: a,
            value: i64::MIN,
        },
        LoadBigInt {
            dst: b,
            value: "-123456789012345678901234567890".into(),
        },
        LoadFloat {
            dst: c,
            bits: 0xfff0_0000_0000_0001,
        },
        LoadStr {
            dst: a,
            pool_index: b,
        },
        LoadBool {
            dst: a,
            value: true,
        },
        LoadNull { dst: a },
        LoadUndefined { dst: a },
        Construct {
            callee: a,
            args,
            dst: c,
        },
        ConstructWithNewTarget {
            callee: a,
            new_target: b,
            args,
            dst: c,
        },
        ConstructSuper { args, dst: c },
        RegisterDerivedConstructor {
            constructor: a,
            parent: b,
            default_constructor: false,
        },
        ForInInit { src: a, dst: b },
        ForInNext {
            iterator: a,
            value_dst: b,
            done_target: c,
        },
        ForOfInit { src: a, dst: b },
        ForOfNext {
            iterator: a,
            value_dst: b,
            done_target: c,
        },
        IteratorClose {
            iterator: a,
            reason: IteratorCloseReason::Break,
        },
        Jump { target: a },
        JumpIf { cond: a, target: b },
        JumpIfNot { cond: a, target: b },
        JumpIfNullish { cond: a, target: b },
        Call {
            callee: a,
            args,
            dst: c,
        },
        CallMethod {
            receiver: a,
            callee: b,
            args,
            dst: c,
        },
        Return { value: a },
        ReturnUndefined,
        HostCall {
            capability: CapabilityTag("builtin:\0é🚀".into()),
            args,
            dst: c,
        },
        GetProperty {
            obj: a,
            key: b,
            dst: c,
        },
        GetPropertyStatic {
            obj: a,
            key_pool_index: b,
            dst: c,
        },
        SetProperty {
            obj: a,
            key: b,
            val: c,
        },
        SetPropertyStatic {
            obj: a,
            key_pool_index: b,
            val: c,
        },
        SetPropertySloppy {
            obj: a,
            key: b,
            val: c,
        },
        SetPropertySloppyStatic {
            obj: a,
            key_pool_index: b,
            val: c,
        },
        CreateDataProperty {
            obj: a,
            key: b,
            val: c,
        },
        DefineAccessor {
            obj: a,
            key: b,
            func: c,
            kind: AccessorKind::Get,
        },
        DefineMethod {
            obj: a,
            key: b,
            func: c,
        },
        DeleteProperty {
            obj: a,
            key: b,
            dst: c,
        },
        NewObject { dst: a },
        NewArray { dst: a },
        ArrayPush {
            array: a,
            element: b,
        },
        ArraySlice {
            array: a,
            start: b,
            dst: c,
        },
        SpreadIntoArray {
            array: a,
            iterable: b,
        },
        SpreadIntoObject {
            target: a,
            source: b,
        },
        TemplateLiteral {
            parts: args,
            dst: c,
        },
        Halt,
        LoadThis { dst: a },
        LoadNewTarget { dst: a },
        LoadSuper { dst: a },
        BeginTry {
            catch_target: a,
            finally_target: Some(b),
        },
        BeginTry {
            catch_target: a,
            finally_target: None,
        },
        EndTry,
        Throw { value: a },
        EnterCatch { dst: a },
        EnterFinally,
        EndFinally,
        DiscardAbruptCompletion,
        CreateClosure {
            dst: a,
            function_index: b,
            capture_count: c,
        },
        CreateArrowClosure {
            dst: a,
            function_index: b,
            capture_count: c,
        },
        PushCapture { name_pool_index: a },
        PushScope,
        PopScope,
        DeclareBinding {
            name_pool_index: a,
            kind: u8::MAX,
        },
        LoadScoped {
            dst: a,
            name_pool_index: b,
        },
        LoadName {
            dst: a,
            name_pool_index: b,
            allow_missing: true,
        },
        ResolveNameStatus {
            dst: a,
            name_pool_index: b,
        },
        DeleteName {
            dst: a,
            name_pool_index: b,
        },
        StoreScoped {
            src: a,
            name_pool_index: b,
        },
        PutName {
            src: a,
            name_pool_index: b,
            strict: false,
        },
        PutNameWithStatus {
            src: a,
            status: b,
            name_pool_index: c,
            strict: true,
        },
        InitBinding {
            name_pool_index: a,
            src: b,
        },
        CreatePerIterationBinding {
            name_pool_index: a,
            kind: 2,
            preserve_state: true,
        },
        ImportModule {
            import_attributes: Default::default(),
            specifier: a,
            dst: b,
        },
        ImportModule {
            import_attributes: serde_json::from_str(r#"{"type":"json","opaque:key":"a,b:☃"}"#)
                .unwrap(),
            specifier: a,
            dst: b,
        },
        ExportBinding {
            name_pool_index: a,
            src: b,
            local_name_pool_index: None,
            namespace_reexport: false,
        },
        ExportBinding {
            name_pool_index: a,
            src: b,
            local_name_pool_index: Some(c),
            namespace_reexport: false,
        },
        ExportBinding {
            name_pool_index: a,
            src: b,
            local_name_pool_index: Some(c),
            namespace_reexport: true,
        },
        ExportBinding {
            name_pool_index: a,
            src: b,
            local_name_pool_index: None,
            namespace_reexport: true,
        },
        CreateGenerator {
            dst: a,
            function_index: b,
            capture_count: c,
        },
        Yield {
            value: a,
            delegate: true,
            resume_dst: b,
        },
        CreateAsyncFunction {
            dst: a,
            function_index: b,
            capture_count: c,
        },
        CreateAsyncArrowClosure {
            dst: a,
            function_index: b,
            capture_count: c,
        },
        AwaitValue { promise_reg: a },
        AsyncReturn { value_reg: a },
        AsyncThrow { error_reg: a },
        CreateAsyncGenerator {
            dst: a,
            function_index: b,
            capture_count: c,
        },
        ModuleAwaitValue { promise_reg: a },
    ];
    macro_rules! binary {
        ($($variant:ident),+ $(,)?) => {
            instructions.extend([$($variant { dst: a, lhs: b, rhs: c }),+]);
        };
    }
    binary!(
        Add,
        Sub,
        Mul,
        Div,
        Mod,
        Exp,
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
        InOp
    );
    macro_rules! unary {
        ($($variant:ident),+ $(,)?) => {
            instructions.extend([$($variant { dst: a, src: b }),+]);
        };
    }
    unary!(
        UnaryNeg, UnaryPlus, LogicalNot, BitNot, TypeOf, Void, Move, Inc, Dec
    );
    instructions
}

#[test]
fn literal_field_order_keeps_prefixes_utf8_and_their_operands_together() {
    fn write<S: CanonicalSink>(writer: &mut CanonicalWriter<S>) {
        fields!(
            writer,
            [
                ("key_type", Field::U64(7)),
                ("κ", Field::I64(-8)),
                ("key", Field::Str("λ")),
                ("", Field::Bool(false)),
                ("ke", Field::Null),
                ("k", Field::Bool(true)),
            ],
        );
    }

    let reference = CanonicalValue::map_from_entries([
        ("", CanonicalValue::Bool(false)),
        ("k", CanonicalValue::Bool(true)),
        ("ke", CanonicalValue::Null),
        ("key", CanonicalValue::str("λ")),
        ("key_type", CanonicalValue::U64(7)),
        ("κ", CanonicalValue::I64(-8)),
    ]);
    let expected = encode_value(&reference);
    let mut bytes = CanonicalWriter::new();
    write(&mut bytes);
    assert_eq!(bytes.finish(), expected);
    let mut digest = CanonicalWriter::hasher();
    write(&mut digest);
    assert_eq!(digest.finish_hash(), ContentHash::compute(&expected));
}

#[test]
fn native_fs_factory_matches_the_owned_encoding_after_each_pass() {
    use crate::ir_contract::Ir0Module;
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3, native_runtime_module_tree};
    use crate::module_resolver::NativeBuiltinModule;
    use frankenengine_extension_host::host_io::HostIoExceptionProvenance;

    let tree = native_runtime_module_tree(NativeBuiltinModule::Fs).expect("filesystem factory");
    let mut input = Ir0Module::from_syntax_tree(tree, "\0franken-engine/native-fs");
    input.script_strict = Some(false);
    let context = LoweringContext::new("fs-test", "compile", "native")
        .with_authenticated_commonjs_runtime_bindings()
        .with_preserved_runtime_module_loads()
        .with_host_io_exception_provenance(HostIoExceptionProvenance::ProviderInternal);
    let output = lower_ir0_to_ir3(&input, &context).expect("lower the actual factory");
    let expected = encode_value(&output.ir1.canonical_value());
    assert!(output.ir1.canonical_bytes() == expected, "IR1 bytes");
    assert_eq!(output.ir1.content_hash(), ContentHash::compute(&expected));
    let expected = encode_value(&output.ir2.canonical_value());
    assert!(output.ir2.canonical_bytes() == expected, "IR2 bytes");
    assert_eq!(output.ir2.content_hash(), ContentHash::compute(&expected));
    assert_module_matches_reference(&output.ir3);
}

#[test]
fn every_opcode_preserves_reference_bytes_and_hash() {
    for seed in [0, 1, 0x0123_4567, u32::MAX] {
        for op in opcode_corpus(seed) {
            let mut writer = CanonicalWriter::new();
            instruction(&mut writer, &op);
            let actual = writer.finish();
            let mut hasher = CanonicalWriter::hasher();
            instruction(&mut hasher, &op);
            let streamed_hash = hasher.finish_hash();
            let reference_value = op.canonical_value();
            let expected = encode_value(&reference_value);
            assert_eq!(actual, expected, "{op:?}");
            assert_eq!(streamed_hash, ContentHash::compute(&expected), "{op:?}");
            assert_eq!(
                ContentHash::compute(&actual),
                ContentHash::compute(&expected)
            );
            assert_eq!(
                decode_value(&actual).expect("canonical instruction"),
                reference_value
            );
        }
    }
}

fn assert_module_matches_reference(module: &Ir3Module) {
    let reference_value = module.canonical_value();
    let expected = encode_value(&reference_value);
    assert_eq!(module.canonical_bytes(), expected);
    assert_eq!(module.content_hash(), ContentHash::compute(&expected));
    assert_eq!(
        decode_value(&expected).expect("canonical module"),
        reference_value
    );
}

#[test]
fn streamed_ir4_preserves_each_event_and_decision_in_capture_order() {
    use crate::ir_contract::{
        ExecutionOutcome, HostcallDecisionRecord, WitnessEvent, WitnessEventKind,
    };

    let kinds = [
        WitnessEventKind::HostcallDispatched,
        WitnessEventKind::CapabilityChecked,
        WitnessEventKind::ExceptionRaised,
        WitnessEventKind::GcTriggered,
        WitnessEventKind::ExecutionCompleted,
        WitnessEventKind::FlowLabelChecked,
        WitnessEventKind::DeclassificationRequested,
        WitnessEventKind::ContainmentAction,
    ];
    let mut trace = Ir4Module::new(ContentHash::compute(b"executed"), "");
    for (count, outcome) in [
        (0, ExecutionOutcome::Completed),
        (1, ExecutionOutcome::Exception),
        (7, ExecutionOutcome::Timeout),
        (8, ExecutionOutcome::Halted),
        (1025, ExecutionOutcome::Contained),
    ] {
        trace.outcome = outcome;
        trace.duration_ticks = u64::MAX;
        trace.instructions_executed = 1 << 32;
        trace.header.source_hash = (count != 1).then_some(trace.executed_ir3_hash);
        trace.header.source_label = "π\0".repeat(count);
        if count != 0 {
            trace
                .active_specialization_ids
                .push(format!("pass/{count}"));
        }
        for i in trace.events.len()..count {
            let seq = u64::try_from(i).unwrap();
            let instruction_index = u32::MAX - u32::try_from(i).unwrap();
            trace.events.push(WitnessEvent {
                seq,
                kind: kinds[i % kinds.len()],
                instruction_index,
                payload_hash: ContentHash::compute(&seq.to_le_bytes()),
                timestamp_tick: seq + 11,
            });
            if i % 3 == 0 {
                trace.hostcall_decisions.push(HostcallDecisionRecord {
                    seq,
                    capability: CapabilityTag(format!("read.δ/{seq}")),
                    allowed: i % 2 == 0,
                    instruction_index,
                });
            }
        }
        let owned = trace.canonical_value();
        let reference = encode_value(&owned);
        let actual = trace.canonical_bytes();
        assert_eq!(actual, reference);
        assert_eq!(trace.content_hash(), ContentHash::compute(&reference));
        assert_eq!(decode_value(&actual).expect("canonical IR4"), owned);
    }
}

#[test]
fn contained_ir4_matches_independent_big_endian_wire_vector() {
    use crate::ir_contract::{
        ExecutionOutcome, HostcallDecisionRecord, IrSchemaVersion, WitnessEvent, WitnessEventKind,
    };

    // Frozen schema and external SHA-256 over sorted, length-prefixed UTF-8
    // keys and tagged values. Includes a NUL and a non-BMP capability.
    let mut trace = Ir4Module::new(ContentHash::from_bytes([0xf1; 32]), "€\0.js");
    trace.header.schema_version = IrSchemaVersion {
        major: 0,
        minor: 16,
        patch: 0,
    };
    trace.outcome = ExecutionOutcome::Contained;
    trace.duration_ticks = 255;
    trace.instructions_executed = 254;
    trace.active_specialization_ids = vec!["z".to_owned(), "a".to_owned()];
    trace.events.push(WitnessEvent {
        seq: 1,
        instruction_index: u32::MAX,
        timestamp_tick: u64::MAX,
        kind: WitnessEventKind::ContainmentAction,
        payload_hash: ContentHash::from_bytes([0x93; 32]),
    });
    trace.hostcall_decisions.push(HostcallDecisionRecord {
        seq: 9,
        capability: CapabilityTag("fs:📁".to_owned()),
        allowed: false,
        instruction_index: 10,
    });
    let expected = "6884ece47a78ed0969a0a82e61c77aa00e97e273ab6401aec29a5b9a4911d0e3";
    let wire = trace.canonical_bytes();
    assert_eq!(wire.len(), 678);
    assert_eq!(ContentHash::compute(&wire).to_hex(), expected);
    assert_eq!(trace.content_hash().to_hex(), expected);
}

#[test]
fn streamed_ir1_and_ir2_match_owned_bytes_across_hash_blocks() {
    use crate::ir_contract::{EffectBoundary, Ir1Literal, Ir2Op};

    let hash = ContentHash::compute(b"exact opcode order");
    for len in [0, 1, 55, 56, 63, 64, 65, 1024] {
        let mut ir1 = Ir1Module::new(hash, "π".repeat(len));
        if len == 0 {
            // A malformed header still has a well-defined content address.
            ir1.header.source_hash = None;
        }
        for i in 0..len {
            ir1.ops.push(Ir1Op::LoadLiteral {
                value: match i % 4 {
                    0 => Ir1Literal::Integer(i64::MIN),
                    1 => Ir1Literal::Float((-0.0_f64).to_bits()),
                    2 => Ir1Literal::Float(0x7ff8_0000_0000_0042),
                    _ => Ir1Literal::String(JsString::from_code_units(&[0xdc00, 0, 0xd800])),
                },
            });
            ir1.ops.push(Ir1Op::StoreBinding {
                binding_id: u32::MAX,
            });
        }
        let reference = encode_value(&ir1.canonical_value());
        let expected = ContentHash::compute(&reference);
        assert_eq!(ir1.canonical_bytes(), reference);
        assert_eq!(ir1.content_hash(), expected);
        let mut ir2 = Ir2Module::new(expected, "a\0b");
        ir2.ops = ir1
            .ops
            .into_iter()
            .map(|inner| Ir2Op {
                inner,
                effect: EffectBoundary::Pure,
                required_capability: None,
                flow: None,
                span: None,
            })
            .collect();
        ir2.required_capabilities = ["z", "a", "a"]
            .map(|cap| CapabilityTag(cap.to_owned()))
            .into();
        let reference = encode_value(&ir2.canonical_value());
        let expected = ContentHash::compute(&reference);
        assert_eq!(ir2.canonical_bytes(), reference);
        assert_eq!(ir2.content_hash(), expected);
        ir2.required_capabilities.reverse();
        assert_ne!(ir2.content_hash(), expected);
        assert_eq!(
            ir2.content_hash(),
            ContentHash::compute(&encode_value(&ir2.canonical_value()))
        );
    }
}

#[test]
fn borrowed_ir1_operands_preserve_the_owned_encoding_in_both_stages() {
    use crate::ast::{AssignmentOperator, BinaryOperator, UnaryOperator};
    use crate::ir_contract::{BindingKind, EffectBoundary, Ir2Op};
    use Ir1Op::*;
    use Ir1PropertyKey::{Dynamic, Static};

    let text = JsString::from_code_units(&[0xd800, 0, 0xdc00]);
    let mut ir1 = Ir1Module::new(ContentHash::compute(b"operand encodings"), "module");
    ir1.ops = vec![
        LoadBinding { binding_id: 0 },
        StoreBinding { binding_id: 1 },
        InitializeBinding { binding_id: 2 },
        ResolveNameStatus {
            name: "π".into(),
            status_id: u32::MAX,
        },
        DeleteName { name: "".into() },
        Call { arg_count: 0 },
        CallMethod { arg_count: 1 },
        Construct { arg_count: 2 },
        ConstructSuper { arg_count: 3 },
        Return,
        ImportModule {
            specifier: text.clone(),
            import_attributes: Default::default(),
        },
        ImportModule {
            specifier: "a\0b".into(),
            import_attributes: serde_json::from_str(r#"{"type":"json","opaque:key":"a,b:☃"}"#)
                .unwrap(),
        },
        ExportBinding {
            name: "x".into(),
            binding_id: 5,
        },
        Await,
        Nop,
        BinaryOp {
            operator: BinaryOperator::Divide,
        },
        UnaryOp {
            operator: UnaryOperator::Typeof,
        },
        Label { id: 0 },
        Jump { label_id: 1 },
        JumpIfFalsy { label_id: 2 },
        JumpIfFalsyConsume { label_id: 3 },
        JumpIfTruthy { label_id: 4 },
        JumpIfNullish { label_id: 5 },
        GetProperty { key: Dynamic },
        DefineAccessor {
            key: Static(text.clone()),
            kind: AccessorKind::Get,
        },
        DefineAccessor {
            key: Dynamic,
            kind: AccessorKind::Set,
        },
        DefineMethod { key: Dynamic },
        DeleteProperty {
            key: Static(text.clone()),
        },
        NewArray { count: 7 },
        NewObject { count: u32::MAX },
        ArrayPush,
        ArraySlice,
        SpreadIntoArray,
        SpreadIntoObject,
        Throw,
        LoadThis,
        LoadNewTarget,
        LoadSuper,
        BeginTry {
            catch_label: 2,
            finally_label: None,
        },
        BeginTry {
            catch_label: 3,
            finally_label: Some(0),
        },
        EndTry,
        EnterFinally,
        EndFinally,
        DiscardAbruptCompletion,
        Pop,
        Discard,
        ForInInit,
        ForInNext { done_label: 11 },
        ForOfInit,
        ForOfNext { done_label: 12 },
        IteratorClose {
            reason: IteratorCloseReason::Continue,
        },
        TemplateLiteral { quasi_count: 13 },
        HostCall {
            capability: "fs.read".into(),
            arg_count: 14,
        },
    ];
    for value in [
        Ir1Literal::Integer(i64::MAX),
        Ir1Literal::Float(0xfff8_0000_0000_0069),
        Ir1Literal::String(text.clone()),
        Ir1Literal::BigInt("-9223372036854775809".into()),
        Ir1Literal::Boolean(false),
        Ir1Literal::Null,
        Ir1Literal::Undefined,
    ] {
        ir1.ops.push(LoadLiteral { value });
    }
    for strict in [None, Some(true), Some(false)] {
        ir1.ops.push(AssignOp {
            binding_id: u32::MAX,
            operator: AssignmentOperator::AddAssign,
            strict,
        });
    }
    for strict in [false, true] {
        ir1.ops.extend([
            LoadName {
                name: "a\0b".into(),
                allow_missing: strict,
            },
            PutName {
                name: "a".into(),
                strict,
            },
            PutNameWithStatus {
                name: "b".into(),
                status_id: 9,
                strict,
            },
            CreatePerIterationBinding {
                binding_id: 7,
                kind: BindingKind::Let,
                preserve_state: strict,
            },
            SetProperty {
                key: Static(text.clone()),
                strict,
            },
            SetProperty {
                key: Dynamic,
                strict,
            },
            Yield { delegate: strict },
            RegisterDerivedConstructor {
                default_constructor: strict,
            },
        ]);
    }

    for op in &ir1.ops {
        let mut writer = CanonicalWriter::new();
        ir1_op(&mut writer, op);
        assert_eq!(
            writer.finish(),
            encode_value(&op.canonical_value()),
            "{op:?}"
        );
    }
    let reference = encode_value(&ir1.canonical_value());
    assert_eq!(ir1.canonical_bytes(), reference);
    assert_eq!(ir1.content_hash(), ContentHash::compute(&reference));
    let mut ir2 = Ir2Module::new(ir1.content_hash(), "module");
    ir2.ops = ir1
        .ops
        .into_iter()
        .map(|inner| Ir2Op {
            inner,
            effect: EffectBoundary::Pure,
            required_capability: None,
            flow: None,
            span: None,
        })
        .collect();
    let reference = encode_value(&ir2.canonical_value());
    assert_eq!(ir2.canonical_bytes(), reference);
    assert_eq!(ir2.content_hash(), ContentHash::compute(&reference));
}

#[test]
fn nested_ir1_and_ir2_preserve_reference_bytes_and_hashes() {
    use crate::ifc_artifacts::Label;
    use crate::ir_contract::{
        BindingKind, EffectBoundary, FlowAnnotation, Ir1Literal, Ir2Op, ResolvedBinding, ScopeId,
        ScopeKind,
    };

    let scope = ScopeId { depth: 1, index: 0 };
    let bindings = [("z", 7), ("a", 1)].map(|(name, binding_id)| ResolvedBinding {
        name: name.into(),
        binding_id,
        scope,
        kind: BindingKind::Let,
    });
    let hash = ContentHash::compute(b"nested-functions");
    for arrow in [false, true] {
        for local_bindings in [vec![], bindings.to_vec()] {
            let closure = Ir1Op::CreateFunction {
                name: arrow.then(|| "λ".to_owned()),
                param_names: vec!["x".into()],
                body_ops: vec![
                    Ir1Op::LoadLiteral {
                        value: Ir1Literal::String(JsString::from_code_units(&[0xd800])),
                    },
                    Ir1Op::Return,
                ],
                free_vars: vec!["outer".into()],
                free_var_ids: vec![1],
                runtime_global_loads: vec![],
                child_captured_locals: vec![],
                local_lexical_bindings: local_bindings.clone(),
                is_generator: !arrow,
                is_async: true,
                is_arrow: arrow,
                rest_param_index: None,
                source_text: None,
                sloppy: false,
            };
            let mut ir1 = Ir1Module::new(hash, "input.js");
            ir1.scopes.push(ScopeNode {
                scope_id: scope,
                parent: None,
                kind: ScopeKind::Function,
                bindings: bindings.to_vec(),
            });
            ir1.ops = vec![
                Ir1Op::DeclareFunction {
                    name: "outer".into(),
                    binding_id: 7,
                    param_names: vec![],
                    body_ops: vec![closure, Ir1Op::Return],
                    free_vars: vec![],
                    free_var_ids: vec![],
                    runtime_global_loads: vec![],
                    child_captured_locals: vec![],
                    local_lexical_bindings: local_bindings,
                    is_generator: false,
                    is_async: false,
                    rest_param_index: None,
                    source_text: None,
                    sloppy: true,
                },
                Ir1Op::Pop,
            ];
            let expected = encode_value(&ir1.canonical_value());
            assert_eq!(ir1.canonical_bytes(), expected);
            assert_eq!(ir1.content_hash(), ContentHash::compute(&expected));

            let mut ir2 = Ir2Module::new(ir1.content_hash(), "input.js");
            ir2.scopes = ir1.scopes;
            ir2.ops = ir1
                .ops
                .into_iter()
                .enumerate()
                .map(|(i, inner)| Ir2Op {
                    inner,
                    effect: EffectBoundary::Pure,
                    span: None,
                    required_capability: (i == 0).then(|| CapabilityTag("test".into())),
                    flow: (i == 1).then_some(FlowAnnotation {
                        data_label: Label::Secret,
                        sink_clearance: Label::Public,
                        declassification_required: true,
                    }),
                })
                .collect();
            ir2.required_capabilities.push(CapabilityTag("test".into()));
            let expected = encode_value(&ir2.canonical_value());
            assert_eq!(ir2.canonical_bytes(), expected);
            assert_eq!(ir2.content_hash(), ContentHash::compute(&expected));
        }
    }
}

#[test]
fn scope_streaming_preserves_binding_ties_and_parent_scopes() {
    use crate::ir_contract::{BindingKind, ScopeKind};

    let root = ScopeId { depth: 0, index: 0 };
    let child = ScopeId { depth: 1, index: 7 };
    let first = ResolvedBinding {
        binding_id: 3,
        name: "a\0λ".into(),
        scope: root,
        kind: BindingKind::Const,
    };
    // Ascending in every tie breaker, including the canonical string for kind.
    let ordered = vec![
        first.clone(),
        first.clone(),
        ResolvedBinding {
            kind: BindingKind::Let,
            ..first.clone()
        },
        ResolvedBinding {
            scope: ScopeId { index: 1, ..root },
            ..first.clone()
        },
        ResolvedBinding {
            scope: child,
            ..first.clone()
        },
        ResolvedBinding {
            name: "b".into(),
            ..first.clone()
        },
        ResolvedBinding {
            binding_id: 4,
            ..first
        },
    ];
    let mut ir = Ir1Module::new(ContentHash::compute(b"bindings"), "scopes.js");
    ir.scopes.push(ScopeNode {
        scope_id: child,
        parent: Some(root),
        kind: ScopeKind::Block,
        bindings: ordered,
    });
    let expected = encode_value(&ir.canonical_value());
    assert_eq!(ir.canonical_bytes(), expected);
    ir.scopes[0].bindings.reverse();
    assert_eq!(ir.canonical_bytes(), expected);
    assert_eq!(ir.content_hash(), ContentHash::compute(&expected));
}

#[test]
fn optional_metadata_combinations_preserve_module_layout() {
    for flags in 0..16 {
        let mut module = Ir3Module::new(ContentHash::compute(b"source"), "módulo\0.js");
        module.instructions = opcode_corpus(17);
        module.required_capabilities =
            vec![CapabilityTag("".into()), CapabilityTag("fs:read".into())];
        module.function_table = vec![
            Ir3FunctionDesc {
                entry: 0,
                arity: 3,
                frame_size: 9,
                name: None,
                is_generator: false,
                rest_param_index: None,
            },
            Ir3FunctionDesc {
                entry: u32::MAX,
                arity: u32::MAX,
                frame_size: u32::MAX,
                name: Some("f\0🚀".into()),
                is_generator: true,
                rest_param_index: Some(0),
            },
        ];
        if flags & 1 != 0 {
            module.function_lengths.insert(u32::MAX, 0);
            module.function_lengths.insert(0, u32::MAX);
        }
        if flags & 2 != 0 {
            module.function_sources.insert(
                u32::MAX,
                FunctionSourceText::from("function f() { return 'é'; }"),
            );
            module
                .function_sources
                .insert(0, FunctionSourceText::from(""));
        }
        if flags & 4 != 0 {
            module.sloppy_functions.insert(u32::MAX, true);
            module.sloppy_functions.insert(0, false);
        }
        if flags & 8 != 0 {
            module.specialization = Some(SpecializationLinkage {
                proof_input_ids: vec!["proof-2".into(), "proof-1".into()],
                optimization_class: "test\0🚀".into(),
                validity_epoch: u64::MAX,
                rollback_token: ContentHash::compute(b"rollback"),
            });
        }
        assert_module_matches_reference(&module);
    }
    assert_module_matches_reference(&Ir3Module::new(ContentHash::compute(b""), ""));
}

#[test]
fn exact_string_units_and_float_payloads_are_preserved() {
    let mut module = Ir3Module::new(ContentHash::compute(b"strings"), "strings.js");
    module.constant_pool = vec![
        JsString::from(""),
        JsString::from("ascii\0"),
        JsString::from("é中🚀"),
        JsString::from_code_units(&[0xd800]),
        JsString::from_code_units(&[0xdc00]),
        JsString::from_code_units(&[0xd800, 0x61, 0xdc00, 0xd800, 0xdc00]),
    ];
    let rope = JsString::concat(
        &JsString::from("é".repeat(256)),
        &JsString::from("🚀".repeat(256)),
    );
    module.constant_pool.push(rope);
    module.instructions.extend(
        [
            0,
            1,
            u64::MAX,
            0x8000_0000_0000_0000,
            0x7ff0_0000_0000_0000,
            0xfff0_0000_0000_0000,
            0x7ff0_0000_0000_0001,
            0x7ff8_0000_0000_0000,
        ]
        .map(|bits| Ir3Instruction::LoadFloat { dst: 7, bits }),
    );
    module
        .instructions
        .extend([i64::MIN, -1, 0, i64::MAX].map(|value| Ir3Instruction::LoadInt { dst: 9, value }));
    assert_module_matches_reference(&module);
}

/// A local serialization-kernel measurement, not a JS/V8 throughput claim.
/// Run with `cargo test --release -p frankenengine-engine --no-default-features
/// --lib ir3_streaming_benchmark -- --ignored --nocapture --test-threads=1`.
#[test]
#[ignore = "release serialization benchmark; runs reference and candidate together"]
fn ir3_streaming_benchmark() {
    use std::hint::black_box;
    use std::time::Instant;

    for scale in [1, 100, 1_000] {
        let mut module = Ir3Module::new(ContentHash::compute(b"benchmark"), "mixed-ir3.js");
        for index in 0..scale {
            module.instructions.extend(opcode_corpus(index));
            module
                .constant_pool
                .push(JsString::from(format!("key_{index}:é🚀")));
            module.function_table.push(Ir3FunctionDesc {
                entry: index,
                arity: 2,
                frame_size: 16,
                name: Some(format!("f{index}")),
                is_generator: index % 2 == 0,
                rest_param_index: None,
            });
        }
        assert_module_matches_reference(&module);
        let reference =
            |module: &Ir3Module| ContentHash::compute(&encode_value(&module.canonical_value()));
        let candidate = |module: &Ir3Module| module.content_hash();
        for _ in 0..3 {
            assert_eq!(
                black_box(reference(black_box(&module))),
                black_box(candidate(black_box(&module)))
            );
        }
        let mut reference_ns = Vec::new();
        let mut candidate_ns = Vec::new();
        for sample in 0..30 {
            // Deterministic alternating order prevents always favoring the
            // candidate through warmed caches or changing host load.
            for is_candidate in [sample % 2 == 0, sample % 2 != 0] {
                let start = Instant::now();
                let digest = if is_candidate {
                    candidate(black_box(&module))
                } else {
                    reference(black_box(&module))
                };
                black_box(digest);
                let elapsed = start.elapsed().as_nanos();
                if is_candidate {
                    candidate_ns.push(elapsed);
                } else {
                    reference_ns.push(elapsed);
                }
            }
        }
        println!(
            "{}",
            serde_json::json!({
                "scope": "ir3_serialization_and_sha256_kernel",
                "instructions": module.instructions.len(),
                "encoded_bytes": module.canonical_bytes().len(),
                "reference_ns": reference_ns,
                "candidate_ns": candidate_ns,
            })
        );
    }
}
