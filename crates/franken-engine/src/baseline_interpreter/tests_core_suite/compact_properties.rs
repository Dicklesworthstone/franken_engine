use super::*;

fn ordinary_read_core(config: InterpreterConfig) -> (InterpreterCore, ObjectId) {
    let mut core = InterpreterCore::new(config, "compact-property");
    let object = core
        .alloc_object_with_properties(&[("data", Value::Int(41))])
        .expect("ordinary object");
    core.set_reg(1, Value::Object(object));
    core.set_reg(2, Value::str("data"));
    core.sync_estimated_memory_bytes()
        .expect("fixture accounting");
    (core, object)
}

fn read_module(dst: u32) -> Ir3Module {
    test_module(vec![
        Ir3Instruction::GetProperty {
            obj: 1,
            key: 2,
            dst,
        },
        Ir3Instruction::Return { value: dst },
    ])
}

fn static_read_module(dst: u32, key: JsString) -> Ir3Module {
    let mut module = test_module(vec![
        Ir3Instruction::GetPropertyStatic {
            obj: 1,
            key_pool_index: 1,
            dst,
        },
        Ir3Instruction::Return { value: dst },
    ]);
    module.constant_pool = vec![JsString::from("other"), key];
    module
}

fn assert_property_state_matches(compact: &InterpreterCore, baseline: &InterpreterCore) {
    assert_eq!(compact.ip, baseline.ip);
    assert_eq!(
        compact.instructions_executed,
        baseline.instructions_executed
    );
    assert_eq!(compact.registers.value, baseline.registers.value);
    assert_eq!(compact.register_labels, baseline.register_labels);
    assert_eq!(compact.seed_epoch, baseline.seed_epoch);
    assert_eq!(compact.nondeterminism_trace, baseline.nondeterminism_trace);
    assert_eq!(
        compact.pending_hostcall_result_label,
        baseline.pending_hostcall_result_label
    );
    assert_eq!(
        compact.legacy_regexp_read_label,
        baseline.legacy_regexp_read_label
    );
    assert_eq!(
        compact.active_inline_callback_context_label,
        baseline.active_inline_callback_context_label
    );
    assert_eq!(
        compact.estimated_memory_bytes(),
        baseline.estimated_memory_bytes()
    );
    assert_eq!(
        compact.estimated_memory_bytes(),
        compact.recompute_estimated_memory_bytes()
    );
    assert_eq!(
        baseline.estimated_memory_bytes(),
        baseline.recompute_estimated_memory_bytes()
    );
}

fn assert_property_outcomes_match(
    actual: Result<LabeledReturn, InterpreterError>,
    expected: Result<LabeledReturn, InterpreterError>,
) {
    match (actual, expected) {
        (Ok(actual), Ok(expected)) => {
            assert_eq!(actual.value, expected.value);
            assert_eq!(actual.label, expected.label);
        }
        (Err(actual), Err(expected)) => assert_eq!(actual, expected),
        (actual, expected) => panic!("property outcomes differ: {actual:?}, {expected:?}"),
    }
}

#[test]
fn compact_string_reads_preserve_utf16_key_labels_and_seeded_destinations() {
    let text = JsString::from_code_units(&[65, 0xd83d, 0xde00, 0xd800]);
    let unit = |index| Value::Str(JsString::from_code_units(&[index]));
    for (key, value) in [
        (Value::str("length"), Value::Int(4)),
        (Value::Float(Float64::new(-0.0)), Value::str("A")),
        (Value::Int(1), unit(0xd83d)),
        (Value::str("2"), unit(0xde00)),
        (Value::Float(Float64::new(3.0)), unit(0xd800)),
        (
            Value::str("charCodeAt"),
            Value::BuiltinFunction(BuiltinFunction::string_char_code_at()),
        ),
    ] {
        for dst in 0..=2 {
            let mut cases = vec![(false, read_module(dst))];
            if let Value::Str(name) = &key {
                cases.push((true, static_read_module(dst, name.clone())));
            }
            for (pooled, module) in cases {
                let plan = CompactTier1Program::compile(&module).expect("string property plan");
                for config in [test_quickjs_config(), test_v8_config()] {
                    let start = || {
                        let mut core = InterpreterCore::new(config.clone(), "string property");
                        core.set_reg(1, Value::Str(text.clone()));
                        core.set_reg(2, key.clone());
                        core.set_register_label(0, Label::TopSecret).unwrap();
                        core.set_register_label(1, Label::Internal).unwrap();
                        core.set_register_label(2, Label::Secret).unwrap();
                        core.active_inline_callback_context_label = Some(Label::Confidential);
                        core.replace_pending_hostcall_result_label(Some(Label::TopSecret))
                            .unwrap();
                        core.legacy_regexp_read_label = Some(Label::TopSecret);
                        core.sync_estimated_memory_bytes().unwrap();
                        core
                    };
                    let mut compact = start();
                    let mut baseline = start();
                    let actual = compact
                        .run_loop_labeled_with_compact_tier1(&module, Some(&plan))
                        .unwrap();
                    assert_eq!(actual, baseline.run_loop_labeled(&module).unwrap());
                    assert_eq!(actual.value, value);
                    let expected = match dst {
                        0 => Label::TopSecret,
                        1 if pooled => Label::Confidential,
                        _ => Label::Secret,
                    };
                    assert_eq!(actual.label, expected);
                    assert_eq!(compact.tier_i_specialized_instructions_executed, 1);
                    assert_property_state_matches(&compact, &baseline);
                }
            }
        }
    }
}

#[test]
fn compact_string_reads_preserve_cancellation_limits_and_observers() {
    let module = read_module(0);
    let plan = CompactTier1Program::compile(&module).unwrap();
    for case in ["cancel", "insufficient memory", "observer"] {
        let start = || {
            let mut config = test_quickjs_config();
            if case == "cancel" {
                let token = CancellationToken::new();
                token.cancel();
                config.cancellation_token = Some(token);
                config.checkpoint_density = 1;
            }
            let mut core = InterpreterCore::new(config, "index read");
            let hook = Arc::new(RecordingHook::allow_all());
            if case == "observer" {
                core.set_hook(hook.clone());
            }
            core.set_reg(1, Value::str("fall"));
            core.set_reg(2, Value::Int(2));
            core.replace_pending_hostcall_result_label(Some(Label::Secret))
                .unwrap();
            core.sync_estimated_memory_bytes().unwrap();
            if case == "insufficient memory" {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes() - 1;
            }
            (core, hook)
        };
        let (mut compact, hook) = start();
        let (mut baseline, reference_hook) = start();
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        assert_eq!(actual, baseline.run_loop_labeled(&module));
        match case {
            "cancel" => {
                assert_eq!(actual, Err(InterpreterError::Cancelled));
                assert_eq!(compact.pending_hostcall_result_label, Some(Label::Secret));
            }
            "insufficient memory" => {
                assert!(matches!(
                    actual,
                    Err(InterpreterError::MemoryBudgetExceeded { .. })
                ));
                assert_eq!(compact.read_reg(0).unwrap(), Value::Undefined);
            }
            _ => {
                assert_eq!(actual.unwrap().value, Value::str("l"));
                assert_eq!(hook.records(), reference_hook.records());
                assert_eq!(compact.tier_i_instructions_executed, 0);
            }
        }
        assert_eq!(compact.tier_i_specialized_instructions_executed, 0);
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_own_property_reads_preserve_exact_keys_values_and_aliases_in_both_lanes() {
    let keys = [
        JsString::from("data"),
        JsString::from("~pk~s:field"),
        JsString::from_code_units(&[0xd800, 0x61]),
    ];
    let values = [
        Value::Undefined,
        Value::Null,
        Value::Bool(false),
        Value::Int(41),
        Value::Float(Float64::new(-0.0)),
        Value::Float(Float64::new(f64::NAN)),
        Value::Function(0),
        Value::Symbol(SymbolId(7)),
    ];
    for key in keys {
        for value in &values {
            // An aliased receiver remains static. Replacing the owned key
            // string must use the accounted Tier-R write instead.
            for (dst, module) in [0, 1, 2].into_iter().flat_map(|dst| {
                [
                    (dst, read_module(dst)),
                    (dst, static_read_module(dst, key.clone())),
                ]
            }) {
                let plan = CompactTier1Program::compile(&module).expect("property plan");
                for config in [test_quickjs_config(), test_v8_config()] {
                    let make_core = || {
                        let (mut core, object) = ordinary_read_core(config.clone());
                        let prototype = core
                            .alloc_object_with_properties(&[("inherited", Value::Int(99))])
                            .expect("prototype");
                        core.mutate_heap(|heap| {
                            heap[object.0 as usize].prototype = Some(prototype);
                        });
                        core.set_object_runtime_property(
                            object,
                            RuntimePropertyKey::String(key.clone()),
                            value.clone(),
                        )
                        .expect("exact own property");
                        core.set_reg(2, Value::Str(key.clone()));
                        core.sync_estimated_memory_bytes()
                            .expect("fixture accounting");
                        core
                    };
                    let mut compact = make_core();
                    let mut baseline = make_core();
                    let actual = compact
                        .run_loop_labeled_with_compact_tier1(&module, Some(&plan))
                        .expect("compact property");
                    let expected = baseline.run_loop_labeled(&module).expect("Tier-R property");
                    assert_eq!(&actual.value, value);
                    assert_eq!(actual.value, expected.value);
                    assert_eq!(actual.label, Label::Public);
                    assert_eq!(actual.label, expected.label);
                    assert_eq!(
                        compact.tier_i_specialized_instructions_executed,
                        u64::from(dst != 2)
                    );
                    assert_property_state_matches(&compact, &baseline);
                }
            }
        }
    }
}

#[test]
fn compact_own_property_reads_fall_back_before_observable_or_accounted_work() {
    let cases = [
        "receiver label",
        "key label",
        "stored label",
        "seeded destination",
        "owned destination",
        "string result",
        "bigint result",
        "accessor",
        "closure definition",
        "public callback",
        "secret callback",
        "pending provenance",
        "legacy provenance",
        "missing",
        "inherited",
        "proto accessor",
        "proxy",
        "wrapper",
    ];
    for (case, static_key) in cases
        .into_iter()
        .flat_map(|case| [(case, false), (case, true)])
    {
        let make_core = || {
            let (mut core, object) = ordinary_read_core(test_quickjs_config());
            match case {
                "receiver label" => core.set_register_label(1, Label::Secret).unwrap(),
                "key label" => core.set_register_label(2, Label::Confidential).unwrap(),
                "stored label" => core
                    .set_own_property_label(object, "data", &Label::Secret)
                    .unwrap(),
                "seeded destination" => core
                    .set_register_label(
                        0,
                        Label::Custom {
                            name: "destination provenance".to_string(),
                            level: 3,
                        },
                    )
                    .unwrap(),
                "owned destination" => core.set_reg(0, Value::str("previous owned value")),
                "string result" => core
                    .set_object_property(object, "data".to_string(), Value::str("value"))
                    .unwrap(),
                "bigint result" => core
                    .set_object_property(
                        object,
                        "data".to_string(),
                        Value::BigInt(Arc::from("9007199254740993")),
                    )
                    .unwrap(),
                "accessor" => core
                    .set_object_property(
                        object,
                        "data".to_string(),
                        Value::Accessor {
                            get: None,
                            set: None,
                        },
                    )
                    .unwrap(),
                "closure definition" => {
                    core.set_object_property(object, "data".to_string(), Value::Closure(0))
                        .unwrap();
                    core.closure_method_metadata.insert(
                        0,
                        ClosureMethodMetadata {
                            home_object: object,
                            name: JsString::from("data"),
                            definition_label: Label::Secret,
                        },
                    );
                }
                "public callback" => {
                    core.active_inline_callback_context_label = Some(Label::Public)
                }
                "secret callback" => {
                    core.active_inline_callback_context_label = Some(Label::Secret)
                }
                "pending provenance" => core
                    .replace_pending_hostcall_result_label(Some(Label::Secret))
                    .unwrap(),
                "legacy provenance" => core.legacy_regexp_read_label = Some(Label::Secret),
                "missing" => core.set_reg(2, Value::str("absent")),
                "inherited" => {
                    let prototype = core
                        .alloc_object_with_properties(&[("inherited", Value::Int(73))])
                        .unwrap();
                    core.mutate_heap(|heap| heap[object.0 as usize].prototype = Some(prototype));
                    core.set_reg(2, Value::str("inherited"));
                }
                "proto accessor" => core.set_reg(2, Value::str("__proto__")),
                "proxy" => core.set_object_brand(object, PROXY_TYPE_TAG).unwrap(),
                "wrapper" => core.mutate_heap(|heap| {
                    heap[object.0 as usize].set_primitive_value(Value::str("wrapped"));
                }),
                _ => unreachable!(),
            }
            core.sync_estimated_memory_bytes()
                .expect("fallback accounting");
            core
        };
        let mut compact = make_core();
        let mut baseline = make_core();
        let module = if static_key {
            let Value::Str(key) = compact.read_reg(2).unwrap() else {
                panic!("expected a string key")
            };
            static_read_module(0, key)
        } else {
            read_module(0)
        };
        let plan = CompactTier1Program::compile(&module).expect("property plan");
        let cell = plan.instruction_at(0).expect("property cell");
        let before_epoch = compact.seed_epoch;
        let before_memory = compact.estimated_memory_bytes();
        let before_trace = compact.nondeterminism_trace.clone();
        // The computed form depends on register 2. A constant key does not.
        let admitted = static_key && case == "key label";
        assert_eq!(
            compact
                .compact_own_data_property_read(&cell, &module)
                .is_some(),
            admitted,
            "{case}"
        );
        assert_eq!(
            compact.seed_epoch, before_epoch,
            "guard must be read-only: {case}"
        );
        assert_eq!(compact.estimated_memory_bytes(), before_memory);
        assert_eq!(compact.nondeterminism_trace, before_trace);
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        assert_property_outcomes_match(actual, expected);
        assert_eq!(
            compact.tier_i_specialized_instructions_executed,
            u64::from(admitted),
            "{case}"
        );
        assert_eq!(
            compact.tier_i_instructions_executed,
            u64::from(admitted),
            "{case}"
        );
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_own_property_reads_keep_hooks_and_denials_exact() {
    for (action, module) in [
        HookAction::Allow,
        HookAction::Terminate("property denied".to_string()),
    ]
    .into_iter()
    .flat_map(|action| {
        [
            (action.clone(), read_module(0)),
            (action, static_read_module(0, JsString::from("data"))),
        ]
    }) {
        let plan = CompactTier1Program::compile(&module).expect("property plan");
        let make_core = || {
            let (mut core, _) = ordinary_read_core(test_quickjs_config());
            let hook = Arc::new(RecordingHook {
                property_action: action.clone(),
                ..RecordingHook::allow_all()
            });
            core.set_hook(hook.clone());
            (core, hook)
        };
        let (mut compact, compact_hook) = make_core();
        let (mut baseline, baseline_hook) = make_core();
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        assert_property_outcomes_match(actual, expected);
        assert_eq!(compact_hook.records(), baseline_hook.records());
        assert_eq!(
            compact_hook.records().len(),
            1,
            "one property decision per read"
        );
        assert_eq!(compact.tier_i_instructions_executed, 0);
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_own_property_reads_preserve_memory_refusal_and_live_seed() {
    for (over_budget, module) in [false, true].into_iter().flat_map(|over| {
        [
            (over, read_module(1)),
            (over, static_read_module(1, JsString::from("data"))),
        ]
    }) {
        let plan = CompactTier1Program::compile(&module).expect("property plan");
        let make_core = || {
            let (mut core, _) = ordinary_read_core(test_quickjs_config());
            let seed = core.capture_execution_seed().expect("live seed");
            core.config.max_total_memory_bytes = core
                .estimated_memory_bytes()
                .saturating_sub(u64::from(over_budget));
            (core, seed)
        };
        let (mut compact, compact_seed) = make_core();
        let (mut baseline, baseline_seed) = make_core();
        let before_registers = compact.registers.value.clone();
        let before_epoch = compact.seed_epoch;
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        if over_budget {
            assert!(matches!(
                actual,
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(compact.registers.value, before_registers);
            assert_eq!(compact.seed_epoch, before_epoch);
            assert_eq!(compact.tier_i_specialized_instructions_executed, 0);
        } else {
            assert_eq!(compact.tier_i_specialized_instructions_executed, 1);
            for seed in [&compact_seed, &baseline_seed] {
                seed.inspect(|state| match state {
                    ExecutionSeed::Materialized { registers, .. } => {
                        assert_eq!(registers, &before_registers)
                    }
                    ExecutionSeed::Lazy { .. } => {
                        panic!("property write must retain the pre-write seed")
                    }
                });
            }
        }
        assert_property_outcomes_match(actual, expected);
        assert_property_state_matches(&compact, &baseline);
        assert_eq!(
            compact.live_execution_seed_reserved_bytes(),
            baseline.live_execution_seed_reserved_bytes()
        );
    }
}

#[test]
fn compact_static_keys_keep_exact_witnesses_and_fault_before_an_invalid_pool_read() {
    use crate::deterministic_replay::WitnessMode;
    for mode in [
        WitnessMode::CanonicalPropertyResolution,
        WitnessMode::ComposableV1,
        WitnessMode::CompactDiagnosticTuple,
        WitnessMode::BoundaryOnly,
    ] {
        for key in [
            JsString::from("~pk~wrapped"),
            JsString::from_code_units(&[0x61, 0xdfff]),
        ] {
            let mut module = static_read_module(3, key.clone());
            module
                .instructions
                .insert(0, Ir3Instruction::LoadInt { dst: 3, value: 17 });
            module.instructions.insert(
                2,
                Ir3Instruction::GetPropertyStatic {
                    obj: 1,
                    key_pool_index: 65537,
                    dst: 1,
                },
            );
            let plan = CompactTier1Program::compile(&module).expect("static property block");
            let make_core = || {
                let mut config = test_quickjs_config();
                config.witness_mode = mode;
                let (mut core, object) = ordinary_read_core(config);
                core.set_register_label(0, Label::Secret).unwrap();
                core.set_object_runtime_property(
                    object,
                    RuntimePropertyKey::String(key.clone()),
                    Value::Int(48),
                )
                .unwrap();
                core.sync_estimated_memory_bytes().unwrap();
                core
            };
            let mut compact = make_core();
            let mut baseline = make_core();
            let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
            let expected = baseline.run_loop_labeled(&module);
            assert!(
                matches!(
                    actual,
                    Err(InterpreterError::StringPoolOutOfBounds {
                        index: 65537,
                        pool_size: 2
                    })
                ),
                "{actual:?}"
            );
            assert_property_outcomes_match(actual, expected);
            assert_eq!(compact.read_reg(3).unwrap(), Value::Int(48));
            assert_eq!(compact.tier_i_instructions_executed, 2);
            assert_eq!(compact.instructions_executed, 3);
            assert_property_state_matches(&compact, &baseline);
        }
    }
}

#[test]
fn compact_cancelled_own_read_keeps_the_receiver_and_publishes_no_event() {
    for module in [
        read_module(1),
        static_read_module(1, JsString::from("data")),
    ] {
        let plan = CompactTier1Program::compile(&module).expect("property plan");
        let token = CancellationToken::new();
        let mut config = test_quickjs_config();
        config.checkpoint_density = 1;
        config.cancellation_token = Some(token.clone());
        let (mut compact, object) = ordinary_read_core(config.clone());
        let (mut baseline, _) = ordinary_read_core(config);
        let cell = plan.instruction_at(0).expect("property cell");
        assert_eq!(
            compact.compact_own_data_property_read(&cell, &module),
            Some((object, Value::Int(41)))
        );
        let trace = compact.nondeterminism_trace.clone();
        let epoch = compact.seed_epoch;
        token.cancel();
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        assert_eq!(actual, Err(InterpreterError::Cancelled));
        assert_eq!(actual, expected);
        assert_eq!(compact.read_reg(1).unwrap(), Value::Object(object));
        assert_eq!(compact.nondeterminism_trace, trace);
        assert_eq!(compact.seed_epoch, epoch);
        assert_eq!(compact.instructions_executed, 1);
        assert_eq!(compact.tier_i_instructions_executed, 0);
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_property_loop_keeps_budget_and_cancellation_boundaries() {
    for (cancelled, mut module) in [false, true].into_iter().flat_map(|cancelled| {
        [
            (cancelled, read_module(0)),
            (cancelled, static_read_module(0, JsString::from("data"))),
        ]
    }) {
        module.instructions[1] = Ir3Instruction::Jump { target: 0 };
        let plan = CompactTier1Program::compile(&module).expect("property loop plan");
        for budget in 0..=13 {
            let mut config = test_quickjs_config();
            config.instruction_budget = budget;
            config.checkpoint_density = 3;
            if cancelled {
                let token = CancellationToken::new();
                token.cancel();
                config.cancellation_token = Some(token);
            }
            let (mut compact, _) = ordinary_read_core(config.clone());
            let (mut baseline, _) = ordinary_read_core(config);
            let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
            let expected = baseline.run_loop_labeled(&module);
            assert!(actual.is_err(), "loop must terminate at its boundary");
            assert_property_outcomes_match(actual, expected);
            assert_property_state_matches(&compact, &baseline);
        }
    }
}

#[test]
fn compact_property_guards_recheck_receivers_inside_blocks_and_loops() {
    for is_loop in [false, true] {
        let module = if is_loop {
            test_module(vec![
                Ir3Instruction::GetProperty {
                    obj: 1,
                    key: 2,
                    dst: 0,
                },
                Ir3Instruction::Move { dst: 1, src: 3 },
                Ir3Instruction::Jump { target: 0 },
            ])
        } else {
            test_module(vec![
                Ir3Instruction::GetProperty {
                    obj: 1,
                    key: 2,
                    dst: 1,
                },
                Ir3Instruction::GetProperty {
                    obj: 1,
                    key: 2,
                    dst: 0,
                },
                Ir3Instruction::Return { value: 0 },
            ])
        };
        let plan = CompactTier1Program::compile(&module).expect("changing-receiver plan");
        let make_core = || {
            let (mut core, object) = ordinary_read_core(test_quickjs_config());
            if is_loop {
                let accessor = core
                    .alloc_object_with_properties(&[(
                        "data",
                        Value::Accessor {
                            get: None,
                            set: None,
                        },
                    )])
                    .expect("fallback receiver");
                core.set_reg(3, Value::Object(accessor));
                core.config.instruction_budget = 11;
            } else {
                core.set_object_property(object, "data".to_string(), Value::Null)
                    .expect("receiver-overwriting value");
            }
            core.sync_estimated_memory_bytes()
                .expect("fixture accounting");
            core
        };
        let mut compact = make_core();
        let mut baseline = make_core();
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        assert!(
            actual.is_err(),
            "invalid receiver or loop budget must stop execution"
        );
        assert_property_outcomes_match(actual, expected);
        // In loop mode, the Waves 1-3 hoisted Tarjan quantum executes all
        // three loop-body instructions (`GetProperty`, `Move`, `Jump`) in
        // iteration 0 before bailing out on iteration 1; straight-line mode
        // executes the first specialized `GetProperty` once.
        let expected_specialized = if is_loop { 3 } else { 1 };
        assert_eq!(
            compact.tier_i_specialized_instructions_executed,
            expected_specialized
        );
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_this_field_preserves_every_budget_and_checkpoint_cut() {
    let mut module = test_module(vec![
        Ir3Instruction::LoadThis { dst: 1 },
        Ir3Instruction::GetPropertyStatic {
            obj: 1,
            key_pool_index: 0,
            dst: 1,
        },
        Ir3Instruction::Return { value: 1 },
    ]);
    module.constant_pool = vec![JsString::from("data")];
    let plan = CompactTier1Program::compile(&module).expect("receiver plan");
    let first = plan.instruction_at(0).expect("receiver cell");
    assert_eq!(first.opcode, CompactTier1Opcode::LoadThis);
    assert_eq!(first.aara_block_run, 2);
    for cancel_at in [None, Some(1), Some(2)] {
        for budget in 0..=3 {
            let mut config = test_quickjs_config();
            config.instruction_budget = budget;
            if let Some(density) = cancel_at {
                let token = CancellationToken::new();
                token.cancel();
                config.checkpoint_density = density;
                config.cancellation_token = Some(token);
            }
            let make_core = || {
                let (mut core, object) = ordinary_read_core(config.clone());
                core.set_reg(1, Value::Null);
                core.active_cjs_context = Some(CjsModuleContext {
                    module_object: object,
                    exports_object: object,
                    module_specifier: "main.cjs".into(),
                });
                core.sync_estimated_memory_bytes().unwrap();
                core
            };
            let mut compact = make_core();
            let mut baseline = make_core();
            let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
            let expected = baseline.run_loop_labeled(&module);
            if budget == 3 && cancel_at.is_none() {
                assert_eq!(actual.as_ref().unwrap().value, Value::Int(41));
                assert_eq!(compact.tier_i_instructions_executed, 2);
            } else {
                assert!(actual.is_err());
            }
            assert_property_outcomes_match(actual, expected);
            assert_property_state_matches(&compact, &baseline);
        }
    }
}

#[test]
fn compact_property_fallbacks_in_real_programs_run_guest_effects_once() {
    let cases = [
        (
            "class A { constructor(){this.x=7} } class B extends A { constructor(){ let read=()=>this.x; try{ read() } catch(e){ console.log(e.name) } super(); this.y=read() } } new B();",
            "ReferenceError",
        ),
        (
            "const a={x:2}, b={pad:0,x:7}; function read(){return this.x} let s=read.call(a)+read.call(b); delete a.x; Object.setPrototypeOf(a,{x:11}); console.log(s+read.call(a));",
            "20",
        ),
        (
            "let n=0, s='abc'; Object.defineProperty(String.prototype,'1',{get(){++n;return 'bad'}}); Object.defineProperty(String.prototype,'3',{get(){++n;return 'outside'}}); console.log(s[1],s[3],n);",
            "b outside 1",
        ),
        (
            "let n=0, s='abc'; const key={toString(){++n;return '01'}}; String.prototype['01']='extra'; console.log(s[key],s['1'],n);",
            "extra b 1",
        ),
        (
            "const s='ABC'; let hits=0, sum=0; for(let i=0;i<5;i++){if(i===2)Object.defineProperty(String.prototype,'charCodeAt',{get(){++hits;return () => 10}}); sum+=s.charCodeAt(1);} console.log(sum,hits);",
            "162 3",
        ),
        (
            "let calls = 0; const o = {get x() { calls++; return 7; }}; let total = 0; for (let i = 0; i < 4; i++) total += o.x; console.log(total, calls);",
            "28 4",
        ),
        (
            "let calls = 0; const o = new Proxy({x: 7}, {get(target, key) { calls++; return target[key] + 1; }}); let total = 0; for (let i = 0; i < 4; i++) total += o.x; console.log(total, calls);",
            "32 4",
        ),
        (
            "let calls = 0; const o = {x: 3}; let total = 0; for (let i = 0; i < 4; i++) { if (i === 1) Object.defineProperty(o, 'x', {get() { calls++; return 7; }}); total += o.x; } console.log(total, calls);",
            "24 3",
        ),
        (
            "let calls = 0; const key = {toString() { calls++; return 'x'; }}; const o = Object.create({x: 9}); let total = 0; for (let i = 0; i < 4; i++) total += o[key]; console.log(total, calls);",
            "36 4",
        ),
        (
            "let calls = 0; const o = {get x() { calls++; throw 11; }}; let caught = 0; for (let i = 0; i < 3; i++) { try { o.x; } catch (e) { caught += e; } } console.log(caught, calls);",
            "33 3",
        ),
        (
            "const o = {x: 3, method() { return this.x; }}; const method = o.method; console.log(method.call(o));",
            "3",
        ),
    ];
    for (source, output) in cases {
        let module = lower_symbol_source_bd_n8eta_4_2(source);
        let plan = CompactTier1Program::compile(&module).expect("source property plan");
        for config in [test_quickjs_config(), test_v8_config()] {
            let mut compact = InterpreterCore::new(config.clone(), "compact-property-source");
            let mut baseline = InterpreterCore::new(config, "compact-property-source");
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .expect("compact source");
            let expected = baseline.execute(&module).expect("Tier-R source");
            let actual_messages: Vec<&str> = actual
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            assert_eq!(actual_messages, vec![output], "{source}");
            assert_execution_semantics_equal(&actual, &expected);
            assert_property_state_matches(&compact, &baseline);
        }
    }
}

fn indexed_read_core(
    config: InterpreterConfig,
    index: u32,
    key: Value,
) -> (InterpreterCore, ObjectId) {
    let mut core = InterpreterCore::new(config, "compact-array-index");
    let values: Vec<_> = (0..=index)
        .map(|index| Value::Int(i64::from(index) * 3 + 1))
        .collect();
    let array = core
        .alloc_array_from_values(&values)
        .expect("indexed array");
    core.set_reg(1, Value::Object(array));
    core.set_reg(2, key);
    core.sync_estimated_memory_bytes()
        .expect("fixture accounting");
    (core, array)
}

#[test]
fn compact_array_indices_preserve_numeric_and_string_aliases_in_both_lanes() {
    for index in [0, 1, 7, 1024] {
        let mut keys = vec![
            Value::Int(i64::from(index)),
            Value::Float(Float64::new(f64::from(index))),
            Value::str(index.to_string()),
        ];
        if index == 0 {
            keys.push(Value::Float(Float64::new(-0.0)));
        }
        for key in keys {
            for dst in [0, 1, 2] {
                let module = read_module(dst);
                let plan = CompactTier1Program::compile(&module).expect("indexed read plan");
                for config in [test_quickjs_config(), test_v8_config()] {
                    let (mut compact, _) = indexed_read_core(config.clone(), index, key.clone());
                    let (mut baseline, _) = indexed_read_core(config, index, key.clone());
                    let actual = compact
                        .run_loop_labeled_with_compact_tier1(&module, Some(&plan))
                        .expect("compact indexed read");
                    let expected = baseline
                        .run_loop_labeled(&module)
                        .expect("Tier-R indexed read");
                    assert_eq!(actual.value, Value::Int(i64::from(index) * 3 + 1));
                    assert_eq!(actual.value, expected.value);
                    assert_eq!(actual.label, expected.label);
                    assert_eq!(actual.label, Label::Public);
                    // Numeric keys own no bytes, so a destination alias can
                    // replace them statically. String aliases stay accounted.
                    let specialized = !(dst == 2 && matches!(key, Value::Str(_)));
                    assert_eq!(
                        compact.tier_i_specialized_instructions_executed,
                        u64::from(specialized)
                    );
                    assert_property_state_matches(&compact, &baseline);
                }
            }
        }
    }
}

#[test]
fn compact_array_indices_keep_non_index_number_keys_on_tier_r() {
    let keys = [
        Value::Int(-1),
        Value::Int(i64::from(u32::MAX)),
        Value::Int(i64::from(u32::MAX) + 1),
        Value::Float(Float64::new(-1.0)),
        Value::Float(Float64::new(0.5)),
        Value::Float(Float64::new(f64::NAN)),
        Value::Float(Float64::new(f64::INFINITY)),
        Value::Float(Float64::new(f64::NEG_INFINITY)),
        Value::Float(Float64::new(f64::from(u32::MAX))),
        Value::Float(Float64::new(9_007_199_254_740_992.0)),
        Value::BigInt(Arc::from("1")),
        Value::Bool(true),
        Value::Null,
        Value::Undefined,
    ];
    let module = read_module(0);
    let plan = CompactTier1Program::compile(&module).expect("indexed read plan");
    let cell = plan.instruction_at(0).expect("property cell");
    for key in keys {
        let make_core = || {
            let (mut core, array) = indexed_read_core(test_quickjs_config(), 2, key.clone());
            let property = core.executable_property_key_from_value(&key);
            core.set_object_runtime_property(array, property, Value::Int(73))
                .expect("named property");
            // Keep a valid cache so fallback must follow the key guard, not
            // incidental cache invalidation from adding a named property.
            core.set_object_property(array, "length".to_string(), Value::Int(3))
                .expect("restore cached bounds");
            core.sync_estimated_memory_bytes()
                .expect("fixture accounting");
            core
        };
        let mut compact = make_core();
        let mut baseline = make_core();
        assert!(
            compact
                .compact_own_data_property_read(&cell, &module)
                .is_none(),
            "{key:?}"
        );
        let actual = compact
            .run_loop_labeled_with_compact_tier1(&module, Some(&plan))
            .expect("named property fallback");
        let expected = baseline
            .run_loop_labeled(&module)
            .expect("Tier-R named property");
        assert_eq!(actual.value, Value::Int(73), "{key:?}");
        assert_eq!(actual.value, expected.value);
        assert_eq!(actual.label, expected.label);
        assert_eq!(compact.tier_i_instructions_executed, 0, "{key:?}");
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_array_indices_preserve_provenance_and_shape_fallbacks() {
    let cases = [
        "receiver label",
        "index label",
        "element label",
        "seeded destination",
        "owned destination",
        "string element",
        "closure definition",
        "accessor",
        "public callback",
        "pending provenance",
        "legacy provenance",
        "sparse cache",
        "stale cache",
        "hole",
        "inherited element",
        "proxy",
        "ordinary object",
    ];
    let module = read_module(0);
    let plan = CompactTier1Program::compile(&module).expect("indexed read plan");
    let cell = plan.instruction_at(0).expect("property cell");
    for case in cases {
        let make_core = || {
            let (mut core, array) = indexed_read_core(test_quickjs_config(), 2, Value::Int(1));
            match case {
                "receiver label" => core.set_register_label(1, Label::Secret).unwrap(),
                "index label" => core.set_register_label(2, Label::Confidential).unwrap(),
                "element label" => core
                    .set_own_property_label(array, "1", &Label::Secret)
                    .unwrap(),
                "seeded destination" => core
                    .set_register_label(
                        0,
                        Label::Custom {
                            name: "indexed destination".to_string(),
                            level: 3,
                        },
                    )
                    .unwrap(),
                "owned destination" => core.set_reg(0, Value::str("replaced allocation")),
                "string element" => core
                    .set_object_property(array, "1".to_string(), Value::str("owned result"))
                    .unwrap(),
                "closure definition" => {
                    core.set_object_property(array, "1".to_string(), Value::Closure(0))
                        .unwrap();
                    core.closure_method_metadata.insert(
                        0,
                        ClosureMethodMetadata {
                            home_object: array,
                            name: JsString::from("1"),
                            definition_label: Label::Secret,
                        },
                    );
                }
                "accessor" => core
                    .set_object_property(
                        array,
                        "1".to_string(),
                        Value::Accessor {
                            get: None,
                            set: None,
                        },
                    )
                    .unwrap(),
                "public callback" => {
                    core.active_inline_callback_context_label = Some(Label::Public)
                }
                "pending provenance" => core
                    .replace_pending_hostcall_result_label(Some(Label::Secret))
                    .unwrap(),
                "legacy provenance" => core.legacy_regexp_read_label = Some(Label::Secret),
                "sparse cache" => {
                    core.mutate_heap(|heap| heap[array.0 as usize].cached_dense_length = None)
                }
                "stale cache" => {
                    core.mutate_heap(|heap| heap[array.0 as usize].cached_dense_length = Some(2))
                }
                "hole" | "inherited element" => {
                    core.mutate_heap(|heap| {
                        heap[array.0 as usize].properties.remove("1");
                    });
                    if case == "inherited element" {
                        let prototype = core
                            .alloc_object_with_properties(&[("1", Value::Int(97))])
                            .unwrap();
                        core.mutate_heap(|heap| heap[array.0 as usize].prototype = Some(prototype));
                    }
                }
                "proxy" => core.set_object_brand(array, PROXY_TYPE_TAG).unwrap(),
                "ordinary object" => {
                    core.mutate_heap(|heap| heap[array.0 as usize].is_array = false)
                }
                _ => unreachable!(),
            }
            core.sync_estimated_memory_bytes()
                .expect("fallback accounting");
            core
        };
        let mut compact = make_core();
        let mut baseline = make_core();
        let before_epoch = compact.seed_epoch;
        let before_memory = compact.estimated_memory_bytes();
        let before_trace = compact.nondeterminism_trace.clone();
        assert!(
            compact
                .compact_own_data_property_read(&cell, &module)
                .is_none(),
            "{case}"
        );
        assert_eq!(compact.seed_epoch, before_epoch);
        assert_eq!(compact.estimated_memory_bytes(), before_memory);
        assert_eq!(compact.nondeterminism_trace, before_trace);
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        assert_property_outcomes_match(actual, expected);
        assert_eq!(compact.tier_i_instructions_executed, 0, "{case}");
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_array_index_witnesses_match_exact_decimal_property_keys() {
    for index in [0, 1, 9, 10, 1023, 1024, 1_000_000, u32::MAX - 1] {
        for (object, depth) in [(0, 0), (97, 12), (u32::MAX, u32::MAX)] {
            let mut indexed = Vec::new();
            let mut named = Vec::new();
            write_index_property_resolution_found_payload(
                &mut indexed,
                index,
                ObjectId(object),
                depth,
            );
            write_property_resolution_found_payload(
                &mut named,
                &RuntimePropertyKey::String(JsString::from(index.to_string())),
                ObjectId(object),
                depth,
            );
            assert_eq!(indexed, named);
            assert_eq!(
                indexed,
                format!("property_found:key={index},object_id={object},depth={depth}").into_bytes()
            );
        }
    }
}

#[test]
fn compact_array_indices_preserve_live_seeds_memory_limits_and_hooks() {
    for over_budget in [false, true] {
        let module = read_module(2);
        let plan = CompactTier1Program::compile(&module).expect("indexed read plan");
        let make_core = || {
            let (mut core, _) =
                indexed_read_core(test_quickjs_config(), 1, Value::Float(Float64::new(1.0)));
            let seed = core.capture_execution_seed().expect("live seed");
            core.config.max_total_memory_bytes = core
                .estimated_memory_bytes()
                .saturating_sub(u64::from(over_budget));
            (core, seed)
        };
        let (mut compact, compact_seed) = make_core();
        let (mut baseline, baseline_seed) = make_core();
        let before = compact.registers.value.clone();
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        if over_budget {
            assert!(matches!(
                actual,
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(compact.registers.value, before);
            assert_eq!(compact.tier_i_specialized_instructions_executed, 0);
        } else {
            assert_eq!(compact.tier_i_specialized_instructions_executed, 1);
            for seed in [&compact_seed, &baseline_seed] {
                seed.inspect(|state| match state {
                    ExecutionSeed::Materialized { registers, .. } => assert_eq!(registers, &before),
                    ExecutionSeed::Lazy { .. } => {
                        panic!("indexed write must retain the pre-write seed")
                    }
                });
            }
        }
        assert_property_outcomes_match(actual, expected);
        assert_property_state_matches(&compact, &baseline);
        assert_eq!(
            compact.live_execution_seed_reserved_bytes(),
            baseline.live_execution_seed_reserved_bytes()
        );
    }

    let module = read_module(0);
    let plan = CompactTier1Program::compile(&module).expect("indexed read plan");
    for action in [
        HookAction::Allow,
        HookAction::Terminate("indexed read denied".to_string()),
    ] {
        let make_core = || {
            let (mut core, _) = indexed_read_core(test_quickjs_config(), 1, Value::Int(1));
            let hook = Arc::new(RecordingHook {
                property_action: action.clone(),
                ..RecordingHook::allow_all()
            });
            core.set_hook(hook.clone());
            (core, hook)
        };
        let (mut compact, compact_hook) = make_core();
        let (mut baseline, baseline_hook) = make_core();
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        assert_property_outcomes_match(actual, expected);
        assert_eq!(compact_hook.records(), baseline_hook.records());
        assert_eq!(compact_hook.records().len(), 1);
        assert_eq!(compact.tier_i_instructions_executed, 0);
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_array_indices_recheck_changed_keys_inside_blocks_and_loops() {
    for is_loop in [false, true] {
        let module = if is_loop {
            test_module(vec![
                Ir3Instruction::GetProperty {
                    obj: 1,
                    key: 2,
                    dst: 0,
                },
                Ir3Instruction::Move { dst: 2, src: 3 },
                Ir3Instruction::Jump { target: 0 },
            ])
        } else {
            test_module(vec![
                Ir3Instruction::GetProperty {
                    obj: 1,
                    key: 2,
                    dst: 0,
                },
                Ir3Instruction::Move { dst: 2, src: 3 },
                Ir3Instruction::GetProperty {
                    obj: 1,
                    key: 2,
                    dst: 0,
                },
                Ir3Instruction::Return { value: 0 },
            ])
        };
        let plan = CompactTier1Program::compile(&module).expect("changing-index plan");
        let make_core = || {
            let (mut core, array) = indexed_read_core(test_quickjs_config(), 1, Value::Int(0));
            core.set_object_property(array, "1.5".to_string(), Value::Int(79))
                .unwrap();
            core.set_object_property(array, "length".to_string(), Value::Int(2))
                .unwrap();
            core.set_reg(3, Value::Float(Float64::new(1.5)));
            if is_loop {
                core.config.instruction_budget = 11;
            }
            core.sync_estimated_memory_bytes()
                .expect("fixture accounting");
            core
        };
        let mut compact = make_core();
        let mut baseline = make_core();
        let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let expected = baseline.run_loop_labeled(&module);
        if is_loop {
            assert!(actual.is_err());
        } else {
            assert_eq!(actual.as_ref().unwrap().value, Value::Int(79));
        }
        assert_property_outcomes_match(actual, expected);
        // In loop mode, the Waves 1-3 hoisted Tarjan quantum executes all
        // three loop-body instructions (`GetProperty`, `Move`, `Jump`) in
        // iteration 0 before bailing out on iteration 1; straight-line mode
        // executes the first specialized `GetProperty` once.
        let expected_specialized = if is_loop { 3 } else { 1 };
        assert_eq!(
            compact.tier_i_specialized_instructions_executed,
            expected_specialized
        );
        assert_property_state_matches(&compact, &baseline);
    }
}

#[test]
fn compact_array_index_loops_keep_budget_and_cancellation_boundaries() {
    let module = test_module(vec![
        Ir3Instruction::GetProperty {
            obj: 1,
            key: 2,
            dst: 0,
        },
        Ir3Instruction::Jump { target: 0 },
    ]);
    let plan = CompactTier1Program::compile(&module).expect("indexed loop plan");
    for cancelled in [false, true] {
        for budget in 0..=13 {
            let mut config = test_quickjs_config();
            config.instruction_budget = budget;
            config.checkpoint_density = 3;
            if cancelled {
                let token = CancellationToken::new();
                token.cancel();
                config.cancellation_token = Some(token);
            }
            let (mut compact, _) = indexed_read_core(config.clone(), 1, Value::Int(1));
            let (mut baseline, _) = indexed_read_core(config, 1, Value::Int(1));
            let actual = compact.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
            let expected = baseline.run_loop_labeled(&module);
            assert!(actual.is_err(), "loop must terminate at its boundary");
            assert_property_outcomes_match(actual, expected);
            assert_property_state_matches(&compact, &baseline);
        }
    }
}

#[test]
fn compact_array_indices_match_real_source_effects_in_both_lanes() {
    let specialized = |source: &str| {
        let module = lower_symbol_source_bd_n8eta_4_2(source);
        let plan = CompactTier1Program::compile(&module).expect("indexed source plan");
        InterpreterCore::new(test_quickjs_config(), "compact-indexed-source")
            .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
            .expect("compact indexed source")
            .tier_i_specialized_instructions_executed
    };
    assert_eq!(
        specialized("const a = [2, 3, 5]; console.log(a[2]);"),
        specialized("const a = [2, 3, 5]; console.log(5);") + 1,
        "the lowered numeric element read must actually use Tier I"
    );
    let cases = [
        ("const a = [2, 3, 5]; console.log(a[2]);", "5"),
        (
            "const a = [2, 3, 5, 7]; let sum = 0; for (let i = 0; i < 4000; i++) sum += a[i % 4]; console.log(sum);",
            "17000",
        ),
        (
            "let calls = 0; const a = [1, , 3]; const p = Object.create(Array.prototype); Object.defineProperty(p, '1', {get() { calls++; return 7; }}); Object.setPrototypeOf(a, p); let sum = 0; for (let i = 0; i < 9; i++) sum += a[i % 3]; console.log(sum, calls);",
            "33 3",
        ),
        (
            "let calls = 0; const a = [3]; let sum = 0; for (let i = 0; i < 4; i++) { if (i === 1) Object.defineProperty(a, '0', {get() { calls++; return 7; }}); sum += a[0]; } console.log(sum, calls);",
            "24 3",
        ),
        (
            "let calls = 0; const a = new Proxy([3, 7], {get(target, key) { calls++; return target[key]; }}); let sum = 0; for (let i = 0; i < 4; i++) sum += a[i % 2]; console.log(sum, calls);",
            "20 4",
        ),
        (
            "let calls = 0; const key = {toString() { calls++; return '1'; }}; const a = [3, 7]; let sum = 0; for (let i = 0; i < 4; i++) sum += a[key]; console.log(sum, calls);",
            "28 4",
        ),
        (
            "const a = [10, 20]; a['-0'] = 30; a['1.5'] = 40; a['NaN'] = 50; a['-1'] = 60; a['01'] = 70; console.log(a[-0], a['-0'], a[1.5], a[NaN], a[-1], a['01'], a[1]);",
            "10 30 40 50 60 70 20",
        ),
        (
            "const a = [10, 20]; const first = a[1]; a.length = 1; console.log(first, a[1]);",
            "20 undefined",
        ),
    ];
    for (source, output) in cases {
        let module = lower_symbol_source_bd_n8eta_4_2(source);
        let plan = CompactTier1Program::compile(&module).expect("indexed source plan");
        for config in [test_quickjs_config(), test_v8_config()] {
            let mut compact = InterpreterCore::new(config.clone(), "compact-indexed-source");
            let mut baseline = InterpreterCore::new(config, "compact-indexed-source");
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .expect("compact indexed source");
            let expected = baseline.execute(&module).expect("Tier-R indexed source");
            let actual_messages: Vec<&str> = actual
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            assert_eq!(actual_messages, vec![output], "{source}");
            assert_execution_semantics_equal(&actual, &expected);
            assert_property_state_matches(&compact, &baseline);
        }
    }
}
