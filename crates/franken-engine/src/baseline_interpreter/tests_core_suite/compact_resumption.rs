use super::*;

fn lower_entry(source: &str, goal: ParseGoal, commonjs: bool) -> Ir3Module {
    lower_entry_output(source, goal, commonjs).ir3
}

fn lower_entry_output(
    source: &str,
    goal: ParseGoal,
    commonjs: bool,
) -> crate::lowering_pipeline::LoweringPipelineOutput {
    let label = "/compact/entry.js";
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: label.to_string(),
                text: source.to_string(),
            },
            goal,
            &ParserOptions::default(),
        )
        .expect("resumption fixture parses");
    let mut context = LoweringContext::new("compact-resume", "compact-resume", "compact-resume");
    if commonjs {
        context = context.with_authenticated_commonjs_runtime_bindings();
    }
    lower_ir0_to_ir3(&Ir0Module::from_syntax_tree(tree, label), &context)
        .expect("resumption fixture lowers")
}

fn assert_scope_restored(core: &InterpreterCore) {
    assert!(core.top_level_compact_tier1.is_none());
    assert!(core.entry_frame_widths.is_none());
}

#[test]
fn borrowed_dispatch_keeps_spread_and_profiled_operands_across_returns() {
    let module = lower_entry(
        "function copy(box, key, value, flag) {
            if (flag) { box[key] = value; } else { box.fallback = value; }
            return flag ? box[key] : box.fallback;
        }
        const item = {fallback: 0n};
        const a = copy(...[item, 'count', 9007199254740993n, true]);
        const b = copy(...[item, 'count', 31n, false]);
        console.log(String(a + b), String(item.count), String(item.fallback));",
        ParseGoal::Script,
        false,
    );
    let plan = CompactTier1Program::compile(&module).expect("entry plan");
    let args = module.instructions.iter().filter(|op| {
        matches!(op, Ir3Instruction::HostCall { capability, .. }
            if capability.0 == "builtin:ReflectApply")
    });
    assert_eq!(args.count(), 2);
    for config in [test_quickjs_config(), test_v8_config()] {
        for profile in [false, true] {
            let fresh = || {
                let mut core = InterpreterCore::new(config.clone(), "borrowed-dispatch");
                if profile {
                    core.profiling_data = Some(crate::profiling::Profiler::new(Default::default()));
                }
                core
            };
            let mut reference = fresh();
            let mut compact = fresh();
            let expected = reference.execute(&module).unwrap();
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .unwrap();
            assert_eq!(actual.console_output.len(), 1);
            assert_eq!(
                actual.console_output[0].message,
                "9007199254741024 9007199254740993 31"
            );
            assert_execution_semantics_equal(&actual, &expected);
            if profile {
                let report = compact
                    .profiling_data
                    .as_ref()
                    .unwrap()
                    .generate_report("borrowed".into());
                assert!(report.instruction_stats["LoadBigInt"].count > 0);
                assert!(report.instruction_stats["HostCall"].count >= 2);
                assert!(report.instruction_stats["Return"].count >= 2);
                assert_eq!(actual.tier_i_instructions_executed, 0);
            }
            assert_scope_restored(&compact);
        }
    }
}

#[test]
fn prepared_entry_and_owned_worker_have_equal_heap_admission() {
    let mut output = lower_entry_output(
        "const m = new Map(); for (let i=0; i<128; ++i) m.set(i%4, i);
         console.log(m.get(3), m.size);",
        ParseGoal::Script,
        false,
    );
    let worker = output.ir3.clone();
    let label = &worker.header.source_label;
    let charge = |m: &Ir3Module| InterpreterCore::retained_module_program_bytes(m, label);
    // Force slack independent of the lowerer's current growth strategy.
    output.ir3.instructions.reserve(1024);
    let small_limit = charge(&output.ir3) - 1;
    // Include enough unused storage to exceed even the live realm, not
    // just the instruction stream. The comparison below finds its cutoff.
    output.ir3.instructions.reserve(8192);
    let before = charge(&output.ir3);
    let owner = crate::lowering_pipeline::EntryLowering::from(output).ir3;
    assert!(before > charge(&worker));
    assert_eq!(owner.as_ref(), &worker);
    assert_eq!(owner.instruction_locations, worker.instruction_locations);
    assert_eq!(charge(&owner), charge(&worker));
    let plan = CompactTier1Program::compile_with_source_hash(&owner, worker.content_hash())
        .unwrap()
        .expect("compact map loop");
    for mut config in [test_quickjs_config(), test_v8_config()] {
        let run = |config: InterpreterConfig, shared: bool| {
            let mut core = InterpreterCore::new(config, "entry-budget");
            if shared {
                core.execute_ephemeral_with_compact_tier1(&owner, &plan)
            } else {
                core.execute_ephemeral(&worker)
            }
        };
        for limit in [charge(&worker) - 1, small_limit] {
            config.max_total_memory_bytes = limit;
            let refusal = run(config.clone(), false).unwrap_err();
            assert!(matches!(
                refusal,
                InterpreterError::MemoryBudgetExceeded { .. }
            ));
            assert_eq!(run(config.clone(), true).unwrap_err(), refusal);
        }
        // Find the owned worker's first success, independent of how much
        // the builtins, registers and collection cost in this profile.
        let mut low = small_limit;
        let mut high = before - 1;
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            config.max_total_memory_bytes = mid;
            match run(config.clone(), false) {
                Ok(_) => high = mid,
                Err(InterpreterError::MemoryBudgetExceeded { .. }) => low = mid,
                Err(error) => panic!("unexpected failure at {mid} bytes: {error}"),
            }
        }
        config.max_total_memory_bytes = low;
        let refusal = run(config.clone(), false).unwrap_err();
        assert_eq!(run(config.clone(), true).unwrap_err(), refusal);
        config.max_total_memory_bytes = high;
        let expected = run(config.clone(), false).unwrap();
        let actual = run(config, true).unwrap();
        assert_eq!(expected.console_output[0].message, "127 4");
        assert_execution_semantics_equal(&actual, &expected);
    }
}

#[test]
fn prepared_entry_shares_only_code_and_charges_each_realm_in_both_lanes() {
    let owner = Arc::new(lower_entry(
        "const values = [1]; function add(x) { values.push(x); }
         Promise.resolve(7).then(x => { add(x); console.log(values.length, values[1]); });",
        ParseGoal::Script,
        false,
    ));
    let plan = CompactTier1Program::compile_prepared(&owner).expect("prepared plan");
    let specifier = &owner.header.source_label;
    let bytes = InterpreterCore::retained_module_program_bytes(&owner, specifier);
    assert!(bytes > 0);
    for config in [test_quickjs_config(), test_v8_config()] {
        let mut baseline = InterpreterCore::new(config.clone(), "owned-entry");
        let expected = baseline.execute(&owner).unwrap();
        assert_eq!(expected.console_output[0].message, "2 7");
        let execute = |core: &mut InterpreterCore| {
            core.execute_with_trace_handoff(&owner, Some(&plan), TraceHandoff::RetainInCore)
        };
        for _ in 0..2 {
            let mut fresh = InterpreterCore::new(config.clone(), "owned-entry");
            let actual = execute(&mut fresh).unwrap();
            assert_execution_semantics_equal(&actual, &expected);
            assert_eq!(
                fresh.estimated_memory_bytes(),
                baseline.estimated_memory_bytes()
            );
            assert_eq!(fresh.module_state.retained_program_bytes, bytes);
            let retained = fresh.module_state.modules[specifier]
                .compiled_module
                .as_ref()
                .expect("code retained by the realm");
            assert!(Arc::ptr_eq(retained, &owner));
            assert_scope_restored(&fresh);
        }
        let mut tight = config;
        tight.max_total_memory_bytes = bytes - 1;
        let mut denied = InterpreterCore::new(tight.clone(), "tight");
        let mut reference = InterpreterCore::new(tight, "tight");
        assert_eq!(
            execute(&mut denied).unwrap_err(),
            reference.execute(&owner).unwrap_err()
        );
        assert_eq!(denied.instructions_executed, 0);
        assert_eq!(denied.module_state.retained_program_bytes, 0);
    }
}

#[test]
fn prepared_entry_checks_routing_digest_before_sharing_the_program() {
    let owner = Arc::new(lower_entry(
        "let n = 0; for (let i=0; i<10; i++) n += i; console.log(n);",
        ParseGoal::Script,
        false,
    ));
    let other = lower_entry("console.log(44);", ParseGoal::Script, false);
    assert!(matches!(
        CompactTier1Program::compile_with_source_hash(&owner, other.content_hash()),
        Err(InterpreterError::InternalError { details }) if details.contains("identity mismatch")
    ));
    let plan = CompactTier1Program::compile_with_source_hash(&owner, owner.content_hash())
        .unwrap()
        .expect("compact loop");
    let mut core = quickjs_test_core();
    let result = core
        .execute_with_trace_handoff(&owner, Some(&plan), TraceHandoff::RetainInCore)
        .unwrap();
    assert_eq!(result.console_output[0].message, "45");
    assert!(Arc::ptr_eq(
        core.module_state.modules[&owner.header.source_label]
            .compiled_module
            .as_ref()
            .unwrap(),
        &owner,
    ));
}

#[test]
fn prepared_entry_revalidates_other_allocations_and_detached_owners() {
    let mut owner = Arc::new(lower_entry(
        "function pick(x, y) { return x; } console.log(pick(7, 9));",
        ParseGoal::Script,
        false,
    ));
    let plan = CompactTier1Program::compile_prepared(&owner).unwrap();
    assert!(plan.prepared_owner(&owner).is_some());
    let mut copy = owner.as_ref().clone();
    assert!(plan.prepared_owner(&copy).is_none());
    let mut independent = quickjs_test_core();
    independent
        .execute_with_trace_handoff(&copy, Some(&plan), TraceHandoff::RetainInCore)
        .unwrap();
    let retained = independent.module_state.modules[&copy.header.source_label]
        .compiled_module
        .as_ref()
        .unwrap();
    assert!(!Arc::ptr_eq(retained, &owner));

    let refuse = |module: &Ir3Module, reason: &str| {
        let mut core = quickjs_test_core();
        let seed = core.seed_epoch;
        let error = core
            .execute_with_trace_handoff(module, Some(&plan), TraceHandoff::RetainInCore)
            .unwrap_err();
        assert!(
            matches!(error, InterpreterError::InternalError { details } if details.contains(reason))
        );
        assert_eq!(core.instructions_executed, 0);
        assert!(core.module_state.modules.is_empty());
        assert_eq!(core.seed_epoch, seed);
    };
    copy.function_table.last_mut().unwrap().rest_param_index = Some(1);
    assert_eq!(copy.content_hash(), owner.content_hash());
    refuse(&copy, "rest-parameter ABI mismatch");

    // With no second strong owner, make_mut dissociates every weak handle.
    // The old allocation cannot be used to approve the replacement.
    assert_eq!(Arc::strong_count(&owner), 1);
    Arc::make_mut(&mut owner).instructions[0] = Ir3Instruction::Halt;
    assert!(plan.prepared_source.as_ref().unwrap().upgrade().is_none());
    assert!(plan.prepared_owner(&owner).is_none());
    refuse(&owner, "identity mismatch");
}

#[test]
fn commonjs_and_retained_entry_continuations_execute_compact_cells_in_both_lanes() {
    let cases = [
        (
            "CommonJS entry",
            "let total = 0; for (let i = 0; i < 64; i++) total += i;
             module.exports = total; console.log(module.exports);",
            ParseGoal::Script,
            true,
            "2016",
        ),
        (
            "generator next and completion",
            "function* stream() {
                 let total = 0; for (let i = 0; i < 64; i++) total += i;
                 yield total;
                 for (let i = 0; i < 64; i++) total += i;
                 return total;
             }
             const iterator = stream();
             console.log(iterator.next().value, iterator.next().value, iterator.next().done);",
            ParseGoal::Script,
            false,
            "2016 4032 true",
        ),
        (
            "generator after the entry body",
            "function* stream() {
                 let total = 0; for (let i = 0; i < 64; i++) total += i;
                 yield total;
             }
             const iterator = stream();
             Promise.resolve().then(() => console.log(iterator.next().value));",
            ParseGoal::Script,
            false,
            "2016",
        ),
        (
            "top-level await",
            "await Promise.resolve(1).then(value => value);
             let total = 0; for (let i = 0; i < 64; i++) total += i;
             console.log(total);",
            ParseGoal::Module,
            false,
            "2016",
        ),
        (
            "async function after await",
            "async function work() {
                 await Promise.resolve(1).then(value => value);
                 let total = 0; for (let i = 0; i < 64; i++) total += i;
                 console.log(total);
             }
             work();",
            ParseGoal::Script,
            false,
            "2016",
        ),
        (
            "Promise callback after the entry body",
            "Promise.resolve().then(() => {
                 let total = 0; for (let i = 0; i < 64; i++) total += i;
                 console.log(total);
             });",
            ParseGoal::Script,
            false,
            "2016",
        ),
    ];
    for (name, source, goal, commonjs, expected_output) in cases {
        let module = lower_entry(source, goal, commonjs);
        let plan = CompactTier1Program::compile(&module).expect("entry plan");
        for mut config in [test_quickjs_config(), test_v8_config()] {
            config.commonjs_entry = commonjs;
            let mut compact = InterpreterCore::new(config.clone(), "compact-resume");
            let mut baseline = InterpreterCore::new(config, "compact-resume");
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .unwrap_or_else(|error| panic!("compact {name}: {error:?}"));
            let expected = baseline
                .execute(&module)
                .unwrap_or_else(|error| panic!("baseline {name}: {error:?}"));
            assert_execution_semantics_equal(&actual, &expected);
            let output: Vec<_> = actual
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            assert_eq!(output, [expected_output], "{name}");
            assert!(
                actual.tier_i_instructions_executed >= 64,
                "{name} must dispatch its repeated body through Tier I, not just the entry prologue"
            );
            assert_eq!(expected.tier_i_instructions_executed, 0, "{name}");
            assert_eq!(
                compact.estimated_memory_bytes(),
                baseline.estimated_memory_bytes(),
                "{name} must keep the reference path's frame-budget semantics"
            );
            assert_scope_restored(&compact);
            assert_scope_restored(&baseline);

            let repeated = compact.execute(&module).expect("explicit Tier-R repeat");
            assert_eq!(repeated.tier_i_instructions_executed, 0, "{name}");
            assert_execution_semantics_equal(&repeated, &expected);
            assert_scope_restored(&compact);
        }
    }
}

#[test]
fn failed_commonjs_generator_and_await_runs_restore_the_scoped_plan() {
    let cases = [
        (
            "let total = 0; for (let i = 0; i < 64; i++) total += i; null.missing;",
            ParseGoal::Script,
            true,
        ),
        (
            "function* fail() {
                 let total = 0; for (let i = 0; i < 64; i++) total += i;
                 null.missing;
             }
             fail().next();",
            ParseGoal::Script,
            false,
        ),
        (
            "await Promise.resolve(1).then(value => value);
             let total = 0; for (let i = 0; i < 64; i++) total += i;
             null.missing;",
            ParseGoal::Module,
            false,
        ),
    ];
    for (source, goal, commonjs) in cases {
        let module = lower_entry(source, goal, commonjs);
        let plan = CompactTier1Program::compile(&module).expect("failure-prefix plan");
        for mut config in [test_quickjs_config(), test_v8_config()] {
            config.commonjs_entry = commonjs;
            let mut compact = InterpreterCore::new(config.clone(), "compact-resume-error");
            let mut baseline = InterpreterCore::new(config, "compact-resume-error");
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .expect_err("the native TypeError must survive dispatch");
            let expected = baseline.execute(&module).expect_err("baseline failure");
            assert_eq!(actual, expected);
            assert!(compact.tier_i_instructions_executed >= 64);
            assert_eq!(baseline.tier_i_instructions_executed, 0);
            assert_eq!(
                compact.instructions_executed,
                baseline.instructions_executed
            );
            assert_eq!(compact.nondeterminism_trace, baseline.nondeterminism_trace);
            assert_eq!(compact.witness_events, baseline.witness_events);
            assert_scope_restored(&compact);
            assert_scope_restored(&baseline);
        }
    }
}

#[test]
fn explicit_reference_execution_restores_an_outer_plan_after_success_or_error() {
    for (source, fails) in [
        (
            "function* values() { yield 7; } values().next().value;",
            false,
        ),
        (
            "function* values() { null.missing; } values().next().value;",
            true,
        ),
    ] {
        let module = lower_entry(source, ParseGoal::Script, false);
        let plan = CompactTier1Program::compile(&module).expect("outer plan");
        let retained = Arc::new(module.clone());
        let identity = EntryModuleIdentity::new(&module, Some(retained.clone()));
        let widths = plan.verified_function_frame_clear_widths.clone();
        let mut core = quickjs_test_core();
        core.top_level_compact_tier1 = Some((identity.clone(), Arc::new(plan)));
        core.entry_frame_widths = Some((identity, widths.clone()));

        let result = core.execute(&module);
        if fails {
            result.expect_err("reference generator failure");
        } else {
            assert_eq!(
                result.expect("reference generator value").value,
                Value::Int(7)
            );
        }
        assert_eq!(core.tier_i_instructions_executed, 0);
        assert!(core.top_level_compact_tier1_for(&module).is_some());
        assert!(
            core.top_level_compact_tier1_for(retained.as_ref())
                .is_some()
        );
        let (_, restored_widths) = core
            .entry_frame_widths
            .as_ref()
            .expect("outer frame widths");
        assert!(Arc::ptr_eq(restored_widths, &widths));
    }
}

#[test]
fn a_verified_loaded_module_gets_windows_of_its_own_width_bd_agwxo() {
    let mut module = test_module_with_functions(
        vec![
            Ir3Instruction::LoadInt { dst: 1, value: 7 },
            Ir3Instruction::Return { value: 1 },
        ],
        vec![Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 2,
            name: Some("method".to_owned()),
            is_generator: false,
            rest_param_index: None,
        }],
    );
    module.header.source_label = "/pkg/method.js".to_owned();
    for config in [test_quickjs_config(), test_v8_config()] {
        let mut core = InterpreterCore::new(config, "retained-frame");
        let width = core.config.max_registers as usize;
        core.ensure_module_record(&module, &module.header.source_label)
            .unwrap();
        let owner = core.module_state.modules[&module.header.source_label]
            .compiled_module
            .clone()
            .unwrap();
        core.write_reg_with_label(1, Value::str("caller"), Label::Secret)
            .unwrap();
        core.sync_estimated_memory_bytes().unwrap();
        // From the frame at base 0, which holds a full window.
        let enter_first = |core: &mut InterpreterCore, module: &Ir3Module, expected: usize| {
            (core.register_base, core.register_width) = (0, width);
            core.enter_stacked_register_frame_for_function(module, None, 0)
                .unwrap();
            assert_eq!((core.register_base, core.register_width), (width, expected));
            assert_eq!(core.register_dirty_end, width + expected);
        };
        enter_first(&mut core, &owner, 2);
        assert_eq!(core.registers.len(), width * 2);
        assert_eq!(core.register_labels.len(), width * 2);
        core.write_reg_with_label(1, Value::str("child"), Label::Secret)
            .unwrap();
        core.enter_stacked_register_frame_for_function(&owner, None, 0)
            .unwrap();
        assert_eq!((core.register_base, core.register_width), (width + 2, 2));
        assert_eq!(core.registers[width + 1], Value::str("child"));
        assert_eq!(core.register_labels[width + 1], Label::Secret);
        core.write_reg_with_label(0, Value::str("grandchild"), Label::TopSecret)
            .unwrap();
        let seed = core.capture_execution_seed().unwrap();
        enter_first(&mut core, &owner, 2);
        assert_eq!(core.registers.len(), width * 2 + 2);
        assert_eq!(core.register_labels.len(), width * 2 + 2);
        assert_eq!(core.registers[1], Value::str("caller"));
        assert_eq!(core.register_labels[1], Label::Secret);
        assert!(
            core.registers[width..]
                .iter()
                .all(|v| matches!(v, Value::Undefined))
        );
        assert!(core.register_labels.is_range_public(width..width * 2 + 2));
        seed.inspect(|saved| match saved {
            ExecutionSeed::Materialized { registers, .. } => {
                assert_eq!(registers[width + 2], Value::str("grandchild"));
            }
            ExecutionSeed::Lazy { .. } => panic!("a clear must capture its preimage"),
        });
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        assert_eq!(core.module_state.frame_checks.len(), 1);
        // Even a byte-identical copy at a different address has no proof.
        enter_first(&mut core, &module, width);
        // Replace the retained program while the original is still live.
        // The name and descriptor stay identical but a target escapes.
        let mut changed = module.clone();
        changed.instructions[0] = Ir3Instruction::Jump { target: 2 };
        let changed = Arc::new(changed);
        core.module_state
            .modules
            .get_mut(&module.header.source_label)
            .unwrap()
            .compiled_module = Some(Arc::clone(&changed));
        enter_first(&mut core, &changed, width);
        assert_eq!(core.module_state.frame_checks.len(), 2);
        core.reset_repeat_execution_state().unwrap();
        assert!(core.module_state.frame_checks.is_empty());
    }
}

/// bd-8zkkq: loading a module raises the window only where the host said so,
/// charges the carriers as `reserve_eval_register_capacity` does for the
/// entry, and leaves the limits alone when it cannot.
#[test]
fn a_wide_module_raises_the_register_window_within_the_memory_budget_bd_8zkkq() {
    let module_of = |frame_size| {
        test_module_with_functions(
            vec![Ir3Instruction::Halt],
            vec![Ir3FunctionDesc {
                entry: 0,
                arity: 0,
                frame_size,
                name: Some("wide".to_owned()),
                is_generator: false,
                rest_param_index: None,
            }],
        )
    };
    let limits = |core: &InterpreterCore| {
        (
            core.config.max_registers,
            core.config.max_total_memory_bytes,
        )
    };
    let core_with = |sized: bool| {
        let mut config = test_quickjs_config();
        config.size_registers_for_modules = sized;
        InterpreterCore::new(config, "wide-module")
    };

    let mut fixed = core_with(false);
    let configured = limits(&fixed);
    fixed.widen_register_window(&module_of(300)).unwrap();
    assert_eq!(limits(&fixed), configured);

    let mut core = core_with(true);
    core.widen_register_window(&module_of(256)).unwrap();
    assert_eq!(limits(&core), configured);
    let mut expected = core.config.clone();
    crate::reserve_eval_register_capacity(&mut expected, 300).unwrap();
    core.widen_register_window(&module_of(300)).unwrap();
    assert_eq!(core.config, expected);
    assert!(limits(&core).1 < configured.1);
    core.widen_register_window(&module_of(280)).unwrap();
    assert_eq!(core.config, expected, "a narrower module changes nothing");

    // Arguments past the frame are found from the end of the window.
    let depth = core.install_argument_overflow(vec![Value::Int(1)], vec![Label::Public], 0);
    core.widen_register_window(&module_of(400)).unwrap();
    assert_eq!(core.config, expected);
    assert_eq!(core.read_reg(300).unwrap(), Value::Int(1));
    core.restore_argument_overflow(depth);
    core.widen_register_window(&module_of(400)).unwrap();
    assert_eq!(core.config.max_registers, 400);

    // The reservation fits the budget, but not beside what is in use.
    let mut full = core_with(true);
    let mut reserved = full.config.clone();
    crate::reserve_eval_register_capacity(&mut reserved, 300).unwrap();
    let reservation = configured.1 - reserved.max_total_memory_bytes;
    full.config.max_total_memory_bytes = full.estimated_memory_bytes + reservation - 1;
    let before = limits(&full);
    assert!(matches!(
        full.widen_register_window(&module_of(300)),
        Err(InterpreterError::MemoryBudgetExceeded { .. })
    ));
    assert_eq!(limits(&full), before);
}

#[test]
fn only_the_exact_retained_owner_inherits_plan_and_frame_widths() {
    let module = test_module_with_functions(
        vec![
            Ir3Instruction::LoadInt { dst: 0, value: 7 },
            Ir3Instruction::Halt,
        ],
        vec![Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 1,
            name: Some("owner".to_string()),
            is_generator: false,
            rest_param_index: None,
        }],
    );
    let plan = CompactTier1Program::compile(&module).expect("identity fixture plan");
    let retained = Arc::new(module.clone());
    let identity = EntryModuleIdentity::new(&module, Some(retained.clone()));
    assert!(identity.matches(&module));
    assert!(identity.matches(retained.as_ref()));
    assert!(!identity.matches(&module.clone()));

    let mut changed_rest = module.clone();
    changed_rest.function_table[0].rest_param_index = Some(0);
    let changed_rest = Arc::new(changed_rest);
    let rejected = EntryModuleIdentity::new(&module, Some(changed_rest.clone()));
    assert!(rejected.retained_module.is_none());
    assert!(!rejected.matches(changed_rest.as_ref()));

    for label in ["/compact/imported.mjs", "generated:Function", "test"] {
        let mut foreign = module.clone();
        foreign.header.source_label = label.to_string();
        foreign.instructions[0] = Ir3Instruction::LoadInt { dst: 0, value: 99 };
        assert_eq!(foreign.instructions.len(), module.instructions.len());
        let foreign = Arc::new(foreign);
        let rejected = EntryModuleIdentity::new(&module, Some(foreign.clone()));
        assert!(rejected.retained_module.is_none());
        let mut core = quickjs_test_core();
        core.top_level_compact_tier1 = Some((identity.clone(), Arc::new(plan.clone())));
        core.entry_frame_widths = Some((identity.clone(), Arc::from([1])));
        assert_eq!(core.entry_frame_width(retained.as_ref(), 0), Some(1));
        assert_eq!(core.entry_frame_width(foreign.as_ref(), 0), None);
        assert_eq!(
            core.run_loop_labeled(foreign.as_ref()),
            Err(InterpreterError::Halted),
            "foreign module must dispatch its own IR to Halt"
        );
        assert_eq!(
            core.read_reg(0).expect("foreign halt result"),
            Value::Int(99)
        );
        assert_eq!(core.tier_i_instructions_executed, 0);
    }
}

#[test]
fn native_callback_plan_is_bound_to_one_retained_allocation() {
    let owner = Arc::new(lower_entry("const x = 1; x + 2;", ParseGoal::Script, false));
    let same_ir = Arc::new(owner.as_ref().clone());
    let mut state = ModuleState::new();
    state.register_native_callbacks(&owner, owner.content_hash());
    state.register_native_callbacks(&owner, owner.content_hash());
    assert_eq!(state.native_callbacks.len(), 1);
    let candidate = &state.native_callbacks[0];
    for _ in 0..RetainedCallbackPlan::NATIVE_WARMUP {
        assert!(candidate.for_owner(&same_ir).is_none());
        assert!(candidate.for_owner(&owner).is_none());
    }
    let plan = candidate.for_owner(&owner).expect("hot owner built a plan");
    plan.validate_module(&owner).unwrap();
    assert!(Arc::ptr_eq(&plan, &candidate.for_owner(&owner).unwrap()));
    assert!(candidate.for_owner(&same_ir).is_none());
    drop(owner);
    assert!(candidate.owner.upgrade().is_none());
    state.register_native_callbacks(&same_ir, same_ir.content_hash());
    assert_eq!(state.native_callbacks.len(), 1);
    assert!(state.native_callbacks[0].for_owner(&same_ir).is_none());
}

#[test]
fn native_stream_prefix_keeps_hidden_state_labels_and_checks_each_live_descriptor() {
    let module = lower_entry(
        "const name = 'node:stream';
         const streams = require(name);
         const input = new streams.Readable({ encoding: 'utf8', read() {} });
         input.push('A😀bcdefghijklmnop');
         input.push(null);
         input.read(1);
         module.exports = input._readableState;",
        ParseGoal::Script,
        true,
    );
    let mut config = test_quickjs_config();
    config.commonjs_entry = true;
    config.instruction_budget = 1_000_000;
    crate::reserve_eval_register_capacity(
        &mut config,
        module
            .function_table
            .iter()
            .map(|f| f.frame_size)
            .max()
            .unwrap_or(0),
    )
    .unwrap();
    let mut core = InterpreterCore::new(config, "prefix-label");
    // A CommonJS entry discards its completion. Inspect the same live
    // export a subsequent require would see, without re-running the body.
    assert_eq!(core.execute(&module).unwrap().value, Value::Undefined);
    let entry = &core.module_state.modules[&module.header.source_label];
    let Some(Value::Object(state)) = entry.exports.get(&JsString::from("default")).cloned() else {
        panic!("missing readable state");
    };
    let get = |core: &InterpreterCore, id: ObjectId, key: &str| {
        core.heap
            .get(id.0 as usize)
            .unwrap()
            .properties
            .get_value(key)
            .unwrap()
    };
    let Value::Object(buffer) = get(&core, state, "buffer") else {
        panic!("missing queue");
    };
    let prototype = core.heap.get(buffer.0 as usize).unwrap().prototype.unwrap();
    let consume = get(&core, prototype, "consume");
    core.set_reg(0, Value::Object(state));
    core.set_reg(1, Value::Int(2));
    core.set_reg(2, consume.clone());
    core.set_own_property_label(buffer, "single", &Label::Secret)
        .unwrap();
    let run = |core: &mut InterpreterCore| {
        core.dispatch_builtin_hostcall(
            "builtin:StreamReadPrefix",
            RegRange { start: 0, count: 3 },
            Some(&module),
        )
    };
    let initial = core.instructions_executed;
    let budget = core.config.instruction_budget;
    core.config.instruction_budget = initial + 1;
    assert!(matches!(
        run(&mut core),
        Err(InterpreterError::BudgetExhausted { .. })
    ));
    core.config.instruction_budget = budget;
    let token = CancellationToken::new();
    token.cancel();
    core.config.cancellation_token = Some(token);
    assert_eq!(run(&mut core), Err(InterpreterError::Cancelled));
    core.config.cancellation_token = None;
    assert_eq!(get(&core, state, "length"), Value::Int(17));
    assert_eq!(get(&core, buffer, "offset"), Value::Int(1));
    assert_eq!(run(&mut core).unwrap(), Value::str("😀"));
    assert_eq!(get(&core, buffer, "offset"), Value::Int(3));
    assert_eq!(get(&core, state, "length"), Value::Int(15));
    assert!(core.own_property_label(state, "length") >= Label::Secret);
    assert!(core.own_property_label(buffer, "offset") >= Label::Secret);
    assert!(
        core.pending_hostcall_result_label
            .as_ref()
            .is_some_and(|label| *label >= Label::Secret)
    );
    assert!(core.active_inline_callback_context_label.is_none());
    // Both an intervening replacement and a shadowing own method must miss.
    core.set_object_property(prototype, "consume".into(), Value::Undefined)
        .unwrap();
    let witness = core.nondeterminism_trace.deterministic_witness;
    assert_eq!(run(&mut core).unwrap(), Value::Undefined);
    core.set_object_property(prototype, "consume".into(), consume.clone())
        .unwrap();
    core.set_object_property(buffer, "consume".into(), consume)
        .unwrap();
    assert_eq!(run(&mut core).unwrap(), Value::Undefined);
    assert_eq!(core.nondeterminism_trace.deterministic_witness, witness);
    assert_eq!(get(&core, state, "length"), Value::Int(15));
    assert_eq!(get(&core, buffer, "offset"), Value::Int(3));
}

#[test]
fn native_stream_byte_prefix_aliases_the_live_view_and_yields_to_an_inherited_accessor() {
    use crate::runtime_config::NodeBuiltinTarget;
    let module = lower_entry(
        r#"
const name = 'node:stream';
const streams = require(name);
const input = new streams.Readable({read() {}});
const bytes = Buffer.from('0abcdefghijk!');
input.push(bytes.subarray(1,12));
input.push(null);
input.read(1);
const bc = input.read(2);
bc[1] = 89;
bytes[4] = 90;
const proto = Buffer.prototype;
let hits = 0;
const src = Object.getPrototypeOf(Uint8Array.prototype);
const getter = Object.getOwnPropertyDescriptor(src, 'byteOffset').get;
Object.defineProperty(proto, 'byteOffset', {configurable:true, get() {
    ++hits;
    return getter.call(this);
}});
const d = input.read(1);
delete proto.byteOffset;
const ef = input.read(2);
const tail = input.read();
console.log(hits, String(bc), String(d), String(ef), String(tail), String(bytes), ef.buffer === bytes.buffer, ef.byteOffset - bytes.byteOffset);
input.destroy();
"#,
        ParseGoal::Script,
        true,
    );
    let plan = CompactTier1Program::compile(&module).unwrap();
    for version in [
        NodeBuiltinTarget::Node22,
        NodeBuiltinTarget::Node24,
        NodeBuiltinTarget::Node26,
    ] {
        for mut config in [test_quickjs_config(), test_v8_config()] {
            config.commonjs_entry = true;
            config.node_builtins = version;
            config.instruction_budget = 1_000_000;
            let required = module
                .function_table
                .iter()
                .map(|f| f.frame_size)
                .max()
                .unwrap_or(0);
            crate::reserve_eval_register_capacity(&mut config, required).unwrap();
            let mut compact = InterpreterCore::new(config.clone(), "stream-bytes");
            let mut reference = InterpreterCore::new(config, "stream-bytes");
            let prefixes =
                || core_streams_and_ifc::READABLE_PREFIXES.with(|count| count.replace(0));
            prefixes();
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .unwrap();
            assert_eq!(prefixes(), 2, "{version:?} compact");
            let expected = reference.execute(&module).unwrap();
            assert_eq!(prefixes(), 2, "{version:?} reference");
            assert_execution_semantics_equal(&actual, &expected);
            assert_eq!(actual.console_output.len(), 1);
            assert_eq!(
                actual.console_output[0].message,
                "2 bY Z ef ghijk 0abYZefghijk! true 5"
            );
        }
    }
}

#[test]
fn native_stream_prefix_keeps_real_tripwire_samples_in_call_and_allocation_order() {
    use crate::expected_loss_selector::LossMatrix;
    use crate::guardplane_adapter::{GuardplaneAdapter, GuardplaneExtensionContext};
    use crate::runtime_config::{NodeBuiltinTarget, RuntimeConfig};
    use crate::security_epoch::SecurityEpoch;

    // Shadowing consume with the very same function forces the ordinary
    // path without changing its call arguments or creating another object.
    // 768 reads cross two call samples and an allocation sample.
    for (encoding, chunk) in [
        ("encoding:'utf8',", "'ab'.repeat(2048)"),
        ("", "Buffer.from('ab'.repeat(2048))"),
    ] {
        let run = |shadow: bool, compact: bool| {
            let assignment = if shadow {
                "queue.consume = queue.consume;"
            } else {
                ""
            };
            let src = format!(
                "const name='node:stream';
                 const streams=require(name);
                 const input=new streams.Readable({{{encoding}read(){{}}}});
                 input.push({chunk});
                 input.push(null);
                 const queue=input._readableState.buffer;
                 {assignment}
                 let n=0;
                 while(n<768){{n+=input.read(1).length;}}
                 console.log(n, input.readableLength, String(input.read(2)));
                 input.destroy();"
            );
            let module = lower_entry(&src, ParseGoal::Script, true);
            let plan = CompactTier1Program::compile(&module).unwrap();
            let mut config = test_quickjs_config();
            config.commonjs_entry = true;
            config.node_builtins = NodeBuiltinTarget::Node26;
            config.instruction_budget = 1_000_000;
            crate::reserve_eval_register_capacity(
                &mut config,
                module
                    .function_table
                    .iter()
                    .map(|f| f.frame_size)
                    .max()
                    .unwrap_or(0),
            )
            .unwrap();
            let hook = Arc::new(GuardplaneAdapter::budgeted_tripwires_from_runtime_config(
                GuardplaneExtensionContext::new("ext:read", Default::default(), Default::default()),
                LossMatrix::balanced(),
                &RuntimeConfig::default(),
                SecurityEpoch::from_raw(1),
            ));
            let mut core = InterpreterCore::new(config, "stream-sampling");
            core.set_hook(hook.clone());
            let prefixes = || core_streams_and_ifc::READABLE_PREFIXES.with(|n| n.replace(0));
            prefixes();
            let execution = core
                .execute_with_trace_handoff(
                    &module,
                    compact.then_some(&plan),
                    TraceHandoff::RetainInCore,
                )
                .unwrap();
            let hits = prefixes();
            assert_eq!(execution.console_output[0].message, "768 3328 ab");
            if shadow {
                assert_eq!(hits, 0);
            } else {
                assert!(hits > 700 && hits < 768, "{chunk}: {hits} native reads");
            }
            let stats = hook.tripwire_stats().unwrap();
            assert!(stats.calls > 2048 && stats.allocations > 1024, "{stats:?}");
            let observed: Vec<_> = hook
                .decision_records()
                .into_iter()
                .map(|r| (r.operation, r.action))
                .collect();
            (execution, hits, stats, observed)
        };
        let (fast, hits, stats, observed) = run(false, true);
        let (reference, other_hits, other_stats, other_observed) = run(false, false);
        assert_execution_semantics_equal(&fast, &reference);
        assert_eq!(hits, other_hits);
        assert_eq!(stats, other_stats);
        assert_eq!(observed, other_observed);
        let (ordinary, _, ordinary_stats, ordinary_observed) = run(true, false);
        assert_eq!(ordinary_stats, stats);
        assert_eq!(ordinary_observed, observed);
        assert!(fast.instructions_executed < ordinary.instructions_executed);
    }
}

#[test]
fn native_stream_callbacks_use_their_own_plan_and_match_reference_exits() {
    // A token cancelled before require() can be observed while creating
    // the stream. To test a *hot* exit, also cancel from the first guest
    // call past the chosen tick, with a poll on the next dispatch.
    struct CancelDuringRead {
        token: CancellationToken,
        after: u64,
        requested: Mutex<Option<u64>>,
    }

    impl InterpreterHook for CancelDuringRead {
        fn instruction_hooks_enabled(&self) -> bool {
            false
        }
        fn call_hooks_enabled(&self) -> bool {
            true
        }
        fn pre_call(&self, ctx: &HookContext, _: &FunctionRef, _: &[Value]) -> HookAction {
            if ctx.instruction_count >= self.after && !self.token.is_cancelled() {
                *self.requested.lock().unwrap() = Some(ctx.instruction_count);
                self.token.cancel();
            }
            HookAction::Allow
        }
        fn pre_property_access(
            &self,
            _: &HookContext,
            _: &ObjectRef,
            _: &PropertyKey,
        ) -> HookAction {
            unreachable!("property hooks disabled")
        }
        fn pre_allocation(&self, _: &HookContext, _: AllocKind, _: usize) -> HookAction {
            unreachable!("allocation hooks disabled")
        }
        fn pre_import(&self, _: &HookContext, _: &str) -> HookAction {
            HookAction::Allow
        }
    }

    // The entry is straight-line and defines no repeated loop. More compact
    // steps than entry IPs must come from the retained methods themselves.
    let source = format!(
        "const name = 'node:stream';
         const streams = require(name);
         const input = new streams.Readable({{ encoding: 'utf8', read() {{}} }});
         input.push('ab'.repeat(65));
         input.push(null);
         {}
         console.log(input.readableLength, input.read(2));
         input.destroy();",
        "input.read(1);\n".repeat(96)
    );
    let module = lower_entry(&source, ParseGoal::Script, true);
    let plan = CompactTier1Program::compile(&module).unwrap();
    for mut config in [test_quickjs_config(), test_v8_config()] {
        config.commonjs_entry = true;
        config.instruction_budget = 1_000_000;
        let required = module
            .function_table
            .iter()
            .map(|f| f.frame_size)
            .max()
            .unwrap_or(0);
        crate::reserve_eval_register_capacity(&mut config, required).unwrap();
        let pair = |config: &InterpreterConfig| {
            let make = || InterpreterCore::new(config.clone(), "compact-native");
            (make(), make())
        };
        let (mut compact, mut reference) = pair(&config);
        core_streams_and_ifc::READABLE_PREFIXES.with(|count| count.set(0));
        let actual = compact
            .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
            .expect("compact stream callbacks");
        let prefixes = core_streams_and_ifc::READABLE_PREFIXES.with(|count| count.replace(0));
        assert!(prefixes > 60, "only {prefixes} native prefixes");
        let expected = reference
            .execute(&module)
            .expect("reference stream callbacks");
        assert_eq!(
            core_streams_and_ifc::READABLE_PREFIXES.with(|count| count.replace(0)),
            prefixes
        );
        assert_execution_semantics_equal(&actual, &expected);
        assert_eq!(actual.console_output[0].message, "34 ab");
        assert_eq!(expected.tier_i_instructions_executed, 0);
        assert!(actual.tier_i_instructions_executed > module.instructions.len() as u64);
        assert!(compact.module_state.native_callbacks.iter().any(|entry| {
            entry.program.get().is_some_and(Option::is_some)
                && entry.owner.upgrade().is_some_and(|owner| {
                    owner.header.source_label == "\0franken-engine/native-stream"
                })
        }));
        assert_eq!(
            compact.estimated_memory_bytes(),
            reference.estimated_memory_bytes()
        );
        assert_scope_restored(&compact);
        let repeated = compact.execute(&module).expect("forced reference repeat");
        assert_eq!(repeated.tier_i_instructions_executed, 0);
        assert_execution_semantics_equal(&repeated, &expected);
        assert!(
            compact
                .module_state
                .native_callbacks
                .iter()
                .all(|entry| entry.program.get().is_none())
        );

        let cut = expected.instructions_executed * 3 / 4;
        for cancel in [false, true] {
            let mut limits = config.clone();
            if cancel {
                let token = CancellationToken::new();
                token.cancel();
                limits.checkpoint_density = 1;
                limits.cancellation_token = Some(token);
            } else {
                limits.instruction_budget = cut;
            }
            let (mut compact, mut reference) = pair(&limits);
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .expect_err("compact partial exit");
            let expected = reference
                .execute(&module)
                .expect_err("reference partial exit");
            assert_eq!(actual, expected);
            if cancel {
                assert_eq!(actual, InterpreterError::Cancelled);
                assert_eq!(compact.instructions_executed, 1);
                assert_eq!(compact.tier_i_instructions_executed, 0);
            } else {
                assert_eq!(
                    actual,
                    InterpreterError::BudgetExhausted {
                        executed: cut,
                        budget: cut
                    }
                );
                assert!(
                    compact.tier_i_instructions_executed > module.instructions.len() as u64,
                    "hot budget exit at {cut}: {} compact ticks, {} entry IPs",
                    compact.tier_i_instructions_executed,
                    module.instructions.len()
                );
                assert_eq!(compact.instructions_executed, cut);
            }
            assert_eq!(
                compact.instructions_executed,
                reference.instructions_executed
            );
            assert_eq!(compact.nondeterminism_trace, reference.nondeterminism_trace);
            assert_eq!(compact.witness_events, reference.witness_events);
            assert_scope_restored(&compact);
        }

        let run_cancelled = |program: Option<&CompactTier1Program>| {
            let hook = Arc::new(CancelDuringRead {
                token: CancellationToken::new(),
                after: cut,
                requested: Mutex::new(None),
            });
            let mut limits = config.clone();
            limits.checkpoint_density = 1;
            limits.cancellation_token = Some(hook.token.clone());
            let mut core = InterpreterCore::new(limits, "compact-native");
            core.set_hook(hook.clone());
            core_streams_and_ifc::READABLE_PREFIXES.with(|count| count.set(0));
            let error = core
                .execute_with_trace_handoff(&module, program, TraceHandoff::RetainInCore)
                .expect_err("late stream cancellation");
            assert_eq!(
                core_streams_and_ifc::READABLE_PREFIXES.with(|count| count.get()),
                0
            );
            assert_eq!(error, InterpreterError::Cancelled);
            let tick = hook.requested.lock().unwrap().expect("observed a hot call");
            assert!(tick >= cut && tick < expected.instructions_executed);
            assert_eq!(core.instructions_executed, tick + 1);
            assert_scope_restored(&core);
            core
        };
        let compact = run_cancelled(Some(&plan));
        let reference = run_cancelled(None);
        assert!(compact.tier_i_instructions_executed > module.instructions.len() as u64);
        assert_eq!(reference.tier_i_instructions_executed, 0);
        assert_eq!(
            compact.instructions_executed,
            reference.instructions_executed
        );
        assert_eq!(compact.nondeterminism_trace, reference.nondeterminism_trace);
        assert_eq!(compact.witness_events, reference.witness_events);
    }
}

#[test]
fn imported_loop_candidates_are_bounded_by_live_owners_and_combined_table_size() {
    let straight = Arc::new(lower_entry("const n = 3; n + 4;", ParseGoal::Script, false));
    let looping = lower_entry(
        "function count(n) { while (n > 0) n--; return n; }",
        ParseGoal::Script,
        false,
    );
    let mut state = ModuleState::new();
    state.register_imported_loops(&straight, straight.content_hash());
    assert!(state.imported_loops.is_empty());
    let owners: Vec<_> = (0..9).map(|_| Arc::new(looping.clone())).collect();
    for owner in &owners {
        state.register_imported_loops(owner, looping.content_hash());
        state.register_imported_loops(owner, looping.content_hash());
    }
    assert_eq!(state.imported_loops.len(), 8);
    assert!(state.imported_loops.iter().all(|candidate| {
        candidate.for_owner(&owners[8]).is_none() && candidate.program.get().is_none()
    }));
    drop(owners);
    let small = Arc::new(looping.clone());
    let mut full = looping;
    full.instructions
        .resize(8192 - full.function_table.len(), Ir3Instruction::Halt);
    let full = Arc::new(full);
    state.register_imported_loops(&full, full.content_hash());
    state.register_imported_loops(&small, small.content_hash());
    assert_eq!(state.imported_loops.len(), 1);
    assert!(std::ptr::eq(
        state.imported_loops[0].owner.as_ptr(),
        Arc::as_ptr(&full)
    ));
    drop(full);
    state.register_imported_loops(&small, small.content_hash());
    assert_eq!(state.imported_loops.len(), 1);
    assert!(state.imported_loops[0].for_owner(&small).is_some());

    // One row over budget gets no table, even when it is alone. Verification
    // is per allocation and cannot authorize a different owner or digest.
    let mut large = small.as_ref().clone();
    large
        .instructions
        .resize(8193 - large.function_table.len(), Ir3Instruction::Halt);
    let large = Arc::new(large);
    let other = Arc::new(large.as_ref().clone());
    state.register_imported_loops(&large, large.content_hash());
    state.register_imported_loops(&other, small.content_hash());
    let candidate = &state.imported_loops[1];
    assert!(candidate.for_owner(&large).is_none());
    assert!(!candidate.verified_on_demand(&other));
    assert!(candidate.on_demand.as_ref().unwrap().get().is_none());
    assert!(candidate.verified_on_demand(&large));
    assert!(!candidate.verified_on_demand(&other));
    assert!(!state.imported_loops[2].verified_on_demand(&other));
    assert!(candidate.program.get().is_none());
    assert!(state.imported_loops[0].for_owner(&small).is_some());
}

#[test]
fn isolated_imported_loop_retains_secret_context_and_defers_to_observers() {
    let mut owner = test_module_with_functions(
        vec![
            Ir3Instruction::LoadInt { dst: 0, value: 0 },
            Ir3Instruction::LoadInt { dst: 1, value: 1 },
            Ir3Instruction::LoadInt { dst: 2, value: 37 },
            Ir3Instruction::Add {
                dst: 0,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Lt {
                dst: 3,
                lhs: 0,
                rhs: 2,
            },
            Ir3Instruction::JumpIf { cond: 3, target: 3 },
            Ir3Instruction::Return { value: 0 },
        ],
        vec![Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 4,
            name: Some("count".to_string()),
            is_generator: false,
            rest_param_index: None,
        }],
    );
    owner.header.source_label = "/compact/count.mjs".to_string();
    check_imported_loop_context(&owner, false);
    owner.instructions.resize(8193, Ir3Instruction::Halt);
    check_imported_loop_context(&owner, true);
}

fn check_imported_loop_context(owner: &Ir3Module, on_demand: bool) {
    let caller = lower_entry("const n = 4; n + 1;", ParseGoal::Script, false);
    let entry = CompactTier1Program::compile(&caller).unwrap();
    let invoke = |core: &mut InterpreterCore| {
        core.ensure_module_record(owner, &owner.header.source_label)
            .unwrap();
        let retained = core.module_state.modules[&owner.header.source_label]
            .compiled_module
            .clone()
            .unwrap();
        core.module_state
            .register_imported_loops(&retained, retained.content_hash());
        core.closures.push(ClosureValue {
            function_index: 0,
            captured_env: core.scope_chain.snapshot(),
        });
        core.closure_module_origins
            .insert(0, owner.header.source_label.clone());
        core.active_inline_callback_context_label = Some(Label::Secret);
        core.invoke_inline_method_call_with_labels(
            Some(&caller),
            Value::Closure(0),
            Value::Undefined,
            vec![],
            None,
            IsolatedCallLabels {
                receiver: Label::Public,
                arguments: IsolatedArgumentLabels::Public,
            },
        )
        .unwrap()
    };
    let mut reference = quickjs_test_core();
    let expected = invoke(&mut reference);
    assert_eq!(expected, (Value::Int(37), Label::Secret));
    for (profile, capture) in [(false, false), (true, false), (false, true)] {
        let mut compact = quickjs_test_core();
        compact.top_level_compact_tier1 = Some((
            EntryModuleIdentity::new(&caller, None),
            Arc::new(entry.clone()),
        ));
        if profile {
            compact.profiling_data = Some(crate::profiling::Profiler::new(Default::default()));
        }
        if capture {
            compact.arm_state_capture_at_tick(10_000);
        }
        assert_eq!(invoke(&mut compact), expected);
        assert_eq!(
            compact.instructions_executed,
            reference.instructions_executed
        );
        assert_eq!(compact.witness_events, reference.witness_events);
        assert_eq!(compact.nondeterminism_trace, reference.nondeterminism_trace);
        let candidate = &compact.module_state.imported_loops[0];
        let cached = candidate.program.get();
        assert_eq!(candidate.on_demand.is_some(), on_demand);
        let verified = candidate
            .on_demand
            .as_ref()
            .and_then(std::cell::OnceCell::get);
        if profile || capture {
            assert!(cached.is_none());
            assert!(verified.is_none());
            assert_eq!(compact.tier_i_instructions_executed, 0);
        } else if on_demand {
            assert!(cached.is_none());
            assert_eq!(verified, Some(&true));
            assert!(compact.tier_i_instructions_executed > 0);
        } else {
            assert!(cached.is_some_and(Option::is_some));
        }
    }
}

#[test]
fn frozen_program_calls_reach_the_compact_executor_bd_x1sch() {
    use crate::module_resolver::{AllowAllPolicy, DeterministicModuleResolver, ModuleDefinition};

    let source = "const math = require('./math.cjs');
        let sum = 0;
        for (let i = 0; i < 512; i++) sum = math.add(sum, i);
        console.log(sum);";
    let entry = "/compact/entry.js";
    let path = "/compact/math.cjs";
    let module = lower_entry(source, ParseGoal::Script, true);
    let plan = CompactTier1Program::compile(&module).unwrap();
    let mut registry = DeterministicModuleResolver::new("/compact");
    for (id, text) in [
        (entry, source),
        (path, "exports.add = function(a, b) { return a + b; };"),
    ] {
        registry
            .register_workspace_module(id, ModuleDefinition::new(ModuleSyntax::CommonJs, text))
            .unwrap();
    }
    let resolver =
        ExecutionModuleResolver::new(entry, Arc::new(registry), Arc::new(AllowAllPolicy));
    for mut config in [test_quickjs_config(), test_v8_config()] {
        config.commonjs_entry = true;
        config
            .granted_capabilities
            .remove(&RuntimeCapability::FsWrite);
        config
            .granted_capabilities
            .remove(&RuntimeCapability::ProcessSpawn);
        let run = |resolver, plan| {
            let mut core = InterpreterCore::new(config.clone(), "frozen-call");
            core.module_resolver = Some(InstalledModuleResolver {
                resolver,
                entry_hash: ContentHash::compute(source.as_bytes()),
                context: ResolutionContext::new("loop", "loop", "loop"),
            });
            core.execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                .expect("cross-module loop")
        };
        let frozen = resolver
            .clone()
            .with_frozen_program_code(BTreeSet::from([path.to_owned()]));
        let reference = run(frozen.clone(), None);
        let public = run(frozen, Some(&plan));
        let host = run(resolver.clone(), Some(&plan));
        assert_execution_semantics_equal(&public, &reference);
        assert_eq!(public.console_output[0].message, "130816");
        assert_eq!(host.console_output[0].message, "130816");
        assert_eq!(host.instructions_executed, public.instructions_executed);
        assert!(
            public.tier_i_instructions_executed > host.tier_i_instructions_executed + 512,
            "frozen {} vs host {}",
            public.tier_i_instructions_executed,
            host.tier_i_instructions_executed
        );
    }
}

#[test]
fn synchronous_imports_run_their_own_loop_plan_with_reference_effects_and_limits() {
    use crate::module_resolver::{AllowAllPolicy, DeterministicModuleResolver, ModuleDefinition};

    // Two calls into the same allocation. Exercise a non-ASCII string, an
    // inexact product beyond 2^53 and a fractional, runtime-provided factor.
    let body = r#"function tally(tags, count, factor) {
        let code = 679289;
        for (let group = 0; group < count; group++) {
            const text = tags + "/" + group;
            for (let i = 0; i < text.length; i++) {
                code = ((code ^ text.charCodeAt(i)) * factor) >>> 1;
            }
        }
        return code;
    }"#;
    let initialize = "let total = 0;
        for (let i = 0; i < 256; ++i) total += i;";
    for (commonjs, source, dependency, path, goal, syntax, output) in [
        (
            true,
            "const toolkit = require('./toolkit.cjs');
             const tally = toolkit.tally;
             console.log(toolkit.tally('résumé✓', 64, 16777619), tally('bytes', 16, 1.25));",
            format!("{body} exports.tally = tally;"),
            "/compact/toolkit.cjs",
            ParseGoal::Script,
            ModuleSyntax::CommonJs,
            "1529005900 26",
        ),
        (
            false,
            "import { tally } from './toolkit.mjs';
             console.log(tally('résumé✓', 64, 16777619), tally('bytes', 16, 1.25));",
            format!("export {body}"),
            "/compact/toolkit.mjs",
            ParseGoal::Module,
            ModuleSyntax::EsModule,
            "1529005900 26",
        ),
        (
            true,
            "const a = require('./toolkit.cjs'); const b = require('./toolkit.cjs');
             console.log(a === b, a.total + 1);",
            format!("{initialize} exports.total = total;"),
            "/compact/toolkit.cjs",
            ParseGoal::Script,
            ModuleSyntax::CommonJs,
            "true 32641",
        ),
        (
            false,
            "import * as a from './toolkit.mjs'; import * as b from './toolkit.mjs';
             console.log(a === b, a.total + 1);",
            format!("{initialize} export {{ total }};"),
            "/compact/toolkit.mjs",
            ParseGoal::Module,
            ModuleSyntax::EsModule,
            "true 32641",
        ),
    ] {
        let module = lower_entry(source, goal, commonjs);
        let plan = CompactTier1Program::compile(&module).expect("entry plan");
        let mut resolver = DeterministicModuleResolver::new("/compact");
        resolver
            .register_workspace_module("/compact/entry.js", ModuleDefinition::new(syntax, source))
            .unwrap();
        resolver
            .register_workspace_module(path, ModuleDefinition::new(syntax, dependency))
            .unwrap();
        let installed = InstalledModuleResolver {
            resolver: ExecutionModuleResolver::new(
                "/compact/entry.js",
                Arc::new(resolver),
                Arc::new(AllowAllPolicy),
            ),
            entry_hash: ContentHash::compute(source.as_bytes()),
            context: ResolutionContext::new("loop", "loop", "loop"),
        };
        let fresh = |config: &InterpreterConfig| {
            let mut core = InterpreterCore::new(config.clone(), "imported-loop");
            core.module_resolver = Some(installed.clone());
            core
        };
        let run = |core: &mut InterpreterCore| {
            core.execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
        };
        for mut config in [test_quickjs_config(), test_v8_config()] {
            config.commonjs_entry = commonjs;
            config.instruction_budget = 1_000_000;
            let mut reference = fresh(&config);
            let mut compact = fresh(&config);
            let expected = reference.execute(&module).expect("reference loop");
            let actual = run(&mut compact).expect("imported loop");
            assert_execution_semantics_equal(&actual, &expected);
            // Independent Node and Bun results, including the last rounding.
            assert_eq!(actual.console_output.len(), 1);
            assert_eq!(actual.console_output[0].message, output);
            assert_eq!(expected.tier_i_instructions_executed, 0);
            assert!(actual.tier_i_instructions_executed > module.instructions.len() as u64);
            assert_eq!(
                compact.estimated_memory_bytes(),
                reference.estimated_memory_bytes()
            );
            assert!(compact.module_state.native_callbacks.is_empty());
            assert_eq!(compact.module_state.imported_loops.len(), 1);
            let entry = &compact.module_state.imported_loops[0];
            let owner = entry.owner.upgrade().unwrap();
            let cached = entry.program.get().unwrap().as_ref().unwrap();
            assert!(Arc::ptr_eq(cached, &entry.for_owner(&owner).unwrap()));
            assert!(entry.for_owner(&owner.as_ref().clone()).is_none());
            assert_scope_restored(&compact);
            let repeat = compact.execute(&module).unwrap();
            assert_execution_semantics_equal(&repeat, &expected);
            assert_eq!(repeat.tier_i_instructions_executed, 0);
            assert!(compact.module_state.imported_loops.is_empty());

            let mut limits = config.clone();
            let cut = expected.instructions_executed / 2;
            limits.instruction_budget = cut;
            let mut partial = fresh(&limits);
            let mut baseline = fresh(&limits);
            let error = run(&mut partial).unwrap_err();
            assert_eq!(error, baseline.execute(&module).unwrap_err());
            assert_eq!(
                error,
                InterpreterError::BudgetExhausted {
                    executed: cut,
                    budget: cut
                }
            );
            assert!(partial.tier_i_instructions_executed > module.instructions.len() as u64);
            assert_eq!(
                partial.instructions_executed,
                baseline.instructions_executed
            );
            assert_eq!(partial.witness_events, baseline.witness_events);
            assert_eq!(partial.nondeterminism_trace, baseline.nondeterminism_trace);
            assert_scope_restored(&partial);

            let mut watched = fresh(&config);
            let mut baseline = fresh(&config);
            let observer = Arc::new(RecordingHook::allow_all());
            let expected_observer = Arc::new(RecordingHook::allow_all());
            watched.set_hook(observer.clone());
            baseline.set_hook(expected_observer.clone());
            let result = run(&mut watched).unwrap();
            assert_execution_semantics_equal(&result, &baseline.execute(&module).unwrap());
            let records = observer.records();
            assert!(!records.is_empty());
            assert_eq!(records, expected_observer.records());
            assert!(
                watched
                    .module_state
                    .imported_loops
                    .iter()
                    .all(|candidate| candidate.program.get().is_none())
            );
            assert_scope_restored(&watched);
        }
    }
}

#[test]
fn labeled_counted_loop_preserves_control_fuel_promotion_and_cancellation() {
    use crate::checkpoint::CancellationToken;
    use Ir3Instruction as I;

    let module = test_module(vec![
        I::Mul {
            dst: 4,
            lhs: 1,
            rhs: 1,
        },
        I::Add {
            dst: 0,
            lhs: 0,
            rhs: 4,
        },
        I::Inc { dst: 1, src: 1 },
        I::Lt {
            dst: 3,
            lhs: 1,
            rhs: 2,
        },
        I::JumpIf { cond: 3, target: 0 },
        I::Return { value: 0 },
    ]);
    let plan = CompactTier1Program::compile(&module).unwrap();
    // The branch depends on Internal data. An accumulator above the
    // control label must keep its stronger label through every iteration.
    for (budget, cancel_at, stronger) in (47..=62)
        .map(|cut| (cut, None, false))
        .chain((62..=68).map(|tick| (700, Some(tick), false)))
        .chain([(700, None, true), (700, None, false)])
    {
        let fresh = || {
            let mut core = quickjs_test_core();
            core.prepare_execution(&module).unwrap();
            core.config.instruction_budget = budget;
            core.jit_set_hot_threshold(17);
            if let Some(tick) = cancel_at {
                let token = CancellationToken::new();
                token.cancel();
                core.config.cancellation_token = Some(token);
                core.config.checkpoint_density = tick;
            }
            core.write_reg(0, Value::Int(0)).unwrap();
            core.write_reg(1, Value::Int(0)).unwrap();
            core.write_reg_with_label(2, Value::Int(128), Label::Internal)
                .unwrap();
            if stronger {
                core.set_register_label(0, Label::Secret).unwrap();
            }
            core
        };
        let mut baseline = fresh();
        let mut fast = fresh();
        let expected = baseline.run_loop_labeled_with_compact_tier1(&module, None);
        integer_loop::PUBLISHED_ITERATIONS.set(0);
        let actual = fast.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
        let trips = integer_loop::PUBLISHED_ITERATIONS.get();
        assert_eq!(actual, expected);
        assert_eq!(fast.instructions_executed, baseline.instructions_executed);
        assert_eq!(fast.ip, baseline.ip);
        assert_eq!(fast.registers.value, baseline.registers.value);
        assert_eq!(fast.register_labels, baseline.register_labels);
        assert_eq!(fast.pc_label_stack, baseline.pc_label_stack);
        assert_eq!(fast.run_label(), baseline.run_label());
        assert_eq!(fast.run_label(), &Label::Internal);
        assert_eq!(fast.seed_epoch, baseline.seed_epoch);
        assert_eq!(fast.register_dirty_end, baseline.register_dirty_end);
        assert_eq!(
            fast.jit_get_loop_iteration_count(4),
            baseline.jit_get_loop_iteration_count(4)
        );
        assert_eq!(fast.witness_events, baseline.witness_events);
        if let Some(tick) = cancel_at {
            assert_eq!(actual, Err(InterpreterError::Cancelled));
            assert_eq!(fast.instructions_executed, tick);
        } else if budget < 641 {
            assert_eq!(
                actual,
                Err(InterpreterError::BudgetExhausted {
                    executed: budget,
                    budget
                })
            );
        } else {
            let result = actual.unwrap();
            assert_eq!(result.value, Value::Int(690880));
            assert_eq!(fast.jit_get_loop_iteration_count(4), 127);
            assert!(fast.pc_label_stack.is_empty());
            if stronger {
                assert_eq!(result.label, Label::Secret);
                assert_eq!(trips, 0);
            } else {
                assert_eq!(result.label, Label::Internal);
                assert!(trips > 64);
            }
        }
    }
}

#[test]
fn public_backedge_batches_stable_data_labels_and_rechecks_the_tail() {
    use crate::checkpoint::CancellationToken;
    use Ir3Instruction as I;

    // r3 temporarily holds the product (possibly Secret), then a Public
    // Boolean. The instruction after the loop is part of the same block.
    let module = test_module(vec![
        I::Mul {
            dst: 3,
            lhs: 0,
            rhs: 5,
        },
        I::Add {
            dst: 0,
            lhs: 3,
            rhs: 1,
        },
        I::Inc { dst: 1, src: 1 },
        I::Lt {
            dst: 3,
            lhs: 1,
            rhs: 2,
        },
        I::JumpIf { cond: 3, target: 0 },
        I::Add {
            dst: 6,
            lhs: 0,
            rhs: 5,
        },
        I::Return { value: 6 },
    ]);
    let plan = CompactTier1Program::compile(&module).unwrap();
    for data in [
        Label::Public,
        Label::Internal,
        Label::Secret,
        Label::Custom {
            name: "private".into(),
            level: 2,
        },
    ] {
        for (budget, cancel_at) in (638..=642)
            .map(|budget| (budget, None))
            .chain((62..=68).map(|tick| (700, Some(tick))))
            .chain((638..=642).map(|tick| (700, Some(tick))))
        {
            let fresh = || {
                let mut core = quickjs_test_core();
                core.prepare_execution(&module).unwrap();
                core.config.instruction_budget = budget;
                core.jit_set_hot_threshold(17);
                if let Some(tick) = cancel_at {
                    let token = CancellationToken::new();
                    token.cancel();
                    core.config.cancellation_token = Some(token);
                    core.config.checkpoint_density = tick;
                }
                core.write_reg_with_label(0, Value::Int(7), data.clone())
                    .unwrap();
                core.write_reg(1, Value::Int(0)).unwrap();
                core.write_reg(2, Value::Int(128)).unwrap();
                // This slot is outside the loop's read and write sets.
                core.write_reg_with_label(4, Value::Int(9), Label::TopSecret)
                    .unwrap();
                core.write_reg(5, Value::Int(1)).unwrap();
                core
            };
            let mut reference = fresh();
            let mut fast = fresh();
            let expected = reference.run_loop_labeled_with_compact_tier1(&module, None);
            integer_loop::PUBLISHED_ITERATIONS.set(0);
            let actual = fast.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
            let trips = integer_loop::PUBLISHED_ITERATIONS.get();
            assert_eq!(actual, expected);
            assert_eq!(fast.instructions_executed, reference.instructions_executed);
            assert_eq!(fast.ip, reference.ip);
            assert_eq!(fast.registers.value, reference.registers.value);
            assert_eq!(fast.register_labels, reference.register_labels);
            assert_eq!(fast.pc_label_stack, reference.pc_label_stack);
            assert_eq!(fast.run_label(), reference.run_label());
            assert_eq!(
                fast.estimated_memory_bytes,
                reference.estimated_memory_bytes
            );
            assert_eq!(fast.seed_epoch, reference.seed_epoch);
            assert_eq!(fast.register_dirty_end, reference.register_dirty_end);
            assert_eq!(
                fast.jit_get_loop_iteration_count(4),
                reference.jit_get_loop_iteration_count(4)
            );
            assert_eq!(fast.witness_events, reference.witness_events);
            if let Some(tick) = cancel_at {
                assert_eq!(actual, Err(InterpreterError::Cancelled));
                assert_eq!(fast.instructions_executed, tick);
            } else if budget < 642 {
                assert_eq!(
                    actual,
                    Err(InterpreterError::BudgetExhausted {
                        executed: budget,
                        budget
                    })
                );
            } else {
                let result = actual.unwrap();
                assert_eq!(result.value, Value::Int(8136));
                assert_eq!(result.label, data);
                assert_eq!(fast.jit_get_loop_iteration_count(4), 127);
                assert_eq!(fast.get_register_label(3).unwrap(), &Label::Public);
                if matches!(data, Label::Custom { .. }) {
                    assert_eq!(trips, 0);
                } else {
                    assert!(trips > 64);
                    let expected_specializations = if data == Label::Public { 641 } else { 384 };
                    assert_eq!(
                        fast.tier_i_specialized_instructions_executed,
                        expected_specializations
                    );
                }
            }
        }
    }
}

#[test]
fn public_backedge_waits_for_labels_to_propagate_between_trips() {
    use Ir3Instruction as I;

    // A Secret input reaches r5 after one trip, r4 after two and r0
    // after three. Publishing from either earlier edge loses a label.
    let module = test_module(vec![
        I::Add {
            dst: 0,
            lhs: 0,
            rhs: 4,
        },
        I::Add {
            dst: 4,
            lhs: 4,
            rhs: 5,
        },
        I::Div {
            dst: 5,
            lhs: 6,
            rhs: 7,
        },
        I::Inc { dst: 1, src: 1 },
        I::Lt {
            dst: 3,
            lhs: 1,
            rhs: 2,
        },
        I::JumpIf { cond: 3, target: 0 },
        I::Return { value: 0 },
    ]);
    let plan = CompactTier1Program::compile(&module).unwrap();
    let mut core = quickjs_test_core();
    core.prepare_execution(&module).unwrap();
    core.jit_set_hot_threshold(1000);
    for reg in [0, 1, 4, 5] {
        core.write_reg(reg, Value::Int(0)).unwrap();
    }
    core.write_reg(2, Value::Int(128)).unwrap();
    core.write_reg_with_label(6, Value::Int(1), Label::Secret)
        .unwrap();
    core.write_reg(7, Value::Int(2)).unwrap();
    integer_loop::PUBLISHED_ITERATIONS.set(0);
    let result = core
        .run_loop_labeled_with_compact_tier1(&module, Some(&plan))
        .unwrap();
    // r0 adds half the integers from 1 through 126, all exact in binary64.
    assert_eq!(result.value, Value::Float(Float64::new(4000.5)));
    assert_eq!(result.label, Label::Secret);
    assert_eq!(core.instructions_executed, 128 * 6 + 1);
    assert_eq!(integer_loop::PUBLISHED_ITERATIONS.get(), 125);
}

#[test]
fn cold_exports_and_top_level_await_never_activate_an_initializer_plan() {
    use crate::module_resolver::{AllowAllPolicy, DeterministicModuleResolver, ModuleDefinition};

    let source = "import { result } from './foreign.mjs'; console.log(result);";
    let module = lower_entry(source, ParseGoal::Module, false);
    let plan = CompactTier1Program::compile(&module).unwrap();
    for dependency in [
        "export function unused() { let n = 0; while (n < 64) n++; return n; }
         export const result = 64;",
        "let n = 0; while (n < 64) n++; export const result = await Promise.resolve(n);",
    ] {
        let mut resolver = DeterministicModuleResolver::new("/compact");
        for (path, text) in [
            ("/compact/entry.js", source),
            ("/compact/foreign.mjs", dependency),
        ] {
            resolver
                .register_workspace_module(
                    path,
                    ModuleDefinition::new(ModuleSyntax::EsModule, text),
                )
                .unwrap();
        }
        let installed = InstalledModuleResolver {
            resolver: ExecutionModuleResolver::new(
                "/compact/entry.js",
                Arc::new(resolver),
                Arc::new(AllowAllPolicy),
            ),
            entry_hash: ContentHash::compute(source.as_bytes()),
            context: ResolutionContext::new("init", "init", "init"),
        };
        for config in [test_quickjs_config(), test_v8_config()] {
            let mut reference = InterpreterCore::new(config.clone(), "cold-import");
            let mut compact = InterpreterCore::new(config, "cold-import");
            reference.module_resolver = Some(installed.clone());
            compact.module_resolver = Some(installed.clone());
            let expected = reference.execute(&module).unwrap();
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .unwrap();
            assert_execution_semantics_equal(&actual, &expected);
            assert_eq!(actual.console_output[0].message, "64");
            assert_eq!(compact.module_state.imported_loops.len(), 1);
            let candidate = &compact.module_state.imported_loops[0];
            assert!(candidate.program.get().is_none());
            assert_scope_restored(&compact);
        }
    }
}

#[test]
fn imported_generator_and_generated_function_keep_their_own_reference_dispatch() {
    use crate::module_resolver::{AllowAllPolicy, DeterministicModuleResolver, ModuleDefinition};

    let imported_source = "export function* values() {
        let total = 0; for (let i = 0; i < 64; i++) total += i;
        yield total;
    }";
    let imported_entry = "import { values } from './foreign.mjs'; values().next().value;";
    let generated_entry = "const foreign = Function(
        'let total = 0; for (let i = 0; i < 64; i++) total += i; return total;'
    ); foreign();";
    for (source, imported) in [(imported_entry, true), (generated_entry, false)] {
        let module = lower_entry(source, ParseGoal::Module, false);
        let plan = CompactTier1Program::compile(&module).expect("entry plan");
        let installed_resolver = if imported {
            let mut resolver = DeterministicModuleResolver::new("/compact");
            resolver
                .register_workspace_module(
                    "/compact/entry.js",
                    ModuleDefinition::new(ModuleSyntax::EsModule, source),
                )
                .expect("entry source registration");
            resolver
                .register_workspace_module(
                    "/compact/foreign.mjs",
                    ModuleDefinition::new(ModuleSyntax::EsModule, imported_source),
                )
                .expect("foreign source registration");
            Some(InstalledModuleResolver {
                resolver: ExecutionModuleResolver::new(
                    "/compact/entry.js",
                    Arc::new(resolver),
                    Arc::new(AllowAllPolicy),
                ),
                entry_hash: ContentHash::compute(source.as_bytes()),
                context: ResolutionContext::new("foreign", "foreign", "foreign"),
            })
        } else {
            None
        };
        for config in [test_quickjs_config(), test_v8_config()] {
            let mut compact = InterpreterCore::new(config.clone(), "compact-foreign");
            let mut baseline = InterpreterCore::new(config, "compact-foreign");
            compact.module_resolver = installed_resolver.clone();
            baseline.module_resolver = installed_resolver.clone();
            let actual = compact
                .execute_with_trace_handoff(&module, Some(&plan), TraceHandoff::RetainInCore)
                .expect("entry must not lend its plan to foreign code");
            let expected = baseline
                .execute(&module)
                .expect("foreign reference execution");
            assert_execution_semantics_equal(&actual, &expected);
            assert_eq!(actual.value, Value::Int(2016));
            assert!(actual.instructions_executed > 64);
            assert!(actual.tier_i_instructions_executed > 0);
            assert!(
                actual.tier_i_instructions_executed < 64,
                "the foreign loop must keep reference dispatch"
            );
            assert_eq!(expected.tier_i_instructions_executed, 0);
            assert_scope_restored(&compact);
        }
    }
}
