//! Provenance for native reductions and their callback/element observations.
//! Reuse ordinary callback and property-observation boundaries so reductions
//! cannot shed captured, inherited, or abruptly returned labels.

use super::*;

impl InterpreterCore {
    /// Keep observations local to this reduction and restore the caller on
    /// every exit. Completion values and exceptions retain the observations.
    pub(super) fn with_array_reduction_observation(
        &mut self,
        args: RegRange,
        receiver_register: Option<u32>,
        reduce: impl FnOnce(&mut Self) -> Result<Value, InterpreterError>,
    ) -> Result<Value, InterpreterError> {
        let end = args.start.checked_add(args.count.min(3)).ok_or(
            InterpreterError::RegisterOutOfBounds {
                register: args.start,
                max: self.config.max_registers,
            },
        )?;
        // Reducers run outside the observation begun here. What an enclosing
        // one has seen decided that this reduction runs at all.
        if let Some(outer) = self.active_execution_context_label().cloned() {
            self.raise_run_label(&outer)?;
        }
        let saved = self.begin_property_observation((args.start..end).chain(receiver_register))?;
        let mut outcome = reduce(self);
        let completion_label = if outcome.is_ok() {
            match self.json_parse_context_label() {
                Ok(label) => Some(label),
                Err(error) => {
                    outcome = Err(error);
                    None
                }
            }
        } else {
            None
        };
        let (value, status) = match outcome {
            Ok(value) => (Some(value), Ok(())),
            Err(error) => (None, Err(error)),
        };
        // This boundary seals guest/native exceptions before restoring the
        // context and performs no fallible allocation in cleanup.
        self.finish_property_write_observation(saved, status)?;
        if let Some(label) = completion_label {
            self.join_pending_array_result_label(&label)?;
        }
        Ok(value.expect("successful reduction retained its completion value"))
    }

    pub(super) fn observe_array_reduction_length(
        &mut self,
        array: ObjectId,
        typed_array_method: bool,
    ) -> Result<(), InterpreterError> {
        if typed_array_method {
            // TypedArray methods use the view length, never a guest length
            // property. Observe only shape and backing storage here.
            self.reflect_observe_own_data_property(array, &Label::Public)
        } else {
            self.reflect_observe_selected_property(
                array,
                &RuntimePropertyKey::String(JsString::from("length")),
            )
        }
    }

    /// The next element and its label. The reducer decides what it does with
    /// it, so only what a getter or a prototype adds is an observation of the
    /// whole reduction.
    pub(super) fn array_reduction_element(
        &mut self,
        module: Option<&Ir3Module>,
        array: ObjectId,
        index: usize,
        typed_array_method: bool,
    ) -> Result<Option<(Value, Label)>, InterpreterError> {
        let mut label = self.own_array_element_label(array, index).cloned();
        if label.as_ref().is_some_and(|label| label != &Label::Public)
            && matches!(
                self.array_index_value(array, index)?,
                Some(Value::Accessor { .. })
            )
        {
            label = None;
        }
        // Observe descriptor/shape provenance before a getter can run.
        // Missing indices also decide callback count and the final result.
        if label.is_some() {
            // Selection stops at this non-proxy receiver. Observe shape,
            // backing store and the descriptor label first. The ordinary
            // element read below still resolves any getter exactly once.
            self.reflect_observe_own_data_property(array, &Label::Public)?;
        } else {
            let key = RuntimePropertyKey::String(JsString::from(index.to_string()));
            self.reflect_observe_selected_property(array, &key)?;
        }
        let value = self.array_loop_element(module, array, index, typed_array_method)?;
        self.observe_scoped_callback_result()?;
        Ok(value.map(|value| (value, label.unwrap_or(Label::Public))))
    }

    pub(super) fn invoke_labeled_reduce_callback(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: [Value; 4],
        [accumulator, element]: [Label; 2],
    ) -> Result<(Value, Label), InterpreterError> {
        // The accumulator and the element keep their labels and get that of
        // everything the reduction has observed so far. How often this runs,
        // and which array it gets, are counted by `raise_for_guest_entry`.
        // Preserve the independently returned label too: captured cells need
        // not appear in the receiver/argument registers.
        // The canonical call pins its callee, receiver and arguments, including
        // the accumulator and source array. Permit collection in the callback
        // just as the generic reducer does: a bounded live accumulator must
        // not make every temporary allocation permanent until reduce returns.
        // Carry any enclosing builtin's explicit roots through this request.
        let held = self.gc_nested_request.take().unwrap_or_default();
        let observed = self.json_parse_context_label()?;
        let labels = [accumulator.join(&observed), element.join(&observed)];
        let returned = if labels == [Label::Public, Label::Public] {
            self.with_gc_nested_request(held, |core| {
                core.invoke_inline_method_call_with_argument_label(
                    module, callee, receiver, arguments, None,
                )
            })?
        } else {
            let [accumulator, element] = labels;
            let pending = self.take_pending_hostcall_result_label();
            let outcome = self.outside_observation(|core| {
                core.with_gc_nested_request(held, |core| {
                    core.invoke_callback_with_labels(
                        module,
                        callee,
                        receiver,
                        arguments.into(),
                        IsolatedCallLabels {
                            receiver: Label::Public,
                            arguments: IsolatedArgumentLabels::Exact(vec![
                                accumulator,
                                element,
                                Label::Public,
                                Label::Public,
                            ]),
                        },
                        CallbackResult::ByInstruction,
                    )
                })
            });
            if let Some(pending) = pending {
                self.join_into_pending_hostcall_result_label(Some(pending))?;
            }
            outcome?
        };
        self.observe_scoped_callback_result()?;
        Ok(returned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir_contract::{CapabilityTag, Ir3FunctionDesc};

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]);
        InterpreterCore::new(config, "reducer-provenance-bd-9vouw-487")
    }

    // Actual CallMethod and legacy HostCall dispatch, followed by the real
    // console IFC boundary; no static annotation supplies the denial.
    fn reduction_module(
        reverse: bool,
        legacy: bool,
        has_initial: bool,
        callback: Vec<Ir3Instruction>,
    ) -> Ir3Module {
        let mut module = Ir3Module::new(
            ContentHash::compute(b"reducer-provenance-bd-9vouw-487"),
            "reducer-provenance",
        );
        module.constant_pool = vec![
            if reverse { "reduceRight" } else { "reduce" }.into(),
            "classified_cell".into(),
        ];
        module.instructions = vec![
            Ir3Instruction::DeclareBinding {
                name_pool_index: 1,
                kind: BindingKind::Var as u8,
            },
            Ir3Instruction::StoreScoped {
                src: 10,
                name_pool_index: 1,
            },
        ];
        if legacy {
            module.instructions.extend([
                Ir3Instruction::Move { dst: 1, src: 8 },
                Ir3Instruction::Move { dst: 2, src: 9 },
                Ir3Instruction::HostCall {
                    capability: CapabilityTag(
                        if reverse {
                            "builtin:ArrayPrototypeReduceRight"
                        } else {
                            "builtin:ArrayPrototypeReduce"
                        }
                        .to_string(),
                    ),
                    args: RegRange {
                        start: 0,
                        count: if has_initial { 3 } else { 2 },
                    },
                    dst: 4,
                },
            ]);
        } else {
            module.instructions.extend([
                Ir3Instruction::LoadStr {
                    dst: 2,
                    pool_index: 0,
                },
                Ir3Instruction::GetProperty {
                    obj: 0,
                    key: 2,
                    dst: 3,
                },
                Ir3Instruction::CallMethod {
                    receiver: 0,
                    callee: 3,
                    args: RegRange {
                        start: 8,
                        count: if has_initial { 2 } else { 1 },
                    },
                    dst: 4,
                },
            ]);
        }
        module.instructions.extend([
            Ir3Instruction::HostCall {
                capability: CapabilityTag("console:log".into()),
                args: RegRange { start: 4, count: 1 },
                dst: 5,
            },
            Ir3Instruction::Halt,
        ]);
        module.function_table.push(Ir3FunctionDesc {
            entry: module.instructions.len() as u32,
            arity: 4,
            frame_size: 6,
            name: Some("reducer".to_string()),
            is_generator: false,
            rest_param_index: None,
        });
        module.instructions.extend(callback);
        module
    }

    fn seed(core: &mut InterpreterCore, array: ObjectId, label: Label) {
        core.write_reg_with_label(0, Value::Object(array), Label::Public)
            .unwrap();
        core.write_reg_with_label(8, Value::Function(0), Label::Public)
            .unwrap();
        core.write_reg_with_label(9, Value::Int(0), Label::Public)
            .unwrap();
        core.write_reg_with_label(10, Value::Int(42), label)
            .unwrap();
    }

    fn assert_console_result(
        core: &InterpreterCore,
        result: Result<ExecutionResult, InterpreterError>,
        label: &Label,
        expected: Value,
    ) {
        assert_eq!(core.read_reg(4).unwrap(), expected);
        assert_eq!(core.get_register_label(4).unwrap(), label);
        if label == &Label::Public {
            let result = result.expect("Public reduction remains executable");
            assert_eq!(result.console_output.len(), 1);
        } else {
            assert!(
                matches!(
                    result,
                    Err(InterpreterError::CapabilityDenied { capability })
                        if capability == "console:log:confidentiality"
                ),
                "the real console boundary must reject a classified reduction"
            );
            assert!(core.console_output().is_empty());
        }
        assert!(core.active_inline_callback_context_label.is_none());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn array_numeric_index_distinguishes_own_undefined_holes_and_named_keys() {
        let mut vm = core();
        let prototype = vm
            .alloc_array_from_values(&[Value::Int(3), Value::Int(5)])
            .unwrap();
        vm.set_own_property_label(prototype, "0", &Label::Secret)
            .unwrap();
        vm.set_own_property_label(prototype, "1", &Label::Confidential)
            .unwrap();
        let array = vm.alloc_array_with_prototype(Some(prototype)).unwrap();
        vm.set_object_property(array, "0".into(), Value::Undefined)
            .unwrap();
        vm.set_object_property(array, "01".into(), Value::Int(13))
            .unwrap();
        vm.set_object_property(array, "4294967295".into(), Value::Int(17))
            .unwrap();
        vm.set_own_property_label(array, "4294967295", &Label::Secret)
            .unwrap();
        assert_eq!(vm.own_array_element_label(array, 0), Some(&Label::Public));
        assert_eq!(
            vm.array_index_value(array, 0).unwrap(),
            Some(Value::Undefined)
        );
        assert_eq!(vm.array_element_label(array, 0), Label::Public);
        assert!(vm.own_array_element_label(array, 1).is_none());
        assert_eq!(vm.array_index_value(array, 1).unwrap(), Some(Value::Int(5)));
        assert_eq!(vm.array_element_label(array, 1), Label::Confidential);
        let named = u32::MAX as usize;
        assert!(vm.own_array_element_label(array, named).is_none());
        assert_eq!(
            vm.array_index_value(array, named).unwrap(),
            Some(Value::Int(17))
        );
        assert_eq!(vm.array_element_label(array, named), Label::Secret);
        assert_eq!(vm.native_hole_reads.get(), 0);
        assert_eq!(vm.array_index_value(array, 2).unwrap(), None);
        assert_eq!(vm.native_hole_reads.get(), 1);
        // A fresh lookup after a read must see the latest selection.
        vm.set_object_property(array, "1".into(), Value::Int(7))
            .unwrap();
        vm.set_own_property_label(array, "1", &Label::Internal)
            .unwrap();
        assert_eq!(vm.array_element_label(array, 1), Label::Internal);
        assert_eq!(vm.array_index_value(array, 1).unwrap(), Some(Value::Int(7)));
        assert_eq!(vm.native_hole_reads.get(), 1);
    }

    #[test]
    fn array_numeric_index_reads_preserve_packed_storage() {
        for (kind, elements) in [
            (
                DenseElementKind::PackedSmi,
                vec![Value::Int(-4), Value::Int(7)],
            ),
            (
                DenseElementKind::PackedF64,
                vec![
                    Value::Int(1),
                    Value::Float(Float64::new(-0.0)),
                    Value::Float(Float64::new(1.25)),
                ],
            ),
            (
                DenseElementKind::PackedVal,
                vec![
                    Value::Bool(true),
                    Value::Undefined,
                    Value::str("a string that needs overflow storage"),
                ],
            ),
        ] {
            let mut vm = core();
            let array = vm.alloc_array_from_values(&elements).unwrap();
            let slot = array.0 as usize;
            // Start with a cold view even if a setup-time memory walk
            // inspected the properties. Cloning keeps the packed payload.
            vm.mutate_heap(|heap| {
                let properties = &mut heap[slot].properties;
                *properties = properties.clone();
            });
            assert_eq!(vm.heap[slot].properties.dense_kind(), kind);
            assert!(!vm.heap[slot].properties.is_materialized_view_cached());
            assert_eq!(vm.array_like_length(array), Ok(elements.len()));
            for (index, expected) in elements.iter().enumerate() {
                assert_eq!(vm.array_element_label(array, index), Label::Public);
                let (value, label) = vm
                    .array_reduction_element(None, array, index, false)
                    .expect("packed read")
                    .expect("present slot");
                assert_eq!(label, Label::Public);
                assert_eq!(&value, expected);
                if let (Value::Float(actual), Value::Float(input)) = (value, expected) {
                    assert_eq!(actual.0.to_bits(), input.0.to_bits());
                }
            }
            assert_eq!(vm.heap[slot].properties.dense_kind(), kind);
            assert!(!vm.heap[slot].properties.is_materialized_view_cached());
            // A gap changes storage. Retain both the old values and the
            // distinction between a missing key and an own undefined.
            let gap = elements.len();
            vm.set_object_property(array, (gap + 1).to_string(), Value::Undefined)
                .unwrap();
            assert_eq!(
                vm.heap[slot].properties.dense_kind(),
                DenseElementKind::Sparse
            );
            assert_eq!(vm.array_index_value(array, gap), Ok(None));
            assert_eq!(
                vm.array_index_value(array, gap + 1),
                Ok(Some(Value::Undefined))
            );
            assert_eq!(vm.own_array_element_label(array, gap), None);
            assert_eq!(
                vm.own_array_element_label(array, gap + 1),
                Some(&Label::Public)
            );
            for (index, expected) in elements.iter().enumerate() {
                assert_eq!(
                    vm.array_index_value(array, index).unwrap().as_ref(),
                    Some(expected)
                );
            }
        }
    }

    #[test]
    fn array_numeric_index_matches_descriptor_observations_and_budget() {
        let observe = |numeric: bool, index: usize, budget: u64| {
            let mut vm = core();
            let array = vm
                .alloc_array_from_values(&[Value::Int(8), Value::Int(9)])
                .unwrap();
            vm.join_object_mutation_label(
                array,
                &Label::Custom {
                    name: "source shape".into(),
                    level: 2,
                },
            )
            .unwrap();
            vm.set_own_property_label(array, "1", &Label::TopSecret)
                .unwrap();
            vm.active_inline_callback_context_label = Some(Label::Public);
            vm.config.instruction_budget = budget;
            let result = if numeric {
                // The label of the element stays with it. Together with what
                // is observed, that is what the descriptor says.
                vm.array_reduction_element(None, array, index, false)
                    .and_then(|element| {
                        let Some((value, label)) = element else {
                            return Ok(None);
                        };
                        vm.json_observe_label(label)?;
                        Ok(Some(value))
                    })
            } else {
                let key = RuntimePropertyKey::String(JsString::from(index.to_string()));
                vm.reflect_observe_selected_property(array, &key)
                    .and_then(|()| vm.array_loop_element(None, array, index, false))
                    .and_then(|value| {
                        vm.observe_scoped_callback_result()?;
                        Ok(value)
                    })
            };
            assert_eq!(
                vm.estimated_memory_bytes(),
                vm.recompute_estimated_memory_bytes()
            );
            (
                result,
                vm.instructions_executed,
                vm.native_hole_reads.get(),
                vm.estimated_memory_bytes(),
                vm.active_inline_callback_context_label.clone(),
            )
        };
        for index in 0..3 {
            for budget in 0..=5 {
                let actual = observe(true, index, budget);
                assert_eq!(
                    actual,
                    observe(false, index, budget),
                    "index {index}, budget {budget}"
                );
                if budget == 0 {
                    assert!(matches!(
                        actual.0,
                        Err(InterpreterError::BudgetExhausted { .. })
                    ));
                } else if index == 0 {
                    assert_eq!(actual.0, Ok(Some(Value::Int(8))));
                    assert_eq!((actual.1, actual.2), (1, 0));
                    // The label of the list's contents is not that of a
                    // public element.
                    assert_eq!(actual.4, Some(Label::Public));
                }
            }
        }
    }

    #[test]
    fn reductions_keep_captured_return_labels_at_real_console_boundary_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                for dynamic_name in [false, true] {
                    for label in [Label::Public, Label::Secret] {
                        let read = if dynamic_name {
                            Ir3Instruction::LoadName {
                                dst: 4,
                                name_pool_index: 1,
                                allow_missing: false,
                            }
                        } else {
                            Ir3Instruction::LoadScoped {
                                dst: 4,
                                name_pool_index: 1,
                            }
                        };
                        let module = reduction_module(
                            reverse,
                            legacy,
                            true,
                            vec![read, Ir3Instruction::Return { value: 4 }],
                        );
                        let mut core = core();
                        let array = core.alloc_array_from_values(&[Value::Int(1)]).unwrap();
                        seed(&mut core, array, label.clone());
                        let result = core.execute(&module);
                        assert_console_result(&core, result, &label, Value::Int(42));
                    }
                }
            }
        }
    }

    #[test]
    fn reduction_seed_keeps_own_and_inherited_labels_without_callback_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                for inherited in [false, true] {
                    for label in [Label::Public, Label::Secret] {
                        let mut core = core();
                        let array = if inherited {
                            let prototype =
                                core.alloc_array_from_values(&[Value::Int(42)]).unwrap();
                            core.set_own_property_label(prototype, "0", &label).unwrap();
                            let array = core.alloc_array_with_prototype(Some(prototype)).unwrap();
                            core.set_object_property(array, "length".to_string(), Value::Int(1))
                                .unwrap();
                            array
                        } else {
                            let array = core.alloc_array_from_values(&[Value::Int(42)]).unwrap();
                            core.set_own_property_label(array, "0", &label).unwrap();
                            array
                        };
                        // No callback may run for one element with no initial
                        // value. This throw independently checks call count.
                        let module = reduction_module(
                            reverse,
                            legacy,
                            false,
                            vec![Ir3Instruction::Throw { value: 1 }],
                        );
                        seed(&mut core, array, Label::Public);
                        let result = core.execute(&module);
                        assert_console_result(&core, result, &label, Value::Int(42));
                    }
                }
            }
        }
    }

    #[test]
    fn reduction_throw_keeps_original_value_label_and_restores_context_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                for label in [Label::Public, Label::Secret] {
                    let module = reduction_module(
                        reverse,
                        legacy,
                        true,
                        vec![
                            Ir3Instruction::LoadName {
                                dst: 4,
                                name_pool_index: 1,
                                allow_missing: false,
                            },
                            Ir3Instruction::Throw { value: 4 },
                        ],
                    );
                    let mut core = core();
                    let array = core.alloc_array_from_values(&[Value::Int(1)]).unwrap();
                    seed(&mut core, array, label.clone());
                    assert!(matches!(
                        core.execute(&module),
                        Err(InterpreterError::UncaughtException { .. })
                    ));
                    assert_eq!(core.pending_exception, Some(Value::Int(42)));
                    assert_eq!(core.pending_exception_label, label);
                    assert!(core.console_output().is_empty());
                    assert!(core.active_inline_callback_context_label.is_none());
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes()
                    );
                }
            }
        }
    }

    #[test]
    fn arithmetic_reductions_keep_element_labels_and_the_mini_lane_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                for label in [Label::Public, Label::Secret] {
                    let module = reduction_module(
                        reverse,
                        legacy,
                        true,
                        vec![
                            Ir3Instruction::Add {
                                dst: 4,
                                lhs: 0,
                                rhs: 1,
                            },
                            Ir3Instruction::Return { value: 4 },
                        ],
                    );
                    let mut core = core();
                    let array = core
                        .alloc_array_from_values(&[Value::Int(1), Value::Int(2)])
                        .unwrap();
                    core.set_own_property_label(array, "0", &label).unwrap();
                    seed(&mut core, array, Label::Public);
                    let result = core.execute(&module);
                    assert_console_result(&core, result, &label, Value::Int(3));
                    assert!(
                        !core.simple_callback_register_pool.is_empty(),
                        "primitive arithmetic must still execute the existing mini-lane"
                    );
                }
            }
        }
    }

    #[test]
    fn mini_lane_throw_keeps_element_provenance_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                for label in [Label::Public, Label::Secret] {
                    let module = reduction_module(
                        reverse,
                        legacy,
                        true,
                        vec![Ir3Instruction::Throw { value: 1 }],
                    );
                    let mut core = core();
                    let array = core.alloc_array_from_values(&[Value::Int(42)]).unwrap();
                    core.set_own_property_label(array, "0", &label).unwrap();
                    seed(&mut core, array, Label::Public);
                    assert!(matches!(
                        core.execute(&module),
                        Err(InterpreterError::UncaughtException { .. })
                    ));
                    assert_eq!(core.pending_exception, Some(Value::Int(42)));
                    assert_eq!(core.pending_exception_label, label);
                    assert!(core.active_inline_callback_context_label.is_none());
                    assert!(!core.simple_callback_register_pool.is_empty());
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes()
                    );
                }
            }
        }
    }

    #[test]
    fn mini_lane_uses_remaining_shared_budget_and_restores_context_bd_9vouw_487() {
        let module = reduction_module(
            false,
            false,
            true,
            vec![
                Ir3Instruction::Add {
                    dst: 4,
                    lhs: 0,
                    rhs: 1,
                },
                Ir3Instruction::Return { value: 4 },
            ],
        );
        let mut core = core();
        let array = core.alloc_array_from_values(&[Value::Int(2)]).unwrap();
        seed(&mut core, array, Label::Secret);
        core.config.instruction_budget = 10;
        core.instructions_executed = 9;
        let outcome = core.with_array_reduction_observation(
            RegRange {
                start: 10,
                count: 1,
            },
            None,
            |core| {
                core.invoke_simple_reduce_callback(
                    Some(&module),
                    &Value::Function(0),
                    (Value::Int(1), Label::Public),
                    (Value::Int(2), Label::Public),
                    0,
                    array,
                )
                .map(|(value, _)| value)
            },
        );
        assert!(matches!(
            outcome,
            Err(InterpreterError::BudgetExhausted {
                executed: 10,
                budget: 10,
            })
        ));
        assert_eq!(core.instructions_executed, 10);
        assert!(core.active_inline_callback_context_label.is_none());
        assert!(!core.simple_callback_register_pool.is_empty());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        // The callback has exactly two instructions. After the refused return,
        // two newly available shared steps suffice; its earlier allowance is
        // not reset and a stale Secret callback context cannot escape.
        core.config.instruction_budget = 12;
        let value = core
            .with_array_reduction_observation(RegRange { start: 9, count: 1 }, None, |core| {
                core.invoke_simple_reduce_callback(
                    Some(&module),
                    &Value::Function(0),
                    (Value::Int(1), Label::Public),
                    (Value::Int(2), Label::Public),
                    0,
                    array,
                )
                .map(|(value, _)| value)
            })
            .unwrap();
        assert_eq!(value, Value::Int(3));
        assert_eq!(core.instructions_executed, 12);
        assert_eq!(core.take_pending_hostcall_result_label(), None);
        assert!(core.active_inline_callback_context_label.is_none());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn sparse_reductions_stream_indices_and_refuse_at_shared_budget_bd_9vouw_487() {
        // A probe that reaches the shared ceiling succeeds; the otherwise
        // identical next probe fails even though the instruction counter
        // alone is far below the ceiling. Ignoring hole work fails this pair.
        let mut boundary = core();
        boundary.config.instruction_budget = 32;
        boundary.instructions_executed = 1;
        boundary.native_hole_reads.set(30);
        boundary
            .charge_native_hole_read()
            .expect("exact shared ceiling");
        assert_eq!(boundary.native_hole_reads.get(), 31);
        assert!(matches!(
            boundary.charge_native_hole_read(),
            Err(InterpreterError::BudgetExhausted {
                executed: 1,
                budget: 32
            })
        ));
        assert_eq!(boundary.native_hole_reads.get(), 32);

        for reverse in [false, true] {
            for has_initial in [false, true] {
                let module = reduction_module(
                    reverse,
                    false,
                    has_initial,
                    vec![Ir3Instruction::Throw { value: 1 }],
                );
                let mut core = core();
                let array = core.alloc_array_from_values(&[]).unwrap();
                core.set_object_property(array, "length".into(), Value::Int(i64::from(u32::MAX)))
                    .unwrap();
                seed(&mut core, array, Label::Public);
                core.config.instruction_budget = 32;
                let outcome = core.array_reduce_receiver(
                    &module,
                    Some(Value::Object(array)),
                    RegRange {
                        start: 8,
                        count: if has_initial { 2 } else { 1 },
                    },
                    reverse,
                    false,
                    Some(0),
                );
                assert!(
                    matches!(
                        &outcome,
                        Err(InterpreterError::BudgetExhausted {
                            executed: 17,
                            budget: 32,
                        })
                    ),
                    "sparse indices must be probed under the shared budget; observed {outcome:?}"
                );
                // Property observations and hole probes share the ceiling,
                // but the error's executed field reports the instruction
                // counter only. The refused hole attempt is recorded too.
                assert_eq!(core.instructions_executed, 17);
                assert_eq!(core.native_hole_reads.get(), 16);
                assert_eq!(
                    core.instructions_executed + core.native_hole_reads.get(),
                    33
                );
                assert!(
                    core.simple_callback_register_pool.is_empty(),
                    "holes never invoke the throwing callback"
                );
                assert!(core.pending_exception.is_none());
                assert!(core.active_inline_callback_context_label.is_none());
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }

    #[test]
    fn closure_reductions_use_retained_owner_and_captured_labels_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                for label in [Label::Public, Label::Secret] {
                    let mut owner = reduction_module(
                        false,
                        false,
                        true,
                        vec![
                            Ir3Instruction::LoadName {
                                dst: 4,
                                name_pool_index: 1,
                                allow_missing: false,
                            },
                            Ir3Instruction::Return { value: 4 },
                        ],
                    );
                    owner.header.source_label = "reducer-captured-owner.mjs".into();
                    // Function-table indices are local: caller function0 must
                    // never stand in for the closure owner's function0.
                    let caller = reduction_module(
                        reverse,
                        legacy,
                        true,
                        vec![
                            Ir3Instruction::LoadInt { dst: 4, value: 7 },
                            Ir3Instruction::Return { value: 4 },
                        ],
                    );
                    let mut core = core();
                    core.ensure_module_record(&owner, &owner.header.source_label)
                        .unwrap();
                    core.closures.push(ClosureValue {
                        function_index: 0,
                        captured_env: vec![ScopeFrame::from_bindings(BTreeMap::from([(
                            "classified_cell".into(),
                            ScopeBinding::with_labeled_state(
                                BindingKind::Const,
                                Value::Int(37),
                                label.clone(),
                                true,
                            ),
                        )]))],
                    });
                    core.closure_module_origins
                        .insert(0, owner.header.source_label.clone());
                    let array = core.alloc_array_from_values(&[Value::Int(1)]).unwrap();
                    seed(&mut core, array, Label::Public);
                    core.write_reg_with_label(8, Value::Closure(0), Label::Public)
                        .unwrap();
                    core.sync_estimated_memory_bytes().unwrap();
                    let outcome = core.execute(&caller);
                    assert_console_result(&core, outcome, &label, Value::Int(37));
                    assert!(
                        core.simple_callback_register_pool.is_empty(),
                        "closures must use the canonical owner/capture-aware callback boundary"
                    );
                }
            }
        }
    }

    #[test]
    fn reduction_array_argument_coercion_keeps_guest_effects_and_labels_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                for through_move in [false, true] {
                    for label in [Label::Public, Label::Secret] {
                        let mut callback = Vec::new();
                        let operand = if through_move {
                            callback.push(Ir3Instruction::Move { dst: 5, src: 3 });
                            5
                        } else {
                            3
                        };
                        callback.extend([
                            Ir3Instruction::Add {
                                dst: 4,
                                lhs: 0,
                                rhs: operand,
                            },
                            Ir3Instruction::Return { value: 4 },
                        ]);
                        let mut module = reduction_module(reverse, legacy, true, callback);
                        module.constant_pool.push("coercions".into());
                        module.function_table.push(Ir3FunctionDesc {
                            entry: module.instructions.len() as u32,
                            arity: 0,
                            frame_size: 2,
                            name: Some("array_value_of".into()),
                            is_generator: false,
                            rest_param_index: None,
                        });
                        module.instructions.extend([
                            Ir3Instruction::LoadName {
                                dst: 0,
                                name_pool_index: 2,
                                allow_missing: false,
                            },
                            Ir3Instruction::Inc { dst: 0, src: 0 },
                            Ir3Instruction::StoreScoped {
                                src: 0,
                                name_pool_index: 2,
                            },
                            Ir3Instruction::LoadName {
                                dst: 1,
                                name_pool_index: 1,
                                allow_missing: false,
                            },
                            Ir3Instruction::Return { value: 1 },
                        ]);
                        let mut core = core();
                        core.scope_chain.current_mut().unwrap().insert_binding(
                            "coercions".into(),
                            ScopeBinding::with_labeled_state(
                                BindingKind::Var,
                                Value::Int(0),
                                Label::Public,
                                true,
                            ),
                        );
                        let array = core.alloc_array_from_values(&[Value::Int(1)]).unwrap();
                        core.set_object_property(array, "valueOf".into(), Value::Function(1))
                            .unwrap();
                        seed(&mut core, array, label.clone());
                        core.sync_estimated_memory_bytes().unwrap();
                        let result = core.execute(&module);
                        assert_console_result(&core, result, &label, Value::Int(42));
                        assert_eq!(
                            core.load_runtime_name("coercions", false).unwrap(),
                            Value::Int(1),
                            "the array argument must run its guest valueOf exactly once"
                        );
                        assert!(
                            core.simple_callback_register_pool.is_empty(),
                            "array argument reads select canonical dispatch before callback work"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn reductions_accept_specialized_callable_kinds_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                for (kind, callback) in [
                    ("generator", Value::GeneratorFunction(0)),
                    ("async", Value::AsyncFunction(0)),
                    ("async_generator", Value::AsyncGeneratorFunction(0)),
                ] {
                    // Generator bodies must remain suspended. If either runs
                    // during reduce, this uncaught throw fails execution.
                    let body = if kind == "async" {
                        Ir3Instruction::Return { value: 1 }
                    } else {
                        Ir3Instruction::Throw { value: 1 }
                    };
                    let mut module = reduction_module(reverse, legacy, true, vec![body]);
                    module.function_table[0].is_generator = kind != "async";
                    let mut core = core();
                    core.closures.push(ClosureValue {
                        function_index: 0,
                        captured_env: Vec::new(),
                    });
                    let array = core.alloc_array_from_values(&[Value::Int(7)]).unwrap();
                    seed(&mut core, array, Label::Public);
                    core.write_reg_with_label(8, callback, Label::Public)
                        .unwrap();
                    core.sync_estimated_memory_bytes().unwrap();
                    let result = core
                        .execute(&module)
                        .expect("callable reducer must execute");
                    assert_eq!(result.console_output.len(), 1);
                    let value = core.read_reg(4).unwrap();
                    match kind {
                        "generator" => assert!(matches!(value, Value::Generator(_))),
                        "async_generator" => {
                            assert!(matches!(value, Value::AsyncGeneratorObject(_)));
                        }
                        "async" => {
                            let Value::Promise(id) = value else {
                                panic!("async reducer must return a Promise, got {value:?}");
                            };
                            let promise = core
                                .promise_store
                                .get(crate::promise_model::PromiseHandle(id))
                                .expect("async reducer promise is retained");
                            assert_eq!(
                                promise.state,
                                crate::promise_model::PromiseState::Fulfilled(
                                    crate::object_model::JsValue::Int(7)
                                )
                            );
                        }
                        _ => unreachable!(),
                    }
                    assert!(core.simple_callback_register_pool.is_empty());
                    assert!(core.active_inline_callback_context_label.is_none());
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes()
                    );
                }
            }
        }
    }

    #[test]
    fn array_callback_fixed_arguments_survive_labeled_fallback_and_refusal() {
        for selected in 0..3 {
            let module = reduction_module(
                false,
                false,
                true,
                vec![Ir3Instruction::Return { value: selected }],
            );
            let mut vm = core();
            let array = vm
                .alloc_array_from_values(&[Value::Int(0), Value::str("second")])
                .unwrap();
            vm.set_own_property_label(array, "1", &Label::Secret)
                .unwrap();
            let invoke = |vm: &mut InterpreterCore| {
                vm.invoke_labeled_array_callback(
                    Some(&module),
                    &Value::Function(0),
                    Value::Undefined,
                    Value::str("second"),
                    1,
                    array,
                )
            };
            let initial = vm.config.instruction_budget;
            vm.config.instruction_budget = 0;
            assert!(matches!(
                invoke(&mut vm),
                Err(InterpreterError::BudgetExhausted { .. })
            ));
            assert!(vm.gc_nested_request.is_none());
            assert!(vm.active_inline_callback_context_label.is_none());
            vm.config.instruction_budget = initial;
            let (result, label) = invoke(&mut vm).expect("labeled callback");
            let arguments = [Value::str("second"), Value::Int(1), Value::Object(array)];
            assert_eq!(result, arguments[selected as usize]);
            // Only the element is protected. Its index and its array are not.
            let expected = if selected == 0 {
                Label::Secret
            } else {
                Label::Public
            };
            assert_eq!(label, expected);
            assert_eq!(
                vm.pending_hostcall_result_label,
                (selected == 0).then_some(Label::Secret)
            );
            assert!(vm.gc_nested_request.is_none());
            assert!(vm.active_inline_callback_context_label.is_none());
            assert_eq!(
                vm.estimated_memory_bytes(),
                vm.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn raw_function_reductions_initialize_rest_arguments_bd_9vouw_487() {
        for reverse in [false, true] {
            for legacy in [false, true] {
                // function reducer(accumulator, ...rest) { return rest; }
                // Return r1 is otherwise eligible for the pure mini-lane.
                let mut module = reduction_module(
                    reverse,
                    legacy,
                    true,
                    vec![Ir3Instruction::Return { value: 1 }],
                );
                module.function_table[0].arity = 2;
                module.function_table[0].rest_param_index = Some(1);
                let mut core = core();
                let array = core.alloc_array_from_values(&[Value::Int(7)]).unwrap();
                seed(&mut core, array, Label::Public);
                let result = core.execute(&module).expect("rest reducer must execute");
                assert_eq!(result.console_output.len(), 1);
                let value = core.read_reg(4).unwrap();
                let Value::Object(rest) = value else {
                    panic!("rest parameter must be an array, got {value:?}");
                };
                assert_eq!(core.array_like_length(rest).unwrap(), 3);
                assert_eq!(
                    core.array_index_value(rest, 0).unwrap(),
                    Some(Value::Int(7))
                );
                assert_eq!(
                    core.array_index_value(rest, 1).unwrap(),
                    Some(Value::Int(0))
                );
                assert_eq!(
                    core.array_index_value(rest, 2).unwrap(),
                    Some(Value::Object(array))
                );
                assert!(core.simple_callback_register_pool.is_empty());
                assert!(core.active_inline_callback_context_label.is_none());
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }
}
