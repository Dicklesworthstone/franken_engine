//! Side-effect-free selection between element storage and ordinary [[Set]].
//!
//! A true Array can still have accessors, read-only indices, holes or a Proxy
//! prototype. Its mutators must then use the existing generic property engine.
//! Do not validate by invoking getters: selection must not reorder observable
//! operations. In particular, push/pop inspect only their tail, not all of the
//! existing elements, so repeated appends/removals do not acquire an O(n) guard.

use super::*;

impl InterpreterCore {
    pub(super) fn array_mutation_requires_generic(
        &self,
        array: ObjectId,
        kind: BuiltinFunctionKind,
        args: RegRange,
    ) -> Result<bool, InterpreterError> {
        use BuiltinFunctionKind as K;
        // This guard is shared by true-Array dispatch. Mutations caused by
        // iteration callbacks/species/getters need the live cursor as well;
        // do not send a huge sparse receiver back to a logical-length scan.
        if self.sparse_array_iteration_requires_generic(array, kind) {
            return Ok(true);
        }
        if !matches!(
            kind,
            K::ArrayPush
                | K::ArrayPop
                | K::ArrayShift
                | K::ArrayUnshift
                | K::ArrayReverse
                | K::ArrayFill
        ) {
            return Ok(false);
        }
        let Some(object) = self.heap.get(array.0 as usize) else {
            return Ok(true);
        };
        let Some(length) = mutation_length(object) else {
            return Ok(true);
        };
        // These checks select the spec path, not an early exception: an empty
        // operation may succeed and a refusal may follow earlier visible writes.
        if !object.is_array || object.is_frozen || object.is_non_extensible {
            return Ok(true);
        }
        match kind {
            K::ArrayPush => {
                if args.count == 0 {
                    return Ok(false); // The caller separately guards length.
                }
                if !append_targets_absent(object, length, args.count) {
                    return Ok(true);
                }
                Ok(!self.array_mutation_plain_prototypes(array)?)
            }
            K::ArrayPop => Ok(!pop_can_use_storage(object, length)),
            K::ArrayUnshift if args.count == 0 => Ok(false),
            K::ArrayFill => {
                // A one-element fill must not scan the rest of a large array.
                // Only already-primitive numeric bounds are inspected here;
                // other conversions stay on the ordinary, observable path.
                let Some(start) = primitive_index(self.builtin_arg(args, 1)?, length, 0) else {
                    return Ok(true);
                };
                let Some(end) = primitive_index(self.builtin_arg(args, 2)?, length, length) else {
                    return Ok(true);
                };
                let allow_holes = u64::from(end.saturating_sub(start))
                    <= super::iteration::MIN_SPARSE_INTERVAL
                    && self.array_mutation_plain_prototypes(array)?;
                Ok(!plain_writable_or_absent_range(
                    object,
                    start,
                    end,
                    allow_holes,
                ))
            }
            _ => {
                // Bulk moves already visit O(n) elements. An accessor or hole
                // can invoke guest code, which can change later destinations;
                // execute the WHOLE method generically, not just that element.
                if !self.array_has_dense_data_elements(array) {
                    return Ok(true);
                }
                if kind == K::ArrayShift && !pop_can_use_storage(object, length) {
                    return Ok(true);
                }
                if kind == K::ArrayUnshift {
                    return Ok(!append_targets_absent(object, length, args.count)
                        || !self.array_mutation_plain_prototypes(array)?);
                }
                Ok(false)
            }
        }
    }

    /// A new index may encounter a setter or a read-only inherited property.
    /// Reject exotic prototypes without asking their traps or getters anything.
    /// No receiver scan: normal push remains proportional to the appended count
    /// plus the bounded prototype depth, irrespective of the array's length.
    pub(super) fn array_mutation_plain_prototypes(
        &self,
        array: ObjectId,
    ) -> Result<bool, InterpreterError> {
        let Some(object) = self.heap.get(array.0 as usize) else {
            return Ok(false);
        };
        let mut current = self.observable_prototype_link(object, array);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some(id) = current else {
                return Ok(true);
            };
            if self.proxy_record(id)?.is_some() {
                return Ok(false);
            }
            let Some(object) = self.heap.get(id.0 as usize) else {
                return Ok(false);
            };
            if object.properties.has_index_keys()
                || object.typed_array.is_some()
                || object.primitive_value().is_some()
            {
                return Ok(false);
            }
            current = self.observable_prototype_link(object, id);
        }
        Ok(current.is_none())
    }
}

pub(super) fn mutation_length(object: &HeapObject) -> Option<u32> {
    u32::try_from(object.properties.get_ordinary_int("length")?).ok()
}

pub(super) fn primitive_index(value: Option<Value>, length: u32, default: u32) -> Option<u32> {
    let number = match value {
        None | Some(Value::Undefined) => return Some(default),
        Some(Value::Int(value)) => value as f64,
        Some(Value::Float(value)) => value.inner(),
        _ => return None,
    };
    let integer = if number.is_nan() { 0.0 } else { number.trunc() };
    Some(if integer < 0.0 {
        (f64::from(length) + integer).max(0.0) as u32
    } else {
        integer.min(f64::from(length)) as u32
    })
}

pub(super) fn plain_writable_range(object: &HeapObject, start: u32, end: u32) -> bool {
    plain_writable_or_absent_range(object, start, end, false)
}

fn plain_writable_or_absent_range(
    object: &HeapObject,
    start: u32,
    end: u32,
    allow_holes: bool,
) -> bool {
    range_with_keys(object, start, end, allow_holes, |index| {
        InterpreterCore::generic_index_key(u64::from(index))
    })
}

fn range_with_keys(
    object: &HeapObject,
    start: u32,
    end: u32,
    allow_holes: bool,
    mut key: impl FnMut(u32) -> RuntimePropertyKey,
) -> bool {
    if start >= end {
        return true;
    }
    if object.is_frozen {
        return false;
    }
    // No overrides is an exact proof that every present numeric data property
    // is writable. Array length's special attributes do not apply to indices.
    // Ordinary dense guards now inspect numeric storage without formatting or
    // allocating a property name per element. Decorated objects retain point
    // lookups: even a one-element fill must not scan a huge named dictionary.
    let default_attributes = object.property_attributes_is_empty();
    // Packed elements occupy precisely 0..packed_len. An accessor or a
    // hole within that prefix forces a transition to sparse storage. Even
    // a single borrowed get_index inside the prefix would build a map of
    // *all* elements, then discard it on the next write.
    let packed_len =
        (!object.properties.is_dense_sparse()).then(|| object.properties.dense_elems_len());
    if default_attributes && let Some(len) = packed_len {
        return allow_holes || end <= len;
    }
    (start..end).all(|index| {
        let present = if let Some(len) = packed_len {
            index < len
        } else {
            match object.properties.get_index(index) {
                Some(Value::Accessor { .. }) => return false,
                value => value.is_some(),
            }
        };
        if present {
            default_attributes || object.own_property_attributes(&key(index)).writable
        } else {
            allow_holes
                && !object
                    .property_attributes()
                    .is_some_and(|attrs| attrs.contains_key(&key(index)))
        }
    })
}

fn append_targets_absent(object: &HeapObject, length: u32, count: u32) -> bool {
    let Some(end) = length.checked_add(count) else {
        // Keep the spec's partial writes and final invalid-length exception.
        return false;
    };
    if !object.properties.is_dense_sparse() {
        return count == 0 || length >= object.properties.dense_elems_len();
    }
    (length..end).all(|index| object.properties.get_index(index).is_none())
}

fn pop_can_use_storage(object: &HeapObject, length: u32) -> bool {
    let Some(last) = length.checked_sub(1) else {
        return true;
    };
    let data = if object.properties.is_dense_sparse() {
        !matches!(
            object.properties.get_index(last),
            None | Some(Value::Accessor { .. })
        )
    } else {
        last < object.properties.dense_elems_len()
    };
    if !data {
        return false;
    }
    // Pop reads and deletes, but does not write this index. A non-writable
    // configurable tail is legal; a non-configurable one must throw in order.
    !object.is_frozen
        && (object.property_attributes_is_empty()
            || object
                .own_property_attributes(&InterpreterCore::generic_index_key(u64::from(last)))
                .configurable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn array(length: u32) -> HeapObject {
        let mut object = HeapObject::new();
        object.is_array = true;
        object
            .properties
            .insert("length".to_string(), Value::Int(i64::from(length)));
        object
    }

    #[test]
    fn generic_mutators_preserve_consumed_argument_and_source_labels_bd_ojvo1() {
        use BuiltinFunctionKind as K;
        let tree = crate::parser_api_stability::parse_script("0").unwrap();
        let module = crate::lowering_pipeline::lower_ir0_to_ir3(
            &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "generic-mutation-labels.js"),
            &crate::lowering_pipeline::LoweringContext::new("mutate", "labels", "builtin-only"),
        )
        .unwrap()
        .ir3;
        for throughput in [false, true] {
            for label in [Label::Public, Label::Secret] {
                for kind in [
                    K::ArrayUnshift,
                    K::ArrayFill,
                    K::ArraySplice,
                    K::ArrayShift,
                    K::ArrayCopyWithin,
                ] {
                    let mut config = if throughput {
                        InterpreterConfig::v8_defaults()
                    } else {
                        InterpreterConfig::quickjs_defaults()
                    };
                    config.granted_capabilities = [
                        RuntimeCapability::VmDispatch,
                        RuntimeCapability::HeapAllocate,
                        RuntimeCapability::Builtin,
                    ]
                    .into_iter()
                    .collect();
                    let mut core = InterpreterCore::new(config, "generic-mutation-labels");
                    let object = core.alloc_object_with_prototype(None).unwrap();
                    let length = match kind {
                        K::ArrayFill => 1,
                        K::ArrayShift | K::ArrayCopyWithin => 2,
                        _ => 0,
                    };
                    core.set_object_property(object, "length".into(), Value::Int(length))
                        .unwrap();
                    for index in 0..length {
                        core.set_object_property(object, index.to_string(), Value::Int(9))
                            .unwrap();
                    }
                    let (builtin, values, stored_index) = match kind {
                        K::ArrayUnshift => (
                            BuiltinFunction::array_unshift(),
                            vec![(7, label.clone())],
                            0,
                        ),
                        K::ArrayFill => {
                            (BuiltinFunction::array_fill(), vec![(7, label.clone())], 0)
                        }
                        K::ArraySplice => (
                            BuiltinFunction::array_splice(),
                            vec![(0, Label::Public), (0, Label::Public), (7, label.clone())],
                            0,
                        ),
                        K::ArrayShift | K::ArrayCopyWithin => {
                            let source_index = if kind == K::ArrayShift { "1" } else { "0" };
                            core.set_object_property(object, source_index.into(), Value::Int(7))
                                .unwrap();
                            core.set_own_property_label(object, source_index, &label)
                                .unwrap();
                            if kind == K::ArrayShift {
                                (BuiltinFunction::array_shift(), Vec::new(), 0)
                            } else {
                                (
                                    BuiltinFunction::array_copy_within(),
                                    vec![
                                        (1, Label::Public),
                                        (0, Label::Public),
                                        (1, Label::Public),
                                    ],
                                    1,
                                )
                            }
                        }
                        _ => unreachable!(),
                    };
                    let args = RegRange {
                        start: 0,
                        count: values.len() as u32,
                    };
                    for (register, (value, label)) in (0..).zip(values) {
                        core.write_reg_with_label(register, Value::Int(value), label)
                            .unwrap();
                    }
                    assert_eq!(
                        core.generic_array_receiver(
                            &module,
                            kind,
                            false,
                            Some(&Value::Object(object)),
                            args
                        )
                        .unwrap(),
                        Some(object)
                    );
                    let result = core
                        .dispatch_builtin_function(
                            &module,
                            &builtin,
                            args,
                            Some(Value::Object(object)),
                            None,
                        )
                        .unwrap();
                    match kind {
                        K::ArrayUnshift => assert_eq!(result, Value::Int(1)),
                        K::ArrayShift => assert_eq!(result, Value::Int(9)),
                        K::ArraySplice => {
                            let Value::Object(removed) = result else {
                                panic!("removed array");
                            };
                            assert_ne!(removed, object);
                            assert_eq!(
                                core.heap[removed.0 as usize].properties.get("length"),
                                Some(&Value::Int(0))
                            );
                        }
                        _ => assert_eq!(result, Value::Object(object)),
                    }
                    assert_eq!(
                        core.heap[object.0 as usize]
                            .properties
                            .get_index(stored_index),
                        Some(&Value::Int(7))
                    );
                    assert_eq!(
                        core.own_property_label(object, &stored_index.to_string()),
                        label,
                        "{kind:?}"
                    );
                    assert_eq!(core.json_parse_temporary_bytes, 0);
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes()
                    );
                }
            }
        }
    }

    #[test]
    fn generic_hole_moves_keep_what_decided_the_deletion_with_the_object() {
        for label in [Label::Public, Label::Secret] {
            let mut config = InterpreterConfig::quickjs_defaults();
            config
                .granted_capabilities
                .insert(RuntimeCapability::HeapAllocate);
            let mut core = InterpreterCore::new(config, "generic-hole-labels");
            let object = core.alloc_object_with_prototype(None).unwrap();
            core.set_object_property(object, "1".into(), Value::Int(9))
                .unwrap();
            core.write_reg_with_label(0, Value::Object(object), Label::Public)
                .unwrap();
            // A sensitive HasProperty/length observation can leave this
            // scoped floor even when no source value exists to be copied.
            core.generic_species_scope(|core| {
                core.json_observe_label(label.clone())?;
                core.generic_move(None, object, 0, 1)
            })
            .unwrap();
            assert_eq!(core.read_reg(0).unwrap(), Value::Object(object));
            assert_eq!(core.get_register_label(0).unwrap(), &Label::Public);
            assert_eq!(core.heap[object.0 as usize].properties.get_index(1), None);
            // A deleted property has no stored value label. The object keeps
            // the label of what decided the deletion, for whatever reads the
            // object as a whole.
            assert_eq!(
                core.object_mutation_labels
                    .get(&object)
                    .cloned()
                    .unwrap_or(Label::Public),
                label
            );
            // An ordinary read of the missing property does not repeat it: an
            // answer that a program got from protected data, and that decided a
            // deletion, has marked the run where the answer was used.
            core.replace_pending_hostcall_result_label(None).unwrap();
            let observed = core
                .generic_species_scope(|core| {
                    assert_eq!(
                        core.generic_get(None, object, &InterpreterCore::generic_index_key(1))?,
                        Value::Undefined
                    );
                    core.json_parse_context_label()
                })
                .unwrap();
            assert_eq!(observed, Label::Public);
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn generic_push_preserves_argument_labels_and_preflights_custom_names_bd_ojvo1() {
        let tree = crate::parser_api_stability::parse_script("0").unwrap();
        let module = crate::lowering_pipeline::lower_ir0_to_ir3(
            &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "generic-push-labels.js"),
            &crate::lowering_pipeline::LoweringContext::new("push", "labels", "builtin-only"),
        )
        .unwrap()
        .ir3;
        for throughput in [false, true] {
            for is_array in [false, true] {
                for label in [
                    Label::Public,
                    Label::Secret,
                    Label::Custom {
                        name: "push-input".repeat(512),
                        level: 6,
                    },
                ] {
                    for allow_headroom in [false, true] {
                        if !allow_headroom && !matches!(&label, Label::Custom { .. }) {
                            continue;
                        }
                        let mut config = if throughput {
                            InterpreterConfig::v8_defaults()
                        } else {
                            InterpreterConfig::quickjs_defaults()
                        };
                        config.granted_capabilities = [
                            RuntimeCapability::VmDispatch,
                            RuntimeCapability::HeapAllocate,
                            RuntimeCapability::Builtin,
                        ]
                        .into_iter()
                        .collect();
                        let mut core = InterpreterCore::new(config, "generic-push-labels");
                        let object = if is_array {
                            // The low-level allocator leaves length absent,
                            // selecting the same generic path as array-likes.
                            core.alloc_array_with_prototype(None).unwrap()
                        } else {
                            let object = core.alloc_object_with_prototype(None).unwrap();
                            core.set_object_property(object, "length".into(), Value::Int(0))
                                .unwrap();
                            object
                        };
                        core.write_reg_with_label(0, Value::Int(7), label.clone())
                            .unwrap();
                        let args = RegRange { start: 0, count: 1 };
                        assert_eq!(
                            core.generic_array_receiver(
                                &module,
                                BuiltinFunctionKind::ArrayPush,
                                false,
                                Some(&Value::Object(object)),
                                args,
                            )
                            .unwrap(),
                            Some(object)
                        );
                        let before = core.estimated_memory_bytes();
                        if !allow_headroom {
                            core.config.max_total_memory_bytes =
                                before + InterpreterCore::estimate_label_bytes(&label) - 1;
                        }
                        let result = core.dispatch_builtin_function(
                            &module,
                            &BuiltinFunction::array_push(),
                            args,
                            Some(Value::Object(object)),
                            None,
                        );
                        if allow_headroom {
                            assert_eq!(result.unwrap(), Value::Int(1));
                            assert_eq!(
                                core.heap[object.0 as usize].properties.get_index(0),
                                Some(&Value::Int(7))
                            );
                            assert_eq!(core.own_property_label(object, "0"), label);
                        } else {
                            assert!(matches!(
                                result,
                                Err(InterpreterError::MemoryBudgetExceeded { .. })
                            ));
                            assert_eq!(core.heap[object.0 as usize].properties.get_index(0), None);
                            assert_eq!(core.estimated_memory_bytes(), before);
                        }
                        assert_eq!(core.json_parse_temporary_bytes, 0);
                        assert_eq!(
                            core.estimated_memory_bytes(),
                            core.recompute_estimated_memory_bytes()
                        );
                    }
                }
            }
        }
    }

    fn bd_ojvo1_test_core() -> (Ir3Module, InterpreterCore) {
        let tree = crate::parser_api_stability::parse_script("0").unwrap();
        let module = crate::lowering_pipeline::lower_ir0_to_ir3(
            &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "bd-ojvo1.js"),
            &crate::lowering_pipeline::LoweringContext::new("ojvo1", "labels", "builtin-only"),
        )
        .unwrap()
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        (module, InterpreterCore::new(config, "bd-ojvo1"))
    }

    fn bd_ojvo1_generic_triple(core: &mut InterpreterCore) -> ObjectId {
        let object = core.alloc_object_with_prototype(None).unwrap();
        core.set_object_property(object, "length".into(), Value::Int(3))
            .unwrap();
        for (idx, val) in [("0", 10), ("1", 20), ("2", 30)] {
            core.set_object_property(object, idx.into(), Value::Int(val))
                .unwrap();
        }
        object
    }

    #[test]
    fn generic_relative_index_labels_and_noop_omitted_precision_bd_ojvo1() {
        use BuiltinFunctionKind as K;

        // 1. Fill: Secret relative start taints written slot; empty range + unconsumed reg stay Public.
        {
            let (module, mut core) = bd_ojvo1_test_core();
            let object = bd_ojvo1_generic_triple(&mut core);
            core.write_reg_with_label(0, Value::Int(7), Label::Public)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(-2), Label::Secret)
                .unwrap();
            core.write_reg_with_label(2, Value::Int(2), Label::Public)
                .unwrap();
            core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayFill),
                RegRange { start: 0, count: 3 },
                Some(Value::Object(object)),
                None,
            )
            .unwrap();
            assert_eq!(core.own_property_label(object, "0"), Label::Public);
            assert_eq!(core.own_property_label(object, "1"), Label::Secret);
            assert_eq!(core.own_property_label(object, "2"), Label::Public);

            let noop = bd_ojvo1_generic_triple(&mut core);
            core.replace_pending_hostcall_result_label(None).unwrap();
            core.write_reg_with_label(0, Value::Int(99), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(2), Label::Secret)
                .unwrap();
            core.write_reg_with_label(2, Value::Int(2), Label::Secret)
                .unwrap();
            core.write_reg_with_label(5, Value::Int(42), Label::TopSecret)
                .unwrap();
            core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayFill),
                RegRange { start: 0, count: 3 },
                Some(Value::Object(noop)),
                None,
            )
            .unwrap();
            for key in ["0", "1", "2"] {
                assert_eq!(core.own_property_label(noop, key), Label::Public);
            }
            assert_eq!(
                core.take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public),
                Label::Public
            );
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }

        // 2. CopyWithin: Secret target taints destination; zero-count range stays Public.
        {
            let (module, mut core) = bd_ojvo1_test_core();
            let object = bd_ojvo1_generic_triple(&mut core);
            core.write_reg_with_label(0, Value::Int(-1), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(0), Label::Public)
                .unwrap();
            core.write_reg_with_label(2, Value::Int(1), Label::Public)
                .unwrap();
            core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayCopyWithin),
                RegRange { start: 0, count: 3 },
                Some(Value::Object(object)),
                None,
            )
            .unwrap();
            assert_eq!(
                core.heap[object.0 as usize].properties.get_index(2),
                Some(&Value::Int(10))
            );
            assert_eq!(core.own_property_label(object, "2"), Label::Secret);
            assert_eq!(core.own_property_label(object, "0"), Label::Public);

            let noop = bd_ojvo1_generic_triple(&mut core);
            core.replace_pending_hostcall_result_label(None).unwrap();
            core.write_reg_with_label(0, Value::Int(1), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(2), Label::Secret)
                .unwrap();
            core.write_reg_with_label(2, Value::Int(2), Label::Secret)
                .unwrap();
            core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayCopyWithin),
                RegRange { start: 0, count: 3 },
                Some(Value::Object(noop)),
                None,
            )
            .unwrap();
            for key in ["0", "1", "2"] {
                assert_eq!(core.own_property_label(noop, key), Label::Public);
            }
            assert_eq!(
                core.take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public),
                Label::Public
            );
        }

        // 3. Splice & Slice & At & With & ToSpliced: relative index labels vs no-op/omitted precision.
        {
            let (module, mut core) = bd_ojvo1_test_core();
            let object = bd_ojvo1_generic_triple(&mut core);
            core.write_reg_with_label(0, Value::Int(-2), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(1), Label::Public)
                .unwrap();
            let Value::Object(removed) = core
                .dispatch_builtin_function(
                    &module,
                    &BuiltinFunction::new_kind(K::ArraySplice),
                    RegRange { start: 0, count: 2 },
                    Some(Value::Object(object)),
                    None,
                )
                .unwrap()
            else {
                panic!("splice returns removed array");
            };
            assert_eq!(core.own_property_label(removed, "0"), Label::Secret);
            assert_eq!(core.own_property_label(object, "1"), Label::Secret);

            let noop_splice = bd_ojvo1_generic_triple(&mut core);
            core.replace_pending_hostcall_result_label(None).unwrap();
            core.write_reg_with_label(0, Value::Int(1), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(0), Label::Secret)
                .unwrap();
            core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArraySplice),
                RegRange { start: 0, count: 2 },
                Some(Value::Object(noop_splice)),
                None,
            )
            .unwrap();
            for key in ["0", "1", "2"] {
                assert_eq!(core.own_property_label(noop_splice, key), Label::Public);
            }
            assert_eq!(
                core.take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public),
                Label::Public
            );

            let slice_src = bd_ojvo1_generic_triple(&mut core);
            core.write_reg_with_label(0, Value::Int(-2), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(2), Label::Public)
                .unwrap();
            let Value::Object(sliced) = core
                .dispatch_builtin_function(
                    &module,
                    &BuiltinFunction::new_kind(K::ArraySliceMethod),
                    RegRange { start: 0, count: 2 },
                    Some(Value::Object(slice_src)),
                    None,
                )
                .unwrap()
            else {
                panic!("slice returns array");
            };
            assert_eq!(core.own_property_label(sliced, "0"), Label::Secret);
            assert_eq!(
                core.take_pending_hostcall_result_label(),
                Some(Label::Secret)
            );

            core.replace_pending_hostcall_result_label(None).unwrap();
            core.write_reg_with_label(0, Value::Int(2), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(2), Label::Secret)
                .unwrap();
            core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArraySliceMethod),
                RegRange { start: 0, count: 2 },
                Some(Value::Object(slice_src)),
                None,
            )
            .unwrap();
            assert_eq!(
                core.take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public),
                Label::Public
            );

            core.replace_pending_hostcall_result_label(None).unwrap();
            core.write_reg_with_label(0, Value::Int(-1), Label::Secret)
                .unwrap();
            let at_val = core
                .dispatch_builtin_function(
                    &module,
                    &BuiltinFunction::new_kind(K::ArrayAt),
                    RegRange { start: 0, count: 1 },
                    Some(Value::Object(slice_src)),
                    None,
                )
                .unwrap();
            assert_eq!(at_val, Value::Int(30));
            assert_eq!(
                core.take_pending_hostcall_result_label(),
                Some(Label::Secret)
            );

            core.replace_pending_hostcall_result_label(None).unwrap();
            core.write_reg_with_label(0, Value::Int(-2), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(99), Label::Public)
                .unwrap();
            let Value::Object(with_arr) = core
                .dispatch_builtin_function(
                    &module,
                    &BuiltinFunction::new_kind(K::ArrayWith),
                    RegRange { start: 0, count: 2 },
                    Some(Value::Object(slice_src)),
                    None,
                )
                .unwrap()
            else {
                panic!("with returns array");
            };
            for key in ["0", "1", "2"] {
                assert_eq!(core.own_property_label(with_arr, key), Label::Secret);
            }
            assert_eq!(
                core.take_pending_hostcall_result_label(),
                Some(Label::Secret)
            );

            core.replace_pending_hostcall_result_label(None).unwrap();
            core.write_reg_with_label(0, Value::Int(1), Label::Secret)
                .unwrap();
            core.write_reg_with_label(1, Value::Int(0), Label::Secret)
                .unwrap();
            let Value::Object(noop_to_spliced) = core
                .dispatch_builtin_function(
                    &module,
                    &BuiltinFunction::new_kind(K::ArrayToSpliced),
                    RegRange { start: 0, count: 2 },
                    Some(Value::Object(slice_src)),
                    None,
                )
                .unwrap()
            else {
                panic!("toSpliced returns array");
            };
            for key in ["0", "1", "2"] {
                assert_eq!(core.own_property_label(noop_to_spliced, key), Label::Public);
            }
            assert_eq!(
                core.take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public),
                Label::Public
            );
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn generic_mutators_preflight_custom_labels_before_side_effects_bd_ojvo1() {
        use BuiltinFunctionKind as K;

        let custom = Label::Custom {
            name: "mutator-preflight".repeat(512),
            level: 6,
        };
        for kind in [
            K::ArrayUnshift,
            K::ArrayFill,
            K::ArrayCopyWithin,
            K::ArraySplice,
        ] {
            let (module, mut core) = bd_ojvo1_test_core();
            let object = core.alloc_object_with_prototype(None).unwrap();
            core.set_object_property(object, "length".into(), Value::Int(2))
                .unwrap();
            core.set_object_property(object, "0".into(), Value::Int(10))
                .unwrap();
            core.set_object_property(object, "1".into(), Value::Int(20))
                .unwrap();
            let args = match kind {
                K::ArrayUnshift | K::ArrayFill => {
                    core.write_reg_with_label(0, Value::Int(7), custom.clone())
                        .unwrap();
                    RegRange { start: 0, count: 1 }
                }
                K::ArrayCopyWithin => {
                    core.write_reg_with_label(0, Value::Int(1), custom.clone())
                        .unwrap();
                    core.write_reg_with_label(1, Value::Int(0), Label::Public)
                        .unwrap();
                    core.write_reg_with_label(2, Value::Int(1), Label::Public)
                        .unwrap();
                    RegRange { start: 0, count: 3 }
                }
                K::ArraySplice => {
                    core.write_reg_with_label(0, Value::Int(0), Label::Public)
                        .unwrap();
                    core.write_reg_with_label(1, Value::Int(1), Label::Public)
                        .unwrap();
                    core.write_reg_with_label(2, Value::Int(7), custom.clone())
                        .unwrap();
                    RegRange { start: 0, count: 3 }
                }
                _ => unreachable!(),
            };
            let before = core.estimated_memory_bytes();
            core.config.max_total_memory_bytes =
                before + InterpreterCore::estimate_label_bytes(&custom) - 1;
            let result = core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(kind),
                args,
                Some(Value::Object(object)),
                None,
            );
            assert!(
                matches!(result, Err(InterpreterError::MemoryBudgetExceeded { .. })),
                "{kind:?} must fail temporary-budget preflight before mutating"
            );
            assert_eq!(
                core.heap[object.0 as usize].properties.get("length"),
                Some(&Value::Int(2)),
                "{kind:?} must not mutate length before preflight"
            );
            assert_eq!(
                core.heap[object.0 as usize].properties.get_index(0),
                Some(&Value::Int(10)),
                "{kind:?} must not mutate index 0 before preflight"
            );
            assert_eq!(
                core.heap[object.0 as usize].properties.get_index(1),
                Some(&Value::Int(20)),
                "{kind:?} must not mutate index 1 before preflight"
            );
            assert_eq!(core.own_property_label(object, "0"), Label::Public);
            assert_eq!(core.own_property_label(object, "1"), Label::Public);
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(core.estimated_memory_bytes(), before);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn ordinary_array_methods_preserve_stored_and_argument_labels_bd_ojvo1() {
        use BuiltinFunctionKind as K;

        let (module, mut core) = bd_ojvo1_test_core();

        // push(Secret) -> pop() preserves Secret result label on ordinary Array.
        let arr = core.alloc_array_from_values(&[]).unwrap();
        core.write_reg_with_label(0, Value::Int(7), Label::Secret)
            .unwrap();
        core.dispatch_builtin_function(
            &module,
            &BuiltinFunction::new_kind(K::ArrayPush),
            RegRange { start: 0, count: 1 },
            Some(Value::Object(arr)),
            None,
        )
        .unwrap();
        assert_eq!(core.own_property_label(arr, "0"), Label::Secret);
        core.replace_pending_hostcall_result_label(None).unwrap();
        let popped = core
            .dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayPop),
                RegRange { start: 0, count: 0 },
                Some(Value::Object(arr)),
                None,
            )
            .unwrap();
        assert_eq!(popped, Value::Int(7));
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        // at(-1) and at(0) on [Public(1), Secret(7)] preserve element-specific labels.
        let at_arr = core
            .alloc_array_from_values(&[Value::Int(1), Value::Int(7)])
            .unwrap();
        core.set_own_property_label(at_arr, "1", &Label::Secret)
            .unwrap();
        core.replace_pending_hostcall_result_label(None).unwrap();
        core.write_reg_with_label(0, Value::Int(0), Label::Public)
            .unwrap();
        assert_eq!(
            core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayAt),
                RegRange { start: 0, count: 1 },
                Some(Value::Object(at_arr)),
                None,
            )
            .unwrap(),
            Value::Int(1)
        );
        assert_eq!(
            core.take_pending_hostcall_result_label()
                .unwrap_or(Label::Public),
            Label::Public
        );
        core.write_reg_with_label(0, Value::Int(-1), Label::Public)
            .unwrap();
        assert_eq!(
            core.dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayAt),
                RegRange { start: 0, count: 1 },
                Some(Value::Object(at_arr)),
                None,
            )
            .unwrap(),
            Value::Int(7)
        );
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );

        // unshift(Public(6)) + unshift(Secret(5), Public(6)) + shift() + fill() on ordinary Array.
        core.replace_pending_hostcall_result_label(None).unwrap();
        let unshift_pub = core.alloc_array_from_values(&[Value::Int(9)]).unwrap();
        core.write_reg_with_label(0, Value::Int(6), Label::Public)
            .unwrap();
        core.dispatch_builtin_function(
            &module,
            &BuiltinFunction::new_kind(K::ArrayUnshift),
            RegRange { start: 0, count: 1 },
            Some(Value::Object(unshift_pub)),
            None,
        )
        .unwrap();
        assert_eq!(core.own_property_label(unshift_pub, "0"), Label::Public);
        assert_eq!(core.own_property_label(unshift_pub, "1"), Label::Public);

        core.replace_pending_hostcall_result_label(None).unwrap();
        let unshift_arr = core.alloc_array_from_values(&[Value::Int(9)]).unwrap();
        core.write_reg_with_label(0, Value::Int(5), Label::Secret)
            .unwrap();
        core.write_reg_with_label(1, Value::Int(6), Label::Public)
            .unwrap();
        core.dispatch_builtin_function(
            &module,
            &BuiltinFunction::new_kind(K::ArrayUnshift),
            RegRange { start: 0, count: 2 },
            Some(Value::Object(unshift_arr)),
            None,
        )
        .unwrap();
        // The Public element at "0" moves to "2" with its label, and each
        // argument labels only its own place (bd-4ypkd).
        assert_eq!(core.own_property_label(unshift_arr, "0"), Label::Secret);
        assert_eq!(core.own_property_label(unshift_arr, "1"), Label::Public);
        assert_eq!(core.own_property_label(unshift_arr, "2"), Label::Public);

        core.replace_pending_hostcall_result_label(None).unwrap();
        let shift_arr = core
            .alloc_array_from_values(&[Value::Int(1), Value::Int(7)])
            .unwrap();
        core.set_own_property_label(shift_arr, "1", &Label::Secret)
            .unwrap();
        core.dispatch_builtin_function(
            &module,
            &BuiltinFunction::new_kind(K::ArrayShift),
            RegRange { start: 0, count: 0 },
            Some(Value::Object(shift_arr)),
            None,
        )
        .unwrap();
        assert_eq!(core.own_property_label(shift_arr, "0"), Label::Secret);

        core.replace_pending_hostcall_result_label(None).unwrap();
        let fill_arr = core
            .alloc_array_from_values(&[Value::Int(1), Value::Int(2), Value::Int(3)])
            .unwrap();
        core.write_reg_with_label(0, Value::Int(8), Label::Secret)
            .unwrap();
        core.write_reg_with_label(1, Value::Int(1), Label::Public)
            .unwrap();
        core.write_reg_with_label(2, Value::Int(2), Label::Public)
            .unwrap();
        core.dispatch_builtin_function(
            &module,
            &BuiltinFunction::new_kind(K::ArrayFill),
            RegRange { start: 0, count: 3 },
            Some(Value::Object(fill_arr)),
            None,
        )
        .unwrap();
        assert_eq!(core.own_property_label(fill_arr, "0"), Label::Public);
        assert_eq!(core.own_property_label(fill_arr, "1"), Label::Secret);
        assert_eq!(core.own_property_label(fill_arr, "2"), Label::Public);

        // slice, concat (both spreadable array with Secret element and Confidential primitive arg),
        // toReversed, with, and toSpliced on ordinary Array [Public(2), Secret(7)].
        let src = core
            .alloc_array_from_values(&[Value::Int(2), Value::Int(7)])
            .unwrap();
        core.set_own_property_label(src, "1", &Label::Secret)
            .unwrap();

        core.replace_pending_hostcall_result_label(None).unwrap();
        let Value::Object(sliced) = core
            .dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArraySliceMethod),
                RegRange { start: 0, count: 0 },
                Some(Value::Object(src)),
                None,
            )
            .unwrap()
        else {
            panic!("slice returns array");
        };
        assert_eq!(core.own_property_label(sliced, "0"), Label::Public);
        assert_eq!(core.own_property_label(sliced, "1"), Label::Secret);
        // The new list is no more than where its elements are.
        assert_eq!(
            core.take_pending_hostcall_result_label()
                .unwrap_or(Label::Public),
            Label::Public
        );

        let public_head = core.alloc_array_from_values(&[Value::Int(1)]).unwrap();
        core.replace_pending_hostcall_result_label(None).unwrap();
        core.write_reg_with_label(0, Value::Int(9), Label::Confidential)
            .unwrap();
        core.write_reg_with_label(1, Value::Object(src), Label::Public)
            .unwrap();
        let Value::Object(concat_out) = core
            .dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayConcat),
                RegRange { start: 0, count: 2 },
                Some(Value::Object(public_head)),
                None,
            )
            .unwrap()
        else {
            panic!("concat returns array");
        };
        assert_eq!(core.own_property_label(concat_out, "0"), Label::Public);
        assert_eq!(
            core.own_property_label(concat_out, "1"),
            Label::Confidential
        );
        assert_eq!(core.own_property_label(concat_out, "2"), Label::Public);
        assert_eq!(core.own_property_label(concat_out, "3"), Label::Secret);
        assert_eq!(
            core.take_pending_hostcall_result_label()
                .unwrap_or(Label::Public),
            Label::Public
        );

        let rev_src = core
            .alloc_array_from_values(&[Value::Int(7), Value::Int(2)])
            .unwrap();
        core.set_own_property_label(rev_src, "0", &Label::Secret)
            .unwrap();
        core.replace_pending_hostcall_result_label(None).unwrap();
        let Value::Object(rev) = core
            .dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayToReversed),
                RegRange { start: 0, count: 0 },
                Some(Value::Object(rev_src)),
                None,
            )
            .unwrap()
        else {
            panic!("toReversed returns array");
        };
        assert_eq!(core.own_property_label(rev, "0"), Label::Public);
        assert_eq!(core.own_property_label(rev, "1"), Label::Secret);
        assert_eq!(
            core.take_pending_hostcall_result_label()
                .unwrap_or(Label::Public),
            Label::Public
        );

        core.replace_pending_hostcall_result_label(None).unwrap();
        core.write_reg_with_label(0, Value::Int(1), Label::Public)
            .unwrap();
        core.write_reg_with_label(1, Value::Int(42), Label::Public)
            .unwrap();
        let Value::Object(replaced) = core
            .dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayWith),
                RegRange { start: 0, count: 2 },
                Some(Value::Object(src)),
                None,
            )
            .unwrap()
        else {
            panic!("with returns array");
        };
        assert_eq!(core.own_property_label(replaced, "0"), Label::Public);
        assert_eq!(core.own_property_label(replaced, "1"), Label::Public);

        core.replace_pending_hostcall_result_label(None).unwrap();
        core.write_reg_with_label(0, Value::Int(1), Label::Public)
            .unwrap();
        core.write_reg_with_label(1, Value::Int(0), Label::Public)
            .unwrap();
        core.write_reg_with_label(2, Value::Int(99), Label::Confidential)
            .unwrap();
        let Value::Object(spliced_copy) = core
            .dispatch_builtin_function(
                &module,
                &BuiltinFunction::new_kind(K::ArrayToSpliced),
                RegRange { start: 0, count: 3 },
                Some(Value::Object(src)),
                None,
            )
            .unwrap()
        else {
            panic!("toSpliced returns array");
        };
        assert_eq!(core.own_property_label(spliced_copy, "0"), Label::Public);
        assert_eq!(
            core.own_property_label(spliced_copy, "1"),
            Label::Confidential
        );
        assert_eq!(core.own_property_label(spliced_copy, "2"), Label::Secret);
        assert_eq!(
            core.take_pending_hostcall_result_label()
                .unwrap_or(Label::Public),
            Label::Public
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn packed_singleton_length_update_fits_the_exact_post_delete_budget() {
        let (_, mut core) = bd_ojvo1_test_core();
        let id = core.alloc_array_from_values(&[Value::Int(7)]).unwrap();
        let before = core.estimated_memory_bytes();
        assert!(core.remove_object_property(id, "0").unwrap());
        let after = core.recompute_estimated_memory_bytes();
        assert_eq!(before - after, 4);
        assert_eq!(core.estimated_memory_bytes(), after);
        core.config.max_total_memory_bytes = after;
        assert!(
            core.set_array_length_after_dense_tail_removal(id, 1, 0, "0")
                .unwrap()
        );
        assert_eq!(core.array_like_length(id), Ok(0));
        assert!(core.array_cache_matches_visible_length(id, 0));
        assert_eq!(core.estimated_memory_bytes(), after);
        assert_eq!(core.recompute_estimated_memory_bytes(), after);
    }

    #[test]
    fn packed_shift_keeps_memory_and_the_visible_length_in_sync() {
        for fill in [
            Value::Int(3),
            Value::Float(Float64::new(-0.0)),
            Value::str("a string for the overflow table"),
        ] {
            let (_, mut core) = bd_ojvo1_test_core();
            let id = core
                .alloc_array_from_values(&vec![fill.clone(); 133])
                .unwrap();
            let slot = id.0 as usize;
            let kind = core.heap[slot].properties.dense_kind();
            assert_ne!(kind, DenseElementKind::Sparse);
            core.config.max_total_memory_bytes = core.estimated_memory_bytes();
            for length in (1..=133).rev() {
                let before = core.estimated_memory_bytes();
                assert_eq!(
                    core.shift_dense_array_in_place(id, length).unwrap(),
                    Some(fill.clone())
                );
                assert_eq!(core.array_like_length(id), Ok(length - 1));
                assert_eq!(core.heap[slot].properties.dense_kind(), kind);
                assert!(core.array_cache_matches_visible_length(id, length - 1));
                assert!(
                    core.estimated_memory_bytes() < before,
                    "{kind:?} shift at length {length}: before {before}, after {}, recomputed {}, carrier {}",
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes(),
                    core.heap[slot].properties.estimated_bytes(),
                );
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }

    #[test]
    fn packed_callback_results_match_property_definitions_and_refusals() {
        for length in [0, 7] {
            let (_, mut ordinary) = bd_ojvo1_test_core();
            let (_, mut fast) = bd_ojvo1_test_core();
            let id = ordinary.alloc_array_with_length(length).unwrap();
            assert_eq!(fast.alloc_array_with_length(length).unwrap(), id);
            let slot = id.0 as usize;
            let values = [
                Value::Int(1),
                Value::Int(2),
                Value::Float(Float64::new(-0.0)),
                Value::Object(id),
                Value::Undefined,
                Value::Bool(true),
                Value::Null,
            ];
            for (index, value) in values.iter().enumerate() {
                let before = ordinary.estimated_memory_bytes();
                let delta = if index < 2 {
                    4
                } else if index == 2 {
                    16
                } else {
                    8
                };
                for denied in [true, false] {
                    let limit = before + delta - u64::from(denied);
                    for core in [&mut fast, &mut ordinary] {
                        core.config.max_total_memory_bytes = limit;
                        core.gc_clear_remembered_set();
                    }
                    let expected = ordinary.create_labeled_data_property_or_throw(
                        id,
                        index.to_string(),
                        value.clone(),
                        &Label::Public,
                    );
                    let actual =
                        fast.define_array_callback_result(id, index, value.clone(), &Label::Public);
                    if denied {
                        assert!(matches!(
                            expected,
                            Err(InterpreterError::MemoryBudgetExceeded { .. })
                        ));
                        assert_eq!(fast.estimated_memory_bytes(), before);
                    } else {
                        assert_eq!(actual, Ok(true));
                        assert_eq!(fast.estimated_memory_bytes(), before + delta);
                    }
                    assert_eq!(actual.map(|_| ()), expected);
                    assert_eq!(fast.seed_epoch, ordinary.seed_epoch);
                    assert_eq!(fast.gc_is_remembered(id), !denied);
                    assert_eq!(
                        fast.gc_get_remembered_set(),
                        ordinary.gc_get_remembered_set()
                    );
                    assert_eq!(
                        fast.estimated_memory_bytes(),
                        ordinary.estimated_memory_bytes()
                    );
                    assert_eq!(
                        fast.estimated_memory_bytes(),
                        fast.recompute_estimated_memory_bytes()
                    );
                    let array = &fast.heap[slot];
                    let reference = &ordinary.heap[slot];
                    assert!(!array.properties.is_materialized_view_cached());
                    assert_eq!(array.cached_dense_length, reference.cached_dense_length);
                    assert_eq!(
                        array.properties.get_ordinary_int("length"),
                        Some(length as i64)
                    );
                    for k in 0..=index as u32 {
                        assert_eq!(
                            array.properties.get_index_value(k),
                            reference.properties.get_index_value(k)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn packed_callback_results_fall_back_on_dynamic_labels_gaps_and_overwrites() {
        let (_, mut core) = bd_ojvo1_test_core();
        let id = core.alloc_array_with_length(5).unwrap();
        for (index, value, label) in [
            (0, Value::str("inline"), Label::Public),
            (1, Value::Int(25), Label::Secret),
            (2, Value::Int(53), Label::Public),
            (1, Value::Bool(false), Label::Public),
            (4, Value::Int(90), Label::Public),
        ] {
            assert_eq!(
                core.define_array_callback_result(id, index, value.clone(), &label),
                Ok(false)
            );
            assert_eq!(core.own_property_label(id, &index.to_string()), label);
            assert_eq!(
                core.heap[id.0 as usize]
                    .properties
                    .get_index_value(index as u32),
                Some(value)
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
        assert_eq!(core.heap[id.0 as usize].properties.get_index_value(3), None);
        assert_eq!(core.array_like_length(id), Ok(5));
    }

    #[test]
    fn packed_push_charges_one_widening_before_any_store() {
        let half = Value::Float(Float64::new(0.5));
        let text = Value::str("a string that cannot be stored inline");
        let dynamic = 32 + InterpreterCore::estimate_value_bytes(&text);
        for (incoming, delta) in [
            (vec![Value::Int(3), Value::Int(4)], 8),
            // The first new integer widens with the original two.
            (vec![Value::Int(3), half.clone()], 24),
            // A second wide argument must not widen the prefix twice.
            (vec![half.clone(), half.clone()], 24),
            (vec![half, text, Value::Int(4)], 32 + dynamic),
        ] {
            for denied in [true, false] {
                let (module, mut core) = bd_ojvo1_test_core();
                let original = [Value::Int(1), Value::Int(2)];
                let id = core.alloc_array_from_values(&original).unwrap();
                let args = RegRange {
                    start: 5,
                    count: incoming.len() as u32,
                };
                for (offset, value) in incoming.iter().enumerate() {
                    core.write_reg_with_label(
                        args.start + offset as u32,
                        value.clone(),
                        Label::Public,
                    )
                    .unwrap();
                }
                assert_eq!(core.array_append_delta(id, 2, args), Some(delta));
                let before = core.estimated_memory_bytes();
                core.config.max_total_memory_bytes = before + delta - u64::from(denied);
                let result = core.dispatch_builtin_function_inner(
                    &module,
                    &BuiltinFunction::new_kind(BuiltinFunctionKind::ArrayPush),
                    args,
                    Some(Value::Object(id)),
                    None,
                );
                let mut expected = original.to_vec();
                if denied {
                    assert!(matches!(
                        result,
                        Err(InterpreterError::MemoryBudgetExceeded { .. })
                    ));
                    assert_eq!(core.estimated_memory_bytes(), before);
                } else {
                    expected.extend_from_slice(&incoming);
                    assert_eq!(result, Ok(Value::Int(expected.len() as i64)));
                    assert_eq!(core.estimated_memory_bytes(), before + delta);
                }
                assert_eq!(core.array_like_length(id), Ok(expected.len()));
                let object = &core.heap[id.0 as usize];
                assert_eq!(object.cached_dense_length, Some(expected.len() as u32));
                for (index, item) in expected.iter().enumerate() {
                    assert_eq!(
                        object.properties.get_index_value(index as u32).as_ref(),
                        Some(item)
                    );
                }
                assert!(
                    object
                        .properties
                        .get_index_value(expected.len() as u32)
                        .is_none()
                );
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }

    #[test]
    fn packed_read_after_set_keeps_dispatch_guard_and_execution_off_the_ordered_view() {
        let (module, mut core) = bd_ojvo1_test_core();
        let id = core
            .alloc_array_from_values(&vec![Value::Int(1); 2048])
            .unwrap();
        let slot = id.0 as usize;
        let get = CompactTier1Instruction {
            opcode: CompactTier1Opcode::GetProperty,
            aara_block_run: 1,
            dst: 2,
            lhs: 0,
            rhs: 1,
            payload: 0,
        };
        core.write_reg(0, Value::Object(id)).unwrap();
        for (index, input) in [
            (0, Value::Float(Float64::new(-0.0))),
            (2, Value::Int(2)),
            (42, Value::str("42")),
            (2047, Value::Float(Float64::new(2047.0))),
        ] {
            let key = InterpreterCore::generic_index_key(index);
            let expected = Value::Int(15 + index as i64);
            assert!(
                core.proxy_aware_set_runtime_property(
                    Some(&module),
                    id,
                    &key,
                    expected.clone(),
                    Value::Object(id),
                    0,
                )
                .unwrap()
            );
            assert!(!core.heap[slot].properties.is_materialized_view_cached());
            core.write_reg(1, input).unwrap();
            assert_eq!(
                core.compact_own_data_property_read(&get, &module),
                Some((id, expected.clone()))
            );
            assert!(!core.heap[slot].properties.is_materialized_view_cached());
            let flow = crate::baseline_interpreter::core_streams_and_ifc::DispatchControlFlow::new(
                &module,
            );
            assert!(
                core.try_execute_compact_tier1_instruction(&flow, get, &mut None)
                    .unwrap()
            );
            assert_eq!(core.read_reg(2).unwrap(), expected);
            assert_eq!(
                core.ordinary_own_property_fast_read(id, &key),
                Some((expected, Some(Label::Public)))
            );
            assert!(!core.heap[slot].properties.is_materialized_view_cached());
        }
        let key = InterpreterCore::generic_index_key(2047);
        core.set_own_runtime_property_label(id, &key, &Label::Secret)
            .unwrap();
        assert!(core.compact_own_data_property_read(&get, &module).is_none());
        assert_eq!(
            core.ordinary_own_property_fast_read(id, &key),
            Some((Value::Int(2062), Some(Label::Secret)))
        );
        assert!(!core.heap[slot].properties.is_materialized_view_cached());
    }

    #[test]
    fn packed_read_exact_keys_distinguish_surrogates_accessors_and_missing_indices() {
        let (_, mut core) = bd_ojvo1_test_core();
        let id = core.alloc_array_from_values(&[Value::Int(5)]).unwrap();
        let lone = RuntimePropertyKey::String(JsString::from_code_units(&[0xd800]));
        let replacement = RuntimePropertyKey::String(JsString::from("\u{fffd}"));
        let missing = InterpreterCore::generic_index_key(2);
        let accessor = Value::Accessor {
            get: None,
            set: None,
        };
        for (key, value) in [(&lone, Value::Int(3)), (&replacement, accessor.clone())] {
            core.set_object_runtime_property(id, key.clone(), value)
                .unwrap();
        }
        assert_eq!(
            core.ordinary_own_property_fast_read(id, &lone),
            Some((Value::Int(3), Some(Label::Public)))
        );
        assert_eq!(
            core.ordinary_own_property_fast_read(id, &replacement),
            Some((accessor, None))
        );
        assert_eq!(core.ordinary_own_property_fast_read(id, &missing), None);
        assert_eq!(
            core.ordinary_own_property_fast_read(id, &InterpreterCore::generic_index_key(0)),
            Some((Value::Int(5), Some(Label::Public)))
        );
    }

    #[test]
    fn packed_storage_admits_prepend_and_splice_at_exact_retained_bytes() {
        let text = Value::Str("long prepended text payload".into());
        let incoming = [
            Value::Int(2),
            Value::Float(Float64::new(-0.0)),
            text.clone(),
        ];
        for (start, delete) in [(0, 0), (0, 2), (5, 1), (12, 0)] {
            let (_, mut core) = bd_ojvo1_test_core();
            let mut plain: Vec<_> = (0..12).map(Value::Int).collect();
            let id = core.alloc_array_from_values(&plain).unwrap();
            let slot = id.0 as usize;
            let before = core.estimated_memory_bytes();
            let epoch = core.seed_epoch;
            let new_len = 12 - delete + incoming.len();
            let added =
                8 * new_len as u64 + 32 + InterpreterCore::estimate_value_bytes(&text) - 4 * 12;
            let target = before + added;
            let apply = |core: &mut InterpreterCore| {
                if start == 0 && delete == 0 {
                    return core
                        .unshift_dense_array_in_place(id, 12, incoming.to_vec())
                        .map(|r| {
                            r.map(|len| {
                                assert_eq!(len, new_len);
                                Vec::new()
                            })
                        });
                }
                core.splice_dense_array_in_place(id, 12, start, delete, incoming.to_vec())
            };
            core.gc_clear_remembered_set();
            core.config.max_total_memory_bytes = target - 1;
            assert!(matches!(
                apply(&mut core),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(core.estimated_memory_bytes(), before);
            assert_eq!(core.seed_epoch, epoch);
            assert!(!core.gc_is_remembered(id));
            assert_eq!(core.heap[slot].properties.dense_elems_estimated_bytes(), 48);
            assert_eq!(core.heap[slot].cached_dense_length, Some(12));
            core.config.max_total_memory_bytes = target;
            let removed = apply(&mut core).unwrap().unwrap();
            let expected: Vec<_> = plain
                .splice(start..start + delete, incoming.clone())
                .collect();
            assert_eq!(removed, expected);
            let object = &core.heap[slot];
            assert!(!object.properties.is_dense_sparse());
            assert!(!object.properties.is_materialized_view_cached());
            assert_eq!(
                object.properties.get_ordinary_int("length"),
                Some(new_len as i64)
            );
            assert_eq!(object.cached_dense_length, Some(new_len as u32));
            for (i, value) in plain.into_iter().enumerate() {
                assert_eq!(object.properties.get_index_value(i as u32), Some(value));
            }
            assert!(core.gc_is_remembered(id));
            assert_eq!(core.estimated_memory_bytes(), target);
            assert_eq!(core.recompute_estimated_memory_bytes(), target);
        }
    }

    #[test]
    fn packed_storage_checks_exact_width_and_downgrade_before_mutation() {
        let fixture = vec![Value::Int(42); 37];
        for (key, value) in [
            ("11", Some(Value::Int(-1))),
            ("11", Some(Value::Float(Float64::new(-0.0)))),
            ("11", Some(Value::Str("wide value".into()))),
            (
                "11",
                Some(Value::Accessor {
                    get: None,
                    set: None,
                }),
            ),
            ("42", Some(Value::Int(22))),
            ("tail", Some(Value::Int(55))),
            ("11", None),
            ("36", None),
        ] {
            let (_, mut core) = bd_ojvo1_test_core();
            let id = core.alloc_array_from_values(&fixture).unwrap();
            let slot = id.0 as usize;
            let start = core.estimated_memory_bytes();
            let epoch = core.seed_epoch;
            let before = core.heap[slot].properties.clone();
            let initial_length = core.heap[slot].cached_dense_length;
            let mut expected = before.clone();
            if let Some(value) = &value {
                expected.insert(key.into(), value.clone());
            } else {
                assert!(expected.remove(key).is_some());
            }
            let target = start - before.estimated_bytes() + expected.estimated_bytes();
            let apply = |core: &mut InterpreterCore| {
                if let Some(value) = &value {
                    core.set_object_property(id, key.into(), value.clone())
                } else {
                    core.remove_object_property(id, key)
                        .map(|removed| assert!(removed))
                }
            };
            core.gc_clear_remembered_set();
            if target > start {
                core.config.max_total_memory_bytes = target - 1;
                assert!(matches!(
                    apply(&mut core),
                    Err(InterpreterError::MemoryBudgetExceeded { .. })
                ));
                assert_eq!(core.estimated_memory_bytes(), start);
                assert_eq!(core.seed_epoch, epoch);
                assert!(!core.gc_is_remembered(id));
                assert_eq!(core.heap[slot].cached_dense_length, initial_length);
                assert_eq!(core.heap[slot].properties.dense_kind(), before.dense_kind());
                assert_eq!(core.heap[slot].properties, before);
            }
            core.config.max_total_memory_bytes = target.max(start);
            apply(&mut core).unwrap();
            assert_eq!(core.estimated_memory_bytes(), target);
            assert_eq!(core.recompute_estimated_memory_bytes(), target);
            assert_eq!(core.heap[slot].properties, expected);
        }
    }

    #[test]
    fn shaped_data_stores_charge_lossless_tags_before_publishing() {
        let wide = Value::Str("a payload longer than an inline tag".into());
        let extra = 32 + InterpreterCore::estimate_value_bytes(&wide);
        for (value, overflow) in [
            (Value::Int(i64::MAX), 32),
            (Value::Float(Float64::new(4_294_967_296.0)), 32),
            (Value::Float(Float64::new(-0.0)), 0),
            (Value::Str("abc".into()), 0),
            (wide, extra),
        ] {
            for existing in [false, true] {
                let (_, mut core) = bd_ojvo1_test_core();
                let id = core.alloc_object_with_prototype(None).unwrap();
                let slot = id.0 as usize;
                let key = RuntimePropertyKey::String("x".into());
                if existing {
                    core.set_object_property(id, "x".into(), Value::Int(7))
                        .unwrap();
                    assert!(core.heap[slot].properties.is_shaped());
                    assert_eq!(core.plain_store_observation_steps(id, &key), Some(1));
                    assert!(!core.heap[slot].properties.is_materialized_view_cached());
                }
                let start = core.estimated_memory_bytes();
                let epoch = core.seed_epoch;
                let target = start + overflow + if existing { 0 } else { 8 };
                core.gc_clear_remembered_set();
                let write = |core: &mut InterpreterCore| {
                    core.set_object_runtime_property_ref(id, &key, value.clone())
                };
                if target > start {
                    core.config.max_total_memory_bytes = target - 1;
                    assert!(matches!(
                        write(&mut core),
                        Err(InterpreterError::MemoryBudgetExceeded { .. })
                    ));
                    assert_eq!(core.estimated_memory_bytes(), start);
                    assert_eq!(core.seed_epoch, epoch);
                    assert!(!core.gc_is_remembered(id));
                    assert_eq!(
                        core.heap[slot].properties.get_value("x"),
                        existing.then_some(Value::Int(7))
                    );
                }
                core.config.max_total_memory_bytes = target;
                write(&mut core).unwrap();
                assert_eq!(core.seed_epoch, epoch + 1);
                assert!(core.gc_is_remembered(id));
                let properties = &core.heap[slot].properties;
                assert!(properties.is_shaped());
                assert!(!properties.is_materialized_view_cached());
                assert_eq!(properties.estimated_bytes(), 8 + overflow);
                let found = properties.get_value("x").unwrap();
                assert_eq!(found, value);
                if let Value::Float(expected) = &value {
                    assert!(matches!(found, Value::Float(actual)
                        if actual.0.to_bits() == expected.0.to_bits()));
                }
                assert_eq!(core.estimated_memory_bytes(), target);
                assert_eq!(core.recompute_estimated_memory_bytes(), target);
                core.set_object_property(id, "x".into(), Value::Null)
                    .unwrap();
                assert_eq!(core.estimated_memory_bytes(), target - overflow);
                assert_eq!(core.recompute_estimated_memory_bytes(), target - overflow);
                assert!(core.heap[slot].properties.is_shaped());
            }
        }
    }

    #[test]
    fn packed_set_tests_descriptors_and_updates_length_without_a_projection() {
        let (_, mut core) = bd_ojvo1_test_core();
        let id = core
            .alloc_array_from_values(&vec![Value::Int(21); 1024])
            .unwrap();
        let slot = id.0 as usize;
        core.mutate_heap(|heap| {
            let properties = &mut heap[slot].properties;
            *properties = properties.clone();
        });
        core.active_inline_callback_context_label = Some(Label::Public);
        let start = core.instructions_executed;
        let epoch = core.seed_epoch;
        let memory = core.estimated_memory_bytes;
        core.gc_clear_remembered_set();
        for n in 0..1024_u32 {
            let index = 1023 - n;
            let key = InterpreterCore::generic_index_key(u64::from(index));
            let value = Value::Int(i64::from(n));
            assert!(
                core.proxy_aware_set_runtime_property(
                    None,
                    id,
                    &key,
                    value.clone(),
                    Value::Object(id),
                    0,
                )
                .unwrap()
            );
            let object = &core.heap[slot];
            assert_eq!(object.properties.get_index_value(index), Some(value));
            assert_eq!(object.properties.get_ordinary_int("length"), Some(1024));
            assert_eq!(object.cached_dense_length, Some(1024));
            assert!(!object.properties.is_materialized_view_cached());
        }
        // One observation and three mutation admissions. Each admission
        // advances the seed even when the Public label map remains empty,
        // followed by the store and dense-length maintenance.
        assert_eq!(core.instructions_executed - start, 4 * 1024);
        assert_eq!(core.seed_epoch - epoch, (3 + 2) * 1024);
        assert_eq!(core.estimated_memory_bytes, memory);
        assert!(core.gc_is_remembered(id));
        let key = InterpreterCore::generic_index_key(13);
        let mut attrs = core.heap[slot].own_property_attributes(&key);
        attrs.writable = false;
        core.set_own_property_attributes(id, &key, attrs).unwrap();
        let prior = core.heap[slot].properties.get_index_value(13);
        assert!(
            !core
                .proxy_aware_set_runtime_property(
                    None,
                    id,
                    &key,
                    Value::Int(4),
                    Value::Object(id),
                    0,
                )
                .unwrap()
        );
        assert_eq!(core.heap[slot].properties.get_index_value(13), prior);
        assert!(!core.heap[slot].properties.is_materialized_view_cached());
        for index in [1024_u32, 1031] {
            let key = InterpreterCore::generic_index_key(u64::from(index));
            assert!(
                core.proxy_aware_set_runtime_property(
                    None,
                    id,
                    &key,
                    Value::Int(6),
                    Value::Object(id),
                    0,
                )
                .unwrap()
            );
            let length = index + 1;
            assert_eq!(
                core.heap[slot].properties.get_ordinary_int("length"),
                Some(i64::from(length))
            );
            assert_eq!(
                core.heap[slot].cached_dense_length,
                (index == 1024).then_some(length)
            );
        }
    }

    #[test]
    fn packed_set_respects_getter_only_and_distinct_receiver_accessors() {
        let (_, mut core) = bd_ojvo1_test_core();
        let id = core.alloc_array_from_values(&[Value::Int(8)]).unwrap();
        let receiver = core.alloc_array_from_values(&[Value::Int(2)]).unwrap();
        let key = InterpreterCore::generic_index_key(0);
        let accessor = Value::Accessor {
            get: None,
            set: None,
        };
        core.set_object_property(receiver, "0".into(), accessor.clone())
            .unwrap();
        for owner in [id, receiver] {
            assert!(
                !core
                    .proxy_aware_set_runtime_property(
                        None,
                        owner,
                        &key,
                        Value::Int(-1),
                        Value::Object(receiver),
                        0,
                    )
                    .unwrap()
            );
            assert_eq!(
                core.heap[receiver.0 as usize].own_runtime_property_value(&key),
                Some(accessor.clone())
            );
            assert_eq!(
                core.heap[id.0 as usize].properties.get_index_value(0),
                Some(Value::Int(8))
            );
        }
    }

    #[test]
    fn packed_mutation_and_iteration_guards_never_build_an_ordered_view() {
        use BuiltinFunctionKind as K;
        const LEN: u32 = 4096;
        for (kind, last) in [
            (DenseElementKind::PackedSmi, Value::Int(-3)),
            (
                DenseElementKind::PackedF64,
                Value::Float(Float64::new(-0.0)),
            ),
            (
                DenseElementKind::PackedVal,
                Value::str("a non-inline string"),
            ),
        ] {
            let (_, mut core) = bd_ojvo1_test_core();
            let mut values = vec![Value::Int(17); LEN as usize];
            values[LEN as usize - 1] = last;
            let id = core.alloc_array_from_values(&values).unwrap();
            let slot = id.0 as usize;
            core.mutate_heap(|heap| {
                let object = &mut heap[slot];
                object.properties = object.properties.clone();
            });
            let object = &core.heap[slot];
            assert_eq!(object.properties.dense_kind(), kind);
            assert!(!object.properties.is_materialized_view_cached());
            assert_eq!(mutation_length(object), Some(LEN));
            assert!(append_targets_absent(object, LEN, 3));
            assert!(!append_targets_absent(object, LEN - 1, 3));
            assert!(pop_can_use_storage(object, LEN));
            assert!(!pop_can_use_storage(object, LEN + 1));
            assert!(plain_writable_range(object, 0, LEN));
            assert!(!plain_writable_range(object, 0, LEN + 1));
            assert!(plain_writable_or_absent_range(
                object,
                LEN - 1,
                LEN + 1,
                true
            ));
            assert!(core.array_has_dense_data_elements(id));
            assert!(core.array_cache_matches_visible_length(id, LEN as usize));
            assert!(core.dense_array_moves_are_plain(id, LEN as usize).unwrap());
            assert!(!core.sparse_array_iteration_requires_generic(id, K::ArrayMap));
            assert!(!object.properties.is_materialized_view_cached());

            let key = InterpreterCore::generic_index_key(u64::from(LEN - 1));
            let mut attrs = object.own_property_attributes(&key);
            attrs.writable = false;
            attrs.configurable = false;
            core.mutate_heap(|heap| {
                heap[slot].property_attributes_mut().insert(key, attrs);
            });
            let object = &core.heap[slot];
            assert!(!pop_can_use_storage(object, LEN));
            assert!(!core.array_has_dense_data_elements(id));
            assert!(plain_writable_range(object, 0, LEN - 1));
            assert!(!object.properties.is_materialized_view_cached());
        }
    }

    #[test]
    fn queued_range_guard_requires_current_coverage_and_no_overrides() {
        let (_, mut core) = bd_ojvo1_test_core();
        let id = core
            .alloc_array_from_values(&[Value::Int(1), Value::Int(2), Value::Int(3)])
            .unwrap();
        let index = id.0 as usize;
        core.mutate_heap(|heap| {
            heap[index].properties.materialize_all_to_fallback_mut();
        });
        assert!(core.heap[index].properties.is_dense_sparse());
        assert!(core.dense_array_moves_are_plain(id, 3).unwrap());
        assert!(core.array_has_dense_data_elements(id));
        // A low-level write can leave the visible length and cached
        // length unchanged. The live count alone cannot prove density.
        core.mutate_heap(|heap| {
            let props = &mut heap[index].properties;
            props.remove_index(1);
            props.insert_index(3, Value::Int(4));
        });
        assert!(core.dense_array_moves_are_plain(id, 3).unwrap());
        assert!(!core.array_has_dense_data_elements(id));
        core.mutate_heap(|heap| {
            let props = &mut heap[index].properties;
            props.remove_index(3);
            props.insert_index(
                1,
                Value::Accessor {
                    get: None,
                    set: None,
                },
            );
        });
        assert!(!core.dense_array_moves_are_plain(id, 3).unwrap());
        assert!(!core.array_has_dense_data_elements(id));
        core.mutate_heap(|heap| {
            let object = &mut heap[index];
            object.properties.insert_index(1, Value::Int(1));
            object.is_frozen = true;
        });
        assert!(!core.array_has_dense_data_elements(id));
    }

    #[test]
    fn tail_checks_do_not_require_dense_or_writable_preceding_elements() {
        let mut object = array(80_000);
        // No preceding elements at all. Only the last element matters to pop.
        object.properties.insert("79999".to_string(), Value::Int(7));
        assert!(pop_can_use_storage(&object, 80_000));
        assert!(append_targets_absent(&object, 80_000, 2));
        assert!(!append_targets_absent(&object, 79_999, 2));
        object.properties.remove("79999");
        assert!(!pop_can_use_storage(&object, 80_000));
    }

    #[test]
    fn tail_refusal_depends_on_configurability_not_writability() {
        let mut object = array(1);
        object.properties.insert("0".to_string(), Value::Int(3));
        let key = InterpreterCore::generic_index_key(0);
        let mut attributes = object.own_property_attributes(&key);
        attributes.writable = false;
        attributes.configurable = true;
        object
            .property_attributes_mut()
            .insert(key.clone(), attributes);
        assert!(pop_can_use_storage(&object, 1));
        let mut attributes = object.own_property_attributes(&key);
        attributes.configurable = false;
        object.property_attributes_mut().insert(key, attributes);
        assert!(!pop_can_use_storage(&object, 1));
    }

    #[test]
    fn a_narrow_fill_checks_only_its_write_range() {
        let mut object = array(80_000);
        object.properties.insert("40000".to_string(), Value::Int(7));
        assert!(plain_writable_range(&object, 40_000, 40_001));
        assert!(!plain_writable_range(&object, 39_999, 40_001));
        assert!(plain_writable_range(&object, 80_000, 80_000));
        assert!(plain_writable_range(&object, 7, 2));
        assert_eq!(primitive_index(Some(Value::Int(-3)), 10, 0), Some(7));
        assert_eq!(primitive_index(Some(Value::Int(-30)), 10, 0), Some(0));
        assert_eq!(primitive_index(Some(Value::Int(30)), 10, 0), Some(10));
        assert_eq!(primitive_index(None, 10, 10), Some(10));
        assert_eq!(primitive_index(Some(Value::str("2")), 10, 0), None);
    }

    #[test]
    fn invalid_lengths_and_non_index_tail_writes_take_the_spec_path() {
        let mut object = array(0);
        assert_eq!(mutation_length(&object), Some(0));
        assert!(pop_can_use_storage(&object, 0));
        assert!(append_targets_absent(&object, 0, 0));
        assert!(!append_targets_absent(&object, u32::MAX, 1));
        assert!(!append_targets_absent(&object, u32::MAX - 1, 2));
        for length in [-1, i64::from(u32::MAX) + 1] {
            object
                .properties
                .insert("length".to_string(), Value::Int(length));
            assert_eq!(mutation_length(&object), None);
        }
    }

    fn reference_range(object: &HeapObject, start: u32, end: u32) -> bool {
        (start..end).all(|index| {
            let key = InterpreterCore::generic_index_key(u64::from(index));
            !matches!(
                object.own_runtime_property_value(&key),
                None | Some(Value::Accessor { .. })
            ) && object.own_property_attributes(&key).writable
        })
    }

    #[test]
    fn default_metadata_and_overrides_have_identical_range_semantics() {
        let mut object = array(128);
        for index in 0..128 {
            object
                .properties
                .insert(index.to_string(), Value::Int(index));
        }
        // One read-only index among arbitrarily many unrelated descriptors.
        // Range semantics and short-fill work must not depend on dictionary size.
        let key = InterpreterCore::generic_index_key(64);
        let mut attributes = object.own_property_attributes(&key);
        attributes.writable = false;
        object.property_attributes_mut().insert(key, attributes);
        for unrelated in 0..128 {
            let key = RuntimePropertyKey::String(format!("named-{unrelated}").into());
            object.property_attributes_mut().insert(key, attributes);
            for (start, end) in [(0, 64), (0, 128), (64, 65), (65, 66), (128, 128), (9, 3)] {
                assert_eq!(
                    plain_writable_range(&object, start, end),
                    reference_range(&object, start, end)
                );
            }
        }
        object.is_frozen = true;
        assert!(!plain_writable_range(&object, 1, 2));
        assert!(plain_writable_range(&object, 2, 2));
        assert!(!pop_can_use_storage(&object, 128));
    }

    #[test]
    fn ordinary_dense_guards_never_request_a_formatted_property_key() {
        let mut object = array(16_384);
        for index in 0..16_384 {
            object
                .properties
                .insert(index.to_string(), Value::Int(index));
        }
        assert!(range_with_keys(&object, 0, 16_384, false, |_| {
            panic!("ordinary numeric storage needs no property-name allocation")
        }));
        assert!(range_with_keys(&object, 8_192, 8_193, false, |_| {
            panic!("a narrow fill needs no property-name allocation either")
        }));
        let holey = array(10_000);
        assert!(plain_writable_or_absent_range(&holey, 0, 10_000, true));
        assert!(!plain_writable_or_absent_range(&holey, 0, 10_000, false));
        // After metadata appears, only the touched index is looked up even
        // when a large unrelated descriptor dictionary is present.
        for index in 0..16_384 {
            let key = RuntimePropertyKey::String(format!("named-{index}").into());
            let mut attributes = object.own_property_attributes(&key);
            attributes.writable = false;
            object.property_attributes_mut().insert(key, attributes);
        }
        let mut requests = Vec::new();
        assert!(range_with_keys(&object, 8_192, 8_193, false, |index| {
            requests.push(index);
            InterpreterCore::generic_index_key(u64::from(index))
        }));
        assert_eq!(requests, [8_192]);
    }

    #[test]
    fn range_guard_matches_the_previous_property_oracle_over_mixed_layouts() {
        fn next(seed: &mut u64) -> u64 {
            *seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *seed >> 32
        }
        let mut checks = 0;
        for initial in 1..=32_u64 {
            let mut seed = initial;
            for _ in 0..64 {
                let length = (next(&mut seed) % 24) as u32;
                let mut object = array(length);
                for index in 0..length {
                    if !next(&mut seed).is_multiple_of(5) {
                        object
                            .properties
                            .insert(index.to_string(), Value::Int(i64::from(index)));
                    }
                    if next(&mut seed).is_multiple_of(3) {
                        let key = InterpreterCore::generic_index_key(u64::from(index));
                        let mut attributes = object.own_property_attributes(&key);
                        attributes.writable = next(&mut seed).is_multiple_of(2);
                        attributes.configurable = next(&mut seed).is_multiple_of(2);
                        attributes.enumerable = next(&mut seed).is_multiple_of(2);
                        object.property_attributes_mut().insert(key, attributes);
                    }
                }
                for index in 0..next(&mut seed) % 24 {
                    let key = RuntimePropertyKey::String(format!("named-{index}").into());
                    let mut attributes = object.own_property_attributes(&key);
                    attributes.writable = false;
                    object.property_attributes_mut().insert(key, attributes);
                }
                object.is_frozen = next(&mut seed).is_multiple_of(17);
                for _ in 0..16 {
                    let start = (next(&mut seed) % u64::from(length + 3)) as u32;
                    let end = (next(&mut seed) % u64::from(length + 3)) as u32;
                    assert_eq!(
                        plain_writable_range(&object, start, end),
                        reference_range(&object, start, end),
                        "seed {initial}, range {start}..{end}"
                    );
                    checks += 1;
                }
            }
        }
        assert_eq!(checks, 32_768);
    }

    #[test]
    #[ignore = "core guard microbenchmark; run explicitly in release mode"]
    fn dense_range_guard_before_after_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let mut object = array(16_384);
        for index in 0..16_384 {
            object
                .properties
                .insert(index.to_string(), Value::Int(index));
        }
        // Timing includes only guard calls, not setup. Both sides execute
        // Rust; this is not an engine-versus-Node or end-to-end benchmark.
        for (name, guard) in [
            (
                "property_key_oracle",
                reference_range as fn(&HeapObject, u32, u32) -> bool,
            ),
            (
                "numeric_metadata_guard",
                plain_writable_range as fn(&HeapObject, u32, u32) -> bool,
            ),
        ] {
            let start = Instant::now();
            for _ in 0..128 {
                assert!(black_box(guard(black_box(&object), 0, 16_384)));
            }
            println!("{name}: {} ns", start.elapsed().as_nanos());
        }
    }
}
