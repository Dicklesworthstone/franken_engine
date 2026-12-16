use super::*;

// The previous allocating traversal is an independent test oracle.
// Keep its edge order, work charges and label observations unchanged.
impl InterpreterCore {
    /// Objects one step from `object` along `edges`.
    fn reference_children(&self, object: ObjectId, edges: ReachableEdges) -> Vec<ObjectId> {
        let Some(heap_object) = self.heap.get(object.0 as usize) else {
            return Vec::new();
        };
        let object_id = |value: &Value| match value {
            Value::Object(id) => Some(*id),
            _ => None,
        };
        match edges {
            // The walk visits each reachable object once and joins labels,
            // so child order does not matter: no per-key lookup for creation
            // order (bd-9vouw.333).
            ReachableEdges::Data => heap_object
                .collection_storage()
                .into_iter()
                .chain(
                    heap_object
                        .properties
                        .all_data_values()
                        .filter_map(object_id),
                )
                .collect(),
            ReachableEdges::Inspect => {
                // Every property inspect can print: string-keyed data in both
                // key forms and Symbol-keyed data (a separate sidecar that
                // `values()` skips). Accessors print as [Getter]/[Setter].
                let mut children: Vec<ObjectId> = heap_object
                    .collection_storage()
                    .into_iter()
                    .chain(
                        heap_object
                            .properties
                            .all_data_values()
                            .filter_map(object_id),
                    )
                    .collect();
                children.extend(
                    heap_object
                        .properties
                        .baseline_symbol_properties()
                        .filter_map(|(_, property)| match property {
                            BaselineSymbolProperty::Data(value) => object_id(value),
                            BaselineSymbolProperty::Accessor { .. } => None,
                        }),
                );
                // Map keys are storage-key reprs, not values
                // (`collection_key_repr`); inspect prints the key objects.
                if let Some(storage_id) = self.collection_storage_id(object, "Map")
                    && let Some(storage) = self.heap.get(storage_id.0 as usize)
                {
                    children.extend(
                        storage
                            .properties
                            .keys()
                            .filter_map(|repr| object_id(&Self::collection_key_from_repr(repr))),
                    );
                }
                // An error's message and name print through the prototype
                // chain (`chain_data_property`).
                if self.inspect_is_error(object)
                    && let Some(prototype) = heap_object.prototype
                {
                    children.push(prototype);
                }
                children
            }
        }
    }

    fn reference_observe(
        &mut self,
        value: &Value,
        edges: ReachableEdges,
    ) -> Result<(), InterpreterError> {
        let Value::Object(root) = value else {
            return Ok(());
        };
        let mut pending = Vec::new();
        let mut visited = BTreeSet::new();
        let mut charged = 0_u64;
        let outcome = (|| {
            self.json_reserve_temporary(std::mem::size_of::<ObjectId>() as u64)?;
            charged += std::mem::size_of::<ObjectId>() as u64;
            pending
                .try_reserve_exact(1)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            pending.push(*root);
            while let Some(object) = pending.pop() {
                self.json_charge_work()?;
                if visited.contains(&object) {
                    continue;
                }
                self.json_reserve_temporary(64)?;
                charged += 64;
                visited.insert(object);
                let label = self
                    .object_mutation_labels
                    .get(&object)
                    .into_iter()
                    .chain(self.binary_storage_label_ref(object))
                    .max();
                if let Some(label) = label {
                    self.check_temporary_memory_budget(Self::estimate_label_bytes(label))?;
                    let label = label.clone();
                    self.json_observe_label(label)?;
                }
                let children = self.reference_children(object, edges);
                let bytes =
                    (children.len() as u64).saturating_mul(std::mem::size_of::<ObjectId>() as u64);
                self.json_reserve_temporary(bytes)?;
                charged += bytes;
                pending.try_reserve_exact(children.len()).map_err(|_| {
                    self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
                })?;
                pending.extend(children);
            }
            Ok(())
        })();
        drop(pending);
        drop(visited);
        self.json_release_temporary(charged);
        outcome
    }
}

fn core() -> InterpreterCore {
    let mut config = InterpreterConfig::quickjs_defaults();
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
    ]
    .into_iter()
    .collect();
    config.instruction_budget = 10_000_000;
    InterpreterCore::new(config, "reachable-scratch")
}

fn assert_accounted(core: &InterpreterCore, inherited: u64) {
    assert_eq!(core.json_parse_temporary_bytes, inherited);
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes()
    );
    assert!(core.pending_exception.is_none());
}

fn chain(core: &mut InterpreterCore, length: usize) -> Vec<ObjectId> {
    let nodes: Vec<_> = (0..length)
        .map(|_| core.alloc_object_with_prototype(None).unwrap())
        .collect();
    for pair in nodes.windows(2) {
        core.set_object_property(pair[0], "next".into(), Value::Object(pair[1]))
            .unwrap();
    }
    nodes
}

#[test]
fn private_collection_contents_remain_visible_to_confidentiality_walks() {
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        for is_map in [false, true] {
            let mut core = core();
            let child = core.alloc_object_with_prototype(None).unwrap();
            core.join_direct_object_mutation_label(child, &Label::Secret)
                .unwrap();
            let collection = if is_map {
                let (map, _) = core.alloc_empty_map().unwrap();
                core.map_collection_set(map, Value::str("secret"), Value::Object(child))
                    .unwrap();
                map
            } else {
                let set = core.alloc_empty_set().unwrap();
                core.set_collection_add(set, Value::Object(child)).unwrap();
                set
            };
            assert!(core.heap[collection.0 as usize].properties.is_empty());
            core.observe_reachable_value(&Value::Object(collection), edges)
                .unwrap();
            assert_eq!(
                core.active_inline_callback_context_label,
                Some(Label::Secret),
                "edges={edges:?}, is_map={is_map}: private contents must retain Secret provenance"
            );
            assert_accounted(&core, 0);
        }
    }
}

#[test]
fn pending_growth_is_geometric_and_reuses_paid_capacity() {
    let mut core = core();
    let mut pending = ReachablePending::default();
    let mut growths = 0;
    let mut moved = 0;
    for index in 0..16_384 {
        let old_capacity = pending.objects.capacity();
        let old_length = pending.objects.len();
        pending.push(&core, ObjectId(index), 0).unwrap();
        if pending.objects.capacity() != old_capacity {
            growths += 1;
            moved += old_length;
        }
        assert_eq!(
            pending.bytes,
            (pending.objects.capacity() * std::mem::size_of::<ObjectId>()) as u64
        );
    }
    assert!(growths <= 15, "grew {growths} times");
    assert!(moved < 2 * pending.objects.len(), "moved {moved} slots");
    core.json_reserve_temporary(pending.bytes).unwrap();
    let committed = pending.bytes;
    for index in (0..16_384).rev() {
        assert_eq!(pending.objects.pop(), Some(ObjectId(index)));
    }
    core.config.max_total_memory_bytes = core.estimated_memory_bytes();
    for index in 0..16_384 {
        pending.push(&core, ObjectId(index), committed).unwrap();
    }
    assert_eq!(pending.bytes, committed);
    drop(pending);
    core.json_release_temporary(committed);
    assert_accounted(&core, 0);
}

#[test]
fn pending_admission_includes_all_unpublished_growth() {
    let mut core = core();
    let mut pending = ReachablePending::default();
    let slot = std::mem::size_of::<ObjectId>() as u64;
    core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 3 * slot;
    pending.push(&core, ObjectId(1), 0).unwrap();
    pending.push(&core, ObjectId(2), 0).unwrap();
    let capacity = pending.objects.capacity();
    assert!(matches!(
        pending.push(&core, ObjectId(3), 0),
        Err(InterpreterError::MemoryBudgetExceeded { .. })
    ));
    assert_eq!(pending.objects, [ObjectId(1), ObjectId(2)]);
    assert_eq!(pending.objects.capacity(), capacity);
    assert_eq!(pending.bytes, 2 * slot);
    assert_accounted(&core, 0);
}

#[test]
fn pending_first_allocation_is_admitted_before_reserving() {
    let mut core = core();
    core.config.max_total_memory_bytes = core.estimated_memory_bytes();
    let mut pending = ReachablePending::default();
    assert!(matches!(
        pending.push(&core, ObjectId(0), 0),
        Err(InterpreterError::MemoryBudgetExceeded { .. })
    ));
    assert!(pending.objects.is_empty());
    assert_eq!(pending.objects.capacity(), 0);
    assert_eq!(pending.bytes, 0);
    assert_accounted(&core, 0);
}

fn graph(core: &mut InterpreterCore, seed: u32) -> ObjectId {
    let nodes = chain(core, 17);
    let mut state = seed;
    for (index, &node) in nodes.iter().enumerate() {
        for edge in 0..4 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let child = nodes[state as usize % nodes.len()];
            core.set_object_property(node, format!("e{edge}"), Value::Object(child))
                .unwrap();
        }
        core.set_object_property(node, "number".into(), Value::Int(index as i64))
            .unwrap();
        if index % 4 == 0 {
            core.join_direct_object_mutation_label(
                node,
                &Label::Custom {
                    name: format!("source-{index}").repeat(4),
                    level: 7,
                },
            )
            .unwrap();
        }
    }
    nodes[0]
}

#[test]
fn inline_array_walk_preserves_duplicates_and_interruption_across_spill() {
    let mut props = ObjectProperties::new();
    let a = ObjectId(17);
    let b = ObjectId(31);
    for (index, id) in [a, b, a].into_iter().enumerate() {
        props.insert_index(index as u32, Value::Object(id));
    }
    assert!(matches!(props.dense_elems, DenseElems::InlineVal { .. }));
    let check = |props: &ObjectProperties, ids: &[ObjectId]| {
        for stop in 0..=ids.len() {
            let mut observed = Vec::new();
            let result = visit_data_objects(props, |node| {
                if observed.len() == stop {
                    return Err(InterpreterError::Cancelled);
                }
                observed.push(node);
                Ok(())
            });
            assert_eq!(observed.len(), stop);
            assert_eq!(observed, ids[..stop]);
            if stop < ids.len() {
                assert_eq!(result, Err(InterpreterError::Cancelled));
            } else {
                result.unwrap();
            }
            assert!(!props.is_materialized_view_cached());
        }
    };
    check(&props, &[a, b, a]);
    assert_eq!(props.shift_dense_index_values(3), Some(Value::Object(a)));
    check(&props, &[b, a]);
    props.insert_index(2, Value::str("a string in overflow"));
    assert!(matches!(props.dense_elems, DenseElems::PackedVal(_)));
    props.insert_index(3, Value::Object(b));
    check(&props, &[b, a, b]);
}

#[test]
fn packed_data_walk_reads_live_slots_without_materializing_their_maps() {
    let mut core = core();
    let a = core.alloc_object_with_prototype(None).unwrap();
    let b = core.alloc_object_with_prototype(None).unwrap();
    let shaped = core
        .alloc_object_with_properties(&[
            ("z", Value::Object(a)),
            ("wide", Value::str("text in the side table")),
            ("n", Value::Int(7)),
            ("a", Value::Object(b)),
            ("again", Value::Object(a)),
        ])
        .unwrap();
    let mut properties = core.heap[shaped.0 as usize].properties.clone();
    assert!(properties.is_shaped());
    // One carrier with both indexed and named data. Exercise the numeric
    // lattice before widening to tagged elements with overflow storage.
    for value in [
        Value::Int(2),
        Value::Float(1.25.into()),
        Value::Object(b),
        Value::str("not an edge"),
        Value::Object(a),
    ] {
        properties.dense_elems.push_value(value).unwrap();
        let expected = properties
            .to_ordered_string_map()
            .all_data_values()
            .filter_map(|value| match value {
                Value::Object(id) => Some(*id),
                _ => None,
            })
            .collect::<Vec<_>>();
        for limit in 0..=expected.len() {
            let mut actual = Vec::new();
            let result = visit_data_objects(&properties, |node| {
                if actual.len() == limit {
                    return Err(InterpreterError::Cancelled);
                }
                actual.push(node);
                Ok(())
            });
            assert_eq!(actual, expected[..limit]);
            assert_eq!(result.is_ok(), limit == expected.len());
        }
        assert!(!properties.is_materialized_view_cached());
    }
    let mut ids = Vec::new();
    visit_data_objects(&properties, |child| {
        ids.push(child);
        Ok(())
    })
    .unwrap();
    assert_eq!(ids, [b, a, a, b, a]);
}

#[test]
fn packed_data_walk_retains_fallback_edges_in_order_without_a_projection() {
    let a = ObjectId(1);
    let b = ObjectId(2);
    let c = ObjectId(3);
    let d = ObjectId(4);
    let mut props = ObjectProperties::new();
    props.insert("field".into(), Value::Object(a));
    props.insert("02".into(), Value::Object(b));
    props.insert_exact(JsString::from_code_units(&[0xdc00]), Value::Object(c));
    props.insert_baseline_symbol_property(
        core_symbol_id(WellKnownSymbol::ToStringTag.id()),
        BaselineSymbolProperty::Data(Value::Object(d)),
    );
    assert!(props.is_ordinary_fallback());
    let check = |props: &ObjectProperties, ids: &[ObjectId]| {
        let expected = props
            .to_ordered_string_map()
            .all_data_values()
            .filter_map(|value| {
                if let Value::Object(id) = value {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(expected, ids);
        for limit in 0..=expected.len() {
            let mut observed = Vec::new();
            let result = visit_data_objects(props, |node| {
                if observed.len() == limit {
                    return Err(InterpreterError::Cancelled);
                }
                observed.push(node);
                Ok(())
            });
            assert_eq!(observed, expected[..limit]);
            assert_eq!(
                result,
                if limit == expected.len() {
                    Ok(())
                } else {
                    Err(InterpreterError::Cancelled)
                }
            );
            assert!(!props.is_materialized_view_cached());
        }
    };
    for i in 0..8192 {
        props.insert_index(i, Value::Int(i64::from(i)));
    }
    assert_eq!(props.dense_elems.dense_len(), 8192);
    check(&props, &[a, b, c]);
    props.insert_index(18, Value::Float(1.25.into()));
    check(&props, &[a, b, c]);
    props.insert_index(27, Value::Object(b));
    props.insert_index(1, Value::Object(c));
    props.insert_index(19, Value::str("a long non-edge in the overflow table"));
    props.insert_index(0, Value::Object(a));
    props.insert_index(19, Value::Object(b));
    assert_eq!(props.dense_elems.dense_len(), 8192);
    check(&props, &[a, c, b, b, a, b, c]);
    props.remove_index(19);
    assert!(props.dense_elems.is_sparse());
    check(&props, &[a, c, b, a, b, c]);
}

#[test]
fn packed_data_walk_observes_aliased_buffer_labels() -> Result<(), InterpreterError> {
    fn setup(core: &mut InterpreterCore, kind: u8) -> Result<Value, InterpreterError> {
        let buffer = core.alloc_array_buffer_object(8)?;
        let view = match kind {
            0 => buffer,
            1 => core.alloc_typed_array_view_object(TypedArrayKind::Uint8, buffer, 1, 4, 4)?,
            _ => core.alloc_data_view_object(buffer, 2, 4)?,
        };
        let tail = core.alloc_object_with_prototype(None)?;
        let root = core.alloc_object_with_properties(&[
            ("first", Value::Object(view)),
            ("again", Value::Object(view)),
            ("last", Value::Object(tail)),
        ])?;
        core.set_object_property(tail, "back".into(), Value::Object(root))?;
        assert!(core.heap[root.0 as usize].has_no_rare_slots());
        assert!(!core.object_mutation_labels.contains_key(&root));
        assert!(core.all_host_property_tables_empty() && core.crypto_objects.is_empty());
        // Change only the backing store after publishing both aliases.
        core.join_binary_storage_label(buffer, &Label::Secret)?;
        core.json_reserve_temporary(111)?;
        Ok(Value::Object(root))
    }

    for kind in 0..3 {
        for budget in 0..=8 {
            let mut actual = core();
            let mut expected = core();
            let a = setup(&mut actual, kind)?;
            let b = setup(&mut expected, kind)?;
            for core in [&mut actual, &mut expected] {
                core.config.instruction_budget = core.instructions_executed + budget;
            }
            let result = actual.json_observe_reachable_value(&a);
            assert_eq!(result, expected.reference_observe(&b, ReachableEdges::Data));
            assert_eq!(actual.instructions_executed, expected.instructions_executed);
            assert_eq!(
                actual.active_inline_callback_context_label,
                expected.active_inline_callback_context_label
            );
            if budget == 8 {
                result?;
                assert_eq!(
                    actual.active_inline_callback_context_label,
                    Some(Label::Secret)
                );
            }
            assert_accounted(&actual, 111);
            actual.json_release_temporary(111);
            assert_accounted(&actual, 0);
        }
    }
    Ok(())
}

#[test]
fn packed_data_walk_matches_mixed_storage_labels_and_work_at_every_edge() {
    fn setup(core: &mut InterpreterCore) -> Value {
        let child = core.alloc_object_with_prototype(None).unwrap();
        let hidden = core.alloc_object_with_prototype(None).unwrap();
        core.join_direct_object_mutation_label(hidden, &Label::Secret)
            .unwrap();
        let array = core
            .alloc_array_from_values(&[Value::Object(child), Value::Int(2), Value::Object(child)])
            .unwrap();
        core.set_object_runtime_property(
            array,
            RuntimePropertyKey::String(JsString::from_code_units(&[0xd800])),
            Value::Object(hidden),
        )
        .unwrap();
        core.set_object_property(child, "cycle".into(), Value::Object(array))
            .unwrap();
        let props = &core.heap[array.0 as usize].properties;
        assert!(props.is_ordinary_fallback());
        assert_eq!(props.dense_elems.dense_len(), 3);
        Value::Object(array)
    }
    for budget in 0..=6 {
        let mut actual = core();
        let mut expected = core();
        let a = setup(&mut actual);
        let b = setup(&mut expected);
        for core in [&mut actual, &mut expected] {
            core.config.instruction_budget = core.instructions_executed + budget;
        }
        let result = actual.json_observe_reachable_value(&a);
        assert_eq!(result, expected.reference_observe(&b, ReachableEdges::Data));
        assert_eq!(actual.instructions_executed, expected.instructions_executed);
        assert_eq!(
            actual.active_inline_callback_context_label,
            expected.active_inline_callback_context_label
        );
        if budget == 6 {
            assert_eq!(result, Ok(()));
            assert_eq!(
                actual.active_inline_callback_context_label,
                Some(Label::Secret)
            );
        }
        assert_accounted(&actual, 0);
    }
}

#[test]
fn packed_data_walk_matches_each_budget_prefix_after_mutations() {
    fn setup(core: &mut InterpreterCore) -> Value {
        let secret = core.alloc_object_with_prototype(None).unwrap();
        core.join_direct_object_mutation_label(secret, &Label::Secret)
            .unwrap();
        let plain = core.alloc_object_with_prototype(None).unwrap();
        let array = core
            .alloc_array_from_values(&[
                Value::Object(plain),
                Value::str("overwritten side entry"),
                Value::Object(plain),
            ])
            .unwrap();
        core.set_object_property(array, "1".into(), Value::Object(secret))
            .unwrap();
        let root = core
            .alloc_object_with_properties(&[
                ("z", Value::Object(array)),
                ("wide", Value::str("retained side entry")),
                ("a", Value::Object(plain)),
                ("alias", Value::Object(array)),
            ])
            .unwrap();
        core.set_object_property(plain, "cycle".into(), Value::Object(root))
            .unwrap();
        Value::Object(root)
    }
    for budget in 0..=10 {
        let mut actual = core();
        let mut expected = core();
        let a = setup(&mut actual);
        let b = setup(&mut expected);
        for core in [&mut actual, &mut expected] {
            core.config.instruction_budget = core.instructions_executed + budget;
        }
        let result = actual.json_observe_reachable_value(&a);
        assert_eq!(result, expected.reference_observe(&b, ReachableEdges::Data));
        assert_eq!(actual.instructions_executed, expected.instructions_executed);
        assert_eq!(
            actual.active_inline_callback_context_label,
            expected.active_inline_callback_context_label
        );
        if budget == 10 {
            assert_eq!(result, Ok(()));
            assert_eq!(
                actual.active_inline_callback_context_label,
                Some(Label::Secret)
            );
        }
        assert_accounted(&actual, 0);
    }
}

#[test]
fn graph_walk_matches_original_observations_and_work_refusal_prefixes() {
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        for seed in 0..16 {
            for budget in [0, 1, 2, 3, 8, 17, 32, 64, 128] {
                let mut actual = core();
                let mut expected = core();
                let a = graph(&mut actual, seed);
                let b = graph(&mut expected, seed);
                for core in [&mut actual, &mut expected] {
                    core.json_reserve_temporary(512).unwrap();
                    core.config.instruction_budget = core.instructions_executed + budget;
                }
                assert_eq!(
                    actual.observe_reachable_value(&Value::Object(a), edges),
                    expected.reference_observe(&Value::Object(b), edges),
                    "edges={edges:?}, seed={seed}, budget={budget}"
                );
                assert_eq!(actual.instructions_executed, expected.instructions_executed);
                assert_eq!(
                    actual.active_inline_callback_context_label,
                    expected.active_inline_callback_context_label
                );
                for core in [&mut actual, &mut expected] {
                    assert_accounted(core, 512);
                    core.json_release_temporary(512);
                    assert_accounted(core, 0);
                }
            }
        }
    }
}

#[test]
fn chain_charges_retained_stack_not_every_consumed_edge() {
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        let mut actual = core();
        let mut expected = core();
        let a = chain(&mut actual, 512);
        let b = chain(&mut expected, 512);
        for (core, nodes) in [(&mut actual, &a), (&mut expected, &b)] {
            core.join_direct_object_mutation_label(nodes[511], &Label::Secret)
                .unwrap();
            // 64 per visited entry, plus more than one pending ObjectId.
            // The old walker additionally charges all 511 consumed edges.
            core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 512 * 64 + 64;
        }
        actual
            .observe_reachable_value(&Value::Object(a[0]), edges)
            .unwrap();
        assert_eq!(
            actual.active_inline_callback_context_label,
            Some(Label::Secret)
        );
        assert!(matches!(
            expected.reference_observe(&Value::Object(b[0]), edges),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_accounted(&actual, 0);
        assert_accounted(&expected, 0);
    }
}

#[test]
fn failed_walk_releases_only_its_own_scratch() {
    for headroom in [0, 3, 4, 63, 64, 67, 68, 127, 256, 1024] {
        let mut core = core();
        let nodes = chain(&mut core, 128);
        core.json_reserve_temporary(777).unwrap();
        let heap_len = core.heap.len();
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before + headroom;
        assert!(matches!(
            core.json_observe_reachable_value(&Value::Object(nodes[0])),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_accounted(&core, 777);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(core.heap.len(), heap_len);
        core.json_release_temporary(777);
        assert_accounted(&core, 0);
    }
}

#[test]
fn cancellation_and_repeated_walks_keep_the_original_lifecycle() {
    let mut core = core();
    let nodes = chain(&mut core, 32);
    core.json_reserve_temporary(777).unwrap();
    let token = CancellationToken::new();
    token.cancel();
    core.config.cancellation_token = Some(token);
    assert_eq!(
        core.json_observe_reachable_value(&Value::Object(nodes[0])),
        Err(InterpreterError::Cancelled)
    );
    assert_accounted(&core, 777);
    core.config.cancellation_token = None;
    core.json_observe_reachable_value(&Value::Object(nodes[0]))
        .unwrap();
    assert!(core.active_inline_callback_context_label.is_none());
    core.join_direct_object_mutation_label(nodes[31], &Label::Secret)
        .unwrap();
    core.json_observe_reachable_value(&Value::Object(nodes[0]))
        .unwrap();
    assert_eq!(
        core.active_inline_callback_context_label,
        Some(Label::Secret)
    );
    assert_accounted(&core, 777);
    core.json_release_temporary(777);
    assert_accounted(&core, 0);
}

#[test]
fn streamed_edges_match_original_for_maps_errors_symbols_and_exact_keys() {
    let mut core = core();
    let source = r#"
        var child = {};
        var map = new Map([[child, {value: 1}], ['plain', 2]]);
        var error = new Error('failure');
        var root = {child: child, alias: child, map: map, error: error};
        root.self = root;
        root[Symbol('private')] = {symbol: true};
        root['\ud800'] = {exact: true};
        Object.defineProperty(root, 'getter', {get: function () { throw 'must not run'; }});
        root;
    "#;
    let tree = crate::parser_api_stability::parse_script(source).unwrap();
    let lowered = crate::lowering_pipeline::lower_ir0_to_ir3(
        &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "reachable-edges.js"),
        &crate::lowering_pipeline::LoweringContext::new("reachable", "edge-sets", "builtin-only"),
    )
    .unwrap();
    let result = core.execute(&lowered.ir3).unwrap();
    let Value::Object(root) = result.value else {
        panic!("object expected");
    };
    assert_eq!(
        core.reference_children(root, ReachableEdges::Data)
            .iter()
            .filter(|&&id| id == root)
            .count(),
        1
    );
    for index in 0..core.heap.len() {
        let object = ObjectId(index as u32);
        for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
            let expected: Vec<_> = core
                .reference_children(object, edges)
                .into_iter()
                .map(ReachableNode::Object)
                .collect();
            let mut actual = Vec::new();
            core.visit_reachable_children(object, edges, |child| {
                actual.push(child);
                Ok(())
            })
            .unwrap();
            assert_eq!(actual, expected, "object={object:?}, edges={edges:?}");
        }
    }
    core.console_observe_reachable_value(&Value::Object(root))
        .unwrap();
    assert_accounted(&core, 0);
}

#[test]
fn visited_bitmap_reuses_membership_without_per_object_tree_entries() {
    let mut core = core();
    let nodes = chain(&mut core, 4096);
    core.json_reserve_temporary(777).unwrap();
    let mut visited = ReachableVisited::default();
    for &object in &nodes {
        assert!(visited.insert(&mut core, object).unwrap());
        assert!(!visited.insert(&mut core, object).unwrap());
    }
    assert!(!visited.dense.is_empty());
    assert!(visited.sparse.is_empty());
    assert_eq!(visited.bytes, (visited.dense.capacity() * 8) as u64);
    assert!(visited.bytes < nodes.len() as u64);
    for &object in nodes.iter().rev() {
        assert!(!visited.insert(&mut core, object).unwrap());
    }
    assert_accounted(&core, 777 + visited.bytes);
    let bytes = visited.bytes;
    drop(visited);
    core.json_release_temporary(bytes);
    assert_accounted(&core, 777);
    core.json_release_temporary(777);
    assert_accounted(&core, 0);
}

#[test]
fn visited_bitmap_admission_failure_keeps_membership_and_can_retry() {
    let mut core = core();
    let nodes = chain(&mut core, 1024);
    let baseline = core.estimated_memory_bytes();
    core.config.max_total_memory_bytes = baseline + 64 * 64;
    let mut visited = ReachableVisited::default();
    for &object in &nodes[..64] {
        assert!(visited.insert(&mut core, object).unwrap());
    }
    // The 64th tree entry fits, but the simultaneous bitmap does not.
    // Refusing that optional allocation must not refuse or lose the walk.
    assert!(visited.dense.is_empty());
    assert_eq!(visited.sparse.len(), 64);
    assert_eq!(visited.bytes, 64 * 64);
    assert!(matches!(
        visited.insert(&mut core, nodes[64]),
        Err(InterpreterError::MemoryBudgetExceeded { .. })
    ));
    assert_eq!(visited.sparse.len(), 64);
    for &object in &nodes[..64] {
        assert!(!visited.insert(&mut core, object).unwrap());
    }
    assert_accounted(&core, visited.bytes);
    core.config.max_total_memory_bytes = baseline + 64 * 128 + 4096;
    for &object in &nodes[64..128] {
        assert!(visited.insert(&mut core, object).unwrap());
    }
    assert!(!visited.dense.is_empty());
    assert!(visited.sparse.is_empty());
    assert_accounted(&core, visited.bytes);
    let bytes = visited.bytes;
    drop(visited);
    core.json_release_temporary(bytes);
    assert_accounted(&core, 0);
}

#[test]
fn visited_bitmap_window_keeps_lower_upper_and_invalid_ids_distinct() {
    let mut core = core();
    let older = chain(&mut core, 1024);
    let newer = chain(&mut core, 513);
    let mut visited = ReachableVisited::default();
    let mut expected = BTreeSet::new();
    for object in newer
        .iter()
        .chain(older.iter())
        .copied()
        .chain([ObjectId(u32::MAX), ObjectId(u32::MAX - 64)])
    {
        assert_eq!(
            visited.insert(&mut core, object).unwrap(),
            expected.insert(object)
        );
    }
    assert!(!visited.dense.is_empty());
    assert!(visited.first_word > 0);
    assert!(visited.sparse.contains(&older[0]));
    assert!(visited.sparse.contains(&ObjectId(u32::MAX)));
    for &object in expected.iter().rev() {
        assert!(!visited.insert(&mut core, object).unwrap());
    }
    assert_eq!(
        visited.bytes,
        (visited.dense.capacity() * 8 + visited.sparse.len() * 64) as u64
    );
    assert_accounted(&core, visited.bytes);
    let bytes = visited.bytes;
    drop(visited);
    core.json_release_temporary(bytes);
    assert_accounted(&core, 0);
}

#[test]
fn visited_bitmap_declines_uneconomical_and_oversized_windows() {
    let mut core = core();
    let mut visited = ReachableVisited::default();
    // Synthetic membership IDs exercise the scratch carrier, not heap reads.
    // A hypothetical large heap must not cause an input-sized initialization.
    for index in 0..64 {
        visited.sparse.insert(ObjectId(index));
    }
    visited.bytes = 64 * 64;
    core.json_reserve_temporary(visited.bytes).unwrap();
    for heap_len in [
        0,
        64 * 1024,
        8 * (MAX_REACHABLE_BITMAP_BYTES + 8),
        usize::MAX,
    ] {
        visited.try_promote(&mut core, heap_len).unwrap();
        assert!(visited.dense.is_empty(), "heap_len={heap_len}");
        assert_eq!(visited.sparse.len(), 64);
        assert_eq!(visited.bytes, 64 * 64);
        assert_accounted(&core, visited.bytes);
    }
    let bytes = visited.bytes;
    drop(visited);
    core.json_release_temporary(bytes);
    assert_accounted(&core, 0);
}

#[test]
fn visited_bitmap_migration_preserves_out_of_window_sparse_members() {
    let mut core = core();
    let mut visited = ReachableVisited::default();
    for index in 4096..4160 {
        visited.sparse.insert(ObjectId(index));
    }
    visited.sparse.insert(ObjectId(u32::MAX));
    visited.bytes = visited.sparse.len() as u64 * 64;
    core.json_reserve_temporary(visited.bytes).unwrap();
    visited.try_promote(&mut core, 8192).unwrap();
    assert!(!visited.dense.is_empty());
    assert_eq!(visited.first_word, 64);
    assert_eq!(visited.sparse, BTreeSet::from([ObjectId(u32::MAX)]));
    for index in 4096..4160 {
        assert!(!visited.insert(&mut core, ObjectId(index)).unwrap());
    }
    assert!(!visited.insert(&mut core, ObjectId(u32::MAX)).unwrap());
    assert!(visited.insert(&mut core, ObjectId(4095)).unwrap());
    assert!(visited.insert(&mut core, ObjectId(8192)).unwrap());
    assert_accounted(&core, visited.bytes);
    let bytes = visited.bytes;
    drop(visited);
    core.json_release_temporary(bytes);
    assert_accounted(&core, 0);
}

fn bitmap_graph(core: &mut InterpreterCore, seed: usize) -> ObjectId {
    let nodes = chain(core, 256);
    for (index, &object) in nodes.iter().enumerate() {
        core.set_object_property(
            object,
            "alias".into(),
            Value::Object(nodes[(index * 17 + seed) % nodes.len()]),
        )
        .unwrap();
        if index == 65 || index == 191 {
            core.join_direct_object_mutation_label(
                object,
                &Label::Custom {
                    name: format!("bitmap-source-{index}"),
                    level: if index == 65 { 7 } else { 8 },
                },
            )
            .unwrap();
        }
    }
    nodes[0]
}

#[test]
fn bitmap_walk_matches_reference_labels_and_each_budget_prefix() {
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        for seed in [0, 7, 127] {
            for budget in [0, 1, 63, 64, 65, 127, 128, 256, 511, 1024, 2048] {
                let mut actual = core();
                let mut expected = core();
                let a = bitmap_graph(&mut actual, seed);
                let b = bitmap_graph(&mut expected, seed);
                for core in [&mut actual, &mut expected] {
                    core.json_reserve_temporary(777).unwrap();
                    core.config.instruction_budget = core.instructions_executed + budget;
                }
                assert_eq!(
                    actual.observe_reachable_value(&Value::Object(a), edges),
                    expected.reference_observe(&Value::Object(b), edges),
                    "edges={edges:?}, seed={seed}, budget={budget}"
                );
                assert_eq!(actual.instructions_executed, expected.instructions_executed);
                assert_eq!(
                    actual.active_inline_callback_context_label,
                    expected.active_inline_callback_context_label
                );
                for core in [&mut actual, &mut expected] {
                    assert_accounted(core, 777);
                    core.json_release_temporary(777);
                    assert_accounted(core, 0);
                }
            }
        }
    }
}

#[test]
fn bitmap_walk_does_not_cache_labels_across_mutation_or_cancellation() {
    let mut core = core();
    let nodes = chain(&mut core, 512);
    core.json_reserve_temporary(777).unwrap();
    core.json_observe_reachable_value(&Value::Object(nodes[0]))
        .unwrap();
    assert!(core.active_inline_callback_context_label.is_none());
    core.join_direct_object_mutation_label(nodes[511], &Label::Secret)
        .unwrap();
    let token = CancellationToken::new();
    token.cancel();
    core.config.cancellation_token = Some(token);
    assert_eq!(
        core.json_observe_reachable_value(&Value::Object(nodes[0])),
        Err(InterpreterError::Cancelled)
    );
    assert_accounted(&core, 777);
    core.config.cancellation_token = None;
    core.json_observe_reachable_value(&Value::Object(nodes[0]))
        .unwrap();
    assert_eq!(
        core.active_inline_callback_context_label,
        Some(Label::Secret)
    );
    assert_accounted(&core, 777);
    core.json_release_temporary(777);
    assert_accounted(&core, 0);
}

#[test]
fn bitmap_walk_keeps_live_json_getters_aliases_and_cycle_errors() {
    let source = r#"
        (function () {
            var leaves = [];
            for (var i = 0; i < 256; i++) leaves.push({id: i});
            var reads = 0;
            Object.defineProperty(leaves[8], 'mutate', {
                enumerable: true,
                get: function () {
                    reads++;
                    leaves[200].id = 1000 + reads;
                    return reads;
                }
            });
            var root = {a: leaves, b: leaves};
            var first = JSON.parse(JSON.stringify(root));
            var cyclic = {};
            cyclic.self = cyclic;
            var rejected = false;
            try { JSON.stringify(cyclic); }
            catch (error) { rejected = error instanceof TypeError; }
            var second = JSON.parse(JSON.stringify(root));
            return [first.a.length, first.a[8].mutate, first.b[8].mutate,
                    first.a[200].id, first.b[200].id, reads,
                    second.b[200].id, rejected].join('|');
        })();
    "#;
    let tree = crate::parser_api_stability::parse_script(source).unwrap();
    let lowered = crate::lowering_pipeline::lower_ir0_to_ir3(
        &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "reachable-bitmap.js"),
        &crate::lowering_pipeline::LoweringContext::new("reachable", "bitmap", "builtin-only"),
    )
    .unwrap();
    let mut core = core();
    let result = core.execute(&lowered.ir3).unwrap();
    assert_eq!(result.value, Value::str("256|1|2|1001|1002|4|1004|true"));
    assert_accounted(&core, 0);
}

#[test]
fn pending_alias_run_reuses_one_admitted_slot_but_returns_every_visit() {
    let mut core = core();
    let mut pending = ReachablePending::default();
    let object = ObjectId(u32::MAX);
    pending.push(&core, object, 0).unwrap();
    let committed = pending.bytes;
    core.json_reserve_temporary(committed).unwrap();
    core.config.max_total_memory_bytes = core.estimated_memory_bytes();
    for _ in 1..32_768 {
        pending.push(&core, object, committed).unwrap();
    }
    assert_eq!(pending.objects, [object]);
    assert_eq!(pending.run_count, 1);
    assert_eq!(pending.bytes, committed);
    for _ in 0..32_768 {
        assert_eq!(pending.pop(), Some(object));
    }
    assert_eq!(pending.pop(), None);
    assert_eq!(pending.run_count, 0);
    assert_accounted(&core, committed);
    drop(pending);
    core.json_release_temporary(committed);
    assert_accounted(&core, 0);
}

#[test]
fn pending_inline_run_limit_falls_back_and_reuses_slots_after_draining() {
    let core = core();
    let mut pending = ReachablePending::default();
    let mut reference = Vec::new();
    for round in 0..3 {
        for index in 0..MAX_REACHABLE_PENDING_RUNS + 5 {
            let object = ObjectId((round * 100 + index) as u32);
            for _ in 0..3 {
                pending.push(&core, object, 0).unwrap();
                reference.push(object);
            }
        }
        assert_eq!(pending.run_count, MAX_REACHABLE_PENDING_RUNS);
        // A full inline table does not allocate a new table, discard a visit,
        // or refuse an otherwise admissible ordinary frontier slot.
        assert_eq!(pending.objects.len(), MAX_REACHABLE_PENDING_RUNS + 5 * 3);
        while let Some(object) = reference.pop() {
            assert_eq!(pending.pop(), Some(object));
        }
        assert_eq!(pending.pop(), None);
        assert_eq!(pending.run_count, 0);
        assert_eq!(
            pending.bytes,
            (pending.objects.capacity() * std::mem::size_of::<ObjectId>()) as u64
        );
    }
}

#[test]
fn pending_run_stack_matches_plain_stack_under_interleaved_push_and_pop() {
    let core = core();
    for seed in 0..64_u32 {
        let mut state = seed;
        let mut pending = ReachablePending::default();
        let mut reference = Vec::new();
        for _ in 0..1024 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if state % 5 < 2 {
                assert_eq!(pending.pop(), reference.pop());
            } else {
                let object = if state % 7 == 0 {
                    ObjectId(u32::MAX)
                } else if state % 3 == 0 {
                    reference.last().copied().unwrap_or(ObjectId(0))
                } else {
                    ObjectId(state % 19)
                };
                pending.push(&core, object, 0).unwrap();
                reference.push(object);
            }
        }
        while let Some(object) = reference.pop() {
            assert_eq!(pending.pop(), Some(object));
        }
        assert_eq!(pending.pop(), None);
        assert_eq!(pending.run_count, 0);
    }
}

#[test]
fn pending_run_counter_overflow_appends_an_ordinary_slot() {
    let core = core();
    let mut pending = ReachablePending::default();
    let object = ObjectId(7);
    pending.push(&core, object, 0).unwrap();
    pending.push(&core, object, 0).unwrap();
    // Exercise the overflow branch without constructing usize::MAX edges.
    pending.runs[0].additional = usize::MAX;
    pending.push(&core, object, 0).unwrap();
    assert_eq!(pending.objects, [object, object]);
    assert_eq!(pending.runs[0].additional, usize::MAX);
    assert_eq!(pending.pop(), Some(object));
    assert_eq!(pending.runs[0].additional, usize::MAX);
    assert_eq!(pending.pop(), Some(object));
    assert_eq!(pending.runs[0].additional, usize::MAX - 1);
}

fn alias_frontier(core: &mut InterpreterCore, width: usize) -> ObjectId {
    let root = core.alloc_object_with_prototype(None).unwrap();
    let child = core.alloc_object_with_prototype(None).unwrap();
    for index in 0..width {
        core.set_object_property(root, format!("alias{index:05}"), Value::Object(child))
            .unwrap();
    }
    core.set_object_property(child, "cycle".into(), Value::Object(root))
        .unwrap();
    core.join_direct_object_mutation_label(child, &Label::Secret)
        .unwrap();
    root
}

#[test]
fn compressed_frontier_preserves_reference_labels_and_budget_prefixes() {
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        for budget in [0, 1, 2, 3, 63, 64, 511, 512, 513, 514, 515] {
            let mut actual = core();
            let mut expected = core();
            let a = alias_frontier(&mut actual, 512);
            let b = alias_frontier(&mut expected, 512);
            for core in [&mut actual, &mut expected] {
                core.json_reserve_temporary(777).unwrap();
                core.config.instruction_budget = core.instructions_executed + budget;
            }
            assert_eq!(
                actual.observe_reachable_value(&Value::Object(a), edges),
                expected.reference_observe(&Value::Object(b), edges),
                "edges={edges:?}, budget={budget}"
            );
            assert_eq!(actual.instructions_executed, expected.instructions_executed);
            assert_eq!(
                actual.active_inline_callback_context_label,
                expected.active_inline_callback_context_label
            );
            for core in [&mut actual, &mut expected] {
                assert_accounted(core, 777);
                core.json_release_temporary(777);
                assert_accounted(core, 0);
            }
        }
    }
}

#[test]
fn compressed_frontier_admits_alias_fanout_without_skipping_work() {
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        let mut actual = core();
        let mut expected = core();
        let a = alias_frontier(&mut actual, 4096);
        let b = alias_frontier(&mut expected, 4096);
        for core in [&mut actual, &mut expected] {
            core.json_reserve_temporary(777).unwrap();
            core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 777 + 512;
        }
        actual
            .observe_reachable_value(&Value::Object(a), edges)
            .unwrap();
        assert_eq!(
            actual.active_inline_callback_context_label,
            Some(Label::Secret)
        );
        assert!(matches!(
            expected.reference_observe(&Value::Object(b), edges),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        // Compression must still consume the original per-reference work.
        actual.config.instruction_budget = actual.instructions_executed + 2048;
        assert!(matches!(
            actual.observe_reachable_value(&Value::Object(a), edges),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        for core in [&mut actual, &mut expected] {
            assert_accounted(core, 777);
            core.json_release_temporary(777);
            assert_accounted(core, 0);
        }
    }
}

#[test]
fn compressed_frontier_does_not_deduplicate_observable_json_getters() {
    let source = r#"
        (function () {
            var reads = 0;
            var shared = {};
            Object.defineProperty(shared, 'n', {
                enumerable: true,
                get: function () { return ++reads; }
            });
            var aliases = [];
            for (var i = 0; i < 512; i++) aliases.push(shared);
            var first = JSON.parse(JSON.stringify(aliases));
            var second = JSON.parse(JSON.stringify(aliases));
            return [reads, first[0].n, first[511].n,
                    second[0].n, second[511].n].join('|');
        })();
    "#;
    let tree = crate::parser_api_stability::parse_script(source).unwrap();
    let lowered = crate::lowering_pipeline::lower_ir0_to_ir3(
        &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "reachable-frontier.js"),
        &crate::lowering_pipeline::LoweringContext::new("reachable", "frontier", "builtin-only"),
    )
    .unwrap();
    let mut core = core();
    let result = core.execute(&lowered.ir3).unwrap();
    assert_eq!(result.value, Value::str("1024|1|512|513|1024"));
    assert_accounted(&core, 0);
}

#[test]
fn inspect_walk_follows_promise_settlement_cycles_in_distinct_id_arenas() {
    let mut core = core();
    let object = core.alloc_object_with_prototype(None).unwrap();
    let promise = core.create_promise().unwrap();
    assert_eq!(
        object.0, promise.0,
        "exercise independent equal numeric IDs"
    );
    let secret = core.alloc_object_with_prototype(None).unwrap();
    core.set_object_property(object, "promise".into(), Value::Promise(promise.0))
        .unwrap();
    core.set_object_property(object, "nested".into(), Value::Object(secret))
        .unwrap();
    core.join_direct_object_mutation_label(secret, &Label::Secret)
        .unwrap();
    core.fulfill_promise(
        promise,
        crate::object_model::JsValue::Object(crate::object_model::ObjectHandle(object.0)),
        Label::Public,
    )
    .unwrap();
    // A rejection can retain another Promise as its reason without adopting
    // it. That edge uses the private value-carrier table, not an ObjectId.
    let reason = core.promise_value(&Value::Promise(promise.0)).unwrap();
    let rejected = core.create_rejected_promise(reason, Label::Public).unwrap();
    core.console_observe_reachable_value(&Value::Promise(rejected.0))
        .unwrap();
    assert_eq!(
        core.active_inline_callback_context_label,
        Some(Label::Secret)
    );
    assert_accounted(&core, 0);
}

#[test]
fn inspect_observes_promise_labels_without_tainting_opaque_json_data() {
    for rejected in [false, true] {
        let mut core = core();
        let settled = crate::object_model::JsValue::Str("classified".into());
        let promise = if rejected {
            core.create_rejected_promise(settled, Label::Secret)
                .unwrap()
        } else {
            core.create_fulfilled_promise(settled, Label::Secret)
                .unwrap()
        };
        core.json_observe_reachable_value(&Value::Promise(promise.0))
            .unwrap();
        assert!(core.active_inline_callback_context_label.is_none());
        core.console_observe_reachable_value(&Value::Promise(promise.0))
            .unwrap();
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(Label::Secret)
        );
        assert_accounted(&core, 0);
    }
}

#[test]
fn promise_walk_releases_scratch_after_memory_and_work_refusals() {
    for (headroom, work) in [
        (0, 10_000),
        (4, 10_000),
        (68, 10_000),
        (256, 10_000),
        (1024, 10_000),
        (1_000_000, 1),
        (1_000_000, 5),
        (1_000_000, 50),
    ] {
        let mut core = core();
        let nodes: Vec<_> = (0..64)
            .map(|_| core.alloc_object_with_prototype(None).unwrap())
            .collect();
        for pair in nodes.windows(2) {
            let promise = core
                .create_fulfilled_promise(
                    crate::object_model::JsValue::Object(crate::object_model::ObjectHandle(
                        pair[1].0,
                    )),
                    Label::Public,
                )
                .unwrap();
            core.set_object_property(pair[0], "next".into(), Value::Promise(promise.0))
                .unwrap();
        }
        core.json_reserve_temporary(777).unwrap();
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before + headroom;
        core.config.instruction_budget = core.instructions_executed + work;
        assert!(matches!(
            core.console_observe_reachable_value(&Value::Object(nodes[0])),
            Err(InterpreterError::MemoryBudgetExceeded { .. }
                | InterpreterError::BudgetExhausted { .. })
        ));
        assert_accounted(&core, 777);
        assert_eq!(core.estimated_memory_bytes(), before);
        core.json_release_temporary(777);
        assert_accounted(&core, 0);
    }
}

#[test]
fn reachable_walk_observes_property_labels_and_keeps_symbol_precision() {
    // 1. Well-formed string property_labels (with no object_mutation_labels)
    // must be observed by both Data and Inspect walks.
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        let mut core = core();
        let obj = core.alloc_object_with_prototype(None).unwrap();
        core.set_object_property(obj, "secret".into(), Value::str("classified"))
            .unwrap();
        core.set_own_property_label(obj, "secret", &Label::Secret)
            .unwrap();
        assert!(!core.object_mutation_labels.contains_key(&obj));
        core.observe_reachable_value(&Value::Object(obj), edges)
            .unwrap();
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(Label::Secret),
            "edges={edges:?}: string property_labels must be observed"
        );
        assert_accounted(&core, 0);
    }

    // 2. Exact-only lone-surrogate property_labels must be observed too.
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        let mut core = core();
        let obj = core.alloc_object_with_prototype(None).unwrap();
        let exact_key = RuntimePropertyKey::String(JsString::from_code_units(&[0xd800]));
        core.set_object_runtime_property(obj, exact_key.clone(), Value::Int(7))
            .unwrap();
        core.set_own_runtime_property_label(obj, &exact_key, &Label::Secret)
            .unwrap();
        core.observe_reachable_value(&Value::Object(obj), edges)
            .unwrap();
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(Label::Secret),
            "edges={edges:?}: lone-surrogate property_labels must be observed"
        );
        assert_accounted(&core, 0);
    }

    // 2b. Child objects stored under lone-surrogate keys must also be traversed
    // by both Data and Inspect walks so nested taint cannot hide behind an
    // unpaired surrogate property name.
    for edges in [ReachableEdges::Data, ReachableEdges::Inspect] {
        let mut core = core();
        let outer = core.alloc_object_with_prototype(None).unwrap();
        let inner = core.alloc_object_with_prototype(None).unwrap();
        core.set_object_property(inner, "secret".into(), Value::str("classified"))
            .unwrap();
        core.set_own_property_label(inner, "secret", &Label::Secret)
            .unwrap();
        let exact_key = RuntimePropertyKey::String(JsString::from_code_units(&[0xd800]));
        core.set_object_runtime_property(outer, exact_key, Value::Object(inner))
            .unwrap();
        core.observe_reachable_value(&Value::Object(outer), edges)
            .unwrap();
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(Label::Secret),
            "edges={edges:?}: lone-surrogate child object taint must be observed"
        );
        assert_accounted(&core, 0);
    }

    // 3. Symbol-keyed primitive property_labels are printed by Inspect but
    // omitted by JSON Data serialization: Inspect observes Secret, Data stays Public.
    let mut core = core();
    let obj = core.alloc_object_with_prototype(None).unwrap();
    let sym = WellKnownSymbol::ToStringTag.id();
    let sym_key = RuntimePropertyKey::Symbol(sym);
    core.set_object_runtime_property(obj, sym_key.clone(), Value::str("classified"))
        .unwrap();
    core.set_own_runtime_property_label(obj, &sym_key, &Label::Secret)
        .unwrap();
    core.json_observe_reachable_value(&Value::Object(obj))
        .unwrap();
    assert!(
        core.active_inline_callback_context_label.is_none(),
        "Data walk must not over-taint omitted symbol-keyed properties"
    );
    core.console_observe_reachable_value(&Value::Object(obj))
        .unwrap();
    assert_eq!(
        core.active_inline_callback_context_label,
        Some(Label::Secret),
        "Inspect walk must observe symbol-keyed property_labels"
    );
    assert_accounted(&core, 0);
}

#[test]
fn inspect_walk_observes_function_own_properties_without_overtainting_prototype() {
    let source = "function f() {} f.pub = 1; f;";
    let tree = crate::parser_api_stability::parse_script(source).unwrap();
    let lowered = crate::lowering_pipeline::lower_ir0_to_ir3(
        &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "reachable-fn.js"),
        &crate::lowering_pipeline::LoweringContext::new("reachable", "fn-own", "builtin-only"),
    )
    .unwrap();
    let mut core = core();
    let result = core.execute(&lowered.ir3).unwrap();
    let func_val = result.value;
    let key = core
        .function_own_property_key(&lowered.ir3, &func_val)
        .unwrap()
        .expect("function backing key");
    let backing = core.function_prototypes[&key];
    // Mutating f.prototype with Secret must NOT over-taint default console.log(f),
    // which hides `prototype` when showHidden is false.
    let proto_id = match core.heap[backing.0 as usize].properties.get("prototype") {
        Some(Value::Object(id)) => *id,
        other => panic!("expected function prototype object, got {other:?}"),
    };
    core.set_object_property(proto_id, "protoSecret".into(), Value::Int(9))
        .unwrap();
    core.set_own_property_label(proto_id, "protoSecret", &Label::Secret)
        .unwrap();
    core.console_observe_reachable_value_in_module(Some(&lowered.ir3), &func_val)
        .unwrap();
    assert!(
        core.active_inline_callback_context_label.is_none(),
        "prototype-only Secret must not over-taint default function inspection"
    );
    assert_accounted(&core, 0);

    // An own non-prototype Secret property on `f` MUST be observed.
    core.set_object_property(backing, "leaked".into(), Value::str("top-secret"))
        .unwrap();
    core.set_own_property_label(backing, "leaked", &Label::Secret)
        .unwrap();
    core.console_observe_reachable_value_in_module(Some(&lowered.ir3), &func_val)
        .unwrap();
    assert_eq!(
        core.active_inline_callback_context_label,
        Some(Label::Secret),
        "own function property_labels must be observed by Inspect walk"
    );
    assert_accounted(&core, 0);
}
