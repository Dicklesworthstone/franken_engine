#[allow(unused_imports)]
use super::*;

#[cfg(test)]
mod host_effect_authority_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use frankenengine_extension_host::host_io::{
        HostIoCapability, HostIoRequest, HostIoResponse, InMemoryHostIoTranscript,
    };

    #[derive(Debug, Default)]
    struct CountingProvider {
        calls: AtomicUsize,
    }

    impl HostIoProvider for CountingProvider {
        fn name(&self) -> &str {
            "effect-authority-regression"
        }

        fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
            self.calls.fetch_add(1, AtomicOrdering::SeqCst);
            assert!(granted.contains(&request.required_capability()));
            match request {
                HostIoRequest::RandomRead { byte_len } => Ok(HostIoResponse::RandomRead {
                    bytes: vec![0x5a; *byte_len as usize],
                }),
                HostIoRequest::NetworkRequest { .. } => Ok(HostIoResponse::NetworkRequest {
                    response: b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec(),
                }),
                _ => panic!("unexpected effect: {request:?}"),
            }
        }
    }

    #[test]
    fn direct_host_effect_helpers_recheck_current_grants_before_provider_entry() {
        check_host_effect_grants(0);
        check_host_effect_grants("input.txt".len() as u64);
    }

    fn check_host_effect_grants(path_budget: u64) {
        let provider = Arc::new(CountingProvider::default());
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "effect-grants");
        core.set_host_io(provider.clone(), Some(recorder.clone()));

        // These are the actual interpreter effect helpers, invoked without an
        // upstream HostCall instruction gate. Provider presence alone is inert.
        core.write_reg(0, Value::str("input.txt")).unwrap();
        assert!(matches!(
            core.dispatch_host_io_hostcall("fs:read", RegRange { start: 0, count: 1 }),
            Err(InterpreterError::CapabilityDenied { capability })
                if capability == RuntimeCapability::FsRead.to_string()
        ));
        assert!(core.perform_random_read_effect(4).is_err());
        assert!(matches!(
            core.perform_net_request_bytes(
                "https://example.test/".into(),
                "GET".into(),
                Vec::new(),
                None,
                EgressPermit::Labels,
            )
            .unwrap(),
            fetch::NetworkRequestOutcome::Denied
        ));
        assert_eq!(provider.calls.load(AtomicOrdering::SeqCst), 0);
        assert!(recorder.entries().is_empty());

        core.config
            .granted_capabilities
            .insert(RuntimeCapability::RandomRead);
        assert_eq!(core.perform_random_read_effect(4).unwrap(), vec![0x5a; 4]);
        core.config
            .granted_capabilities
            .insert(RuntimeCapability::NetworkEgress);
        assert!(matches!(
            core.perform_net_request_bytes(
                "https://example.test/".into(),
                "GET".into(),
                Vec::new(),
                None,
                EgressPermit::Labels,
            )
            .unwrap(),
            fetch::NetworkRequestOutcome::Response(_)
        ));
        assert_eq!(provider.calls.load(AtomicOrdering::SeqCst), 2);
        assert_eq!(recorder.entries().len(), 2);

        // Revoking execution grants cannot reuse an earlier authorized stack.
        core.config.granted_capabilities.clear();
        assert!(core.perform_random_read_effect(4).is_err());
        assert!(matches!(
            core.perform_net_request_bytes(
                "https://example.test/".into(),
                "GET".into(),
                Vec::new(),
                None,
                EgressPermit::Labels,
            )
            .unwrap(),
            fetch::NetworkRequestOutcome::Denied
        ));
        assert_eq!(provider.calls.load(AtomicOrdering::SeqCst), 2);
        assert_eq!(recorder.entries().len(), 2);

        // An active sandbox further restricts existing grants without changing
        // the configured set. A later Allow cannot lift that restriction.
        core.config.granted_capabilities.extend([
            RuntimeCapability::RandomRead,
            RuntimeCapability::NetworkEgress,
        ]);
        if path_budget > 0 {
            core.config.sandbox_policy.max_memory_bytes = core.sandbox_memory_usage() + path_budget;
        }
        for action in [HookAction::Sandbox, HookAction::Allow] {
            core.enforce_hook_action(action).unwrap();
            assert!(core.active_sandbox.get().is_some());
            assert!(
                core.config
                    .granted_capabilities
                    .contains(&RuntimeCapability::RandomRead)
            );
            assert!(
                core.config
                    .granted_capabilities
                    .contains(&RuntimeCapability::NetworkEgress)
            );
            assert!(core.perform_random_read_effect(4).is_err());
            assert!(matches!(
                core.perform_net_request_bytes(
                    "https://example.test/".into(),
                    "GET".into(),
                    Vec::new(),
                    None,
                    EgressPermit::Labels,
                )
                .unwrap(),
                fetch::NetworkRequestOutcome::Denied
            ));
            let result = core.dispatch_host_io_hostcall("fs:read", RegRange { start: 0, count: 1 });
            if path_budget == 0 {
                // The default sandbox rejects even the temporary path copy.
                assert!(
                    matches!(
                        result,
                        Err(InterpreterError::ContainmentActionRequested { ref action, reason: None })
                            if action == "sandbox"
                    ),
                    "{result:?}"
                );
            } else {
                // Once the path fits, the sandbox's filesystem allowlist
                // still cannot grant authority absent from the execution.
                assert!(
                    matches!(
                        result,
                        Err(InterpreterError::CapabilityDenied { ref capability })
                            if *capability == RuntimeCapability::FsRead.to_string()
                    ),
                    "{result:?}"
                );
            }
            assert_eq!(provider.calls.load(AtomicOrdering::SeqCst), 2);
            assert_eq!(recorder.entries().len(), 2);
        }
    }
}

#[cfg(test)]
mod virtual_prototype_lookup_tests {
    fn eval(source: &str) -> String {
        crate::HybridRouter::default()
            .eval(source)
            .expect("prototype lookup must complete")
            .value
    }

    #[test]
    fn array_methods_follow_detached_and_restored_links() {
        let source = r#"
const a = [1];
const typed = new Uint8Array(1);
const ordinary = Object.create(Array.prototype);
const inspect = x => ["map" in x, typeof x.map, x.missing === undefined,
  Symbol.iterator in x, typeof x[Symbol.iterator], typeof x.constructor].join(":");
const initial = [inspect(a), inspect(typed), inspect(ordinary)].join("|");
Object.setPrototypeOf(a, null);
Object.setPrototypeOf(typed, null);
Object.setPrototypeOf(ordinary, { map: undefined });
const changed = [inspect(a), inspect(typed), inspect(ordinary)].join("|");
Object.setPrototypeOf(a, Array.prototype);
Object.setPrototypeOf(typed, Uint8Array.prototype);
[initial, changed, inspect(a), inspect(typed)].join("|");
"#;
        assert_eq!(
            eval(source),
            "true:function:true:true:function:function|true:function:true:true:function:function|\
             true:function:true:true:function:function|false:undefined:true:false:undefined:undefined|\
             false:undefined:true:false:undefined:undefined|true:undefined:true:false:undefined:function|\
             true:function:true:true:function:function|true:function:true:true:function:function"
        );
    }

    #[test]
    fn implicit_array_owner_precedes_object_prototype_before_materialization() {
        let source = r#"
const proto = [];
const child = Object.create(proto);
const read = () => [
  "push" in child, typeof child.push, typeof child[Symbol.iterator],
  child.constructor === Array, "absent" in child, child.absent === undefined
].join(":");
Object.prototype.push = 42;
const lazy = read();
const materialized = Array.prototype;
const linked = read();
const deleted = delete materialized.push;
const shadow = child.push;
delete Object.prototype.push;
const missing = read();
[lazy, linked, deleted, shadow, missing].join("|");
"#;
        assert_eq!(
            eval(source),
            "true:function:function:true:false:true|true:function:function:true:false:true|\
             true|42|false:undefined:function:true:false:true"
        );
    }

    #[test]
    fn implicit_array_link_respects_a_detached_array_prototype() {
        let source = r#"
const a = [];
const sub = Object.create(a);
const state = obj => ["hasOwnProperty" in obj, typeof obj.hasOwnProperty,
  "constructor" in obj, typeof obj.constructor, typeof obj.map].join(":");
const p = Array.prototype;
delete p.constructor;
const before = state(sub);
Object.setPrototypeOf(p, null);
const detached = [state(a), state(sub), state(p)].join("|");
Object.setPrototypeOf(p, Object.prototype);
[before, detached, state(sub)].join("|");
"#;
        assert_eq!(
            eval(source),
            "true:function:true:function:function|false:undefined:false:undefined:function|\
             false:undefined:false:undefined:function|false:undefined:false:undefined:function|\
             true:function:true:function:function"
        );
    }

    #[test]
    fn builtin_registry_preserves_shadows_and_deleted_getters_across_allocations() {
        let source = r#"
const map = new Map([[1, 23]]);
const base = Object.create(Map.prototype);
const proto = Object.create(base);
const rows = [];
let plain = 0;
for (let i=0; i<520; i++) {
  const x = {value:i};
  if (!("size" in x) && x.get === undefined &&
      Object.getOwnPropertyDescriptor(x,"size") === undefined) plain++;
}
const read = () => [
  "size" in proto, typeof proto.get, Symbol.iterator in proto,
  Object.getOwnPropertyDescriptor(proto,"get") === undefined
].join(":");
rows.push(plain, read(), map.get(1));
Object.defineProperty(base, "get", {value:undefined, configurable:true});
rows.push(read());
delete base.get;
const size = Object.getOwnPropertyDescriptor(Map.prototype, "size");
delete Map.prototype.size;
rows.push(read());
Object.defineProperty(Map.prototype, "size", size);
rows.push(read(), map.size);
rows.join("|");
"#;
        assert_eq!(
            eval(source),
            "520|true:function:true:true|23|true:undefined:true:true|\
             false:function:true:true|true:function:true:true|1"
        );
    }

    #[test]
    fn inherited_virtual_methods_and_misses_cross_proxy_boundary_once() {
        let source = r#"
const target = Object.create(Map.prototype);
const seen = [];
const handler = {
  has(t,k) { seen.push("has:" + k); return Reflect.has(t,k); },
  get(t,k,r) { seen.push("get:" + k); return Reflect.get(t,k,r); }
};
const leaf = Object.create(new Proxy(target, handler));
const first = ["get" in leaf, typeof leaf.get, "other" in leaf, typeof leaf.other];
Object.defineProperty(target, "get", {value: undefined, configurable: true});
[first.join(":"), "get" in leaf, typeof leaf.get, seen.join(",")].join("|");
"#;
        assert_eq!(
            eval(source),
            "true:function:false:undefined|true|undefined|has:get,get:get,has:other,get:other,has:get,get:get"
        );
    }
}

#[cfg(test)]
mod dynamic_value_label_tests {
    use super::*;

    fn test_core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "dynamic-value-label")
    }

    fn deep_graph(core: &mut InterpreterCore, depth: usize) -> (ObjectId, ObjectId) {
        let leaf = core
            .alloc_object_with_prototype(None)
            .expect("allocate graph leaf");
        let mut root = leaf;
        for _ in 0..depth {
            root = core
                .alloc_object_with_properties(&[("next", Value::Object(root))])
                .expect("allocate graph link within ordinary heap budget");
        }
        (root, leaf)
    }

    fn argument_label(core: &InterpreterCore) -> Label {
        core.join_arg_range_with_object_mutation_label(RegRange { start: 0, count: 1 })
            .unwrap()
    }

    #[test]
    fn public_graph_join_keeps_context_and_validates_virtual_registers() {
        let mut core = test_core();
        let start = core.config.max_registers;
        let range = RegRange { start, count: 1 };
        let root = core.alloc_object_with_prototype(None).unwrap();
        let depth =
            core.install_argument_overflow(vec![Value::Object(root)], vec![Label::Internal], 0);
        assert_eq!(
            core.join_arg_range_with_object_mutation_label(range),
            Ok(Label::Internal)
        );
        core.push_callee_pc_label(Label::Secret);
        assert_eq!(
            core.join_arg_range_with_object_mutation_label(range),
            Ok(Label::Secret)
        );
        core.restore_argument_overflow(depth);
        assert!(matches!(
            core.join_arg_range_with_object_mutation_label(range),
            Err(InterpreterError::RegisterOutOfBounds { register, max })
                if register == start && max == start
        ));
    }

    #[test]
    fn growing_public_assign_target_stops_qualifying_when_a_child_changes() {
        let mut core = test_core();
        let target = core.alloc_object_with_prototype(None).unwrap();
        let first = core.alloc_object_with_prototype(None).unwrap();
        for i in 0..128 {
            let key = format!("k{i}");
            let child = if i == 0 {
                first
            } else {
                core.alloc_object_with_prototype(None).unwrap()
            };
            let source = core
                .alloc_object_with_properties(&[(&key, Value::Object(child))])
                .unwrap();
            let result = core
                .execute_builtin_call(
                    "builtin:ObjectAssign",
                    vec![Value::Object(target), Value::Object(source)],
                )
                .unwrap();
            assert_eq!(result, Value::Object(target));
            assert!(!core.may_have_dynamic_argument_labels());
        }
        assert_eq!(core.heap[target.0 as usize].properties.exact_len(), 128);
        core.write_reg(0, Value::Object(target)).unwrap();
        core.join_direct_object_mutation_label(first, &Label::Secret)
            .unwrap();
        assert_eq!(argument_label(&core), Label::Secret);
    }

    #[test]
    fn argument_join_observes_new_labels_after_public_graph_reads() {
        let mut core = test_core();
        let (root, leaf) = deep_graph(&mut core, 256);
        core.write_reg_with_label(0, Value::Object(root), Label::Internal)
            .unwrap();
        assert_eq!(argument_label(&core), Label::Internal);
        core.join_direct_object_mutation_label(leaf, &Label::Secret)
            .unwrap();
        assert_eq!(argument_label(&core), Label::Secret);

        // A label elsewhere must not contaminate the argument. Conversely, a
        // crypto lifecycle alone must suffice to require the graph walk.
        let other = core.alloc_object_with_prototype(None).unwrap();
        core.write_reg(0, Value::Object(other)).unwrap();
        assert_eq!(argument_label(&core), Label::Public);
        let mut core = test_core();
        let (root, leaf) = deep_graph(&mut core, 4);
        core.write_reg(0, Value::Object(root)).unwrap();
        assert_eq!(argument_label(&core), Label::Public);
        core.crypto_objects.insert(
            leaf,
            CryptoObjectState::HashFinalized {
                lifecycle_label: Label::Confidential,
            },
        );
        assert_eq!(argument_label(&core), Label::Confidential);
    }

    #[test]
    fn argument_join_observes_late_labels_on_aliased_storage_across_heap_restores() {
        let mut core = test_core();
        let buffer = core.alloc_buffer_from_bytes(b"abcd").unwrap();
        let backing = core.array_buffer_id_for_object(buffer).unwrap();
        let alias = core.alloc_buffer_view_object(backing, 1, 2).unwrap();
        let root = core
            .alloc_object_with_properties(&[("view", Value::Object(alias))])
            .unwrap();
        core.write_reg(0, Value::Object(root)).unwrap();
        assert_eq!(argument_label(&core), Label::Public);
        let clean = core.capture_execution_seed().unwrap();
        assert!(!core.may_have_dynamic_argument_labels());
        let custom = Label::Custom {
            level: 0,
            name: "above-public".to_string(),
        };
        core.join_binary_storage_label(buffer, &custom).unwrap();
        assert_eq!(argument_label(&core), custom);
        let pending = core.capture_execution_seed().unwrap();
        // A subsequent mutable borrow of a different object must not erase
        // the backing store write, even across a memory-accounting pass.
        core.mutate_heap(|heap| {
            heap.get_mut(root.0 as usize).unwrap();
            heap.estimated_bytes();
        });
        assert_eq!(argument_label(&core), custom);
        core.reset_execution_state_from_seed(&clean).unwrap();
        assert!(!core.may_have_dynamic_argument_labels());
        assert_eq!(argument_label(&core), Label::Public);
        core.reset_execution_state_from_seed(&pending).unwrap();
        assert_eq!(argument_label(&core), custom);
        let restored = Heap::from(core.heap.iter().cloned().collect::<Vec<_>>());
        core.mutate_heap(|current| *current = restored);
        assert_eq!(argument_label(&core), custom);
    }

    #[test]
    fn argument_join_observes_labels_held_only_in_host_slots() {
        let mut core = test_core();
        let (root, leaf) = deep_graph(&mut core, 2);
        core.write_reg(0, Value::Object(root)).unwrap();
        assert_eq!(argument_label(&core), Label::Public);
        core.set_host_slots(
            leaf,
            HostObjectSlots::RegExpStringIterator(RegExpStringIteratorSlots {
                regexp: Value::Undefined,
                subject: JsString::from("subject"),
                subject_label: Label::Confidential,
                global: true,
                full_unicode: false,
                done: false,
            }),
        )
        .unwrap();
        assert_eq!(argument_label(&core), Label::Confidential);

        let mut core = test_core();
        let prototype = core.alloc_object_with_prototype(None).unwrap();
        let stack = core
            .new_disposable_stack(prototype, disposal::Hint::Sync, Label::Secret)
            .unwrap();
        let root = core
            .alloc_object_with_properties(&[("stack", Value::Object(stack))])
            .unwrap();
        core.write_reg(0, Value::Object(root)).unwrap();
        assert_eq!(argument_label(&core), Label::Secret);
    }

    #[test]
    fn deep_graph_label_traversal_uses_no_native_recursion() {
        let mut core = test_core();
        let depth = 32_768;
        let (root, leaf) = deep_graph(&mut core, depth);
        core.join_direct_object_mutation_label(leaf, &Label::Secret)
            .expect("label the deepest object");
        let value = Value::Object(root);
        let before_bytes = core.estimated_memory_bytes();

        let mut borrowed_visited = BTreeSet::new();
        let borrowed = core
            .process_dynamic_value_label_ref(&value, &mut borrowed_visited)
            .expect("deep leaf must remain visible to IFC");
        assert_eq!(borrowed, &Label::Secret);
        assert!(std::ptr::eq(
            borrowed,
            core.object_mutation_labels.get(&leaf).unwrap(),
        ));
        assert_eq!(borrowed_visited.len(), depth + 1);

        let mut owned_visited = BTreeSet::new();
        assert_eq!(
            core.process_dynamic_value_label(&value, &mut owned_visited),
            Label::Secret,
        );
        assert_eq!(owned_visited, borrowed_visited);
        assert_eq!(core.estimated_memory_bytes(), before_bytes);
        assert_eq!(before_bytes, core.recompute_estimated_memory_bytes());
    }

    #[test]
    fn dense_cyclic_graph_keeps_shared_children_and_labels_above_top_secret() {
        let mut core = test_core();
        let nodes = (0..64)
            .map(|_| core.alloc_object_with_prototype(None).unwrap())
            .collect::<Vec<_>>();
        // Every node shares every child, including itself and its ancestors.
        // Scheduling on discovery must keep only one pending copy of each.
        for node in &nodes {
            for (index, child) in nodes.iter().enumerate() {
                core.set_object_property(*node, index.to_string(), Value::Object(*child))
                    .unwrap();
            }
        }
        core.join_direct_object_mutation_label(nodes[0], &Label::TopSecret)
            .unwrap();
        let winner = Label::Custom {
            name: "above-top-secret".to_string(),
            level: 9,
        };
        core.join_direct_object_mutation_label(nodes[32], &winner)
            .unwrap();
        let expected_visited = nodes.iter().copied().collect::<BTreeSet<_>>();
        let mut borrowed_visited = BTreeSet::new();
        let borrowed = core
            .process_dynamic_value_label_ref(&Value::Object(nodes[0]), &mut borrowed_visited)
            .unwrap();
        assert_eq!(borrowed, &winner);
        assert!(std::ptr::eq(
            borrowed,
            core.object_mutation_labels.get(&nodes[32]).unwrap(),
        ));
        assert_eq!(borrowed_visited, expected_visited);

        let mut owned_visited = BTreeSet::new();
        assert_eq!(
            core.process_dynamic_value_label(&Value::Object(nodes[0]), &mut owned_visited),
            winner,
        );
        assert_eq!(owned_visited, expected_visited);
    }

    #[test]
    fn traversal_preserves_previsited_subtree_and_non_object_behavior() {
        let mut core = test_core();
        let secret = core.alloc_object_with_prototype(None).unwrap();
        core.join_direct_object_mutation_label(secret, &Label::Secret)
            .unwrap();
        let excluded = core
            .alloc_object_with_properties(&[("secret", Value::Object(secret))])
            .unwrap();
        let root = core
            .alloc_object_with_properties(&[("excluded", Value::Object(excluded))])
            .unwrap();

        let mut borrowed_visited = BTreeSet::from([excluded]);
        assert!(
            core.process_dynamic_value_label_ref(&Value::Object(root), &mut borrowed_visited)
                .is_none()
        );
        assert_eq!(borrowed_visited, BTreeSet::from([root, excluded]));
        let mut owned_visited = BTreeSet::from([excluded]);
        assert_eq!(
            core.process_dynamic_value_label(&Value::Object(root), &mut owned_visited),
            Label::Public,
        );
        assert_eq!(owned_visited, borrowed_visited);

        for value in [Value::Object(root), Value::Undefined, Value::Int(42)] {
            let before = borrowed_visited.clone();
            assert!(
                core.process_dynamic_value_label_ref(&value, &mut borrowed_visited)
                    .is_none()
            );
            assert_eq!(borrowed_visited, before);
            assert_eq!(
                core.process_dynamic_value_label(&value, &mut owned_visited),
                Label::Public,
            );
            assert_eq!(owned_visited, before);
        }
    }

    #[test]
    fn mutation_label_reads_follow_collisions_rollback_and_sweep() {
        let mut labels = core_init_and_state::ObjectMutationLabels::default();
        let mut reference = BTreeMap::new();
        let keys = [ObjectId(0), ObjectId(32), ObjectId(63), ObjectId(u32::MAX)];
        let check = |labels: &core_init_and_state::ObjectMutationLabels,
                     reference: &BTreeMap<ObjectId, Label>| {
            for id in keys {
                let expected = reference.get(&id);
                assert_eq!(labels.get(&id), expected);
                assert_eq!(labels.contains_key(&id), expected.is_some());
                assert_eq!(labels.get(&id), expected);
            }
            assert_eq!(labels.snapshot(), *reference);
        };
        check(&labels, &reference);
        for label in Label::all_builtin().into_iter().chain([
            Label::Custom {
                name: "untrusted".to_owned(),
                level: 0,
            },
            Label::Custom {
                name: "other".to_owned(),
                level: 3,
            },
            Label::Secret,
        ]) {
            for id in keys {
                // Populate a positive or negative entry immediately before
                // changing its key. The next check also probes its alias.
                assert_eq!(labels.get(&id), reference.get(&id));
                assert_eq!(
                    labels.insert(id, label.clone()),
                    reference.insert(id, label.clone())
                );
                check(&labels, &reference);
            }
        }
        assert_eq!(labels.pop_last(), reference.pop_last());
        check(&labels, &reference);
        assert_eq!(labels.remove(&keys[2]), reference.remove(&keys[2]));
        check(&labels, &reference);
        labels.retain(|id, label| {
            *label = Label::Confidential;
            *id == keys[0]
        });
        reference = BTreeMap::from([(keys[0], Label::Confidential)]);
        check(&labels, &reference);
        assert_eq!(labels.pop_last(), reference.pop_last());
        assert_eq!(labels.pop_last(), None);
        check(&labels, &reference);
    }

    #[test]
    fn mutation_label_reads_survive_materialized_seed_replacement() {
        let mut core = test_core();
        let first = core.alloc_object_with_prototype(None).unwrap();
        let second = core.alloc_object_with_prototype(None).unwrap();
        core.join_direct_object_mutation_label(first, &Label::Internal)
            .unwrap();
        let seed = core.capture_execution_seed().unwrap();
        assert_eq!(
            core.object_mutation_labels.get(&first),
            Some(&Label::Internal)
        );
        assert_eq!(core.object_mutation_labels.get(&second), None);
        core.join_direct_object_mutation_label(first, &Label::TopSecret)
            .unwrap();
        core.join_direct_object_mutation_label(second, &Label::Secret)
            .unwrap();
        assert!(!seed.is_lazy());
        assert_eq!(
            core.object_mutation_labels.get(&first),
            Some(&Label::TopSecret)
        );
        assert_eq!(
            core.object_mutation_labels.get(&second),
            Some(&Label::Secret)
        );
        core.reset_execution_state_from_seed(&seed).unwrap();
        assert_eq!(
            core.object_mutation_labels.get(&first),
            Some(&Label::Internal)
        );
        assert_eq!(core.object_mutation_labels.get(&second), None);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn mutation_label_winners_preserve_equal_level_order_and_seed_admission() {
        let tenant = |name: &str| Label::Custom {
            name: name.to_owned(),
            level: 3,
        };
        let mut core = test_core();
        let target = core.alloc_object_with_prototype(None).unwrap();
        let baseline = core.estimated_memory_bytes();
        for (incoming, expected) in [
            (Label::Public, None),
            (Label::Secret, Some(Label::Secret)),
            (tenant("east"), Some(tenant("east"))),
            (tenant("west"), Some(tenant("west"))),
            (tenant("north"), Some(tenant("west"))),
            (Label::Secret, Some(tenant("west"))),
            (Label::Public, Some(tenant("west"))),
        ] {
            let epoch = core.seed_epoch;
            core.join_direct_object_mutation_label(target, &incoming)
                .unwrap();
            assert_eq!(core.object_mutation_labels.get(&target), expected.as_ref());
            assert_eq!(core.seed_epoch, epoch.wrapping_add(1));
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
        let seed = core.capture_execution_seed().unwrap();
        let epoch = core.seed_epoch;
        core.last_post_run_epoch = Some(epoch);
        let exact = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = exact - 1;
        let refusal = core.join_direct_object_mutation_label(target, &tenant("west"));
        assert!(matches!(
            refusal,
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.seed_epoch, epoch);
        assert_eq!(core.last_post_run_epoch, Some(epoch));
        assert!(seed.is_lazy());
        assert_eq!(core.estimated_memory_bytes(), exact);
        core.config.max_total_memory_bytes = exact;
        core.join_direct_object_mutation_label(target, &tenant("west"))
            .unwrap();
        assert!(!seed.is_lazy());
        assert_eq!(core.seed_epoch, epoch.wrapping_add(1));
        assert_eq!(core.last_post_run_epoch, None);
        seed.inspect(|saved| match saved {
            ExecutionSeed::Materialized {
                weak_collection_labels,
                ..
            } => {
                assert_eq!(weak_collection_labels.get(&target), Some(&tenant("west")));
            }
            ExecutionSeed::Lazy { .. } => panic!("a successful join must capture pre-write state"),
        });
        drop(seed);
        // A noncanonical Public entry must be normalized even if the
        // incoming label is also Public, with its old charge released.
        core.object_mutation_labels.insert(target, Label::Public);
        core.sync_estimated_memory_bytes().unwrap();
        core.join_direct_object_mutation_label(target, &Label::Public)
            .unwrap();
        assert!(!core.object_mutation_labels.contains_key(&target));
        assert_eq!(core.estimated_memory_bytes(), baseline);
    }

    #[test]
    fn borrowed_binary_and_mutation_labels_keep_full_custom_order_and_identity() {
        let custom = |name: &str, level| Label::Custom {
            name: name.to_string(),
            level,
        };
        for (mutation_label, storage_label, storage_wins) in [
            (Label::Public, custom("public-custom", 0), true),
            (Label::Secret, custom("same-level", 3), true),
            (custom("zulu", 3), custom("alpha", 3), false),
            (custom("alpha", 3), custom("zulu", 3), true),
            (Label::TopSecret, custom("low-level", 0), false),
            (Label::TopSecret, custom("higher-level", 8), true),
        ] {
            let mut core = test_core();
            let buffer = core.alloc_buffer_from_bytes(b"payload").unwrap();
            core.join_binary_storage_label(buffer, &storage_label)
                .unwrap();
            let backing = core.array_buffer_id_for_object(buffer).unwrap();
            let alias = core.alloc_buffer_view_object(backing, 1, 3).unwrap();
            let root = core
                .alloc_object_with_properties(&[("nested", Value::Object(alias))])
                .unwrap();
            core.join_direct_object_mutation_label(root, &mutation_label)
                .unwrap();
            let expected = if storage_wins {
                core.binary_storage_label_ref(alias).unwrap()
            } else {
                core.object_mutation_labels.get(&root).unwrap()
            };
            let mut visited = BTreeSet::new();
            let borrowed = core
                .process_dynamic_value_label_ref(&Value::Object(root), &mut visited)
                .unwrap();
            assert_eq!(borrowed, expected);
            assert!(std::ptr::eq(borrowed, expected));
            assert_eq!(visited, BTreeSet::from([root, alias, backing]));
            assert_eq!(
                core.process_dynamic_value_label(&Value::Object(root), &mut BTreeSet::new()),
                *expected,
            );
        }
    }

    #[test]
    fn public_copy_and_delegation_recheck_a_deep_alias_after_a_storage_write() {
        let mut core = test_core();
        let (root, leaf) = deep_graph(&mut core, 256);
        let buffer = core.alloc_buffer_from_bytes(b"abcd").unwrap();
        let backing = core.array_buffer_id_for_object(buffer).unwrap();
        let alias = core.alloc_buffer_view_object(backing, 1, 2).unwrap();
        core.set_object_property(leaf, "view".to_string(), Value::Object(alias))
            .unwrap();
        let graph = Value::Object(root);
        let list = core
            .alloc_array_from_values(&[graph.clone(), Value::Int(9)])
            .unwrap();
        let source = core
            .alloc_object_with_properties(&[("payload", graph.clone())])
            .unwrap();
        let target = core.alloc_object_with_prototype(None).unwrap();
        let key = RuntimePropertyKey::String("payload".into());

        assert!(!core.may_have_dynamic_argument_labels());
        // A consumer asking for visited identities still reaches the public
        // backing. A label-only join can omit that contribution.
        let mut visited = BTreeSet::new();
        assert_eq!(
            core.process_dynamic_value_label_ref(&graph, &mut visited),
            Some(&Label::Public)
        );
        assert!(visited.contains(&leaf) && visited.contains(&alias));
        assert_eq!(core.dynamic_argument_label_ref(&graph), None);
        for expected in [
            Label::Public,
            Label::Custom {
                level: 7,
                name: "shared-view".repeat(12),
            },
        ] {
            if expected != Label::Public {
                core.join_binary_storage_label(buffer, &expected).unwrap();
            }
            let before = core.estimated_memory_bytes();
            let prepared = core
                .prepare_delegated_hostcall_arguments(Value::Object(list))
                .unwrap();
            assert_eq!(prepared.values, [graph.clone(), Value::Int(9)]);
            assert_eq!(prepared.labels, [expected.clone(), Label::Public]);
            core.release_delegated_hostcall_arguments(prepared);
            assert_eq!(core.estimated_memory_bytes(), before);

            core.copy_data_properties_with_label(
                None,
                target,
                Value::Object(source),
                &BTreeSet::new(),
                false,
                &Label::Public,
            )
            .unwrap();
            assert_eq!(core.runtime_property_label(target, &key), expected);
            assert_eq!(
                core.heap[target.0 as usize].properties.get("payload"),
                Some(&graph)
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn public_graph_does_not_discard_a_copy_source_or_element_label() {
        let mut core = test_core();
        let (root, _) = deep_graph(&mut core, 32);
        let list = core
            .alloc_array_from_values(&[Value::Object(root)])
            .unwrap();
        core.set_own_property_label(list, "0", &Label::Secret)
            .unwrap();
        assert!(!core.may_have_dynamic_argument_labels());
        let prepared = core
            .prepare_delegated_hostcall_arguments(Value::Object(list))
            .unwrap();
        assert_eq!(prepared.labels, [Label::Secret]);
        core.release_delegated_hostcall_arguments(prepared);
        let target = core.alloc_object_with_prototype(None).unwrap();
        core.copy_data_properties_with_label(
            None,
            target,
            Value::Object(root),
            &BTreeSet::new(),
            true,
            &Label::Confidential,
        )
        .unwrap();
        let key = RuntimePropertyKey::String("next".into());
        assert_eq!(
            core.runtime_property_label(target, &key),
            Label::Confidential
        );
        assert_eq!(
            core.object_mutation_labels.get(&target),
            Some(&Label::Confidential)
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn object_assign_preserves_a_deep_leafs_confidentiality() {
        let mut core = test_core();
        let (root, leaf) = deep_graph(&mut core, 16_384);
        core.join_direct_object_mutation_label(leaf, &Label::Secret)
            .unwrap();
        let target = core.alloc_object_with_prototype(None).unwrap();
        let copied = core
            .execute_builtin_call(
                "builtin:ObjectAssign",
                vec![Value::Object(target), Value::Object(root)],
            )
            .expect("Object.assign must not overflow the native stack during IFC preflight");
        assert_eq!(copied, Value::Object(target));
        assert_eq!(
            core.object_mutation_labels.get(&target),
            Some(&Label::Secret),
        );
        assert_eq!(
            core.heap
                .get(target.0 as usize)
                .unwrap()
                .properties
                .get("next"),
            core.heap
                .get(root.0 as usize)
                .unwrap()
                .properties
                .get("next"),
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
        );
    }

    #[test]
    fn object_assign_executes_a_guest_constructed_deep_graph() {
        let mut engine = crate::HybridRouter::default();
        // Exercise graph depth independently of the default instruction-fuel limit.
        let result = engine
            .eval_with_instruction_budget(
                concat!(
                    "let graph = {}; ",
                    "for (let i = 0; i < 4096; i++) { graph = { next: graph }; } ",
                    "const copy = Object.assign({}, graph); copy.next === graph.next;",
                ),
                1_000_000,
            )
            .expect("ordinary guest graph construction and Object.assign must execute");
        assert_eq!(result.value, "true");
    }

    #[test]
    fn lone_surrogate_child_property_preserves_dynamic_value_label() {
        let mut core = test_core();
        let leaf = core.alloc_object_with_prototype(None).unwrap();
        core.join_direct_object_mutation_label(leaf, &Label::Secret)
            .unwrap();
        let root = core.alloc_object_with_prototype(None).unwrap();
        let lone_key = RuntimePropertyKey::String(JsString::from_code_units(&[0xd800]));
        core.set_object_runtime_property(root, lone_key, Value::Object(leaf))
            .unwrap();

        let mut borrowed_visited = BTreeSet::new();
        assert_eq!(
            core.process_dynamic_value_label_ref(&Value::Object(root), &mut borrowed_visited),
            Some(&Label::Secret),
            "process_dynamic_value_label_ref must follow lone-surrogate child properties"
        );
        assert_eq!(borrowed_visited, BTreeSet::from([root, leaf]));
        assert_eq!(
            core.process_dynamic_value_label(&Value::Object(root), &mut BTreeSet::new()),
            Label::Secret,
        );
    }

    #[test]
    fn native_builtin_state_label_observes_lone_surrogate_labels_and_children() {
        let module = Ir3Module::new(
            ContentHash::compute(b"native-builtin-lone-surrogate-ifc"),
            "native_builtin_lone_surrogate_ifc.js",
        );
        let lone_key = RuntimePropertyKey::String(JsString::from_code_units(&[0xd800]));

        // 1. Direct lone-surrogate property_label on root object.
        let mut core = test_core();
        let root = core.alloc_object_with_prototype(None).unwrap();
        core.set_object_runtime_property(root, lone_key.clone(), Value::Int(1))
            .unwrap();
        core.set_own_runtime_property_label(root, &lone_key, &Label::Secret)
            .unwrap();
        assert_eq!(
            core.native_builtin_state_label_with_floor(&module, root, Label::Public)
                .expect("native builtin state label for lone-surrogate property"),
            Label::Secret
        );

        // 2. Secret child object stored under a lone-surrogate property key.
        let mut core = test_core();
        let root = core.alloc_object_with_prototype(None).unwrap();
        let child = core.alloc_object_with_prototype(None).unwrap();
        core.set_object_property(child, "token".into(), Value::str("classified"))
            .unwrap();
        core.set_own_property_label(child, "token", &Label::Secret)
            .unwrap();
        core.set_object_runtime_property(root, lone_key, Value::Object(child))
            .unwrap();
        assert_eq!(
            core.native_builtin_state_label_with_floor(&module, root, Label::Public)
                .expect("native builtin state label for lone-surrogate child"),
            Label::Secret
        );

        // 3. Symbol accessor property_label on root object.
        let mut core = test_core();
        let root = core.alloc_object_with_prototype(None).unwrap();
        let species_sym = WellKnownSymbol::Species.id();
        core.mutate_heap(|heap| {
            heap[root.0 as usize]
                .property_labels_mut()
                .insert_baseline_symbol_property(
                    core_symbol_id(species_sym),
                    BaselineSymbolProperty::Accessor {
                        get: Some(Label::Secret),
                        set: None,
                    },
                );
        });
        assert_eq!(
            core.native_builtin_state_label_with_floor(&module, root, Label::Public)
                .expect("native builtin state label for symbol accessor label"),
            Label::Secret
        );
    }
}

#[cfg(test)]
mod class_feature_bd_bg9l1_16_tests {
    #[allow(unused_imports)]
    use super::*;
    #[allow(unused_imports)]
    use crate::baseline_interpreter::*;

    fn eval_class_source(source: &str) -> Result<String, String> {
        let mut engine = crate::HybridRouter::default();
        engine
            .eval(source)
            .map(|outcome| outcome.value)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn execution_rejects_unsupported_ir_schema_before_dispatch_bd_ppfz7() {
        for schema_version in [
            crate::ir_contract::IrSchemaVersion {
                major: 0,
                minor: crate::ir_contract::IrSchemaVersion::CURRENT.minor + 1,
                patch: 0,
            },
            crate::ir_contract::IrSchemaVersion {
                major: 0,
                minor: 11,
                patch: 0,
            },
        ] {
            let mut module = Ir3Module::new(
                ContentHash::compute(b"unsupported-engine-ir"),
                "unsupported-engine-ir.js",
            );
            module.header.schema_version = schema_version;
            module.instructions = vec![Ir3Instruction::Halt];

            let mut core = InterpreterCore::new(
                InterpreterConfig::quickjs_defaults(),
                "unsupported-engine-ir",
            );
            let initial_events = core.events.len();
            let initial_memory = core.estimated_memory_bytes();
            let error = core
                .execute(&module)
                .expect_err("unsupported IR schema must reject before dispatch");
            assert!(matches!(
                error,
                InterpreterError::TypeError { expected, got }
                    if expected.contains("structurally valid engine IR3")
                        && got.contains("IR_SCHEMA_VERSION_MISMATCH")
            ));
            assert_eq!(core.instructions_executed, 0);
            assert_eq!(core.events.len(), initial_events);
            assert_eq!(core.estimated_memory_bytes(), initial_memory);
            assert!(core.entry_module_specifier.is_none());
        }
    }

    #[test]
    fn super_call_constructs_parent_and_initializes_this_bd_ppfz7() {
        let value = eval_class_source(concat!(
            "class Parent { constructor(){ this.base = 41; } }\n",
            "class Child extends Parent { constructor(){ super(); this.answer = this.base + 1; } }\n",
            "let child = new Child(); child.answer;\n",
        ))
        .expect("super() must construct the parent and initialize the derived this binding");
        assert_eq!(value, "42");
    }

    #[test]
    fn derived_constructor_completion_matrix_bd_ppfz7() {
        for (case, source, expected) in [
            (
                "explicit object without super",
                "class Base {} class Child extends Base { constructor(){ return { value: 7 }; } } new Child().value;",
                "7",
            ),
            (
                "primitive without super",
                "class Base {} class Child extends Base { constructor(){ return 7; } } let kind; try { new Child(); } catch (error) { kind = error.name; } kind;",
                "TypeError",
            ),
            (
                "undefined without super",
                "class Base {} class Child extends Base { constructor(){ return undefined; } } let kind; try { new Child(); } catch (error) { kind = error.name; } kind;",
                "ReferenceError",
            ),
            (
                "fallthrough without super",
                "class Base {} class Child extends Base { constructor(){} } let kind; try { new Child(); } catch (error) { kind = error.name; } kind;",
                "ReferenceError",
            ),
            (
                "primitive after super",
                "class Base {} class Child extends Base { constructor(){ super(); return 7; } } let kind; try { new Child(); } catch (error) { kind = error.name; } kind;",
                "TypeError",
            ),
            (
                "primitive return through finally",
                "class Base {} class Child extends Base { constructor(){ super(); try { return 7; } finally {} } } let kind; try { new Child(); } catch (error) { kind = error.name; } kind;",
                "TypeError",
            ),
            (
                "guest instance marker collision cannot declassify a derived constructor",
                "class Base {} class Child extends Base { __franken_ir_derived_constructor__(){ return false; } constructor(){ return 7; } } let kind; try { new Child(); } catch (error) { kind = error.name; } kind;",
                "TypeError",
            ),
            (
                "undefined after super",
                "class Base { constructor(){ this.value = 8; } } class Child extends Base { constructor(){ super(); return undefined; } } new Child().value;",
                "8",
            ),
            (
                "fallthrough after super",
                "class Base { constructor(){ this.value = 9; } } class Child extends Base { constructor(){ super(); } } new Child().value;",
                "9",
            ),
        ] {
            assert_eq!(
                eval_class_source(source)
                    .unwrap_or_else(|error| panic!("{case} should execute: {error}")),
                expected,
                "derived constructor completion mismatch for {case}",
            );
        }
    }

    #[test]
    fn base_constructor_completion_matrix_bd_ppfz7() {
        for (case, source, expected) in [
            (
                "explicit object",
                "class Base { constructor(){ return { value: 7 }; } } new Base().value;",
                "7",
            ),
            (
                "primitive falls back to allocated this",
                "class Base { constructor(){ return 7; } } new Base() instanceof Base;",
                "true",
            ),
            (
                "undefined falls back to allocated this",
                "class Base { constructor(){ return undefined; } } new Base() instanceof Base;",
                "true",
            ),
            (
                "fallthrough falls back to allocated this",
                "class Base { constructor(){} } new Base() instanceof Base;",
                "true",
            ),
        ] {
            assert_eq!(
                eval_class_source(source)
                    .unwrap_or_else(|error| panic!("{case} should execute: {error}")),
                expected,
                "base constructor completion mismatch for {case}",
            );
        }
    }

    #[test]
    fn derived_construction_forwards_and_preserves_new_target_bd_ppfz7() {
        for (case, source, expected) in [
            (
                "default constructor forwards every argument",
                "class Base { constructor(left, right){ this.total = left + right; } } class Child extends Base {} new Child(20, 22).total;",
                "42",
            ),
            (
                "parent replacement object becomes derived result",
                "class Base { constructor(){ return { value: 42 }; } } class Child extends Base { constructor(){ super(); } } new Child().value;",
                "42",
            ),
            (
                "parent observes child new.target",
                "class Base { constructor(){ this.target = new.target; } } class Child extends Base { constructor(){ super(); } } new Child().target === Child;",
                "true",
            ),
            (
                "class expression has matching super semantics",
                "class Base { constructor(value){ this.value = value; } } let Child = class extends Base { constructor(value){ super(value); } }; new Child(42).value;",
                "42",
            ),
            (
                "default class expression forwards every argument",
                "class Base { constructor(left, right){ this.total = left + right; } } let Child = class extends Base {}; new Child(20, 22).total;",
                "42",
            ),
            (
                "repeated class expressions retain distinct parent constructors",
                "class A { constructor(){ this.value = 1; } } class B { constructor(){ this.value = 2; } } function make(Parent){ return class extends Parent {}; } let First = make(A); let Second = make(B); new First().value * 10 + new Second().value;",
                "12",
            ),
        ] {
            assert_eq!(
                eval_class_source(source)
                    .unwrap_or_else(|error| panic!("{case} should execute: {error}")),
                expected,
                "derived construction mismatch for {case}",
            );
        }
    }

    /// `super.method()` calls the parent's method (Node: 42). This test once
    /// pinned the refusal from before super property lowering existed.
    #[test]
    fn super_method_calls_the_parent_method() {
        let value = eval_class_source(concat!(
            "class Parent { value(){ return 40; } }\n",
            "class Child extends Parent { value(){ return super.value() + 2; } }\n",
            "let child = new Child(); child.value();\n",
        ))
        .expect("super.method() calls the parent's method");
        assert_eq!(value, "42");
    }

    /// A static method is a property of the constructor (Node: "static
    /// called"). This test once pinned the refusal from before constructor
    /// properties existed.
    #[test]
    fn static_method_on_constructor_is_callable() {
        let value = eval_class_source(concat!(
            "class TestClass { static staticMethod(){ return \"static called\"; } }\n",
            "TestClass.staticMethod();\n",
        ))
        .expect("a static method is callable on its class");
        assert_eq!(value, "static called");
    }

    #[test]
    fn computed_string_literal_method_name_executes() {
        let value = eval_class_source(concat!(
            "class WithComputed { [\"answer\"](){ return 42; } }\n",
            "let value = new WithComputed(); value.answer();\n",
        ))
        .expect("computed string-literal method names must lower to their static property key");
        assert_eq!(value, "42");
    }

    #[test]
    fn getter_setter_invokes_accessors_and_preserves_instance_state() {
        let value = eval_class_source(concat!(
            "class Box { set value(next){ this.raw = next; } get value(){ return this.raw + 1; } }\n",
            "let box = new Box(); box.value = 42; box.value;\n",
        ))
        .expect("class getter/setter accessors must invoke functions from real source");
        assert_eq!(value, "43");
    }

    #[test]
    fn class_expression_constructs_and_preserves_instance_state() {
        let value = eval_class_source(concat!(
            "let Widget = class { constructor(){ this.answer = 42; } };\n",
            "let widget = new Widget(); widget.answer;\n",
        ))
        .expect("class expressions must construct instances from real source");
        assert_eq!(value, "42");
    }

    #[test]
    fn constructor_preserves_explicit_object_like_returns_bd_ptu9m() {
        let value = eval_class_source(concat!(
            "let callable = function(){ return 7; };\n",
            "let promise = Promise.resolve(9);\n",
            "let builtin = Array.isArray;\n",
            "function* make(){ yield 1; } let generator = make();\n",
            "function ReturnCallable(){ return callable; }\n",
            "function ReturnPromise(){ return promise; }\n",
            "function ReturnBuiltin(){ return builtin; }\n",
            "function ReturnGenerator(){ return generator; }\n",
            "new ReturnCallable() === callable && ",
            "new ReturnPromise() === promise && ",
            "new ReturnBuiltin() === builtin && ",
            "new ReturnGenerator() === generator;",
        ))
        .expect("constructors must preserve explicit ECMAScript object-like returns");
        assert_eq!(value, "true");
    }

    #[test]
    fn constructor_primitive_return_keeps_allocated_instance_bd_ptu9m() {
        let value = eval_class_source(concat!(
            "function KeepThis(){ this.value = 4; return 7; }\n",
            "let instance = new KeepThis(); instance.value === 4;",
        ))
        .expect("a primitive constructor return must fall back to the allocated instance");
        assert_eq!(value, "true");
    }

    #[test]
    fn new_target_reports_constructor_in_constructor_body() {
        let value = eval_class_source(concat!(
            "class TargetProbe { constructor(){ this.target = typeof new.target; } }\n",
            "let probe = new TargetProbe(); probe.target;\n",
        ))
        .expect("new.target should evaluate inside constructor bodies");
        assert_eq!(value, "function");
    }
}

// ---------------------------------------------------------------------------
// PERF-H2.3: Unit tests for lazy seed write tracking (bd-o4cbn.6.3)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod lazy_seed_tests {
    #[allow(unused_imports)]
    use super::*;
    #[allow(unused_imports)]
    use crate::baseline_interpreter::*;

    fn test_core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.max_registers = 32;
        InterpreterCore::new(config, "lazy-seed-test")
    }

    fn test_core_with_registers(regs: Vec<Value>) -> InterpreterCore {
        let mut core = test_core();
        core.mutate_registers(|r| *r = regs);
        core
    }

    fn static_register_write_core() -> InterpreterCore {
        let mut core = test_core_with_registers(vec![Value::Int(1)]);
        core.set_register_label(0, Label::Internal)
            .expect("static register-write fixture label must fit");
        core.sync_estimated_memory_bytes()
            .expect("static register-write fixture must fit");
        core
    }

    fn push_plain_test_call_frame(core: &mut InterpreterCore) {
        let saved_scope_depth = core.scope_chain.depth();
        core.scope_chain
            .push(core.config.max_scope_depth)
            .expect("plain call-frame local scope must fit");
        let pushed_frame = CallFrame {
            return_ip: 1,
            return_reg: 0,
            register_base: 0,
            register_width: core.config.max_registers as usize,
            function_index: Some(1),
            this_value: Value::Undefined,
            this_label: Label::Public,
            new_target_value: Value::Undefined,
            new_target_label: Label::Public,
            super_value: Value::Undefined,
            super_label: Label::Public,
            super_home_object: None,
            construct_this: None,
            derived_constructor: false,
            this_initialized: true,
            initialize_derived_this_on_return: false,
            class_instance_fields: None,
            saved_pending_exception: None,
            saved_pending_exception_label: Label::Public,
            saved_pending_return: None,
            saved_suspended_abrupt_depth: 0,
            saved_finally_mode_depth: 0,
            saved_scope_depth,
            saved_scope_chain: None,
            scope_inert_virtual_scope_bytes: 0,
            async_function_id: None,
            native_boundary: false,
        };
        core.call_stack
            .push(pushed_frame, &mut core.closures.cold_cells);
        core.sync_estimated_memory_bytes()
            .expect("plain call-frame fixture must fit");
    }

    fn capture_execution_seed_eager_for_test(core: &mut InterpreterCore) -> ExecutionSeedHandle {
        let seed = core
            .capture_execution_seed()
            .expect("eager test execution-seed capture must fit");
        core.materialize_pending_lazy_seeds_with_current_state();
        seed
    }

    #[test]
    fn compact_tier1_ordered_moves_preserve_aliases_charges_and_checkpoint_cuts() {
        use crate::checkpoint::{CancellationToken, CheckpointGuard, DensityConfig, LoopSite};

        let mut module = Ir3Module::new(ContentHash::compute(b"ordered copies"), "moves.js");
        let moves = [(1, 0), (2, 1), (2, 2), (0, 3), (3, 2)];
        for (dst, src) in moves {
            module.instructions.push(Ir3Instruction::Move { dst, src });
        }
        let plan = CompactTier1Program::compile(&module).unwrap();
        let block = plan.block_slice_at(0).unwrap();
        let make_core = || {
            let mut core = test_core_with_registers(
                [100, 200, 10, 20, 30, 40]
                    .into_iter()
                    .map(Value::Int)
                    .collect(),
            );
            core.register_base = 2;
            core.seed_epoch = u64::MAX - 1;
            core.tier_i_instructions_executed = u64::MAX - 2;
            core.active_inline_callback_context_label = Some(Label::Public);
            core
        };
        let make_guard = |token| {
            Some(CheckpointGuard::new(
                LoopSite::BytecodeDispatch,
                "moves",
                "moves",
                DensityConfig::default(),
                token,
            ))
        };
        for budget in 0..=6 {
            for density in 1..=7 {
                let mut fast = make_core();
                let mut scalar = make_core();
                for core in [&mut fast, &mut scalar] {
                    core.config.instruction_budget = budget;
                    core.config.checkpoint_density = density;
                }
                let token = CancellationToken::new();
                let mut guard = make_guard(token.clone());
                let mut reference = make_guard(token.clone());
                token.cancel();
                let limit = budget.min(density - 1).min(moves.len() as u64) as usize;
                let count = fast.compact_assignment_prefix(&plan, block, &mut guard);
                assert_eq!(count, if limit < 2 { 0 } else { limit });
                for &(dst, src) in &moves[..count] {
                    scalar.charge_compact_step(&mut reference).unwrap();
                    let label = scalar.unary_operation_label(src).unwrap();
                    let value = scalar.read_reg(src).unwrap();
                    scalar.write_reg_with_label(dst, value, label).unwrap();
                    scalar.ip += 1;
                }
                assert_eq!(fast.ip, scalar.ip);
                assert_eq!(fast.registers.value, scalar.registers.value);
                assert_eq!(fast.register_labels, scalar.register_labels);
                assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
                assert_eq!(fast.seed_epoch, scalar.seed_epoch);
                assert_eq!(fast.instructions_executed, scalar.instructions_executed);
                assert_eq!(
                    fast.tier_i_instructions_executed,
                    scalar.tier_i_instructions_executed
                );
                assert_eq!(
                    fast.estimated_memory_bytes(),
                    scalar.estimated_memory_bytes()
                );
                assert_eq!(guard.as_ref().unwrap().total_iterations(), count as u64);
                assert_eq!(guard.as_ref().unwrap().virtual_time(), count as u64);
                if budget >= density && count as u64 + 1 == density {
                    assert_eq!(
                        fast.charge_compact_step(&mut guard),
                        Err(InterpreterError::Cancelled)
                    );
                    assert_eq!(fast.instructions_executed, density);
                    assert_eq!(
                        fast.tier_i_instructions_executed,
                        scalar.tier_i_instructions_executed
                    );
                    assert_eq!(fast.registers.value, scalar.registers.value);
                }
            }
        }
    }

    #[test]
    fn compact_tier1_ordered_moves_yield_to_owned_slots_labels_seeds_and_loop_headers() {
        let mut module = Ir3Module::new(ContentHash::compute(b"move guards"), "moves.js");
        module.instructions = (0..5)
            .map(|src| Ir3Instruction::Move { src, dst: src + 1 })
            .collect();
        let plan = CompactTier1Program::compile(&module).unwrap();
        let block = plan.block_slice_at(0).unwrap();
        let make_core = || test_core_with_registers((1..=6).map(Value::Int).collect());
        for register in 1..=5 {
            let mut core = make_core();
            core.set_reg(register, Value::str("owned"));
            let got = core.compact_assignment_prefix(&plan, block, &mut None);
            assert_eq!(got, if register > 2 { register - 1 } else { 0 });
            assert_eq!(core.registers[register], Value::str("owned"));
        }
        let mut core = make_core();
        core.active_inline_callback_context_label = Some(Label::Secret);
        assert_eq!(core.compact_assignment_prefix(&plan, block, &mut None), 0);
        core.active_inline_callback_context_label = None;
        core.set_register_label(2, Label::Confidential).unwrap();
        assert_eq!(core.compact_assignment_prefix(&plan, block, &mut None), 0);
        assert_eq!(core.registers[2], Value::Int(3));
        let mut core = make_core();
        let seed = core.capture_execution_seed().unwrap();
        assert_eq!(core.compact_assignment_prefix(&plan, block, &mut None), 0);
        assert!(seed.is_lazy());
        assert!(core.static_move(1, 0));
        assert!(!seed.is_lazy());
        let mut core = make_core();
        core.config.max_total_memory_bytes = 0;
        assert_eq!(core.compact_assignment_prefix(&plan, block, &mut None), 0);

        module
            .instructions
            .push(Ir3Instruction::JumpIf { cond: 5, target: 3 });
        let plan = CompactTier1Program::compile(&module).unwrap();
        assert!(plan.loops.get(3).is_some());
        let mut core = make_core();
        assert_eq!(
            core.compact_assignment_prefix(&plan, plan.block_slice_at(0).unwrap(), &mut None),
            3
        );
        assert_eq!(core.registers[3], Value::Int(1));
        assert_eq!(core.registers[4], Value::Int(5));
    }

    #[test]
    fn compact_tier1_scalar_assignments_read_updated_slots_and_stop_before_owned_values() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"assignments"), "assign.js");
        module.instructions = vec![
            I::LoadFloat {
                dst: 1,
                bits: (-0.0f64).to_bits(),
            },
            I::Move { dst: 0, src: 1 },
            I::LoadInt {
                dst: 1,
                value: i64::MAX,
            },
            I::Move { dst: 2, src: 1 },
            I::LoadInt {
                dst: 1,
                value: MIN_SAFE_INTEGER,
            },
            I::LoadBool {
                dst: 3,
                value: true,
            },
            I::LoadNull { dst: 4 },
            I::LoadUndefined { dst: 5 },
            I::LoadStr {
                dst: 0,
                pool_index: 0,
            },
            I::Move { dst: 3, src: 0 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        let block = plan.block_slice_at(0).unwrap();
        let make_core = || {
            let mut core = test_core_with_registers((0..7).map(Value::Int).collect());
            core.register_base = 1;
            core.seed_epoch = u64::MAX - 2;
            core.active_inline_callback_context_label = Some(Label::Public);
            core
        };
        let mut core = make_core();
        let before = core.estimated_memory_bytes();
        assert_eq!(core.compact_assignment_prefix(&plan, block, &mut None), 8);
        assert_eq!(core.ip, 8);
        assert_eq!(core.instructions_executed, 8);
        assert_eq!(core.tier_i_instructions_executed, 8);
        assert_eq!(core.seed_epoch, 5);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(
            core.registers.value,
            [
                Value::Int(0),
                Value::Float(Float64::new(-0.0)),
                Value::Int(MIN_SAFE_INTEGER),
                Value::Float(Float64::new(i64::MAX as f64)),
                Value::Bool(true),
                Value::Null,
                Value::Undefined,
            ]
        );
        let mut core = make_core();
        core.set_reg(6, Value::str("owned"));
        assert_eq!(core.compact_assignment_prefix(&plan, block, &mut None), 7);
        assert_eq!(core.registers[6], Value::str("owned"));
        for bad in [I::Move { dst: 2, src: 6 }, I::LoadNull { dst: 6 }] {
            module.instructions[3] = bad;
            let plan = CompactTier1Program::compile(&module).unwrap();
            let mut core = make_core();
            assert_eq!(
                core.compact_assignment_prefix(&plan, plan.block_slice_at(0).unwrap(), &mut None),
                3
            );
            assert_eq!(core.registers[3], Value::Int(3));
        }
    }

    #[test]
    fn compact_tier1_ordered_moves_across_blocks_match_dispatch_at_every_cut() {
        let mut module = Ir3Module::new(ContentHash::compute(b"rotate"), "rotate.js");
        for _ in 0..53 {
            for (dst, src) in [(4, 0), (0, 1), (1, 2), (2, 3), (3, 4)] {
                module.instructions.push(Ir3Instruction::Move { dst, src });
            }
        }
        module
            .instructions
            .push(Ir3Instruction::Return { value: 0 });
        compare_compact_dispatch_at_every_cut(
            &module,
            module.instructions.len() as u64,
            Value::Int(22),
        );
    }

    #[test]
    fn compact_tier1_mixed_assignments_match_dispatch_at_every_cut() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"mixed"), "mixed.js");
        for round in 0..24 {
            module.instructions.extend([
                I::LoadInt {
                    dst: 2,
                    value: i64::MIN + round,
                },
                I::Move { dst: 1, src: 2 },
                I::LoadInt {
                    dst: 0,
                    value: MAX_SAFE_INTEGER - round,
                },
                I::Move { dst: 2, src: 0 },
                I::LoadBool {
                    dst: 1,
                    value: round % 2 == 0,
                },
                I::LoadNull { dst: 3 },
                I::Move { dst: 0, src: 1 },
                I::LoadFloat {
                    dst: 1,
                    bits: (-0.0f64).to_bits(),
                },
                I::Move { dst: 3, src: 1 },
                I::LoadUndefined { dst: 1 },
                I::Move { dst: 0, src: 2 },
            ]);
        }
        module.instructions.push(I::Return { value: 0 });
        compare_compact_dispatch_at_every_cut(
            &module,
            module.instructions.len() as u64,
            Value::Int(MAX_SAFE_INTEGER - 23),
        );
    }

    #[test]
    fn compact_tier1_conditional_fallthrough_matches_every_cut_on_both_paths() {
        use Ir3Instruction as I;

        for taken in [false, true] {
            for (input, branch) in [
                (
                    I::LoadBool {
                        dst: 1,
                        value: taken,
                    },
                    I::JumpIf { cond: 1, target: 5 },
                ),
                (
                    I::LoadBool {
                        dst: 1,
                        value: !taken,
                    },
                    I::JumpIfNot { cond: 1, target: 5 },
                ),
                (
                    if taken {
                        I::LoadNull { dst: 1 }
                    } else {
                        I::LoadInt { dst: 1, value: 0 }
                    },
                    I::JumpIfNullish { cond: 1, target: 5 },
                ),
            ] {
                let mut module = Ir3Module::new(ContentHash::compute(b"branch"), "branch.js");
                module.instructions = vec![
                    input,
                    branch,
                    I::LoadInt { dst: 0, value: 7 },
                    I::Move { dst: 2, src: 0 },
                    I::Jump { target: 7 },
                    I::LoadInt { dst: 2, value: 9 },
                    I::Move { dst: 0, src: 2 },
                    I::LoadInt { dst: 3, value: 55 },
                    I::Return { value: 0 },
                ];
                let plan = CompactTier1Program::compile(&module).unwrap();
                // Include the fallthrough assignments and stop at the unconditional jump.
                assert_eq!(plan.block_slice_at(0).unwrap().len(), 5);
                assert_eq!(plan.block_slice_at(1).unwrap().len(), 4);
                assert!(plan.block_slice_at(4).is_none());
                let (steps, result) = if taken { (6, 9) } else { (7, 7) };
                compare_compact_dispatch_at_every_cut(&module, steps, Value::Int(result));
            }
        }
    }

    #[test]
    fn compact_tier1_fallthrough_stops_at_maximum_counter_without_wrapping() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"last step"), "last.js");
        module.instructions = vec![
            I::JumpIf { cond: 0, target: 2 },
            I::LoadInt { dst: 1, value: 7 },
            I::Return { value: 1 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        for dispatch in [None, Some(&plan)] {
            let mut core = test_core();
            core.set_reg(0, Value::Bool(false));
            core.set_reg(1, Value::Int(42));
            core.config.instruction_budget = u64::MAX;
            core.instructions_executed = u64::MAX - 1;
            assert_eq!(
                core.run_loop_labeled_with_compact_tier1(&module, dispatch),
                Err(InterpreterError::BudgetExhausted {
                    executed: u64::MAX,
                    budget: u64::MAX,
                })
            );
            assert_eq!(core.ip, 1);
            assert_eq!(core.read_reg(1).unwrap(), Value::Int(42));
        }
    }

    #[test]
    fn compact_tier1_tainted_fallthrough_reconverges_before_the_public_assignment() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"pc label"), "label.js");
        module.instructions = vec![
            I::JumpIf { cond: 0, target: 3 },
            I::LoadInt { dst: 1, value: 7 },
            I::Move { dst: 2, src: 1 },
            I::LoadInt { dst: 3, value: 9 },
            I::Return { value: 3 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        assert_eq!(plan.block_slice_at(0).unwrap().len(), 4);
        for dispatch in [None, Some(&plan)] {
            let mut core = test_core();
            core.set_reg(0, Value::Bool(false));
            core.set_register_label(0, Label::Secret).unwrap();
            let result = core
                .run_loop_labeled_with_compact_tier1(&module, dispatch)
                .unwrap();
            assert_eq!(
                result,
                LabeledReturn {
                    value: Value::Int(9),
                    label: Label::Public
                }
            );
            assert_eq!(core.get_register_label(1).unwrap(), &Label::Secret);
            assert_eq!(core.get_register_label(2).unwrap(), &Label::Secret);
            assert!(core.pc_label_stack.is_empty());
            assert_eq!(core.instructions_executed, 5);
        }
    }

    #[test]
    fn compact_labeled_number_prefix_matches_single_steps_at_every_cut() {
        use crate::checkpoint::{CancellationToken, CheckpointGuard, DensityConfig, LoopSite};
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"packet"), "packet.js");
        module.instructions = vec![
            I::BitXor {
                dst: 0,
                lhs: 0,
                rhs: 1,
            },
            I::Mul {
                dst: 0,
                lhs: 0,
                rhs: 5,
            },
            I::Ushr {
                dst: 0,
                lhs: 0,
                rhs: 3,
            },
            I::Shl {
                dst: 0,
                lhs: 0,
                rhs: 3,
            },
            I::Shr {
                dst: 0,
                lhs: 0,
                rhs: 3,
            },
            I::BitAnd {
                dst: 0,
                lhs: 0,
                rhs: 5,
            },
            I::BitOr {
                dst: 0,
                lhs: 0,
                rhs: 3,
            },
            I::Add {
                dst: 0,
                lhs: 0,
                rhs: 2,
            },
            I::Sub {
                dst: 1,
                lhs: 1,
                rhs: 0,
            },
            I::Div {
                dst: 1,
                lhs: 1,
                rhs: 2,
            },
            I::Mod {
                dst: 1,
                lhs: 1,
                rhs: 3,
            },
            I::Inc { dst: 1, src: 1 },
            I::Dec { dst: 0, src: 0 },
            I::Mul {
                dst: 4,
                lhs: 4,
                rhs: 2,
            },
            I::Div {
                dst: 3,
                lhs: 3,
                rhs: 4,
            },
            I::Div {
                dst: 4,
                lhs: 4,
                rhs: 4,
            },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        let flow = core_streams_and_ifc::DispatchControlFlow::new(&module);
        let make_core = || {
            let mut core = test_core_with_registers(
                [71, 72, 1, 31, -2, 3, 0, MAX_SAFE_INTEGER]
                    .into_iter()
                    .map(Value::Int)
                    .collect(),
            );
            core.register_base = 2;
            for reg in [0, 1] {
                core.set_register_label(reg, Label::Secret).unwrap();
            }
            for reg in [3, 4] {
                core.set_register_label(reg, Label::Internal).unwrap();
            }
            core.pc_label_stack.push(PcLabelFrame {
                reconvergence_ip: 16,
                call_depth: 0,
                label: Label::Internal,
            });
            core.register_dirty_end = 2;
            core.seed_epoch = u64::MAX - 2;
            core.tier_i_instructions_executed = u64::MAX - 3;
            core
        };
        let make_guard = |token| {
            Some(CheckpointGuard::new(
                LoopSite::BytecodeDispatch,
                "packet",
                "packet",
                DensityConfig::default(),
                token,
            ))
        };
        for (budget, density) in (0..=17).flat_map(|cut| [(cut, 18), (18, cut + 1)]) {
            let mut fast = make_core();
            let mut scalar = make_core();
            for core in [&mut fast, &mut scalar] {
                core.config.instruction_budget = budget;
                core.config.checkpoint_density = density;
            }
            let token = CancellationToken::new();
            let mut guard = make_guard(token.clone());
            let mut reference = make_guard(token.clone());
            token.cancel();
            let block = fast.compact_fallthrough_block(&plan).unwrap();
            let count = fast.compact_labeled_number_prefix(block, &mut guard);
            // The final -0 / -0 must use ordinary NaN projection.
            let limit = budget.min(density - 1).min(15) as usize;
            assert_eq!(count, if limit < 2 { 0 } else { limit });
            for cell in &block[..count] {
                assert!(
                    scalar
                        .try_execute_compact_tier1_instruction(&flow, *cell, &mut reference)
                        .unwrap()
                );
            }
            assert_eq!(fast.ip, scalar.ip);
            assert_eq!(fast.registers.value, scalar.registers.value);
            assert_eq!(fast.register_labels, scalar.register_labels);
            assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
            assert_eq!(fast.seed_epoch, scalar.seed_epoch);
            assert_eq!(fast.instructions_executed, scalar.instructions_executed);
            assert_eq!(
                fast.tier_i_instructions_executed,
                scalar.tier_i_instructions_executed
            );
            assert_eq!(fast.tier_i_specialized_instructions_executed, 0);
            assert_eq!(
                fast.estimated_memory_bytes(),
                scalar.estimated_memory_bytes()
            );
            assert_eq!(guard.as_ref().unwrap().total_iterations(), count as u64);
            assert_eq!(guard.as_ref().unwrap().virtual_time(), count as u64);
            assert_eq!(&fast.registers[..2], &[Value::Int(71), Value::Int(72)]);
            if count == 15 {
                assert_eq!(fast.read_reg(0).unwrap(), Value::Int(-4));
                assert_eq!(fast.read_reg(1).unwrap(), Value::Int(-1));
                assert_eq!(
                    fast.read_reg(3).unwrap(),
                    Value::Float(Float64::new(f64::NEG_INFINITY))
                );
                assert_eq!(fast.read_reg(4).unwrap(), Value::Float(Float64::new(-0.0)));
            }
            if count as u64 + 1 == density && budget >= density {
                assert_eq!(
                    fast.try_execute_compact_tier1_instruction(&flow, block[count], &mut guard),
                    Err(InterpreterError::Cancelled)
                );
                assert_eq!(fast.registers.value, scalar.registers.value);
                assert_eq!(fast.ip, count);
            }
        }
    }

    #[test]
    fn compact_labeled_number_prefix_yields_before_changed_labels_or_effects() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"prefix"), "prefix.js");
        module.instructions = vec![
            I::Inc { dst: 0, src: 0 },
            I::Dec { dst: 0, src: 0 },
            I::Add {
                dst: 2,
                lhs: 0,
                rhs: 1,
            },
            I::Inc { dst: 2, src: 2 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        let make_core = || {
            let mut core =
                test_core_with_registers(vec![Value::Int(3), Value::Int(6), Value::Null]);
            core.set_register_label(0, Label::Internal).unwrap();
            core.set_register_label(2, Label::Internal).unwrap();
            core.pc_label_stack.push(PcLabelFrame {
                reconvergence_ip: 4,
                call_depth: 0,
                label: Label::Internal,
            });
            core
        };
        let run = |core: &mut InterpreterCore| {
            let block = core.compact_fallthrough_block(&plan).unwrap();
            core.compact_labeled_number_prefix(block, &mut None)
        };
        let mut core = make_core();
        assert_eq!(run(&mut core), 4);
        assert_eq!(core.registers[2], Value::Int(10));

        for label in [
            Label::Secret,
            Label::Custom {
                name: "private".to_owned(),
                level: 2,
            },
        ] {
            let mut core = make_core();
            core.set_register_label(1, label.clone()).unwrap();
            assert_eq!(run(&mut core), 2);
            assert_eq!(core.ip, 2);
            assert_eq!(core.registers[2], Value::Null);
            let flow = core_streams_and_ifc::DispatchControlFlow::new(&module);
            assert!(
                core.try_execute_compact_tier1_instruction(
                    &flow,
                    plan.instruction_at(2).unwrap(),
                    &mut None,
                )
                .unwrap()
            );
            assert_eq!(core.read_reg(2).unwrap(), Value::Int(9));
            assert_eq!(core.get_register_label(2).unwrap(), &label);
        }
        let mut core = make_core();
        core.set_register_label(2, Label::TopSecret).unwrap();
        assert_eq!(run(&mut core), 2, "stale higher label must be replaced");
        let mut core = make_core();
        core.set_reg(1, Value::str("7"));
        assert_eq!(run(&mut core), 2, "leave concatenation to JS");
        let mut core = make_core();
        core.set_reg(2, Value::str("owned"));
        assert_eq!(run(&mut core), 2);
        assert_eq!(core.registers[2], Value::str("owned"));
        let mut core = make_core();
        core.set_reg(0, Value::Int(MAX_SAFE_INTEGER));
        assert_eq!(run(&mut core), 0);
        let mut core = make_core();
        core.active_inline_callback_context_label = Some(Label::Secret);
        assert_eq!(run(&mut core), 0);
        let mut core = make_core();
        core.config.max_total_memory_bytes = 0;
        assert_eq!(run(&mut core), 0);
        let mut core = make_core();
        let seed = core.capture_execution_seed().unwrap();
        assert_eq!(run(&mut core), 0);
        assert!(seed.is_lazy());
        assert_eq!(core.ip, 0);
        assert_eq!(core.instructions_executed, 0);
    }

    #[test]
    fn compact_labeled_number_prefix_rotates_live_numbers_and_keeps_raw_bits() {
        use Ir3Instruction as I;

        const NAN_BITS: u64 = 0xfff8_0000_0000_002d;
        let mut module = Ir3Module::new(ContentHash::compute(b"rotate"), "rotate.js");
        module.instructions = vec![
            I::Move { dst: 3, src: 0 },
            I::Move { dst: 0, src: 1 },
            I::Move { dst: 1, src: 2 },
            I::Move { dst: 2, src: 3 },
            I::Add {
                dst: 0,
                lhs: 0,
                rhs: 1,
            },
            I::LoadInt { dst: 3, value: 4 },
            I::Mul {
                dst: 2,
                lhs: 0,
                rhs: 3,
            },
            I::LoadFloat {
                dst: 4,
                bits: (-0.0f64).to_bits(),
            },
            I::Move { dst: 3, src: 4 },
            I::LoadFloat {
                dst: 4,
                bits: NAN_BITS,
            },
            I::Move { dst: 5, src: 4 },
            I::LoadInt {
                dst: 4,
                value: i64::MAX,
            },
            I::Move { dst: 4, src: 4 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        let flow = core_streams_and_ifc::DispatchControlFlow::new(&module);
        let block = plan.block_slice_at(0).unwrap();
        let make_core = |budget| {
            let mut core = test_core_with_registers(
                [71, 1, 7, 9, 0, 0, 0].into_iter().map(Value::Int).collect(),
            );
            core.register_base = 1;
            for reg in 0..6 {
                core.set_register_label(reg, Label::Internal).unwrap();
            }
            core.pc_label_stack.push(PcLabelFrame {
                reconvergence_ip: block.len(),
                call_depth: 0,
                label: Label::Internal,
            });
            core.config.instruction_budget = budget;
            core.register_dirty_end = 1;
            core.seed_epoch = u64::MAX - 1;
            core.last_post_run_epoch = Some(core.seed_epoch);
            core
        };
        assert_eq!(block.len(), 13);
        for cut in 0..=block.len() {
            let mut fast = make_core(cut as u64);
            let mut scalar = make_core(cut as u64);
            let count = fast.compact_labeled_number_prefix(block, &mut None);
            assert_eq!(count, if cut < 2 { 0 } else { cut });
            for &cell in &block[..count] {
                assert!(
                    scalar
                        .try_execute_compact_tier1_instruction(&flow, cell, &mut None)
                        .unwrap()
                );
            }
            assert_eq!(fast.ip, scalar.ip);
            assert_eq!(fast.registers.value, scalar.registers.value);
            assert_eq!(fast.register_labels, scalar.register_labels);
            assert_eq!(fast.seeded_register_labels, scalar.seeded_register_labels);
            assert_eq!(fast.seed_epoch, scalar.seed_epoch);
            assert_eq!(fast.last_post_run_epoch, scalar.last_post_run_epoch);
            assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
            assert_eq!(fast.instructions_executed, count as u64);
            assert_eq!(fast.tier_i_instructions_executed, count as u64);
            assert_eq!(fast.tier_i_specialized_instructions_executed, 0);
            assert_eq!(
                fast.estimated_memory_bytes(),
                scalar.estimated_memory_bytes()
            );
            if count == block.len() {
                assert_eq!(fast.registers[0], Value::Int(71));
                assert_eq!(fast.read_reg(0).unwrap(), Value::Int(16));
                assert_eq!(fast.read_reg(1).unwrap(), Value::Int(9));
                assert_eq!(fast.read_reg(2).unwrap(), Value::Int(64));
                for (reg, bits) in [
                    (3, (-0.0f64).to_bits()),
                    (4, (i64::MAX as f64).to_bits()),
                    (5, NAN_BITS),
                ] {
                    let Value::Float(value) = fast.read_reg(reg).unwrap() else {
                        panic!("expected numeric assignment to preserve a Float");
                    };
                    assert_eq!(value.inner().to_bits(), bits);
                }
            }
        }
    }

    #[test]
    fn compact_labeled_number_prefix_stops_before_unsafe_assignments() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"numeric move"), "move.js");
        module.instructions = vec![
            I::Move { dst: 0, src: 1 },
            I::LoadInt { dst: 2, value: 5 },
            I::Move { dst: 3, src: 2 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        let block = plan.block_slice_at(0).unwrap();
        let make_core = || {
            let mut core = test_core_with_registers(vec![Value::Int(6); 4]);
            core.set_reg(1, Value::Int(23));
            for reg in [0, 2, 3] {
                core.set_register_label(reg, Label::Internal).unwrap();
            }
            core.pc_label_stack.push(PcLabelFrame {
                reconvergence_ip: 3,
                call_depth: 0,
                label: Label::Internal,
            });
            core
        };
        let run = |core: &mut InterpreterCore| core.compact_labeled_number_prefix(block, &mut None);
        let mut core = make_core();
        assert_eq!(run(&mut core), 3);
        assert_eq!(core.registers[0], Value::Int(23));
        assert_eq!(core.registers[3], Value::Int(5));

        for (reg, expected) in [(0, 0), (1, 0), (2, 1), (3, 2)] {
            for label in [
                Label::Secret,
                Label::Custom {
                    name: "source".into(),
                    level: 2,
                },
            ] {
                let mut core = make_core();
                core.set_register_label(reg, label.clone()).unwrap();
                assert_eq!(run(&mut core), expected);
                assert_eq!(core.ip, expected);
                assert_eq!(core.get_register_label(reg).unwrap(), &label);
            }
            let mut core = make_core();
            core.set_reg(reg as usize, Value::str("owned"));
            assert_eq!(run(&mut core), expected);
            assert_eq!(core.read_reg(reg).unwrap(), Value::str("owned"));
        }
        let mut core = make_core();
        core.config.max_registers = 2;
        assert_eq!(run(&mut core), 1);
        let mut core = make_core();
        core.register_labels.truncate(1);
        assert_eq!(run(&mut core), 0);
        let mut core = make_core();
        let seed = core.capture_execution_seed().unwrap();
        assert_eq!(run(&mut core), 0);
        assert!(seed.is_lazy());
        assert_eq!(core.registers[0], Value::Int(6));
    }

    #[test]
    fn compact_labeled_number_prefix_moves_observe_control_join_and_cancellation() {
        use crate::checkpoint::CancellationToken;
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"move join"), "join.js");
        module.instructions = vec![
            I::JumpIf { cond: 0, target: 6 },
            I::Move { dst: 1, src: 2 },
            I::LoadInt { dst: 2, value: 7 },
            I::Add {
                dst: 2,
                lhs: 1,
                rhs: 2,
            },
            I::Move { dst: 3, src: 2 },
            I::Inc { dst: 3, src: 3 },
            I::Move { dst: 1, src: 4 },
            I::Return { value: 1 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        for (budget, density) in (0..=8)
            .map(|cut| (cut, 0))
            .chain((1..=8).map(|cut| (8, cut)))
        {
            let make_core = || {
                let mut core = test_core_with_registers(
                    [0, 3, 5, 9, 23].into_iter().map(Value::Int).collect(),
                );
                for reg in 0..4 {
                    core.set_register_label(reg, Label::Internal).unwrap();
                }
                core.config.instruction_budget = budget;
                if density > 0 {
                    let token = CancellationToken::new();
                    token.cancel();
                    core.config.cancellation_token = Some(token);
                    core.config.checkpoint_density = density;
                }
                core
            };
            let mut fast = make_core();
            let mut scalar = make_core();
            let result = fast.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
            let reference = scalar.run_loop_labeled_with_compact_tier1(&module, None);
            assert_eq!(result, reference, "budget {budget}, checkpoint {density}");
            assert_eq!(fast.instructions_executed, scalar.instructions_executed);
            assert_eq!(fast.ip, scalar.ip);
            assert_eq!(fast.registers.value, scalar.registers.value);
            assert_eq!(fast.register_labels, scalar.register_labels);
            assert_eq!(fast.pc_label_stack, scalar.pc_label_stack);
            assert_eq!(fast.seed_epoch, scalar.seed_epoch);
            assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
            if density != 0 {
                assert_eq!(result, Err(InterpreterError::Cancelled));
                assert_eq!(fast.instructions_executed, density);
            } else if budget == 8 {
                assert_eq!(fast.read_reg(3).unwrap(), Value::Int(13));
                assert_eq!(fast.get_register_label(3).unwrap(), &Label::Internal);
                assert_eq!(
                    result.unwrap(),
                    LabeledReturn {
                        value: Value::Int(23),
                        label: Label::Public,
                    }
                );
            }
        }
    }

    #[test]
    fn compact_labeled_number_prefix_rejoins_tier_r_at_the_control_boundary() {
        use crate::checkpoint::CancellationToken;
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"pc math"), "join.js");
        module.instructions = vec![
            I::JumpIf { cond: 0, target: 5 },
            I::Inc { dst: 1, src: 1 },
            I::Mul {
                dst: 1,
                lhs: 1,
                rhs: 2,
            },
            I::Sub {
                dst: 1,
                lhs: 1,
                rhs: 2,
            },
            I::Dec { dst: 1, src: 1 },
            I::Add {
                dst: 1,
                lhs: 2,
                rhs: 2,
            },
            I::Return { value: 1 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        for (budget, density) in (0..=7)
            .map(|cut| (cut, 0))
            .chain((1..=7).map(|cut| (7, cut)))
        {
            let make_core = || {
                let mut core = test_core();
                core.set_reg(0, Value::Bool(false));
                core.set_reg(1, Value::Int(15));
                core.set_reg(2, Value::Int(3));
                core.set_register_label(0, Label::Internal).unwrap();
                core.config.instruction_budget = budget;
                if density > 0 {
                    let token = CancellationToken::new();
                    token.cancel();
                    core.config.cancellation_token = Some(token);
                    core.config.checkpoint_density = density;
                }
                core
            };
            let mut fast = make_core();
            let mut baseline = make_core();
            let actual = fast.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
            let expected = baseline.run_loop_labeled_with_compact_tier1(&module, None);
            assert_eq!(actual, expected, "budget {budget} density {density}");
            assert_eq!(fast.instructions_executed, baseline.instructions_executed);
            assert_eq!(fast.ip, baseline.ip);
            assert_eq!(fast.registers.value, baseline.registers.value);
            assert_eq!(fast.register_labels, baseline.register_labels);
            assert_eq!(fast.pc_label_stack, baseline.pc_label_stack);
            assert_eq!(fast.seed_epoch, baseline.seed_epoch);
            assert_eq!(fast.register_dirty_end, baseline.register_dirty_end);
            if density > 0 {
                assert_eq!(actual, Err(InterpreterError::Cancelled));
                assert_eq!(fast.instructions_executed, density);
            } else if budget == 5 {
                assert_eq!(fast.read_reg(1).unwrap(), Value::Int(44));
                assert_eq!(fast.get_register_label(1).unwrap(), &Label::Internal);
            } else if budget == 7 {
                assert_eq!(
                    actual.unwrap(),
                    LabeledReturn {
                        value: Value::Int(6),
                        label: Label::Public,
                    }
                );
            }
        }
    }

    #[test]
    fn compact_labeled_branch_keeps_aliased_booleans_and_operand_labels() {
        use Ir3Instruction as I;

        let float = |value| Value::Float(Float64::new(value));
        let cases = [
            (
                Value::Int(-3),
                Value::Int(1),
                [true, true, false, false, false, false, true, true],
            ),
            (
                float(0.25),
                Value::Int(-1),
                [false, false, true, true, false, false, true, true],
            ),
            (
                float(-0.0),
                Value::Int(0),
                [false, true, false, true, true, true, false, false],
            ),
            (
                float(f64::NAN),
                float(f64::NAN),
                [false, false, false, false, false, false, true, true],
            ),
            // Equal after relational projection. Exact integers still differ.
            (
                Value::Int(1 << 53),
                Value::Int((1 << 53) + 1),
                [false, true, false, true, false, false, true, true],
            ),
        ];
        let mut module = Ir3Module::new(ContentHash::compute(b"compare"), "compare.js");
        for dst in [0, 1] {
            let (lhs, rhs) = (0, 1);
            let comparisons = [
                I::Lt { dst, lhs, rhs },
                I::Lte { dst, lhs, rhs },
                I::Gt { dst, lhs, rhs },
                I::Gte { dst, lhs, rhs },
                I::Eq { dst, lhs, rhs },
                I::StrictEq { dst, lhs, rhs },
                I::NotEq { dst, lhs, rhs },
                I::StrictNotEq { dst, lhs, rhs },
            ];
            for (index, comparison) in comparisons.into_iter().enumerate() {
                let branch = if dst == 0 {
                    I::JumpIf {
                        cond: dst,
                        target: 3,
                    }
                } else {
                    I::JumpIfNot {
                        cond: dst,
                        target: 3,
                    }
                };
                module.instructions = vec![
                    comparison,
                    branch,
                    I::Move { dst: 1, src: 0 },
                    I::Return { value: dst },
                ];
                let plan = CompactTier1Program::compile(&module).unwrap();
                let flow = core_streams_and_ifc::DispatchControlFlow::new(&module);
                for (left, right, answers) in &cases {
                    let make = || {
                        let mut core = test_core_with_registers(vec![
                            Value::Int(91),
                            left.clone(),
                            right.clone(),
                        ]);
                        core.register_base = 1;
                        core.set_register_label(0, Label::Secret).unwrap();
                        core.pc_label_stack.push(PcLabelFrame {
                            reconvergence_ip: 4,
                            call_depth: 0,
                            label: Label::Internal,
                        });
                        core.seed_epoch = u64::MAX;
                        core
                    };
                    let mut fast = make();
                    let mut scalar = make();
                    let pair = fast.compact_fallthrough_block(&plan).unwrap();
                    assert!(
                        fast.try_compact_labeled_branch(&flow, pair[0], pair[1], &mut None)
                            .unwrap()
                    );
                    for &cell in &pair[..2] {
                        assert!(
                            scalar
                                .try_execute_compact_tier1_instruction(&flow, cell, &mut None)
                                .unwrap()
                        );
                    }
                    let expected = answers[index];
                    assert_eq!(fast.ip, if expected == (dst == 0) { 3 } else { 2 });
                    assert_eq!(fast.read_reg(dst).unwrap(), Value::Bool(expected));
                    assert_eq!(fast.get_register_label(dst).unwrap(), &Label::Secret);
                    assert_eq!(fast.registers[0], Value::Int(91));
                    assert_eq!(fast.pc_label_stack.len(), 2);
                    assert_eq!(fast.pc_label_stack[1].reconvergence_ip, 3);
                    assert_eq!(fast.pc_label_stack[1].label, Label::Secret);
                    assert_eq!(fast.pc_label_stack, scalar.pc_label_stack);
                    assert_eq!(fast.registers.value, scalar.registers.value);
                    assert_eq!(fast.register_labels, scalar.register_labels);
                    assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
                    assert_eq!(fast.seed_epoch, scalar.seed_epoch);
                    assert_eq!(
                        fast.estimated_memory_bytes(),
                        scalar.estimated_memory_bytes()
                    );
                    assert_eq!(fast.instructions_executed, 2);
                    assert_eq!(fast.tier_i_instructions_executed, 2);
                    assert_eq!(fast.tier_i_specialized_instructions_executed, 1);
                }
            }
        }
    }

    #[test]
    fn compact_labeled_branch_declines_before_the_first_charge_or_write() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"branch fallback"), "guards.js");
        module.instructions = vec![
            I::Eq {
                dst: 2,
                lhs: 0,
                rhs: 1,
            },
            I::JumpIf { cond: 2, target: 3 },
            I::Inc { dst: 1, src: 1 },
            I::Return { value: 1 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        let (cmp, jump) = (
            plan.instruction_at(0).unwrap(),
            plan.instruction_at(1).unwrap(),
        );
        let make = || {
            let mut core =
                test_core_with_registers(vec![Value::Int(1), Value::Int(2), Value::Null]);
            core.pc_label_stack.push(PcLabelFrame {
                reconvergence_ip: 3,
                call_depth: 0,
                label: Label::Internal,
            });
            core
        };
        let refuses = |core: &mut InterpreterCore, cmp, jump| {
            let epoch = core.seed_epoch;
            let flow = core_streams_and_ifc::DispatchControlFlow::new(&module);
            assert!(
                !core
                    .try_compact_labeled_branch(&flow, cmp, jump, &mut None)
                    .unwrap()
            );
            assert_eq!(core.instructions_executed, 0);
            assert_eq!(core.seed_epoch, epoch);
            assert_eq!(core.ip, 0);
            assert_eq!(core.read_reg(2).unwrap(), Value::Null);
            assert!(!flow.has_fingerprint());
        };
        let mut wrong = jump;
        wrong.lhs = 1;
        refuses(&mut make(), cmp, wrong);
        wrong = jump;
        wrong.opcode = CompactTier1Opcode::JumpIfNullish;
        refuses(&mut make(), cmp, wrong);
        let mut different = cmp;
        different.opcode = CompactTier1Opcode::Add;
        refuses(&mut make(), different, jump);
        let mut core = make();
        core.set_reg(0, Value::str("2"));
        refuses(&mut core, cmp, jump);
        let mut core = make();
        core.set_register_label(
            0,
            Label::Custom {
                name: "origin".into(),
                level: 2,
            },
        )
        .unwrap();
        refuses(&mut core, cmp, jump);
        let mut core = make();
        core.config.max_total_memory_bytes = 0;
        refuses(&mut core, cmp, jump);
        let mut core = make();
        let seed = core.capture_execution_seed().unwrap();
        refuses(&mut core, cmp, jump);
        assert!(seed.is_lazy());
        let mut core = make();
        core.pc_label_stack[0].reconvergence_ip = 1;
        assert!(core.compact_fallthrough_block(&plan).is_none());
    }

    #[test]
    fn on_demand_branch_respects_owner_join_and_observable_boundaries() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"on-demand"), "compare.js");
        module.instructions = vec![
            I::StrictEq {
                dst: 0,
                lhs: 0,
                rhs: 1,
            },
            I::JumpIfNot { cond: 0, target: 3 },
            I::LoadInt { dst: 1, value: 7 },
            I::Return { value: 0 },
        ];
        let comparison = CompactTier1Program::compile_instruction(&module.instructions[0]).unwrap();
        let make = || {
            let mut core = test_core_with_registers(vec![Value::Int(1), Value::Int(2)]);
            core.active_inline_callback_context_label = Some(Label::Internal);
            core.set_register_label(1, Label::Secret).unwrap();
            core.config.instruction_budget = 2;
            core
        };
        let run = |core: &mut InterpreterCore, owner: &Ir3Module| {
            let flow = core_streams_and_ifc::DispatchControlFlow::new(owner);
            core.try_on_demand_branch(&flow, comparison, &mut None)
                .unwrap()
        };
        let mut fast = make();
        assert!(run(&mut fast, &module));
        assert_eq!(fast.ip, 3);
        assert_eq!(fast.read_reg(0).unwrap(), Value::Bool(false));
        assert_eq!(fast.get_register_label(0).unwrap(), &Label::Secret);
        assert_eq!(fast.instructions_executed, 2);
        assert_eq!(fast.tier_i_instructions_executed, 2);
        let mut reference = make();
        let flow = core_streams_and_ifc::DispatchControlFlow::new(&module);
        for op in &module.instructions[..2] {
            let cell = CompactTier1Program::compile_instruction(op).unwrap();
            assert!(
                reference
                    .try_execute_compact_tier1_instruction(&flow, cell, &mut None)
                    .unwrap()
            );
        }
        assert_eq!(fast.ip, reference.ip);
        assert_eq!(fast.pc_label_stack, reference.pc_label_stack);
        assert_eq!(
            fast.tier_i_specialized_instructions_executed,
            reference.tier_i_specialized_instructions_executed
        );
        assert_eq!(fast.register_labels, reference.register_labels);
        assert_eq!(fast.seed_epoch, reference.seed_epoch);

        let declines = |mut core: InterpreterCore, owner: &Ir3Module| {
            let registers = core.registers.value.clone();
            let labels = core.register_labels.clone();
            let seed = core.seed_epoch;
            assert!(!run(&mut core, owner));
            assert_eq!(core.instructions_executed, 0);
            assert_eq!(core.ip, 0);
            assert_eq!(core.registers.value, registers);
            assert_eq!(core.register_labels, labels);
            assert_eq!(core.seed_epoch, seed);
        };
        let mut core = make();
        core.config.instruction_budget = 1;
        declines(core, &module);
        let mut core = make();
        core.state_capture_tick = Some(1);
        declines(core, &module);
        let mut core = make();
        core.pc_label_stack.push(PcLabelFrame {
            label: Label::TopSecret,
            call_depth: 0,
            reconvergence_ip: 1,
        });
        declines(core, &module);
        let mut core = make();
        core.set_reg(0, Value::str("1"));
        declines(core, &module);
        module.instructions[1] = I::JumpIf { cond: 1, target: 3 };
        declines(make(), &module);
        module.instructions[1] = I::JumpIf {
            cond: 65_536,
            target: 3,
        };
        declines(make(), &module);
        module.instructions.truncate(1);
        declines(make(), &module);
    }

    #[test]
    fn on_demand_literal_branch_preserves_boolean_labels_and_seed_writes() {
        use Ir3Instruction as I;
        let mut module = Ir3Module::new(ContentHash::compute(b"literal"), "literal.js");
        let run = |core: &mut InterpreterCore, owner: &Ir3Module| {
            let flow = core_streams_and_ifc::DispatchControlFlow::new(owner);
            let cell = CompactTier1Program::compile_instruction(&owner.instructions[0]).unwrap();
            core.try_on_demand_branch(&flow, cell, &mut None).unwrap()
        };
        let make = |lhs: Value, label: Label, context: Option<Label>| {
            let mut core = test_core_with_registers(vec![Value::Int(-1), lhs]);
            core.set_register_label(1, label).unwrap();
            core.active_inline_callback_context_label = context;
            core.config.instruction_budget = 3;
            core
        };
        for (lhs, literal, expected) in [
            (Value::Int(7), I::LoadInt { dst: 0, value: 7 }, true),
            (Value::Int(8), I::LoadInt { dst: 0, value: 7 }, false),
            (
                Value::Int(0),
                I::LoadFloat {
                    dst: 0,
                    bits: (-0.0_f64).to_bits(),
                },
                true,
            ),
            (
                Value::Int(0),
                I::LoadFloat {
                    dst: 0,
                    bits: f64::NAN.to_bits(),
                },
                false,
            ),
            // The IR literal outside the safe range uses the same rounded
            // Number as an independent load, even next to an integer operand.
            (
                Value::Int(1_i64 << 53),
                I::LoadInt {
                    dst: 0,
                    value: (1_i64 << 53) + 1,
                },
                true,
            ),
        ] {
            for (jump, label, context) in [
                (I::JumpIf { cond: 0, target: 4 }, Label::Public, None),
                (
                    I::JumpIfNot { cond: 0, target: 4 },
                    Label::Secret,
                    Some(Label::Internal),
                ),
                (
                    I::JumpIf { cond: 0, target: 4 },
                    Label::Internal,
                    Some(Label::TopSecret),
                ),
            ] {
                module.instructions = vec![
                    literal.clone(),
                    I::StrictEq {
                        dst: 0,
                        lhs: 1,
                        rhs: 0,
                    },
                    jump,
                    I::LoadInt { dst: 1, value: 9 },
                    I::Return { value: 0 },
                ];
                let mut fast = make(lhs.clone(), label.clone(), context.clone());
                let mut reference = make(lhs.clone(), label, context);
                assert!(run(&mut fast, &module));
                let flow = core_streams_and_ifc::DispatchControlFlow::new(&module);
                for op in &module.instructions[..3] {
                    let cell = CompactTier1Program::compile_instruction(op).unwrap();
                    assert!(
                        reference
                            .try_execute_compact_tier1_instruction(&flow, cell, &mut None)
                            .unwrap()
                    );
                }
                assert_eq!(fast.instructions_executed, 3);
                assert_eq!(fast.tier_i_instructions_executed, 3);
                assert_eq!(fast.read_reg(0).unwrap(), Value::Bool(expected));
                assert_eq!(fast.ip, reference.ip);
                assert_eq!(fast.registers.value, reference.registers.value);
                assert_eq!(fast.register_labels, reference.register_labels);
                assert_eq!(fast.pc_label_stack, reference.pc_label_stack);
                assert_eq!(fast.seed_epoch, reference.seed_epoch);
                assert_eq!(
                    fast.estimated_memory_bytes(),
                    reference.estimated_memory_bytes()
                );
                assert_eq!(
                    fast.tier_i_specialized_instructions_executed,
                    reference.tier_i_specialized_instructions_executed
                );
            }
        }
        let normal = || make(Value::Int(0), Label::Secret, None);
        let refuse = |mut core: InterpreterCore, module: &Ir3Module| {
            let registers = core.registers.value.clone();
            let labels = core.register_labels.clone();
            let epoch = core.seed_epoch;
            assert!(!run(&mut core, module));
            assert_eq!(core.instructions_executed, 0);
            assert_eq!(core.ip, 0);
            assert_eq!(core.registers.value, registers);
            assert_eq!(core.register_labels, labels);
            assert_eq!(core.seed_epoch, epoch);
        };
        for ip in 1..=2 {
            let mut core = normal();
            core.pc_label_stack.push(PcLabelFrame {
                call_depth: 0,
                label: Label::Secret,
                reconvergence_ip: ip,
            });
            refuse(core, &module);
        }
        let mut core = normal();
        core.seeded_register_labels.insert(0);
        refuse(core, &module);
        let mut core = normal();
        core.state_capture_tick = Some(2);
        refuse(core, &module);
        let mut core = normal();
        core.config.instruction_budget = 2;
        refuse(core, &module);
        refuse(
            make(
                Value::Int(3),
                Label::Custom {
                    name: "audit".into(),
                    level: 4,
                },
                None,
            ),
            &module,
        );
        refuse(make(Value::str("3"), Label::Public, None), &module);
        module.instructions[2] = I::JumpIf { cond: 1, target: 4 };
        refuse(normal(), &module);
        module.instructions.truncate(2);
        refuse(normal(), &module);
    }

    #[test]
    fn on_demand_literal_branch_matches_every_cancellation_and_budget_cut() {
        use crate::checkpoint::CancellationToken;
        use Ir3Instruction as I;
        let mut module = Ir3Module::new(ContentHash::compute(b"literal-loop"), "literal-loop.js");
        module.instructions = vec![
            I::LoadInt { dst: 0, value: 7 },
            I::StrictEq {
                dst: 0,
                lhs: 1,
                rhs: 0,
            },
            I::JumpIf { cond: 0, target: 0 },
            I::Return { value: 0 },
        ];
        for (budget, density) in (0..=10).map(|b| (b, 0)).chain((1..=10).map(|d| (11, d))) {
            let run = |mode: DispatchMode<'_>| {
                let mut core = test_core();
                core.set_reg(1, Value::Int(7));
                core.set_register_label(1, Label::Secret).unwrap();
                core.jit_set_hot_threshold(2);
                core.config.instruction_budget = budget;
                if density > 0 {
                    let token = CancellationToken::new();
                    token.cancel();
                    core.config.cancellation_token = Some(token);
                    core.config.checkpoint_density = density;
                }
                let result = core.run_loop_labeled_with_trampoline(&module, mode, &[]);
                (core, result)
            };
            let (fast, actual) = run(DispatchMode::OnDemand);
            let (reference, expected) = run(DispatchMode::Tables(None));
            assert_eq!(actual, expected, "budget {budget} density {density}");
            assert_eq!(fast.ip, reference.ip);
            assert_eq!(fast.instructions_executed, reference.instructions_executed);
            assert_eq!(fast.registers.value, reference.registers.value);
            assert_eq!(fast.register_labels, reference.register_labels);
            assert_eq!(fast.seed_epoch, reference.seed_epoch);
            assert_eq!(fast.pc_label_stack, reference.pc_label_stack);
            assert_eq!(fast.events, reference.events);
            assert_eq!(
                fast.jit_get_loop_iteration_count(2),
                reference.jit_get_loop_iteration_count(2)
            );
            if density > 0 {
                assert_eq!(actual, Err(InterpreterError::Cancelled));
                if density == 3 {
                    assert_eq!(fast.ip, 2);
                    assert_eq!(fast.read_reg(0).unwrap(), Value::Bool(true));
                    assert_eq!(fast.get_register_label(0).unwrap(), &Label::Secret);
                }
            }
        }
    }

    #[test]
    fn compact_labeled_branch_backedge_matches_tier_r_at_every_cut() {
        use crate::checkpoint::CancellationToken;
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"backedge"), "backedge.js");
        module.instructions = vec![
            I::JumpIf { cond: 0, target: 4 },
            I::Inc { dst: 1, src: 1 },
            I::Lt {
                dst: 3,
                lhs: 1,
                rhs: 2,
            },
            I::JumpIf { cond: 3, target: 1 },
            I::Return { value: 1 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        for (budget, density) in (0..=11)
            .map(|cut| (cut, 0))
            .chain((1..=11).map(|cut| (11, cut)))
        {
            let make = || {
                let mut core = test_core();
                core.set_reg(0, Value::Bool(false));
                core.set_reg(1, Value::Int(0));
                core.set_reg(2, Value::Int(3));
                core.set_register_label(0, Label::Internal).unwrap();
                core.set_register_label(2, Label::Secret).unwrap();
                core.jit_set_hot_threshold(2);
                core.config.instruction_budget = budget;
                if density > 0 {
                    let token = CancellationToken::new();
                    token.cancel();
                    core.config.cancellation_token = Some(token);
                    core.config.checkpoint_density = density;
                }
                core
            };
            let mut fast = make();
            let mut scalar = make();
            let actual = fast.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
            let expected = scalar.run_loop_labeled_with_compact_tier1(&module, None);
            assert_eq!(actual, expected, "budget {budget} density {density}");
            let mut on_demand = make();
            let decoded =
                on_demand.run_loop_labeled_with_trampoline(&module, DispatchMode::OnDemand, &[]);
            assert_eq!(
                decoded, expected,
                "on demand, budget {budget} density {density}"
            );
            assert_eq!(on_demand.ip, scalar.ip);
            assert_eq!(
                on_demand.instructions_executed,
                scalar.instructions_executed
            );
            assert_eq!(on_demand.registers.value, scalar.registers.value);
            assert_eq!(on_demand.register_labels, scalar.register_labels);
            assert_eq!(on_demand.pc_label_stack, scalar.pc_label_stack);
            assert_eq!(on_demand.events, scalar.events);
            assert_eq!(
                on_demand.jit_get_loop_iteration_count(3),
                scalar.jit_get_loop_iteration_count(3)
            );
            assert_eq!(fast.ip, scalar.ip);
            assert_eq!(fast.instructions_executed, scalar.instructions_executed);
            assert_eq!(fast.registers.value, scalar.registers.value);
            assert_eq!(fast.register_labels, scalar.register_labels);
            assert_eq!(fast.pc_label_stack, scalar.pc_label_stack);
            assert_eq!(fast.events, scalar.events);
            assert_eq!(
                fast.jit_get_loop_iteration_count(3),
                scalar.jit_get_loop_iteration_count(3)
            );
            if density > 0 {
                assert_eq!(actual, Err(InterpreterError::Cancelled));
                if density == 4 {
                    assert_eq!(fast.ip, 3);
                    assert_eq!(fast.read_reg(3).unwrap(), Value::Bool(true));
                    assert_eq!(fast.get_register_label(3).unwrap(), &Label::Secret);
                    assert_eq!(fast.jit_get_loop_iteration_count(3), 0);
                }
            } else if budget == 11 {
                assert_eq!(actual.unwrap().value, Value::Int(3));
                assert_eq!(fast.jit_get_loop_iteration_count(3), 2);
                assert_eq!(
                    fast.events
                        .iter()
                        .filter(|e| e.event == "tier_promotion")
                        .count(),
                    1
                );
            }
        }
    }

    #[test]
    fn compact_tier1_pc_window_stops_at_this_frames_first_join() {
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"window"), "window.js");
        module.instructions = vec![I::Move { dst: 1, src: 0 }; 8];
        let plan = CompactTier1Program::compile(&module).unwrap();
        let mut core = test_core();
        core.ip = 2;
        let length =
            |core: &InterpreterCore| core.compact_fallthrough_block(&plan).map_or(0, <[_]>::len);
        assert_eq!(length(&core), 6);
        for (join, expected) in [
            (0, 6),
            (2, 0),
            (3, 0),
            (4, 2),
            (7, 5),
            (8, 6),
            (usize::MAX, 6),
        ] {
            core.pc_label_stack.push(PcLabelFrame {
                reconvergence_ip: join,
                call_depth: 0,
                label: Label::Internal,
            });
            assert_eq!(length(&core), expected, "join {join}");
            core.pc_label_stack.pop();
        }
        core.pc_label_stack.push(PcLabelFrame {
            reconvergence_ip: 5,
            call_depth: 0,
            label: Label::Internal,
        });
        push_plain_test_call_frame(&mut core);
        assert_eq!(length(&core), 6, "a caller's IP cannot end the callee run");
        core.pc_label_stack.push(PcLabelFrame {
            reconvergence_ip: 4,
            call_depth: 1,
            label: Label::Secret,
        });
        assert_eq!(length(&core), 2);
    }

    #[test]
    fn compact_tier1_pc_window_nested_joins_at_every_cut() {
        use crate::checkpoint::CancellationToken;
        use Ir3Instruction as I;

        let mut module = Ir3Module::new(ContentHash::compute(b"nested"), "nested.js");
        module.instructions = vec![
            I::JumpIf { cond: 0, target: 6 },
            I::LoadInt { dst: 2, value: 9 },
            I::JumpIf { cond: 1, target: 5 },
            I::LoadInt { dst: 3, value: 30 },
            I::Add {
                dst: 4,
                lhs: 2,
                rhs: 3,
            },
            I::LoadInt { dst: 5, value: 51 },
            I::LoadInt { dst: 6, value: 61 },
            I::Move { dst: 7, src: 4 },
            I::Return { value: 6 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        for (outer, inner, steps) in [(false, false, 9), (false, true, 7), (true, false, 4)] {
            let compare = |budget, cancellation: Option<u64>| {
                let make_core = || {
                    let mut core = test_core();
                    core.set_reg(0, Value::Bool(outer));
                    core.set_reg(1, Value::Bool(inner));
                    for dst in 2..8 {
                        core.set_reg(dst, Value::Int(-1));
                    }
                    core.set_register_label(0, Label::Internal).unwrap();
                    core.set_register_label(1, Label::Secret).unwrap();
                    core.config.instruction_budget = budget;
                    if let Some(density) = cancellation {
                        let token = CancellationToken::new();
                        token.cancel();
                        core.config.checkpoint_density = density;
                        core.config.cancellation_token = Some(token);
                    }
                    core
                };
                let mut fast = make_core();
                let mut scalar = make_core();
                let observed = fast.run_loop_labeled_with_compact_tier1(&module, Some(&plan));
                let expected = scalar.run_loop_labeled_with_compact_tier1(&module, None);
                assert_eq!(
                    observed, expected,
                    "budget {budget} cancel {cancellation:?}"
                );
                assert_eq!(fast.instructions_executed, scalar.instructions_executed);
                assert_eq!(fast.ip, scalar.ip);
                assert_eq!(fast.registers.value, scalar.registers.value);
                assert_eq!(fast.register_labels, scalar.register_labels);
                assert_eq!(fast.pc_label_stack, scalar.pc_label_stack);
                assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
                assert_eq!(fast.seed_epoch, scalar.seed_epoch);
                assert_eq!(
                    fast.estimated_memory_bytes(),
                    scalar.estimated_memory_bytes()
                );
                if let Some(cut) = cancellation {
                    assert_eq!(observed, Err(InterpreterError::Cancelled));
                    assert_eq!(fast.instructions_executed, cut);
                    assert_eq!(fast.tier_i_instructions_executed, cut - 1);
                } else if budget < steps {
                    assert_eq!(
                        observed,
                        Err(InterpreterError::BudgetExhausted {
                            executed: budget,
                            budget,
                        })
                    );
                } else {
                    assert_eq!(
                        observed.unwrap(),
                        LabeledReturn {
                            value: Value::Int(61),
                            label: Label::Public,
                        }
                    );
                    assert_eq!(fast.instructions_executed, steps);
                    assert!(fast.tier_i_instructions_executed >= steps - 1);
                    assert!(fast.pc_label_stack.is_empty());
                    if !outer {
                        assert_eq!(fast.get_register_label(2).unwrap(), &Label::Internal);
                        assert_eq!(fast.get_register_label(5).unwrap(), &Label::Internal);
                        if !inner {
                            assert_eq!(fast.read_reg(7).unwrap(), Value::Int(39));
                            for reg in [3, 4, 7] {
                                assert_eq!(fast.get_register_label(reg).unwrap(), &Label::Secret);
                            }
                        }
                    }
                }
            };
            for cut in 0..=steps {
                compare(cut, None);
                if cut > 0 {
                    compare(steps, Some(cut));
                }
            }
        }
    }

    fn compare_compact_dispatch_at_every_cut(module: &Ir3Module, total: u64, result: Value) {
        use crate::checkpoint::CancellationToken;

        let plan = CompactTier1Program::compile(module).unwrap();
        let compare = |budget, cancellation: Option<u64>, context: Option<Label>| {
            let make_core = || {
                let mut core = test_core();
                for (idx, value) in [11, 22, 33, 44].into_iter().enumerate() {
                    core.set_reg(idx, Value::Int(value));
                }
                core.config.instruction_budget = budget;
                core.active_inline_callback_context_label = context.clone();
                if let Some(density) = cancellation {
                    let token = CancellationToken::new();
                    token.cancel();
                    core.config.checkpoint_density = density;
                    core.config.cancellation_token = Some(token);
                }
                core
            };
            let mut fast = make_core();
            let mut baseline = make_core();
            let observed = fast.run_loop_labeled_with_compact_tier1(module, Some(&plan));
            let expected = baseline.run_loop_labeled_with_compact_tier1(module, None);
            assert_eq!(baseline.tier_i_instructions_executed, 0);
            assert_eq!(
                observed, expected,
                "budget {budget}, cancel {cancellation:?}"
            );
            assert_eq!(fast.instructions_executed, baseline.instructions_executed);
            assert_eq!(fast.ip, baseline.ip);
            assert_eq!(fast.registers.value, baseline.registers.value);
            assert_eq!(fast.register_dirty_end, baseline.register_dirty_end);
            assert_eq!(fast.register_labels, baseline.register_labels);
            assert_eq!(fast.pc_label_stack, baseline.pc_label_stack);
            assert_eq!(fast.seed_epoch, baseline.seed_epoch);
            assert_eq!(
                fast.estimated_memory_bytes(),
                baseline.estimated_memory_bytes()
            );
            if let Some(density) = cancellation {
                assert_eq!(observed, Err(InterpreterError::Cancelled));
                assert_eq!(fast.instructions_executed, density);
                assert_eq!(fast.tier_i_instructions_executed, density - 1);
            } else if budget == total {
                assert!(fast.tier_i_instructions_executed >= total - 1);
                assert_eq!(
                    observed.unwrap(),
                    LabeledReturn {
                        value: result.clone(),
                        label: context.unwrap_or(Label::Public),
                    }
                );
            } else {
                assert_eq!(
                    observed,
                    Err(InterpreterError::BudgetExhausted {
                        executed: budget,
                        budget,
                    })
                );
            }
        };
        for budget in 0..=total {
            compare(budget, None, None);
        }
        for density in 1..=total {
            compare(total, Some(density), None);
        }
        compare(total, None, Some(Label::Public));
        compare(total, None, Some(Label::Secret));
    }

    #[test]
    fn compact_tier1_static_move_matches_accounted_context_and_lazy_seed_writes() {
        for (src, context, expected) in [
            (Label::Public, Label::Public, Label::Public),
            (Label::Internal, Label::Secret, Label::Secret),
            (Label::Secret, Label::Internal, Label::Secret),
            (
                Label::Confidential,
                Label::Confidential,
                Label::Confidential,
            ),
        ] {
            let make_core = || {
                let mut core = test_core_with_registers(vec![Value::Int(17), Value::Null]);
                core.set_register_label(0, src.clone()).unwrap();
                core.set_register_label(1, Label::TopSecret).unwrap();
                core.active_inline_callback_context_label = Some(context.clone());
                core.sync_estimated_memory_bytes().unwrap();
                core
            };
            let mut fast = make_core();
            let mut accounted = make_core();
            let fast_seed = fast.capture_execution_seed().unwrap();
            let reference_seed = accounted.capture_execution_seed().unwrap();
            assert!(fast.static_move(1, 0));
            accounted
                .write_reg_with_label_accounted(1, Value::Int(17), src)
                .unwrap();
            assert!(!fast_seed.is_lazy() && !reference_seed.is_lazy());
            assert_eq!(fast.get_register_label(1).unwrap(), &expected);
            assert_eq!(fast.registers.value, accounted.registers.value);
            assert_eq!(fast.register_labels, accounted.register_labels);
            assert_eq!(fast.seed_epoch, accounted.seed_epoch);
            assert_eq!(
                fast.estimated_memory_bytes(),
                accounted.estimated_memory_bytes()
            );
        }
        let mut core = test_core_with_registers(vec![Value::Int(17), Value::Null]);
        let custom = Label::Custom {
            name: "untrusted".into(),
            level: 8,
        };
        core.active_inline_callback_context_label = Some(custom.clone());
        let epoch = core.seed_epoch;
        assert!(!core.static_move(1, 0));
        assert_eq!(core.seed_epoch, epoch);
        assert_eq!(core.registers[1], Value::Null);
        core.active_inline_callback_context_label = None;
        core.set_register_label(0, custom).unwrap();
        core.config.max_total_memory_bytes = core.estimated_memory_bytes();
        assert!(!core.static_move(1, 0));
        assert!(core.unary_operation_label(0).is_err());
        assert_eq!(core.registers[1], Value::Null);
    }

    #[test]
    fn static_register_write_matches_accounted_path_and_seed_state() {
        let mut fast = static_register_write_core();
        let mut accounted = static_register_write_core();
        let fast_seed = fast
            .capture_execution_seed()
            .expect("fast-path seed reservation must fit");
        let accounted_seed = accounted
            .capture_execution_seed()
            .expect("accounted-path seed reservation must fit");
        let fast_epoch_before = fast.seed_epoch;
        let accounted_epoch_before = accounted.seed_epoch;

        assert!(fast.static_register_write_eligible(0, &Value::Int(9), &Label::Secret));
        fast.write_reg_with_label(0, Value::Int(9), Label::Secret)
            .expect("eligible static write must succeed");
        accounted
            .write_reg_with_label_accounted(0, Value::Int(9), Label::Secret)
            .expect("reference accounted write must succeed");

        assert_eq!(fast.registers.value, accounted.registers.value);
        assert_eq!(fast.register_labels, accounted.register_labels);
        assert_eq!(fast.register_labels[0], Label::Secret);
        assert_eq!(
            fast.estimated_memory_bytes,
            accounted.estimated_memory_bytes
        );
        assert_eq!(
            fast.live_execution_seed_reserved_bytes(),
            accounted.live_execution_seed_reserved_bytes()
        );
        assert_eq!(fast.seed_epoch, fast_epoch_before.wrapping_add(1));
        assert_eq!(accounted.seed_epoch, accounted_epoch_before.wrapping_add(1));
        assert_eq!(fast.seed_epoch, accounted.seed_epoch);
        assert_eq!(
            fast.estimated_memory_bytes(),
            fast.recompute_estimated_memory_bytes()
        );
        assert_eq!(
            accounted.estimated_memory_bytes(),
            accounted.recompute_estimated_memory_bytes()
        );
        for seed in [&fast_seed, &accounted_seed] {
            seed.inspect(|state| match state {
                ExecutionSeed::Materialized { registers, .. } => {
                    assert_eq!(registers, &vec![Value::Int(1)]);
                }
                ExecutionSeed::Lazy { .. } => {
                    panic!("the pre-write seed must be materialized")
                }
            });
        }
    }

    #[test]
    fn static_register_write_inside_plain_call_matches_accounted_path() {
        let mut fast = static_register_write_core();
        let mut accounted = static_register_write_core();
        push_plain_test_call_frame(&mut fast);
        push_plain_test_call_frame(&mut accounted);

        assert!(fast.static_register_write_eligible(0, &Value::Int(9), &Label::Secret));
        fast.write_reg_with_label(0, Value::Int(9), Label::Secret)
            .expect("plain call-frame static write must succeed");
        accounted
            .write_reg_with_label_accounted(0, Value::Int(9), Label::Secret)
            .expect("plain call-frame accounted reference must succeed");

        assert_eq!(fast.registers.value, accounted.registers.value);
        assert_eq!(fast.register_labels, accounted.register_labels);
        assert_eq!(fast.seed_epoch, accounted.seed_epoch);
        assert_eq!(
            fast.estimated_memory_bytes,
            accounted.estimated_memory_bytes
        );
        assert_eq!(
            fast.estimated_memory_bytes(),
            fast.recompute_estimated_memory_bytes()
        );
        assert_eq!(
            accounted.estimated_memory_bytes(),
            accounted.recompute_estimated_memory_bytes()
        );

        let frame = fast.call_stack.last_mut().expect("plain call frame");
        frame.super_home_object = Some(ObjectId(0));
        frame.super_label = Label::Secret;
        assert!(
            !fast.static_register_write_eligible(0, &Value::Int(10), &Label::Public),
            "HomeObject-bound execution context must retain the IFC-aware path"
        );
    }

    #[test]
    fn static_register_write_preserves_label_and_accounted_refusals() {
        let mut fast = static_register_write_core();
        let mut accounted = static_register_write_core();

        let accounted_reg = accounted.register_base;
        assert!(fast.static_register_write_eligible(0, &Value::Bool(true), &Label::Internal));
        fast.write_reg(0, Value::Bool(true))
            .expect("eligible value-only write must succeed");
        accounted
            .write_reg_accounted(accounted_reg, Value::Bool(true))
            .expect("reference accounted value-only write must succeed");
        assert_eq!(fast.registers.value, accounted.registers.value);
        assert_eq!(fast.register_labels, accounted.register_labels);
        assert_eq!(fast.register_labels[0], Label::Internal);
        assert_eq!(
            fast.estimated_memory_bytes,
            accounted.estimated_memory_bytes
        );

        assert!(!fast.static_register_write_eligible(0, &Value::str("dynamic"), &Label::Internal));
        assert!(!fast.static_register_write_eligible(
            0,
            &Value::BigInt(Arc::from("12345678901234567890")),
            &Label::Internal
        ));
        assert!(!fast.static_register_write_eligible(
            0,
            &Value::Int(10),
            &Label::Custom {
                name: "tenant".to_string(),
                level: 3,
            }
        ));
        assert!(!fast.static_register_write_eligible(1, &Value::Int(10), &Label::Public));
        fast.active_inline_callback_context_label = Some(Label::Secret);
        assert!(!fast.static_register_write_eligible(0, &Value::Int(10), &Label::Public));
        fast.active_inline_callback_context_label = None;

        fast.config.max_total_memory_bytes = fast.estimated_memory_bytes().saturating_sub(1);
        let before_value = fast.registers[0].clone();
        let before_label = fast.register_labels[0].clone();
        let before_epoch = fast.seed_epoch;
        let error = fast
            .write_reg_with_label(0, Value::Int(11), Label::Public)
            .expect_err("an over-budget static replacement must retain accounted refusal");
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded { .. }
        ));
        assert_eq!(fast.registers[0], before_value);
        assert_eq!(fast.register_labels[0], before_label);
        assert_eq!(fast.seed_epoch, before_epoch);

        // Unseeded non-public registers reset to Public on a value-only write.
        let mut unseeded = test_core_with_registers(vec![Value::Int(1)]);
        unseeded
            .write_reg_with_label(0, Value::Int(2), Label::Secret)
            .expect("unseeded labeled write must succeed");
        assert_eq!(unseeded.register_labels[0], Label::Secret);
        unseeded
            .write_reg(0, Value::Bool(false))
            .expect("unseeded value-only write must succeed");
        assert_eq!(unseeded.register_labels[0], Label::Public);
    }

    #[test]
    fn lazy_seed_remains_lazy_with_no_writes() {
        let mut core = test_core();
        let seed = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        assert!(seed.is_lazy());
        core.reset_execution_state_from_seed(&seed)
            .expect("matching-epoch lazy seed must reset cleanly");
        assert!(seed.is_lazy());
    }

    #[test]
    fn stacked_clear_accounts_owned_values_once_and_materializes_before_growth() {
        let shared = std::sync::Arc::new(Value::str("shared accessor"));
        let original = vec![
            Value::str("caller"),
            Value::Undefined,
            Value::Accessor {
                get: Some(shared.clone()),
                set: Some(shared),
            },
            Value::BigInt("123456789012345678901234".into()),
            Value::str("nested callee"),
        ];
        for populated in [false, true] {
            let mut core = test_core_with_registers(original.clone());
            core.register_base = 1;
            core.sync_estimated_memory_bytes().unwrap();
            let seed = core.capture_execution_seed().unwrap();
            let epoch = core.seed_epoch;
            if populated {
                assert!(core.registers_memory_bytes() > 0);
            } else {
                core.registers_value_bytes.set(None);
            }
            core.clear_current_register_frame_width(3);
            assert_eq!(core.seed_epoch, epoch.wrapping_add(1));
            seed.inspect(|saved| match saved {
                ExecutionSeed::Materialized { registers, .. } => assert_eq!(registers, &original),
                ExecutionSeed::Lazy { .. } => {
                    panic!("callee must preserve the previous register file")
                }
            });
            assert_eq!(core.registers[0], original[0]);
            assert!(
                core.registers[1..4]
                    .iter()
                    .all(|v| matches!(v, Value::Undefined))
            );
            assert_eq!(core.registers[4], original[4]);
            assert_eq!(core.registers.len(), 33);
            assert_eq!(core.registers_value_bytes.get().is_some(), populated);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            core.clear_current_register_frame_width(99);
            assert_eq!(core.registers.len(), 33);
            assert_eq!(core.registers[0], original[0]);
            assert!(
                core.registers[1..]
                    .iter()
                    .all(|v| matches!(v, Value::Undefined))
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn write_to_register_materializes_outstanding_lazy_seed() {
        let mut core = test_core_with_registers(vec![Value::Int(1), Value::Int(2)]);
        let seed = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        let pre_epoch = core.seed_epoch;
        // Force a write.
        core.mutate_registers(|r| r[0] = Value::Int(99));
        // Seed must now be Materialized with the PRE-write registers.
        seed.inspect(|state| match state {
            ExecutionSeed::Materialized { registers, .. } => {
                assert_eq!(registers, &vec![Value::Int(1), Value::Int(2)]);
            }
            ExecutionSeed::Lazy { .. } => panic!("write should have materialized the seed"),
        });
        assert!(core.seed_epoch > pre_epoch);
    }

    #[test]
    fn reset_byte_identical_vs_eager() {
        let initial_regs = vec![Value::Int(1)];
        let mut eager = test_core_with_registers(initial_regs.clone());
        let mut lazy = test_core_with_registers(initial_regs);

        let seed_e = capture_execution_seed_eager_for_test(&mut eager);
        let seed_l = lazy
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");

        // Apply same write sequence to both cores
        for v in (0..16).map(Value::Int) {
            eager.mutate_registers(|r| r[0] = v.clone());
            lazy.mutate_registers(|r| r[0] = v);
        }

        eager
            .reset_execution_state_from_seed(&seed_e)
            .expect("eager materialized seed must reset without invariant violation");
        lazy.reset_execution_state_from_seed(&seed_l)
            .expect("materialized seed must reset without invariant violation");

        // Eager core's original state should match lazy core's reset state
        assert_eq!(eager.registers.len(), lazy.registers.len());
        assert_eq!(eager.heap.len(), lazy.heap.len());
        assert_eq!(
            eager.function_prototypes.len(),
            lazy.function_prototypes.len()
        );
        assert_eq!(
            eager.builtin_prototypes.len(),
            lazy.builtin_prototypes.len()
        );

        // Check register values specifically
        for i in 0..eager.registers.len().min(lazy.registers.len()) {
            assert_eq!(
                eager.registers[i], lazy.registers[i],
                "register {i} mismatch"
            );
        }
    }

    #[test]
    fn heap_mutation_also_materializes() {
        let mut core = test_core();
        let seed = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        let pre_epoch = core.seed_epoch;
        // Force a heap write.
        core.mutate_heap(|h| h.push(HeapObject::new()));
        // Seed must now be Materialized.
        seed.inspect(|state| match state {
            ExecutionSeed::Materialized { heap, .. } => {
                assert!(heap.is_empty()); // Pre-write heap was empty
            }
            ExecutionSeed::Lazy { .. } => panic!("heap write should have materialized the seed"),
        });
        assert!(core.seed_epoch > pre_epoch);
    }

    #[test]
    fn function_prototypes_mutation_also_materializes() {
        let mut core = test_core();
        let seed = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        let pre_epoch = core.seed_epoch;
        // Force a function_prototypes write.
        core.mutate_function_prototypes(|fp| {
            fp.insert(
                (ContentHash::compute(b"lazy-seed-owner"), 42),
                ObjectId(123),
            );
        });
        // Seed must now be Materialized.
        seed.inspect(|state| match state {
            ExecutionSeed::Materialized {
                function_prototypes,
                ..
            } => {
                assert!(function_prototypes.is_empty()); // Pre-write prototypes was empty
            }
            ExecutionSeed::Lazy { .. } => {
                panic!("function_prototypes write should have materialized the seed")
            }
        });
        assert!(core.seed_epoch > pre_epoch);
    }

    #[test]
    fn builtin_prototypes_mutation_also_materializes() {
        let mut core = test_core();
        let seed = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        let pre_epoch = core.seed_epoch;
        core.mutate_builtin_prototypes(|bp| {
            bp.insert("Error".to_string(), ObjectId(123));
        });
        seed.inspect(|state| match state {
            ExecutionSeed::Materialized {
                builtin_prototypes, ..
            } => {
                assert!(builtin_prototypes.is_empty());
            }
            ExecutionSeed::Lazy { .. } => {
                panic!("builtin_prototypes write should have materialized the seed")
            }
        });
        assert!(core.seed_epoch > pre_epoch);
    }

    fn builtin_registry_core() -> InterpreterCore {
        let mut core = test_core();
        core.config
            .granted_capabilities
            .insert(RuntimeCapability::HeapAllocate);
        core
    }

    #[test]
    fn builtin_registry_restores_virtual_members() -> Result<(), InterpreterError> {
        let mut core = builtin_registry_core();
        let original = core.ensure_builtin_prototype("Map")?;
        let replacement = core.alloc_object_with_prototype(None)?;
        let size = RuntimePropertyKey::from("size");
        let get = RuntimePropertyKey::from("get");
        let iterator = RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id());
        let check = |core: &InterpreterCore, owner, other| {
            assert!(!core.builtin_prototype_ids.may_contain(other));
            assert!(core.prototype_getter_at(owner, &size).is_some());
            assert!(core.prototype_getter_at(other, &size).is_none());
            for key in [&get, &iterator] {
                assert!(
                    core.canonical_prototype_virtual_property(owner, key)
                        .is_some()
                );
                assert!(
                    core.canonical_prototype_virtual_property(other, key)
                        .is_none()
                );
            }
        };
        check(&core, original, replacement);
        core.sync_estimated_memory_bytes()?;
        let seed = core.capture_execution_seed()?;
        core.mutate_builtin_prototypes(|entries| {
            entries.insert("Map".into(), replacement);
        });
        check(&core, replacement, original);
        core.reset_execution_state_from_seed(&seed)?;
        check(&core, original, replacement);
        Ok(())
    }

    #[test]
    fn builtin_registry_collision_and_rollback() -> Result<(), InterpreterError> {
        let mut core = builtin_registry_core();
        let map = core.ensure_builtin_prototype("Map")?;
        while core.heap.len() < map.0 as usize + 256 {
            core.alloc_object_with_prototype(None)?;
        }
        let plain = core.alloc_object_with_prototype(None)?;
        assert!(core.builtin_prototype_ids.may_contain(plain));
        assert_eq!(core.builtin_prototype_name(plain), None);
        let size = RuntimePropertyKey::from("size");
        assert!(core.prototype_getter_descriptor(plain, &size)?.is_none());
        assert!(!core.materialize_virtual_own_property(plain, &RuntimePropertyKey::from("get"))?);
        assert!(core.canonical_prototype_virtual_own_keys(plain).is_empty());

        let checkpoint = core.heap.len();
        let bytes = core.estimated_memory_bytes;
        let temporary = core.alloc_object_with_prototype(None)?;
        core.mutate_builtin_prototypes(|entries| {
            entries.insert("Set".into(), temporary);
        });
        assert!(core.prototype_getter_at(temporary, &size).is_some());
        core.rollback_heap_and_new_prototypes(checkpoint, bytes);
        let reused = core.alloc_object_with_prototype(None)?;
        assert_eq!(temporary, reused);
        assert!(core.prototype_getter_at(reused, &size).is_none());
        assert!(core.prototype_getter_at(map, &size).is_some());
        Ok(())
    }

    #[test]
    fn builtin_registry_ancestor_aliases_and_cycles() -> Result<(), InterpreterError> {
        let mut core = builtin_registry_core();
        let parent = core.alloc_object_with_prototype(None)?;
        let child = core.alloc_object_with_prototype(Some(parent))?;
        core.mutate_builtin_prototypes(|entries| {
            entries.insert("Map".into(), parent);
            entries.insert("Array".into(), parent);
        });
        assert_eq!(core.builtin_prototype_name(parent), Some("Array"));
        assert_eq!(
            core.builtin_subclass_ancestor_name(child)?.as_deref(),
            Some("Map")
        );
        core.mutate_builtin_prototypes(|entries| {
            entries.clear();
            entries.insert("Error".into(), parent);
        });
        assert_eq!(core.builtin_subclass_ancestor_name(child)?, None);
        core.mutate_builtin_prototypes(|entries| entries.clear());
        core.mutate_heap(|heap| {
            heap.get_mut(parent.0 as usize)
                .expect("live parent")
                .prototype = Some(child);
        });
        assert_eq!(core.builtin_subclass_ancestor_name(child)?, None);
        Ok(())
    }

    #[test]
    fn multiple_pending_seeds_all_materialize_once() {
        let mut core = test_core_with_registers(vec![Value::Int(1)]);
        core.sync_estimated_memory_bytes()
            .expect("multiple-seed fixture must fit");
        let s1 = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        let s2 = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        let s3 = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        core.write_reg(0, Value::Int(2))
            .expect("normal first write must fit reserved seed ownership");
        for seed in [&s1, &s2, &s3] {
            seed.inspect(|state| {
                assert!(matches!(state, ExecutionSeed::Materialized { .. }));
            });
        }
        assert!(core.estimated_memory_bytes() <= core.config.max_total_memory_bytes);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn dropped_seed_does_not_force_materialization() {
        let mut core = test_core_with_registers(vec![Value::Int(1)]);
        core.sync_estimated_memory_bytes()
            .expect("dropped-seed fixture must fit");
        {
            let _seed = core
                .capture_execution_seed()
                .expect("test execution-seed capture must fit");
            // seed drops here
        }
        assert_eq!(
            core.live_execution_seed_reserved_bytes(),
            InterpreterCore::pending_execution_seed_entry_bytes()
        );
        let pre_epoch = core.seed_epoch;
        core.write_reg(0, Value::Int(2))
            .expect("dead weak cleanup must not block a normal write");
        // No keepers (the Weak upgrade returns None); pending_lazy_seeds drains to empty.
        assert!(
            core.pending_lazy_seeds.is_empty()
                || core
                    .pending_lazy_seeds
                    .iter()
                    .all(|w| w.upgrade().is_none())
        );
        // Epoch still advances due to the write
        assert!(core.seed_epoch > pre_epoch);
        assert_eq!(core.live_execution_seed_reserved_bytes(), 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    /// bd-ytaa7: simulate the chokepoint failure (lazy seed with a
    /// different epoch than the core, never materialized) and confirm
    /// `reset_execution_state_from_seed` returns `InterpreterError::
    /// InternalError` instead of panicking. This is the
    /// security-incident path the run loop must propagate as a
    /// fail-closed witness — a panic here would let extension code
    /// abort the host process via any embedder.
    #[test]
    fn lazy_seed_epoch_divergence_returns_internal_error() {
        let mut core = test_core();
        let seed = core
            .capture_execution_seed()
            .expect("test execution-seed capture must fit");
        // Without going through `before_seed_surface_write`, bump the
        // core epoch to model a missed chokepoint — the seed stays
        // Lazy at the old epoch.
        core.seed_epoch = core.seed_epoch.wrapping_add(1);
        assert!(seed.is_lazy());

        let err = core
            .reset_execution_state_from_seed(&seed)
            .expect_err("epoch-divergent lazy seed must error, not panic");

        assert!(
            matches!(
                &err,
                InterpreterError::InternalError { details }
                    if details.contains("lazy seed survived a write")
                        && details.contains("chokepoint missed a write site")
            ),
            "expected InternalError with chokepoint-miss detail, got: {err:?}"
        );
    }

    #[test]
    fn wave5_fast_paths_preserve_pending_lazy_execution_seeds() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.max_registers = 32;
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        let mut core = InterpreterCore::new(config, "lazy-seed-wave5-test");
        let arr_id = core
            .alloc_array_from_values(&[Value::Int(30), Value::Int(10), Value::Int(20)])
            .expect("seed array allocation");
        core.sync_estimated_memory_bytes().unwrap();

        // 1. Primitive ASCII JSON.parse must not bump seed_epoch without
        //    materializing pending lazy seeds.
        let seed_prim = core
            .capture_execution_seed()
            .expect("capture lazy seed before JSON.parse primitive");
        let parsed_prim = core
            .try_json_parse_ascii_document("42", None)
            .expect("primitive ASCII JSON.parse");
        assert_eq!(parsed_prim, Some(Value::Int(42)));
        assert!(seed_prim.is_lazy());
        core.reset_execution_state_from_seed(&seed_prim)
            .expect("lazy seed must survive primitive JSON.parse");

        // 2. Container ASCII JSON.parse must materialize the lazy seed before
        //    allocating and roll back cleanly on reset.
        let obj_proto = core.ensure_builtin_prototype("Object").unwrap();
        let arr_proto = core.ensure_builtin_prototype("Array").unwrap();
        let seed_json = core
            .capture_execution_seed()
            .expect("capture lazy seed before JSON.parse container");
        let parsed_container = core
            .try_json_parse_ascii_document(r#"{"a":[1,2]}"#, Some((obj_proto, arr_proto)))
            .expect("container ASCII JSON.parse");
        assert!(matches!(parsed_container, Some(Value::Object(_))));
        assert!(!seed_json.is_lazy());
        core.reset_execution_state_from_seed(&seed_json)
            .expect("container JSON.parse seed reset");
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        let empty_mod = Ir3Module::new(ContentHash::compute(b"seed-fast-array"), "seed-fast-array");
        // 3. ArrayPush fast path must materialize pending lazy seed before mutating heap.
        core.write_reg(0, Value::Int(99)).unwrap();
        let seed_push = core.capture_execution_seed().unwrap();
        let push_ret = core
            .dispatch_builtin_function(
                &empty_mod,
                &BuiltinFunction::new_kind(BuiltinFunctionKind::ArrayPush),
                RegRange { start: 0, count: 1 },
                Some(Value::Object(arr_id)),
                None,
            )
            .expect("ArrayPush with lazy seed");
        assert_eq!(push_ret, Value::Int(4));
        assert!(!seed_push.is_lazy());
        core.reset_execution_state_from_seed(&seed_push)
            .expect("ArrayPush lazy seed reset");
        assert_eq!(core.array_like_length(arr_id).unwrap(), 3);

        // 4. ArrayPop with pending lazy seed must materialize cleanly and restore on reset.
        let seed_pop = core.capture_execution_seed().unwrap();
        let pop_ret = core
            .dispatch_builtin_function(
                &empty_mod,
                &BuiltinFunction::new_kind(BuiltinFunctionKind::ArrayPop),
                RegRange { start: 0, count: 0 },
                Some(Value::Object(arr_id)),
                None,
            )
            .expect("ArrayPop with lazy seed");
        assert_eq!(pop_ret, Value::Int(20));
        assert!(!seed_pop.is_lazy());
        core.reset_execution_state_from_seed(&seed_pop)
            .expect("ArrayPop lazy seed reset");
        assert_eq!(core.array_like_length(arr_id).unwrap(), 3);

        // 5. ArrayShift with pending lazy seed must materialize cleanly and restore on reset.
        let seed_shift = core.capture_execution_seed().unwrap();
        let shift_ret = core
            .dispatch_builtin_function(
                &empty_mod,
                &BuiltinFunction::new_kind(BuiltinFunctionKind::ArrayShift),
                RegRange { start: 0, count: 0 },
                Some(Value::Object(arr_id)),
                None,
            )
            .expect("ArrayShift with lazy seed");
        assert_eq!(shift_ret, Value::Int(30));
        assert!(!seed_shift.is_lazy());
        core.reset_execution_state_from_seed(&seed_shift)
            .expect("ArrayShift lazy seed reset");
        assert_eq!(core.array_like_length(arr_id).unwrap(), 3);
        assert_eq!(
            core.heap
                .get(arr_id.0 as usize)
                .and_then(|o| o.properties.get_index(0)),
            Some(&Value::Int(30))
        );

        // 6. Dense leaf Array.prototype.sort must materialize pending lazy seed
        //    before in-place overwrite and restore unsorted order on reset.
        let mut sort_mod =
            Ir3Module::new(ContentHash::compute(b"seed-fast-sort"), "seed-fast-sort");
        sort_mod.instructions = vec![
            Ir3Instruction::Halt,
            Ir3Instruction::Sub {
                dst: 2,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Return { value: 2 },
        ];
        sort_mod.function_table = vec![
            crate::ir_contract::Ir3FunctionDesc {
                entry: 0,
                arity: 0,
                frame_size: 4,
                name: Some("main".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
            crate::ir_contract::Ir3FunctionDesc {
                entry: 1,
                arity: 2,
                frame_size: 4,
                name: Some("cmp".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
        ];
        core.write_reg(0, Value::Function(1)).unwrap();
        let seed_sort = core.capture_execution_seed().unwrap();
        core.dispatch_builtin_function(
            &sort_mod,
            &BuiltinFunction::new_kind(BuiltinFunctionKind::ArraySort),
            RegRange { start: 0, count: 1 },
            Some(Value::Object(arr_id)),
            None,
        )
        .expect("ArraySort dense leaf with lazy seed");
        assert!(!seed_sort.is_lazy());
        assert_eq!(
            core.heap
                .get(arr_id.0 as usize)
                .and_then(|o| o.properties.get_index(0)),
            Some(&Value::Int(10))
        );
        core.reset_execution_state_from_seed(&seed_sort)
            .expect("ArraySort lazy seed reset");
        assert_eq!(
            core.heap
                .get(arr_id.0 as usize)
                .and_then(|o| o.properties.get_index(0)),
            Some(&Value::Int(30))
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    fn expected_capture_total(core: &InterpreterCore) -> u64 {
        core.estimated_memory_bytes()
            .saturating_add(InterpreterCore::pending_execution_seed_entry_bytes())
            .saturating_add(core.estimate_execution_seed_snapshot_bytes())
            .saturating_add(u64::try_from(std::mem::size_of::<ExecutionSeed>()).unwrap_or(u64::MAX))
    }

    #[test]
    fn execution_seed_register_reservation_is_exact_and_drop_aware_bd_x6010() {
        let mut core = test_core_with_registers(vec![Value::str("reserved-register-payload")]);
        core.sync_estimated_memory_bytes()
            .expect("register fixture must fit before seed admission");
        let baseline = core.estimated_memory_bytes();
        let exact_total = expected_capture_total(&core);

        core.config.max_total_memory_bytes = exact_total.saturating_sub(1);
        assert!(matches!(
            core.capture_execution_seed(),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert!(core.pending_lazy_seeds.is_empty());

        core.config.max_total_memory_bytes = exact_total;
        let seed = core
            .capture_execution_seed()
            .expect("exact execution-seed reservation ceiling must succeed");
        assert_eq!(core.estimated_memory_bytes(), exact_total);
        let alias = seed.clone();
        let reserved = core.live_execution_seed_reserved_bytes();
        drop(seed);
        assert_eq!(core.live_execution_seed_reserved_bytes(), reserved);
        core.write_reg(0, Value::str("reserved-register-payload"))
            .expect("same-size normal first write must fit the exact capture ceiling");
        assert!(core.estimated_memory_bytes() <= core.config.max_total_memory_bytes);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        drop(alias);
        assert_eq!(core.live_execution_seed_reserved_bytes(), 0);
        core.prune_dead_pending_execution_seeds();
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert_eq!(core.recompute_estimated_memory_bytes(), baseline);
    }

    #[test]
    fn execution_seed_reserves_heap_prototypes_symbols_and_property_labels_bd_x6010() {
        let mut core = test_core();
        let mut object = HeapObject::new();
        object
            .properties
            .insert("payload".to_string(), Value::str("heap-owned-seed-payload"));
        object.property_labels_mut().insert(
            "payload".to_string(),
            Label::Custom {
                name: "seed-property-label".repeat(4),
                level: 7,
            },
        );
        object.array_buffer = Some(Box::new(ArrayBufferBacking {
            label: Label::Secret,
            ..ArrayBufferBacking::with_bytes(vec![0xA5; 257])
        }));
        core.mutate_heap(|heap| heap.push(object));
        core.mutate_function_prototypes(|prototypes| {
            prototypes.insert((ContentHash::compute(b"seed-owner"), 3), ObjectId(0));
        });
        core.mutate_builtin_prototypes(|prototypes| {
            prototypes.insert("SeedBuiltin".to_string(), ObjectId(0));
        });
        core.allocate_private_symbol(Some(JsString::from("seed-symbol")))
            .expect("symbol fixture must fit");
        core.sync_estimated_memory_bytes()
            .expect("composite seed fixture must fit");

        let baseline = core.estimated_memory_bytes();
        let exact_total = expected_capture_total(&core);
        core.config.max_total_memory_bytes = exact_total.saturating_sub(1);
        assert!(matches!(
            core.capture_execution_seed(),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.estimated_memory_bytes(), baseline);

        core.config.max_total_memory_bytes = exact_total;
        let seed = core
            .capture_execution_seed()
            .expect("composite snapshot must fit its exact reservation");
        assert_eq!(core.estimated_memory_bytes(), exact_total);
        core.write_reg(0, Value::Int(1))
            .expect("normal write must consume the pre-admitted composite reservation");
        assert!(!seed.is_lazy());
        assert!(core.pending_lazy_seeds.is_empty());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        drop(seed);
        assert_eq!(core.live_execution_seed_reserved_bytes(), 0);
    }

    #[test]
    fn execution_seed_reset_peak_refusal_is_atomic_bd_x6010() {
        let mut core = test_core_with_registers(vec![Value::str("seed-state")]);
        core.sync_estimated_memory_bytes()
            .expect("initial reset fixture must fit");
        let seed = core
            .capture_execution_seed()
            .expect("reset fixture capture must fit");
        core.mutate_registers(|registers| registers[0] = Value::str("mutated-state"));
        core.active_inline_callback_context_label = Some(Label::Custom {
            name: "transient-reset-label".repeat(4),
            level: 5,
        });
        core.sync_estimated_memory_bytes()
            .expect("mutated reset fixture must fit");
        let before_total = core.estimated_memory_bytes();
        let before_registers = core.registers.value.clone();
        let before_label = core.active_inline_callback_context_label.clone();

        core.config.max_total_memory_bytes = before_total
            .saturating_add(seed.0.snapshot_bytes)
            .saturating_sub(1);
        assert!(matches!(
            core.reset_execution_state_from_seed(&seed),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.registers.value, before_registers);
        assert_eq!(core.active_inline_callback_context_label, before_label);
        assert_eq!(core.estimated_memory_bytes(), before_total);

        core.config.max_total_memory_bytes = before_total.saturating_add(seed.0.snapshot_bytes);
        core.reset_execution_state_from_seed(&seed)
            .expect("exact reset clone peak must succeed");
        assert_eq!(core.registers[0], Value::str("seed-state"));
        assert!(core.active_inline_callback_context_label.is_none());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn execution_seed_owner_and_epoch_wrap_fail_closed_bd_x6010() {
        let mut owner = test_core();
        owner.seed_epoch = u64::MAX;
        let seed = owner
            .capture_execution_seed()
            .expect("owner seed capture must fit");
        owner.last_pre_run_seed = Some(seed.clone());
        owner.last_post_run_epoch = Some(u64::MAX);
        owner.mutate_registers(|registers| registers[0] = Value::Int(7));
        assert_eq!(owner.seed_epoch, 0);
        assert_eq!(owner.last_post_run_epoch, None);

        let mut foreign = test_core();
        assert!(matches!(
            foreign.reset_execution_state_from_seed(&seed),
            Err(InterpreterError::InternalError { details })
                if details.contains("different interpreter core")
        ));
    }

    fn weak_collection_seed_fixture() -> (InterpreterCore, Ir3Module, ObjectId, ObjectId, SymbolId)
    {
        let mut core = test_core();
        core.config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "weak-seed.js".into(),
                    text: "0;".into(),
                },
                crate::ast::ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse seed probe");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "weak-seed.js"),
            &LoweringContext::new("weak-seed", "weak-seed-decision", "weak-seed-policy"),
        )
        .expect("lower seed probe")
        .ir3;
        let Value::Object(owner) = core
            .execute_builtin_call("builtin:WeakMap", vec![])
            .expect("construct WeakMap")
        else {
            panic!("WeakMap constructor must produce an object");
        };
        let object_key = core
            .alloc_object_with_prototype(None)
            .expect("allocate weak key");
        let symbol_key = core
            .allocate_private_symbol(Some(JsString::from("seed-key")))
            .expect("allocate private weak key");
        for (key, value) in [
            (Value::Object(object_key), Value::str("original")),
            (Value::Symbol(symbol_key), Value::Bool(true)),
        ] {
            core.seed_register(0, key).expect("stage key");
            core.seed_register(1, value).expect("stage value");
            core.weakmap_method(
                &module,
                "set",
                Value::Object(owner),
                RegRange { start: 0, count: 2 },
            )
            .expect("seed weak entry through its native method");
        }
        core.join_direct_object_mutation_label(owner, &Label::Secret)
            .expect("retain membership provenance");
        core.seed_register(30, Value::Object(owner))
            .expect("root seeded collection");
        core.seed_register(31, Value::Object(object_key))
            .expect("root seeded key");
        core.sync_estimated_memory_bytes()
            .expect("fixture accounting");
        (core, module, owner, object_key, symbol_key)
    }

    #[test]
    fn weak_collection_seed_restores_object_and_symbol_mutations() {
        for method in ["set", "delete"] {
            for symbol in [false, true] {
                let (mut core, module, owner, object_key, symbol_key) =
                    weak_collection_seed_fixture();
                let key = if symbol {
                    Value::Symbol(symbol_key)
                } else {
                    Value::Object(object_key)
                };
                core.seed_register(0, key).expect("stage mutation key");
                core.seed_register(1, Value::str("changed"))
                    .expect("stage mutation value");
                let seed = core.capture_execution_seed().expect("capture weak table");
                assert!(seed.is_lazy());
                core.weakmap_method(
                    &module,
                    method,
                    Value::Object(owner),
                    RegRange { start: 0, count: 2 },
                )
                .expect("mutate weak table without a register write");
                assert!(!seed.is_lazy(), "{method} must materialize its old table");
                core.reset_execution_state_from_seed(&seed)
                    .expect("restore weak collection state");
                let storage = &core.weakmap_storage[&owner];
                assert_eq!(storage.get(object_key.0), Some(&Value::str("original")));
                assert_eq!(storage.get_symbol(symbol_key.0), Some(&Value::Bool(true)));
                assert_eq!(
                    core.object_mutation_labels.get(&owner),
                    Some(&Label::Secret)
                );
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }

    #[test]
    fn weak_collection_seed_reserves_owned_state_and_restores_label_only_writes() {
        let (mut core, _, owner, object_key, _) = weak_collection_seed_fixture();
        let before_total = core.estimated_memory_bytes();
        let exact_total = expected_capture_total(&core);
        core.config.max_total_memory_bytes = exact_total.saturating_sub(1);
        assert!(matches!(
            core.capture_execution_seed(),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.estimated_memory_bytes(), before_total);
        assert!(core.pending_lazy_seeds.is_empty());
        assert!(core.weakmap_storage[&owner].has(object_key.0));

        core.config.max_total_memory_bytes = exact_total;
        let seed = core.capture_execution_seed().expect("exact seed budget");
        assert_eq!(core.estimated_memory_bytes(), exact_total);
        core.reset_execution_state_from_seed(&seed)
            .expect("unchanged lazy state");
        assert!(seed.is_lazy());
        assert_eq!(
            core.object_mutation_labels.get(&owner),
            Some(&Label::Secret)
        );

        core.join_direct_object_mutation_label(owner, &Label::TopSecret)
            .expect("same-size owner label mutation");
        assert!(
            !seed.is_lazy(),
            "label-only writes must preserve the old label"
        );
        seed.inspect(|state| match state {
            ExecutionSeed::Materialized {
                weak_collection_labels,
                ..
            } => assert_eq!(weak_collection_labels.get(&owner), Some(&Label::Secret)),
            ExecutionSeed::Lazy { .. } => panic!("owner label mutation was not tracked"),
        });
        core.config.max_total_memory_bytes = u64::MAX;
        core.reset_execution_state_from_seed(&seed)
            .expect("restore owner provenance");
        assert_eq!(
            core.object_mutation_labels.get(&owner),
            Some(&Label::Secret)
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn seeded_weak_collection_survives_repeated_execute() {
        let (mut core, module, owner, object_key, symbol_key) = weak_collection_seed_fixture();
        for _ in 0..2 {
            core.execute(&module)
                .expect("execute from seeded weak state");
            let storage = &core.weakmap_storage[&owner];
            assert_eq!(storage.get(object_key.0), Some(&Value::str("original")));
            assert_eq!(storage.get_symbol(symbol_key.0), Some(&Value::Bool(true)));
            assert_eq!(
                core.object_mutation_labels.get(&owner),
                Some(&Label::Secret)
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn execution_seed_accessor_estimator_is_bounded_bd_x6010() {
        let mut value = Value::Undefined;
        for _ in 0..300 {
            value = Value::Accessor {
                get: Some(Arc::new(value)),
                set: None,
            };
        }
        let mut core = test_core_with_registers(vec![value]);
        core.config.max_total_memory_bytes = u64::MAX;
        assert_eq!(core.estimate_execution_seed_snapshot_bytes(), u64::MAX);
        assert!(matches!(
            core.capture_execution_seed(),
            Err(InterpreterError::MemoryBudgetExceeded {
                requested_bytes: u64::MAX,
                ..
            })
        ));
        assert!(core.pending_lazy_seeds.is_empty());
    }
}

#[cfg(test)]
mod json_stringify_bd9a8cz3_tests {
    //! bd-9a8cz.3: `JSON.stringify` object/array serialization (was a `"{}"` stub
    //! for every object). Reachable from eval because lowering recognizes
    //! `JSON.stringify` as a builtin call (`object_json_builtin_call_capability`)
    //! with no eval-scope global binding required. Keys serialize in ECMAScript
    //! own-key order.
    fn eval_value(source: &str) -> String {
        let mut engine = crate::HybridRouter::default();
        match engine.eval(source) {
            Ok(outcome) => outcome.value,
            Err(err) => format!("ERR:{err}"),
        }
    }

    #[test]
    fn stringify_plain_object_serializes_properties() {
        assert_eq!(
            eval_value("JSON.stringify({a: 1, b: 2});"),
            r#"{"a":1,"b":2}"#
        );
    }

    #[test]
    fn stringify_array_serializes_elements() {
        assert_eq!(eval_value("JSON.stringify([1, 2, 3]);"), "[1,2,3]");
    }

    #[test]
    fn stringify_nested_object_and_array() {
        assert_eq!(
            eval_value(r#"JSON.stringify({arr: [1, 2], obj: {k: 3}, s: "x"});"#),
            r#"{"arr":[1,2],"obj":{"k":3},"s":"x"}"#
        );
    }

    #[test]
    fn stringify_empty_object_and_array() {
        assert_eq!(eval_value("JSON.stringify({});"), "{}");
        assert_eq!(eval_value("JSON.stringify([]);"), "[]");
    }

    #[test]
    fn stringify_primitives_unchanged() {
        assert_eq!(eval_value("JSON.stringify(5);"), "5");
        assert_eq!(eval_value("JSON.stringify(true);"), "true");
        assert_eq!(eval_value(r#"JSON.stringify("x");"#), r#""x""#);
        assert_eq!(eval_value("JSON.stringify(null);"), "null");
    }
}

/// E4.T3 (`bd-fqlfw.4.3`): parity proof between the legacy
/// `BuiltinFunctionKind::String*` dispatch arms and the intrinsic-table
/// generated path (`dispatch_string_intrinsic`). Both routes must agree on
/// every (receiver, args) case — including TypeError cases — before the
/// family can flip to table-only dispatch (migration-plan step 5).
#[cfg(test)]
mod string_intrinsic_table_parity_tests {
    #[allow(unused_imports)]
    use super::*;
    #[allow(unused_imports)]
    use crate::baseline_interpreter::*;
    use crate::intrinsics_codegen::{DispatchTarget, generate_glue};
    use crate::intrinsics_table::string_prototype;
    use crate::ir_contract::{IrHeader, IrLevel, IrSchemaVersion, RegRange};

    fn parity_test_config() -> InterpreterConfig {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        config
    }

    fn parity_test_core() -> InterpreterCore {
        InterpreterCore::new(parity_test_config(), "string-intrinsic-parity-test")
    }

    fn halted_module() -> Ir3Module {
        Ir3Module {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir3,
                source_hash: None,
                source_label: "string-intrinsic-parity".to_string(),
            },
            instructions: vec![Ir3Instruction::Halt],
            constant_pool: Vec::new(),
            function_table: Vec::new(),
            specialization: None,
            required_capabilities: Vec::new(),
            function_lengths: Default::default(),
            function_sources: Default::default(),
            sloppy_functions: Default::default(),
            instruction_locations: Vec::new(),
        }
    }

    fn load_args(core: &mut InterpreterCore, args: &[Value]) -> RegRange {
        core.mutate_registers(|registers| {
            for (index, value) in args.iter().enumerate() {
                registers[index] = value.clone();
            }
        });
        RegRange {
            start: 0,
            count: u32::try_from(args.len()).expect("test arg count fits u32"),
        }
    }

    fn run_legacy(
        core: &mut InterpreterCore,
        kind: BuiltinFunctionKind,
        receiver: &Value,
        args: &[Value],
    ) -> Result<Value, InterpreterError> {
        let range = load_args(core, args);
        let builtin = BuiltinFunction {
            kind,
            module_specifier: BuiltinModuleSpecifier::default(),
            iterator_handle: None,
            bound_object: None,
        };
        let module = halted_module();
        core.dispatch_builtin_function(&module, &builtin, range, Some(receiver.clone()), None)
    }

    fn run_generated(
        core: &mut InterpreterCore,
        method_key: &str,
        receiver: &Value,
        args: &[Value],
    ) -> Result<Value, InterpreterError> {
        let range = load_args(core, args);
        core.dispatch_string_intrinsic(&halted_module(), method_key, receiver.clone(), range)
            .unwrap_or_else(|| {
                panic!("String.prototype.{method_key} must be served by the generated path")
            })
    }

    /// Object results (e.g. `split`) allocate fresh ids per call, so parity is
    /// asserted on the materialized property maps rather than the ids.
    fn assert_outcome_parity(
        core: &InterpreterCore,
        legacy: Result<Value, InterpreterError>,
        generated: Result<Value, InterpreterError>,
        context: &str,
    ) {
        match (&legacy, &generated) {
            (Ok(Value::Object(a)), Ok(Value::Object(b))) => {
                let legacy_object = core
                    .heap
                    .get(a.0 as usize)
                    .unwrap_or_else(|| panic!("legacy object missing: {context}"));
                let generated_object = core
                    .heap
                    .get(b.0 as usize)
                    .unwrap_or_else(|| panic!("generated object missing: {context}"));
                assert_eq!(
                    legacy_object.properties, generated_object.properties,
                    "object-result parity: {context}"
                );
            }
            _ => assert_eq!(legacy, generated, "result parity: {context}"),
        }
    }

    fn assert_method_parity(
        kind: BuiltinFunctionKind,
        method_key: &str,
        cases: &[(Value, Vec<Value>)],
    ) {
        let mut core = parity_test_core();
        for (receiver, args) in cases {
            let legacy = run_legacy(&mut core, kind, receiver, args);
            let generated = run_generated(&mut core, method_key, receiver, args);
            let context =
                format!("String.prototype.{method_key} receiver={receiver:?} args={args:?}");
            assert_outcome_parity(&core, legacy, generated, &context);
        }
    }

    /// Receivers exercised for every method: plain, unicode (astral plane),
    /// non-string coercibles, and the TypeError pair (null / undefined).
    fn common_receivers() -> Vec<Value> {
        vec![
            Value::str("  Héllo wörld  "),
            Value::str("a😀b"),
            Value::str(""),
            Value::Int(12345),
            Value::Bool(true),
            Value::Null,
            Value::Undefined,
        ]
    }

    fn cases_with_arg_sets(arg_sets: &[Vec<Value>]) -> Vec<(Value, Vec<Value>)> {
        let mut cases = Vec::new();
        for receiver in common_receivers() {
            for args in arg_sets {
                cases.push((receiver.clone(), args.clone()));
            }
        }
        cases
    }

    #[test]
    fn string_family_glue_builds_and_verifies() {
        let glue = generate_glue(string_prototype::ROWS)
            .expect("String.prototype family table must generate glue");
        glue.verify()
            .expect("String.prototype family glue must verify");
        assert_eq!(glue.registry.len(), 26);
        assert!(
            InterpreterCore::string_family_glue().is_some(),
            "interpreter-side glue accessor must build the family glue"
        );
    }

    #[test]
    fn every_generated_row_resolves_to_an_impl_fn() {
        let glue = generate_glue(string_prototype::ROWS).expect("glue");
        for entry in &glue.dispatch {
            match &entry.target {
                DispatchTarget::Generated { impl_fn } => {
                    assert!(
                        InterpreterCore::string_intrinsic_impl_binding(impl_fn).is_some(),
                        "{}: row declares impl fn `{impl_fn}` but the binding does not \
                         resolve it — row/impl drift",
                        entry.name
                    );
                }
                DispatchTarget::Manual { site } => {
                    panic!(
                        "{}: the String family must be fully generated, found manual site {site}",
                        entry.name
                    );
                }
            }
        }
    }

    #[test]
    fn generated_path_declines_unknown_methods() {
        let mut core = parity_test_core();
        let range = load_args(&mut core, &[]);
        assert!(
            core.dispatch_string_intrinsic(
                &halted_module(),
                "noSuchMethod",
                Value::str("abc"),
                range
            )
            .is_none(),
            "unknown method names must fall back to the legacy seam"
        );
    }

    #[test]
    fn parity_char_at_family() {
        let index_args: Vec<Vec<Value>> = vec![
            vec![],
            vec![Value::Int(0)],
            vec![Value::Int(2)],
            vec![Value::Int(-1)],
            vec![Value::Int(99)],
            vec![Value::str("1")],
            vec![Value::Undefined],
        ];
        assert_method_parity(
            BuiltinFunctionKind::StringCharAt,
            "charAt",
            &cases_with_arg_sets(&index_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringCharCodeAt,
            "charCodeAt",
            &cases_with_arg_sets(&index_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringAt,
            "at",
            &cases_with_arg_sets(&index_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringCodePointAt,
            "codePointAt",
            &cases_with_arg_sets(&index_args),
        );
    }

    #[test]
    fn parity_case_and_trim_family() {
        let no_args: Vec<Vec<Value>> = vec![vec![]];
        assert_method_parity(
            BuiltinFunctionKind::StringToUpperCase,
            "toUpperCase",
            &cases_with_arg_sets(&no_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringToLowerCase,
            "toLowerCase",
            &cases_with_arg_sets(&no_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringTrim,
            "trim",
            &cases_with_arg_sets(&no_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringTrimStart,
            "trimStart",
            &cases_with_arg_sets(&no_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringTrimEnd,
            "trimEnd",
            &cases_with_arg_sets(&no_args),
        );
    }

    #[test]
    fn parity_search_family() {
        let search_args: Vec<Vec<Value>> = vec![
            vec![],
            vec![Value::str("l")],
            vec![Value::str("")],
            vec![Value::str("l"), Value::Int(3)],
            vec![Value::str("l"), Value::Int(-5)],
            vec![Value::str("l"), Value::Undefined],
            vec![Value::str("zz"), Value::Int(0)],
            vec![Value::Int(2)],
        ];
        assert_method_parity(
            BuiltinFunctionKind::StringIncludes,
            "includes",
            &cases_with_arg_sets(&search_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringStartsWith,
            "startsWith",
            &cases_with_arg_sets(&search_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringEndsWith,
            "endsWith",
            &cases_with_arg_sets(&search_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringIndexOf,
            "indexOf",
            &cases_with_arg_sets(&search_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringLastIndexOf,
            "lastIndexOf",
            &cases_with_arg_sets(&search_args),
        );
    }

    #[test]
    fn parity_slice_family() {
        let range_args: Vec<Vec<Value>> = vec![
            vec![],
            vec![Value::Int(1)],
            vec![Value::Int(1), Value::Int(3)],
            vec![Value::Int(-2)],
            vec![Value::Int(3), Value::Int(1)],
            vec![Value::Undefined, Value::Int(2)],
            vec![Value::Int(0), Value::Int(99)],
        ];
        assert_method_parity(
            BuiltinFunctionKind::StringSlice,
            "slice",
            &cases_with_arg_sets(&range_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringSubstring,
            "substring",
            &cases_with_arg_sets(&range_args),
        );
    }

    #[test]
    fn parity_replace_family() {
        let replace_args: Vec<Vec<Value>> = vec![
            vec![],
            vec![Value::str("l")],
            vec![Value::str("l"), Value::str("_")],
            vec![Value::str("zz"), Value::str("X")],
            vec![Value::str(""), Value::str("@")],
        ];
        assert_method_parity(
            BuiltinFunctionKind::StringReplace,
            "replace",
            &cases_with_arg_sets(&replace_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringReplaceAll,
            "replaceAll",
            &cases_with_arg_sets(&replace_args),
        );
    }

    #[test]
    fn parity_split() {
        let split_args: Vec<Vec<Value>> = vec![
            vec![],
            vec![Value::Undefined],
            vec![Value::str(" ")],
            vec![Value::str("")],
            vec![Value::str("ö")],
        ];
        assert_method_parity(
            BuiltinFunctionKind::StringSplit,
            "split",
            &cases_with_arg_sets(&split_args),
        );
    }

    #[test]
    fn parity_match_search_locale_normalize() {
        let pattern_args: Vec<Vec<Value>> =
            vec![vec![], vec![Value::str("l")], vec![Value::str("zz")]];
        assert_method_parity(
            BuiltinFunctionKind::StringMatch,
            "match",
            &cases_with_arg_sets(&pattern_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringSearch,
            "search",
            &cases_with_arg_sets(&pattern_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringLocaleCompare,
            "localeCompare",
            &cases_with_arg_sets(&pattern_args),
        );
        let normalize_args: Vec<Vec<Value>> = vec![
            vec![],
            vec![Value::str("NFC")],
            vec![Value::str("NFD")],
            vec![Value::str("BOGUS")],
            vec![Value::Undefined],
        ];
        assert_method_parity(
            BuiltinFunctionKind::StringNormalize,
            "normalize",
            &cases_with_arg_sets(&normalize_args),
        );
    }

    #[test]
    fn parity_repeat_and_pad() {
        let repeat_args: Vec<Vec<Value>> = vec![
            vec![],
            vec![Value::Int(0)],
            vec![Value::Int(3)],
            vec![Value::Int(-2)],
            // Size-guard RangeError must reproduce identically on both routes.
            vec![Value::Int(10_000_000)],
        ];
        assert_method_parity(
            BuiltinFunctionKind::StringRepeat,
            "repeat",
            &cases_with_arg_sets(&repeat_args),
        );
        let pad_args: Vec<Vec<Value>> = vec![
            vec![],
            vec![Value::Int(8)],
            vec![Value::Int(8), Value::str("ab")],
            vec![Value::Int(8), Value::str("")],
            vec![Value::Int(2)],
            vec![Value::Int(-3)],
        ];
        assert_method_parity(
            BuiltinFunctionKind::StringPadStart,
            "padStart",
            &cases_with_arg_sets(&pad_args),
        );
        assert_method_parity(
            BuiltinFunctionKind::StringPadEnd,
            "padEnd",
            &cases_with_arg_sets(&pad_args),
        );
    }

    // =====================================================================
    // E4.T4 (`bd-fqlfw.4.4`): uniform per-row IFC propagation through the
    // generated dispatch path. The legacy seam never propagated labels for
    // these methods (the bd-0zybl hand-wiring-omission class); the table
    // path derives the dst label from each row's DECLARED `IfcPropagation`
    // policy, so propagation cannot be forgotten per-site.
    // =====================================================================

    /// Acceptance for bd-fqlfw.4.4: a Secret receiver's `trim()` result is
    /// Secret on the table path. Previously this required hand-wiring a join
    /// at the dispatch site (and the legacy seam in fact has none — dst kept
    /// its stale label), the exact under-tainting class bd-0zybl documented
    /// for GetProperty.
    #[test]
    fn table_dispatch_propagates_secret_receiver_label_to_dst() {
        let mut core = parity_test_core();
        core.mutate_registers(|registers| {
            registers[0] = Value::str("  classified  ");
        });
        core.set_register_label(0, Label::Secret).unwrap();
        let args = RegRange { start: 1, count: 0 };
        core.dispatch_string_intrinsic_to_reg(&halted_module(), "trim", 0, args, 2)
            .expect("trim is a generated row of the String family")
            .expect("trim dispatch succeeds");
        assert_eq!(core.read_reg(2).unwrap(), Value::str("classified"));
        assert_eq!(
            core.get_register_label(2).unwrap(),
            &Label::Secret,
            "PropagateReceiverLabel: a Secret receiver must taint the result"
        );
    }

    /// JoinReceiverAndArgs: a sensitive ARGUMENT also taints the result (a
    /// Confidential index selecting into a Public string reveals the index).
    #[test]
    fn table_dispatch_joins_argument_labels_into_dst() {
        let mut core = parity_test_core();
        core.mutate_registers(|registers| {
            registers[0] = Value::str("abcdef");
            registers[1] = Value::Int(2);
        });
        core.set_register_label(1, Label::Confidential).unwrap();
        let args = RegRange { start: 1, count: 1 };
        core.dispatch_string_intrinsic_to_reg(&halted_module(), "charAt", 0, args, 3)
            .expect("charAt is a generated row of the String family")
            .expect("charAt dispatch succeeds");
        assert_eq!(core.read_reg(3).unwrap(), Value::str("c"));
        assert_eq!(
            core.get_register_label(3).unwrap(),
            &Label::Confidential,
            "JoinReceiverAndArgs: a Confidential argument must taint the result"
        );
    }

    /// JoinReceiverAndArgs is a least-upper-bound: the highest label among
    /// receiver and arguments wins.
    #[test]
    fn table_dispatch_join_takes_least_upper_bound() {
        let mut core = parity_test_core();
        core.mutate_registers(|registers| {
            registers[0] = Value::str("classified payload");
            registers[1] = Value::str("payload");
        });
        core.set_register_label(0, Label::Secret).unwrap();
        core.set_register_label(1, Label::Internal).unwrap();
        let args = RegRange { start: 1, count: 1 };
        core.dispatch_string_intrinsic_to_reg(&halted_module(), "indexOf", 0, args, 3)
            .expect("indexOf is a generated row of the String family")
            .expect("indexOf dispatch succeeds");
        assert_eq!(core.read_reg(3).unwrap(), Value::Int(11));
        assert_eq!(
            core.get_register_label(3).unwrap(),
            &Label::Secret,
            "join(Secret receiver, Internal arg) = Secret"
        );
    }

    /// A dispatch fully overwrites dst's value, so its label is the policy
    /// result alone — a stale high label on the dead prior value does not
    /// stick to the fresh Public result. Matches the BinaryOp / UnaryOp /
    /// HostCall register-label convention.
    #[test]
    fn table_dispatch_overwrites_stale_dst_label_with_policy_result() {
        let mut core = parity_test_core();
        core.mutate_registers(|registers| {
            registers[0] = Value::str("  public  ");
        });
        core.set_register_label(2, Label::Secret).unwrap();
        let args = RegRange { start: 1, count: 0 };
        core.dispatch_string_intrinsic_to_reg(&halted_module(), "trim", 0, args, 2)
            .expect("trim is a generated row of the String family")
            .expect("trim dispatch succeeds");
        assert_eq!(core.read_reg(2).unwrap(), Value::str("public"));
        assert_eq!(
            core.get_register_label(2).unwrap(),
            &Label::Public,
            "a Public-derived result overwrites the dead value's stale label"
        );
    }

    /// A failed dispatch (TypeError receiver) must leave dst's value AND
    /// label untouched — the error propagates before any write.
    #[test]
    fn table_dispatch_error_leaves_dst_label_untouched() {
        let mut core = parity_test_core();
        core.mutate_registers(|registers| {
            registers[0] = Value::Null;
            registers[2] = Value::Int(7);
        });
        core.set_register_label(2, Label::Internal).unwrap();
        let args = RegRange { start: 1, count: 0 };
        let outcome = core
            .dispatch_string_intrinsic_to_reg(&halted_module(), "trim", 0, args, 2)
            .expect("trim is a generated row of the String family");
        assert!(outcome.is_err(), "null receiver must TypeError");
        assert_eq!(core.read_reg(2).unwrap(), Value::Int(7));
        assert_eq!(core.get_register_label(2).unwrap(), &Label::Internal);
    }

    /// Unknown methods still decline (caller falls back to the legacy seam)
    /// and touch neither dst's value nor its label.
    #[test]
    fn table_dispatch_to_reg_declines_unknown_methods() {
        let mut core = parity_test_core();
        core.mutate_registers(|registers| {
            registers[0] = Value::str("abc");
        });
        core.set_register_label(2, Label::Confidential).unwrap();
        let args = RegRange { start: 1, count: 0 };
        assert!(
            core.dispatch_string_intrinsic_to_reg(&halted_module(), "noSuchMethod", 0, args, 2)
                .is_none(),
            "unknown method names must fall back to the legacy seam"
        );
        assert_eq!(core.get_register_label(2).unwrap(), &Label::Confidential);
    }

    /// The policy evaluator covers every declared `IfcPropagation` variant,
    /// including the ones the String family does not use yet (`JoinArgs`,
    /// `Constant`) and the `Custom` escape hatch (which yields `None`: the
    /// row's documented manual site owns irregular propagation).
    #[test]
    fn policy_evaluator_covers_every_declared_policy() {
        use crate::flow_lattice::LabelClass;
        let mut core = parity_test_core();
        core.mutate_registers(|registers| {
            registers[0] = Value::Int(1);
            registers[1] = Value::Int(2);
        });
        core.set_register_label(0, Label::Internal).unwrap();
        core.set_register_label(1, Label::Secret).unwrap();
        let args = RegRange { start: 0, count: 2 };
        let empty = RegRange { start: 0, count: 0 };
        let receiver = Label::Confidential;
        let eval = |core: &InterpreterCore, policy: &IfcPropagation, args: RegRange| {
            core.intrinsic_result_label(policy, &receiver, args)
                .expect("in-bounds registers")
        };
        assert_eq!(
            eval(&core, &IfcPropagation::PropagateReceiverLabel, args),
            Some(Label::Confidential)
        );
        assert_eq!(
            eval(&core, &IfcPropagation::JoinReceiverAndArgs, args),
            Some(Label::Secret),
            "join(Confidential receiver, Internal, Secret) = Secret"
        );
        assert_eq!(
            eval(&core, &IfcPropagation::JoinArgs, args),
            Some(Label::Secret),
            "JoinArgs ignores the receiver label"
        );
        assert_eq!(
            eval(&core, &IfcPropagation::JoinArgs, empty),
            Some(Label::Public),
            "empty arg range joins to Public (the join identity)"
        );
        assert_eq!(
            eval(&core, &IfcPropagation::Constant(LabelClass::Public), args),
            Some(Label::Public),
            "Constant ignores all inputs"
        );
        assert_eq!(
            eval(&core, &IfcPropagation::Custom("array_reduce_ifc"), args),
            None,
            "Custom policies are owned by their documented manual site"
        );
    }

    /// E4.T4 audit: every String-family row declares an auto-generated
    /// (non-Custom) policy, and the policy matches the row's data flow —
    /// arg-less methods propagate the receiver label; methods with arguments
    /// join receiver and args. Locks the family against a row regressing to
    /// hand-wired (or forgotten) propagation.
    #[test]
    fn string_family_ifc_policies_are_uniform_and_auto_generated() {
        use crate::intrinsics_table::Arity;
        let core = parity_test_core();
        let args = RegRange { start: 0, count: 0 };
        for row in string_prototype::ROWS {
            match &row.arity {
                Arity::Exact(0) => assert_eq!(
                    row.ifc,
                    IfcPropagation::PropagateReceiverLabel,
                    "{}: arg-less methods propagate the receiver label",
                    row.name
                ),
                _ => assert_eq!(
                    row.ifc,
                    IfcPropagation::JoinReceiverAndArgs,
                    "{}: methods with arguments join receiver and args",
                    row.name
                ),
            }
            assert!(
                core.intrinsic_result_label(&row.ifc, &Label::Public, args)
                    .expect("in-bounds registers")
                    .is_some(),
                "{}: a fully-generated family must auto-propagate (no Custom rows)",
                row.name
            );
        }
    }
}

// Relocated current-API memory-accounting tests (bd-n0sap partial fix ->
// unblocks bd-o4cbn.13.2). These exercise only the current InterpreterCore
// memory-accounting API (write_reg / alloc_* / set_object_property /
// recompute_estimated_memory_bytes / estimated_memory_bytes) and were trapped
// behind the `legacy_lib_tests_bd_2j7uk` opt-in gate purely by sharing `mod
// tests` with the then-not-yet-ported legacy tests. They were relocated here so
// they would run in default validation ahead of the full port; the legacy `mod
// tests` has since been fully ported and un-gated (bd-n0sap), so both modules
// now run under the default `cargo test`.
#[cfg(test)]
mod memory_accounting_tests {
    #[allow(unused_imports)]
    use super::*;
    #[allow(unused_imports)]
    use crate::baseline_interpreter::*;
    use proptest::prelude::*;
    use proptest::strategy::BoxedStrategy;

    fn test_quickjs_config() -> InterpreterConfig {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        config
    }

    #[derive(Clone, Debug)]
    enum H8MemoryValue {
        Undefined,
        Int(i64),
        Str(String),
    }

    impl H8MemoryValue {
        fn to_runtime_value(&self) -> Value {
            match self {
                Self::Undefined => Value::Undefined,
                Self::Int(value) => Value::Int(*value),
                Self::Str(value) => Value::str(value.clone()),
            }
        }
    }

    #[derive(Clone, Debug)]
    enum H8MemoryAccountingOp {
        WriteReg {
            reg: u32,
            value: H8MemoryValue,
        },
        SetRegisterLabel {
            reg: u32,
            name: String,
            level: u32,
        },
        AllocObject,
        SetProperty {
            object_slot: usize,
            key: String,
            value: H8MemoryValue,
        },
        RemoveProperty {
            object_slot: usize,
            key: String,
        },
        AllocForInIterator {
            keys: Vec<String>,
        },
        AllocForOfIterator {
            values: Vec<H8MemoryValue>,
            next_method: H8MemoryValue,
        },
        PushScope,
        BindCurrentScope {
            name: String,
            value: H8MemoryValue,
        },
        PopScope,
        AllocateClosure {
            function_index: u32,
        },
    }

    impl H8MemoryAccountingOp {
        fn apply(
            &self,
            core: &mut InterpreterCore,
            object_ids: &mut Vec<ObjectId>,
        ) -> Result<(), InterpreterError> {
            match self {
                Self::WriteReg { reg, value } => core.write_reg(*reg, value.to_runtime_value()),
                Self::SetRegisterLabel { reg, name, level } => core.set_register_label(
                    *reg,
                    Label::Custom {
                        name: name.clone(),
                        level: *level,
                    },
                ),
                Self::AllocObject => {
                    let id = core.alloc_object_with_prototype(None)?;
                    object_ids.push(id);
                    Ok(())
                }
                Self::SetProperty {
                    object_slot,
                    key,
                    value,
                } => {
                    let object_id = object_id_for_slot(core, object_ids, *object_slot)?;
                    core.set_object_property(object_id, key.clone(), value.to_runtime_value())
                }
                Self::RemoveProperty { object_slot, key } => {
                    let Some(object_id) = object_ids.get(*object_slot % object_ids.len().max(1))
                    else {
                        return Ok(());
                    };
                    core.remove_object_property(*object_id, key)?;
                    Ok(())
                }
                Self::AllocForInIterator { keys } => {
                    let object_id = object_id_for_slot(core, object_ids, 0)?;
                    core.alloc_iterator(RuntimeIteratorState::ForIn(RuntimeForInState {
                        object_id,
                        keys: keys
                            .iter()
                            .map(|key| JsString::from(key.as_str()))
                            .collect(),
                        next_index: 0,
                        deleted_keys: BTreeSet::new(),
                        done: false,
                        closed: false,
                        trace_index: 0,
                    }))?;
                    Ok(())
                }
                Self::AllocForOfIterator {
                    values,
                    next_method,
                } => {
                    core.alloc_iterator(RuntimeIteratorState::ForOf(Box::new(
                        RuntimeForOfState {
                            values: values.iter().map(H8MemoryValue::to_runtime_value).collect(),
                            next_index: 0,
                            array: None,
                            typed_array: None,
                            collection: None,
                            is_string: false,
                            iterator_receiver: None,
                            next_method: Some(next_method.to_runtime_value()),
                            timers_interval: None,
                            done: false,
                            closed: false,
                            return_called: false,
                            trace_index: 0,
                        },
                    )))?;
                    Ok(())
                }
                Self::PushScope => {
                    let previous_scope_bytes = core.scope_chain_memory_bytes();
                    core.scope_chain.push(core.config.max_scope_depth)?;
                    core.apply_scope_chain_memory_delta(previous_scope_bytes)?;
                    Ok(())
                }
                Self::BindCurrentScope { name, value } => {
                    let previous_scope_bytes = core.scope_chain_memory_bytes();
                    let previous_closure_bytes = core.closures_memory_bytes();
                    let previous_call_stack_bytes = core.call_stack_memory_bytes();
                    let replacement = value.to_runtime_value();
                    let binding = if let Some((_, binding)) = core.scope_chain.resolve(name) {
                        binding.clone()
                    } else {
                        let current = core.scope_chain.current_mut()?;
                        current.declare(name.clone(), BindingKind::Let);
                        current.get(name).cloned().ok_or_else(|| {
                            InterpreterError::InternalError {
                                details: format!("missing declared test binding {name}"),
                            }
                        })?
                    };
                    binding.set_state(replacement, true)?;
                    core.closures.refresh_cell(&binding.state);
                    core.apply_scope_closure_call_stack_memory_delta(
                        previous_scope_bytes,
                        previous_closure_bytes,
                        previous_call_stack_bytes,
                    )?;
                    Ok(())
                }
                Self::PopScope => {
                    if core.scope_chain.depth() > 1 {
                        let previous_scope_bytes = core.scope_chain_memory_bytes();
                        core.scope_chain.pop();
                        core.apply_scope_chain_memory_delta(previous_scope_bytes)?;
                    }
                    Ok(())
                }
                Self::AllocateClosure { function_index } => {
                    let previous_closure_bytes = core.closures_memory_bytes();
                    core.closures.push(ClosureValue {
                        function_index: *function_index,
                        captured_env: core.scope_chain.snapshot(),
                    });
                    core.apply_closures_memory_delta(previous_closure_bytes)?;
                    Ok(())
                }
            }
        }
    }

    fn object_id_for_slot(
        core: &mut InterpreterCore,
        object_ids: &mut Vec<ObjectId>,
        object_slot: usize,
    ) -> Result<ObjectId, InterpreterError> {
        if object_ids.is_empty() {
            let id = core.alloc_object_with_prototype(None)?;
            object_ids.push(id);
        }
        Ok(object_ids[object_slot % object_ids.len()])
    }

    // These sub-strategies are `.clone()`d across several `prop_oneof!` arms in
    // `h8_memory_accounting_op_strategy`, so they must be `Clone`. An opaque
    // `impl Strategy` return type is not `Clone`; `BoxedStrategy<T>` is.
    fn h8_memory_value_strategy() -> BoxedStrategy<H8MemoryValue> {
        prop_oneof![
            Just(H8MemoryValue::Undefined),
            (0_i64..4096).prop_map(H8MemoryValue::Int),
            "[a-z]{0,24}".prop_map(H8MemoryValue::Str),
        ]
        .boxed()
    }

    fn h8_memory_key_strategy() -> BoxedStrategy<String> {
        "[a-z][a-z0-9]{0,8}".prop_map(|value| value).boxed()
    }

    fn h8_memory_accounting_op_strategy() -> impl Strategy<Value = H8MemoryAccountingOp> {
        let value = h8_memory_value_strategy();
        let key = h8_memory_key_strategy();
        prop_oneof![
            (0_u32..16, value.clone())
                .prop_map(|(reg, value)| { H8MemoryAccountingOp::WriteReg { reg, value } }),
            (0_u32..16, "[a-z]{0,32}", 0_u32..16).prop_map(|(reg, name, level)| {
                H8MemoryAccountingOp::SetRegisterLabel { reg, name, level }
            }),
            Just(H8MemoryAccountingOp::AllocObject),
            (0_usize..32, key.clone(), value.clone()).prop_map(|(object_slot, key, value)| {
                H8MemoryAccountingOp::SetProperty {
                    object_slot,
                    key,
                    value,
                }
            }),
            (0_usize..32, key.clone()).prop_map(|(object_slot, key)| {
                H8MemoryAccountingOp::RemoveProperty { object_slot, key }
            }),
            prop::collection::vec(key.clone(), 0..6)
                .prop_map(|keys| H8MemoryAccountingOp::AllocForInIterator { keys }),
            (prop::collection::vec(value.clone(), 0..6), value.clone(),).prop_map(
                |(values, next_method)| H8MemoryAccountingOp::AllocForOfIterator {
                    values,
                    next_method,
                }
            ),
            Just(H8MemoryAccountingOp::PushScope),
            (key, value.clone()).prop_map(|(name, value)| {
                H8MemoryAccountingOp::BindCurrentScope { name, value }
            }),
            Just(H8MemoryAccountingOp::PopScope),
            (0_u32..64).prop_map(|function_index| H8MemoryAccountingOp::AllocateClosure {
                function_index,
            }),
        ]
    }

    #[test]
    fn loopback_net_retains_ifc_labels_in_socket_and_queued_data_bd_7qwej() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "loopback-ifc-accounting");
        let sender = core
            .construct_loopback_socket(true, Some(41_000), Label::Public)
            .expect("sender socket");
        let receiver = core
            .construct_loopback_socket(true, Some(41_000), Label::Public)
            .expect("receiver socket");
        core.loopback_sockets
            .get_mut(&sender)
            .expect("sender state")
            .peer = Some(receiver);
        core.loopback_sockets
            .get_mut(&receiver)
            .expect("receiver state")
            .peer = Some(sender);
        core.write_reg_with_label(0, Value::str("classified"), Label::Secret)
            .expect("secret chunk register");

        assert_eq!(
            core.loopback_socket_write(Value::Object(sender), RegRange { start: 0, count: 1 },)
                .expect("secret loopback write"),
            Value::Bool(true)
        );
        assert_eq!(core.loopback_socket_label(sender), Label::Secret);
        let task = core
            .pending_loopback_tasks
            .values()
            .next()
            .expect("queued data task");
        assert!(matches!(
            task,
            PendingLoopbackTask::Data {
                target,
                bytes,
                label: Label::Secret,
            } if *target == receiver && bytes == b"classified"
        ));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "loopback labels and queued bytes must be fully accounted"
        );
    }

    #[test]
    fn net_implicit_callbacks_publish_once_wrappers_bd_asw4m5() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "bd-asw4m5-net-wrappers");
        let callback = Value::Function(7);

        // Connect site: the callback registers as a stable once wrapper with
        // .listener identity, not a bare one-shot record.
        core.write_reg(0, Value::Int(41_000))
            .expect("port register");
        core.write_reg(1, callback.clone())
            .expect("connect callback");
        let client = core
            .connect_loopback_socket_with_tls(RegRange { start: 0, count: 2 }, false)
            .expect("loopback connect");
        let Value::Object(client) = client else {
            panic!("loopback connect must return the socket object");
        };
        let connect_records = core.event_listener_records_for(client, "connect");
        assert_eq!(connect_records.len(), 1, "connect registers one record");
        assert!(connect_records[0].once);
        let wrapper_property = core
            .event_once_wrapper_listener_property(&connect_records[0].listener)
            .expect("connect record is a stable once wrapper");
        assert_eq!(wrapper_property, callback, "wrapper .listener identity");

        // Listen site: same publication shape on the server lifecycle event.
        let server = core
            .construct_loopback_server(RegRange { start: 0, count: 0 })
            .expect("loopback server");
        let Value::Object(server_id) = server else {
            panic!("loopback server must return the server object");
        };
        core.write_reg(0, Value::Int(0)).expect("wildcard port");
        core.write_reg(1, callback.clone())
            .expect("listen callback");
        core.loopback_server_listen(Value::Object(server_id), RegRange { start: 0, count: 2 })
            .expect("loopback listen");
        let listen_records = core.event_listener_records_for(server_id, "listening");
        assert!(listen_records[0].once);
        let listen_property = core
            .event_once_wrapper_listener_property(&listen_records[0].listener)
            .expect("listen record is a stable once wrapper");
        assert_eq!(listen_property, callback, "wrapper .listener identity");

        // Close site: same publication shape, and the wrapper is live before
        // the scheduled ServerClose task fires.
        core.write_reg(1, callback.clone()).expect("close callback");
        core.loopback_server_close(Value::Object(server_id), RegRange { start: 0, count: 2 })
            .expect("loopback close");
        let close_records = core.event_listener_records_for(server_id, "close");
        assert_eq!(close_records.len(), 1, "close registers one record");
        assert!(close_records[0].once);
        let close_property = core
            .event_once_wrapper_listener_property(&close_records[0].listener)
            .expect("close record is a stable once wrapper");
        assert_eq!(close_property, callback, "wrapper .listener identity");
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "wrapper publication must stay fully memory-accounted"
        );
    }

    #[test]
    fn socket_end_completion_carrier_stays_outside_finish_listeners_bd_asw4m5() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "bd-asw4m5-end-carrier");
        let mut module = Ir3Module::new(
            ContentHash::compute(b"bd-asw4m5-end-carrier"),
            "bd_asw4m5_end_carrier.js",
        );
        // A minimal executable callback body: invocation success is proven by
        // the emission returning Ok with the carrier consumed.
        module.instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 42 },
            Ir3Instruction::Return { value: 0 },
        ];

        use crate::ir_contract::Ir3FunctionDesc;
        module.function_table.push(Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 2,
            name: Some("on_end".to_string()),
            is_generator: false,
            rest_param_index: None,
        });
        let sender = core
            .construct_loopback_socket(false, Some(41_000), Label::Public)
            .expect("sender socket");
        core.write_reg(0, Value::Function(0)).expect("end callback");
        core.loopback_socket_end(
            &module,
            Value::Object(sender),
            RegRange { start: 0, count: 1 },
        )
        .expect("socket end with completion callback");

        // The completion is a dedicated carrier: invisible to the finish
        // listener set, and consumed by the finish emission (a second end on
        // the already-ended socket cannot re-fire it).
        assert!(
            core.event_listener_records_for(sender, "finish").is_empty(),
            "socket.end(callback) must not register a finish listener"
        );
        assert_eq!(
            core.loopback_socket_end(
                &module,
                Value::Object(sender),
                RegRange { start: 0, count: 1 },
            )
            .expect("second end returns the socket"),
            Value::Object(sender),
            "double end must stay a no-op on the consumed carrier"
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "carrier publication and consumption must stay memory-accounted"
        );
    }

    fn loopback_write_atomicity_fixture(
        linked_peer: bool,
    ) -> (InterpreterCore, ObjectId, ObjectId, ObjectId) {
        let mut core = InterpreterCore::new(test_quickjs_config(), "bd-0hpr0-write-atomicity");
        let sender = core
            .construct_loopback_socket(true, Some(41_000), Label::Public)
            .expect("sender socket");
        let receiver = core
            .construct_loopback_socket(true, Some(41_000), Label::Public)
            .expect("receiver socket");
        if linked_peer {
            core.loopback_sockets
                .get_mut(&sender)
                .expect("sender state")
                .peer = Some(receiver);
            core.loopback_sockets
                .get_mut(&receiver)
                .expect("receiver state")
                .peer = Some(sender);
        }
        let chunk = core
            .alloc_buffer_from_bytes(b"classified")
            .expect("write Buffer");
        core.join_binary_storage_label(chunk, &Label::Secret)
            .expect("classified Buffer label");
        core.write_reg(0, Value::Object(chunk))
            .expect("write argument");
        (core, sender, receiver, chunk)
    }

    fn activate_exact_loopback_mirror_carrier(core: &mut InterpreterCore, object: ObjectId) {
        core.set_object_runtime_property(
            object,
            RuntimePropertyKey::String(JsString::from_code_units(&[0xD800])),
            Value::str("rollback-peak".repeat(512)),
        )
        .expect("exact-property rollback carrier");
        let properties = &core.heap[object.0 as usize].properties;
        assert_ne!(properties.exact_len(), properties.len());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn loopback_write_preflight_is_failure_atomic_at_exact_ceiling_bd_0hpr0() {
        for linked_peer in [false, true] {
            let (mut probe, probe_sender, _probe_receiver, _) =
                loopback_write_atomicity_fixture(linked_peer);
            probe.config.max_total_memory_bytes = u64::MAX;
            assert_eq!(
                probe
                    .loopback_socket_write(
                        Value::Object(probe_sender),
                        RegRange { start: 0, count: 1 },
                    )
                    .expect("unbounded write probe"),
                Value::Bool(true)
            );
            let exact_ceiling = probe.estimated_memory_bytes();
            let probe_registration = probe.pending_loopback_tasks.keys().next().copied();
            assert_eq!(
                exact_ceiling,
                probe.recompute_estimated_memory_bytes(),
                "probe accounting must be exact"
            );

            let (mut core, sender, receiver, chunk) = loopback_write_atomicity_fixture(linked_peer);
            let baseline = core.estimated_memory_bytes();
            let baseline_receiver = core.loopback_sockets[&receiver].clone();
            core.config.max_total_memory_bytes = exact_ceiling.saturating_sub(1);
            let error = core
                .loopback_socket_write(Value::Object(sender), RegRange { start: 0, count: 1 })
                .expect_err("one byte below the projected write must refuse");
            assert!(matches!(
                error,
                InterpreterError::MemoryBudgetExceeded {
                    requested_bytes,
                    ..
                } if requested_bytes == exact_ceiling
            ));
            let sender_state = &core.loopback_sockets[&sender];
            assert_eq!(sender_state.lifecycle_label, Label::Public);
            assert_eq!(sender_state.bytes_written, 0);
            assert!(sender_state.pending_outbound.is_empty());
            assert_eq!(
                core.loopback_sockets[&receiver].lifecycle_label,
                baseline_receiver.lifecycle_label
            );
            assert_eq!(
                core.loopback_sockets[&receiver].bytes_read,
                baseline_receiver.bytes_read
            );
            assert!(core.pending_loopback_tasks.is_empty());
            assert!(!core.event_loop.has_pending_work());
            assert_eq!(
                core.fs_object_property(&Value::Object(sender), "bytesWritten"),
                Some(Value::Int(0))
            );
            assert_eq!(core.binary_storage_label(chunk), Label::Secret);
            assert_eq!(core.estimated_memory_bytes(), baseline);
            assert_eq!(baseline, core.recompute_estimated_memory_bytes());

            core.config.max_total_memory_bytes = exact_ceiling;
            assert_eq!(
                core.loopback_socket_write(Value::Object(sender), RegRange { start: 0, count: 1 },)
                    .expect("exact projected write ceiling"),
                Value::Bool(true)
            );
            let sender_state = &core.loopback_sockets[&sender];
            assert_eq!(sender_state.lifecycle_label, Label::Secret);
            assert_eq!(sender_state.bytes_written, b"classified".len() as u64);
            assert_eq!(
                core.fs_object_property(&Value::Object(sender), "bytesWritten"),
                Some(Value::Int(b"classified".len() as i64))
            );
            assert_eq!(
                core.pending_loopback_tasks.keys().next().copied(),
                probe_registration,
                "a refused preflight must not consume a registration sequence"
            );
            if linked_peer {
                assert!(sender_state.pending_outbound.is_empty());
                assert!(matches!(
                    core.pending_loopback_tasks.values().next(),
                    Some(PendingLoopbackTask::Data {
                        target,
                        bytes,
                        label: Label::Secret,
                    }) if *target == receiver && bytes == b"classified"
                ));
            } else {
                assert!(core.pending_loopback_tasks.is_empty());
                assert!(matches!(
                    sender_state.pending_outbound.front(),
                    Some(LoopbackBufferedData {
                        bytes,
                        label: Label::Secret,
                    }) if bytes == b"classified"
                ));
            }
            assert_eq!(core.estimated_memory_bytes(), exact_ceiling);
            assert_eq!(exact_ceiling, core.recompute_estimated_memory_bytes());
        }
    }

    #[test]
    fn loopback_write_after_end_preflight_is_failure_atomic_bd_0hpr0() {
        let (mut probe, probe_sender, _probe_receiver, _) = loopback_write_atomicity_fixture(false);
        probe
            .loopback_sockets
            .get_mut(&probe_sender)
            .expect("probe sender state")
            .local_ended = true;
        probe.config.max_total_memory_bytes = u64::MAX;
        assert_eq!(
            probe
                .loopback_socket_write(
                    Value::Object(probe_sender),
                    RegRange { start: 0, count: 1 },
                )
                .expect("unbounded write-after-end probe"),
            Value::Bool(false)
        );
        let exact_ceiling = probe.estimated_memory_bytes();
        let probe_registration = *probe
            .pending_loopback_tasks
            .keys()
            .next()
            .expect("write-after-end error registration");
        assert!(matches!(
            probe.pending_loopback_tasks.values().next(),
            Some(PendingLoopbackTask::Error {
                target,
                code,
                label: Label::Secret,
                close_after: false,
            }) if *target == probe_sender && code == "ERR_STREAM_WRITE_AFTER_END"
        ));
        assert_eq!(exact_ceiling, probe.recompute_estimated_memory_bytes());

        let (mut core, sender, _receiver, chunk) = loopback_write_atomicity_fixture(false);
        core.loopback_sockets
            .get_mut(&sender)
            .expect("sender state")
            .local_ended = true;
        let baseline = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = exact_ceiling.saturating_sub(1);
        let error = core
            .loopback_socket_write(Value::Object(sender), RegRange { start: 0, count: 1 })
            .expect_err("one byte below the error-task projection must refuse");
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded {
                requested_bytes,
                ..
            } if requested_bytes == exact_ceiling
        ));
        let state = &core.loopback_sockets[&sender];
        assert_eq!(state.lifecycle_label, Label::Public);
        assert_eq!(state.bytes_written, 0);
        assert!(state.pending_outbound.is_empty());
        assert!(core.pending_loopback_tasks.is_empty());
        assert!(!core.event_loop.has_pending_work());
        assert_eq!(
            core.fs_object_property(&Value::Object(sender), "bytesWritten"),
            Some(Value::Int(0))
        );
        assert_eq!(core.binary_storage_label(chunk), Label::Secret);
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert_eq!(baseline, core.recompute_estimated_memory_bytes());

        core.config.max_total_memory_bytes = exact_ceiling;
        assert_eq!(
            core.loopback_socket_write(Value::Object(sender), RegRange { start: 0, count: 1 })
                .expect("exact write-after-end task ceiling"),
            Value::Bool(false)
        );
        assert_eq!(core.loopback_socket_label(sender), Label::Secret);
        assert_eq!(core.loopback_sockets[&sender].bytes_written, 0);
        assert_eq!(
            core.pending_loopback_tasks.keys().next().copied(),
            Some(probe_registration)
        );
        assert_eq!(core.estimated_memory_bytes(), exact_ceiling);
        assert_eq!(exact_ceiling, core.recompute_estimated_memory_bytes());
    }

    #[test]
    fn loopback_write_late_mirror_refusal_rolls_back_task_bd_0hpr0() {
        let (mut probe, probe_sender, _probe_receiver, _) = loopback_write_atomicity_fixture(true);
        activate_exact_loopback_mirror_carrier(&mut probe, probe_sender);
        probe.config.max_total_memory_bytes = u64::MAX;
        probe
            .loopback_socket_write(Value::Object(probe_sender), RegRange { start: 0, count: 1 })
            .expect("unbounded exact-carrier write probe");
        let final_ceiling = probe.estimated_memory_bytes();
        let probe_registration = *probe
            .pending_loopback_tasks
            .keys()
            .next()
            .expect("probe data registration");
        assert_eq!(final_ceiling, probe.recompute_estimated_memory_bytes());

        let (mut core, sender, receiver, _) = loopback_write_atomicity_fixture(true);
        activate_exact_loopback_mirror_carrier(&mut core, sender);
        let baseline = core.estimated_memory_bytes();
        let heap_before = serde_json::to_string(&core.heap[sender.0 as usize])
            .expect("serialize exact socket carrier");
        core.config.max_total_memory_bytes = final_ceiling;
        let error = core
            .loopback_socket_write(Value::Object(sender), RegRange { start: 0, count: 1 })
            .expect_err("heap-mirror clone peak must refuse after task admission");
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded {
                requested_bytes,
                ..
            } if requested_bytes > final_ceiling
        ));
        let state = &core.loopback_sockets[&sender];
        assert_eq!(state.lifecycle_label, Label::Public);
        assert_eq!(state.bytes_written, 0);
        assert!(state.pending_outbound.is_empty());
        assert!(core.pending_loopback_tasks.is_empty());
        assert!(!core.event_loop.has_pending_work());
        assert_eq!(
            core.fs_object_property(&Value::Object(sender), "bytesWritten"),
            Some(Value::Int(0))
        );
        assert_eq!(
            serde_json::to_string(&core.heap[sender.0 as usize])
                .expect("serialize rolled-back socket carrier"),
            heap_before
        );
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert_eq!(baseline, core.recompute_estimated_memory_bytes());

        core.config.max_total_memory_bytes = u64::MAX;
        core.loopback_socket_write(Value::Object(sender), RegRange { start: 0, count: 1 })
            .expect("retry after exact-carrier refusal");
        assert_eq!(
            core.pending_loopback_tasks.keys().next().copied(),
            Some(probe_registration),
            "late rollback must restore the scheduler registration sequence"
        );
        assert!(matches!(
            core.pending_loopback_tasks.values().next(),
            Some(PendingLoopbackTask::Data {
                target,
                label: Label::Secret,
                ..
            }) if *target == receiver
        ));
        assert_eq!(core.estimated_memory_bytes(), final_ceiling);
        assert_eq!(final_ceiling, core.recompute_estimated_memory_bytes());
    }

    fn loopback_listen_atomicity_fixture() -> (InterpreterCore, ObjectId) {
        let mut core = InterpreterCore::new(test_quickjs_config(), "bd-0hpr0-listen-atomicity");
        let Value::Object(server) = core
            .construct_loopback_server(RegRange { start: 0, count: 0 })
            .expect("loopback server")
        else {
            panic!("expected loopback server object")
        };
        core.write_reg(0, Value::Int(42_360)).expect("listen port");
        core.write_reg_with_label(1, Value::Closure(7), Label::Secret)
            .expect("classified listen callback");
        (core, server)
    }

    #[test]
    fn loopback_listen_preflight_is_failure_atomic_at_exact_ceiling_bd_0hpr0() {
        let listen_args = RegRange { start: 0, count: 2 };
        let (mut probe, probe_server) = loopback_listen_atomicity_fixture();
        probe.config.max_total_memory_bytes = u64::MAX;
        probe
            .loopback_server_listen(Value::Object(probe_server), listen_args)
            .expect("unbounded listen probe");
        let exact_ceiling = probe.estimated_memory_bytes();
        let probe_registration = *probe
            .pending_loopback_tasks
            .keys()
            .next()
            .expect("listening task registration");
        assert_eq!(exact_ceiling, probe.recompute_estimated_memory_bytes());

        let (mut core, server) = loopback_listen_atomicity_fixture();
        let baseline = core.estimated_memory_bytes();
        let baseline_port_cursor = core.next_loopback_port;
        let baseline_generation = core.next_loopback_listener_generation;
        core.config.max_total_memory_bytes = exact_ceiling.saturating_sub(1);
        let error = core
            .loopback_server_listen(Value::Object(server), listen_args)
            .expect_err("one byte below the projected listen must refuse");
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded {
                requested_bytes,
                ..
            } if requested_bytes == exact_ceiling
        ));
        let state = &core.loopback_servers[&server];
        assert!(!state.listening);
        assert_eq!(state.port, None);
        assert_eq!(state.generation, 0);
        assert_eq!(state.lifecycle_label, Label::Public);
        assert!(core.loopback_ports.is_empty());
        assert!(core.pending_loopback_tasks.is_empty());
        assert!(!core.event_loop.has_pending_work());
        assert!(
            core.event_listener_records_for(server, "listening")
                .is_empty()
        );
        assert_eq!(
            core.fs_object_property(&Value::Object(server), "listening"),
            Some(Value::Bool(false))
        );
        assert_eq!(core.next_loopback_port, baseline_port_cursor);
        assert_eq!(core.next_loopback_listener_generation, baseline_generation);
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert_eq!(baseline, core.recompute_estimated_memory_bytes());

        core.config.max_total_memory_bytes = exact_ceiling;
        assert_eq!(
            core.loopback_server_listen(Value::Object(server), listen_args)
                .expect("exact projected listen ceiling"),
            Value::Object(server)
        );
        let state = &core.loopback_servers[&server];
        assert!(state.listening);
        assert_eq!(state.port, Some(42_360));
        assert_eq!(state.generation, baseline_generation);
        assert_eq!(state.lifecycle_label, Label::Secret);
        assert_eq!(
            core.loopback_ports.get(&42_360),
            Some(&LoopbackPortState::Live {
                server,
                generation: baseline_generation,
            })
        );
        assert_eq!(
            core.pending_loopback_tasks.keys().next().copied(),
            Some(probe_registration),
            "a refused preflight must not consume a registration sequence"
        );
        assert_eq!(
            core.event_listener_records_for(server, "listening").len(),
            1
        );
        assert_eq!(
            core.fs_object_property(&Value::Object(server), "listening"),
            Some(Value::Bool(true))
        );
        assert_eq!(core.estimated_memory_bytes(), exact_ceiling);
        assert_eq!(exact_ceiling, core.recompute_estimated_memory_bytes());
    }

    #[test]
    fn loopback_listen_late_mirror_refusal_rolls_back_task_and_listener_bd_0hpr0() {
        let listen_args = RegRange { start: 0, count: 2 };
        let (mut probe, probe_server) = loopback_listen_atomicity_fixture();
        activate_exact_loopback_mirror_carrier(&mut probe, probe_server);
        probe.config.max_total_memory_bytes = u64::MAX;
        probe
            .loopback_server_listen(Value::Object(probe_server), listen_args)
            .expect("unbounded exact-carrier listen probe");
        let final_ceiling = probe.estimated_memory_bytes();
        let probe_registration = *probe
            .pending_loopback_tasks
            .keys()
            .next()
            .expect("probe listening registration");
        assert_eq!(final_ceiling, probe.recompute_estimated_memory_bytes());

        let (mut core, server) = loopback_listen_atomicity_fixture();
        activate_exact_loopback_mirror_carrier(&mut core, server);
        let baseline = core.estimated_memory_bytes();
        let baseline_port_cursor = core.next_loopback_port;
        let baseline_generation = core.next_loopback_listener_generation;
        let heap_before = serde_json::to_string(&core.heap[server.0 as usize])
            .expect("serialize exact server carrier");
        core.config.max_total_memory_bytes = final_ceiling;
        let error = core
            .loopback_server_listen(Value::Object(server), listen_args)
            .expect_err("heap-mirror clone peak must refuse after listen admission");
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded {
                requested_bytes,
                ..
            } if requested_bytes > final_ceiling
        ));
        let state = &core.loopback_servers[&server];
        assert!(!state.listening);
        assert_eq!(state.port, None);
        assert_eq!(state.generation, 0);
        assert_eq!(state.lifecycle_label, Label::Public);
        assert!(core.loopback_ports.is_empty());
        assert!(core.pending_loopback_tasks.is_empty());
        assert!(!core.event_loop.has_pending_work());
        assert!(
            core.event_listener_records_for(server, "listening")
                .is_empty()
        );
        assert_eq!(
            core.fs_object_property(&Value::Object(server), "listening"),
            Some(Value::Bool(false))
        );
        assert_eq!(
            serde_json::to_string(&core.heap[server.0 as usize])
                .expect("serialize rolled-back server carrier"),
            heap_before
        );
        assert_eq!(core.next_loopback_port, baseline_port_cursor);
        assert_eq!(core.next_loopback_listener_generation, baseline_generation);
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert_eq!(baseline, core.recompute_estimated_memory_bytes());

        core.config.max_total_memory_bytes = u64::MAX;
        core.loopback_server_listen(Value::Object(server), listen_args)
            .expect("retry after exact-carrier refusal");
        assert_eq!(
            core.pending_loopback_tasks.keys().next().copied(),
            Some(probe_registration),
            "late rollback must restore the scheduler registration sequence"
        );
        assert_eq!(
            core.event_listener_records_for(server, "listening").len(),
            1
        );
        assert_eq!(core.estimated_memory_bytes(), final_ceiling);
        assert_eq!(final_ceiling, core.recompute_estimated_memory_bytes());
    }

    #[test]
    fn loopback_listen_preserves_numeric_backlog_position_bd_0hpr0() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "bd-0hpr0-listen-backlog");
        let Value::Object(server) = core
            .construct_loopback_server(RegRange { start: 0, count: 0 })
            .expect("loopback server")
        else {
            panic!("expected loopback server object")
        };
        core.write_reg(0, Value::Int(42_361)).expect("listen port");
        core.write_reg(1, Value::Int(128)).expect("listen backlog");
        core.write_reg_with_label(2, Value::Closure(7), Label::Secret)
            .expect("classified listen callback");

        assert_eq!(
            core.loopback_server_listen(Value::Object(server), RegRange { start: 0, count: 3 },)
                .expect("numeric backlog must not be parsed as a host"),
            Value::Object(server)
        );
        let state = &core.loopback_servers[&server];
        assert!(state.listening);
        assert_eq!(state.address, "127.0.0.1");
        assert_eq!(state.port, Some(42_361));
        assert_eq!(state.lifecycle_label, Label::Secret);
        assert_eq!(
            core.event_listener_records_for(server, "listening").len(),
            1
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn loopback_listen_rejects_invalid_ports_without_ephemeral_fallback_bd_0hpr0() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "bd-0hpr0-invalid-port");
        let Value::Object(server) = core
            .construct_loopback_server(RegRange { start: 0, count: 0 })
            .expect("loopback server")
        else {
            panic!("expected loopback server object")
        };
        let invalid_options = core
            .alloc_object_with_properties(&[("port", Value::Bool(false))])
            .expect("invalid listen options");
        let invalid_ports = [
            Value::Int(-1),
            Value::Int(65_536),
            Value::Float(Float64::new(f64::NAN)),
            Value::Float(Float64::new(f64::INFINITY)),
            Value::Float(Float64::new(1.5)),
            Value::str(""),
            Value::str("not-a-port"),
            Value::str("12.5"),
            Value::Bool(false),
            Value::Null,
            Value::BigInt(Arc::from("42360")),
            Value::Object(invalid_options),
        ];

        for candidate in invalid_ports {
            core.write_reg(0, candidate).expect("invalid port argument");
            let baseline = core.estimated_memory_bytes();
            let baseline_port_cursor = core.next_loopback_port;
            let baseline_generation = core.next_loopback_listener_generation;
            let error = core
                .loopback_server_listen(Value::Object(server), RegRange { start: 0, count: 1 })
                .expect_err("invalid port must not select an ephemeral listener");
            assert!(matches!(error, InterpreterError::RangeError { .. }));
            let state = &core.loopback_servers[&server];
            assert!(!state.listening);
            assert_eq!(state.port, None);
            assert_eq!(state.generation, 0);
            assert_eq!(state.lifecycle_label, Label::Public);
            assert!(core.loopback_ports.is_empty());
            assert!(core.pending_loopback_tasks.is_empty());
            assert!(
                core.event_listener_records_for(server, "listening")
                    .is_empty()
            );
            assert_eq!(core.next_loopback_port, baseline_port_cursor);
            assert_eq!(core.next_loopback_listener_generation, baseline_generation);
            assert_eq!(core.estimated_memory_bytes(), baseline);
            assert_eq!(baseline, core.recompute_estimated_memory_bytes());
        }
        assert_eq!(
            core.loopback_listen_port_from_value(&Value::Undefined),
            Ok(0)
        );
        assert_eq!(
            core.loopback_listen_port_from_value(&Value::str("65535")),
            Ok(65_535)
        );
    }

    #[test]
    fn loopback_reset_cancels_sentinel_io_registrations_bd_7qwej() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "loopback-reset-accounting");
        let socket = core
            .construct_loopback_socket(true, Some(41_000), Label::Public)
            .expect("loopback socket");
        core.schedule_loopback_task(PendingLoopbackTask::Data {
            target: socket,
            bytes: b"orphan-candidate".to_vec(),
            label: Label::Public,
        })
        .expect("queued I/O-completion task");
        let registration = *core
            .pending_loopback_tasks
            .keys()
            .next()
            .expect("sentinel registration");

        core.clear_loopback_execution_state();

        assert!(core.pending_loopback_tasks.is_empty());
        assert!(core.event_loop.cancel_registration(registration).is_none());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "reset must release both side-table and event-loop ownership"
        );
    }

    #[test]
    fn http_known_closed_port_is_refused_without_external_capability_bd_d0n7u() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "http-known-closed");
        let server = match core
            .construct_http_server(RegRange { start: 0, count: 0 })
            .expect("HTTP server")
        {
            Value::Object(server) => server,
            other => panic!("expected server object, got {other:?}"),
        };
        core.write_reg(0, Value::Int(42_321)).expect("port");
        core.write_reg(1, Value::str("127.0.0.1")).expect("host");
        core.loopback_server_listen(Value::Object(server), RegRange { start: 0, count: 2 })
            .expect("listen");
        let generation = core.loopback_servers[&server].generation;
        core.loopback_server_close(Value::Object(server), RegRange { start: 2, count: 0 })
            .expect("close");
        assert_eq!(
            core.loopback_ports.get(&42_321),
            Some(&LoopbackPortState::Closed { generation })
        );

        let options = core
            .alloc_object_with_properties(&[
                ("host", Value::str("127.0.0.1")),
                ("port", Value::Int(42_321)),
                ("path", Value::str("/known-internal")),
            ])
            .expect("request options");
        core.write_reg(3, Value::Object(options)).expect("options");
        let request = core
            .construct_http_client_request(RegRange { start: 3, count: 1 }, true)
            .expect("known-closed request needs no NetworkEgress grant");
        let Value::Object(request) = request else {
            panic!("expected request object")
        };
        assert!(core.pending_http_tasks.values().any(|task| matches!(
            task,
            PendingHttpTask::ClientError {
                request: queued,
                code,
                ..
            } if *queued == request && code == "ECONNREFUSED"
        )));
        assert!(!core.pending_http_tasks.values().any(|task| matches!(
            task,
            PendingHttpTask::DispatchRequest { request: queued, .. } if *queued == request
        )));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn http_external_transport_and_host_framing_are_independent_bd_d0n7u() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "http-external-transport");
        core.write_reg(0, Value::str("http://example.test:8080/plain"))
            .expect("plain URL");
        let mut plain = core
            .resolve_http_request(RegRange { start: 0, count: 1 }, true)
            .expect("plain external request");
        assert!(!plain.use_tls);
        assert!(!plain.internal_loopback_candidate);
        assert!(InterpreterCore::http_effect_headers(&plain.headers).is_empty());

        plain.headers.insert(
            "x-trace".to_string(),
            HttpHeaderValue {
                original_name: "X-Trace".to_string(),
                array_values: None,
                value: "one".to_string(),
            },
        );
        assert_eq!(
            InterpreterCore::http_effect_headers(&plain.headers),
            vec![("X-Trace".to_string(), "one".to_string())]
        );

        core.write_reg(0, Value::str("https://example.test/secure"))
            .expect("TLS URL");
        let tls = core
            .resolve_http_request_for_protocol(RegRange { start: 0, count: 1 }, true, true)
            .expect("TLS external request");
        assert!(tls.use_tls);
        assert!(!tls.internal_loopback_candidate);
        assert_eq!(tls.port, 443);
        assert!(
            core.resolve_http_request(RegRange { start: 0, count: 1 }, true)
                .is_err()
        );
    }

    #[test]
    fn http_header_arrays_and_body_ceiling_are_bounded_atomically_bd_d0n7u() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "http-bounds");
        let array = core
            .alloc_array_from_values(&[Value::str("a"), Value::str("b")])
            .expect("header array");
        assert_eq!(
            core.http_header_value_from_value(&Value::Object(array)),
            Ok((
                "a, b".to_string(),
                Some(vec!["a".to_string(), "b".to_string()])
            ))
        );

        let options = core
            .alloc_object_with_properties(&[
                ("host", Value::str("127.0.0.1")),
                ("port", Value::Int(42_322)),
                ("path", Value::str("/bounded")),
            ])
            .expect("request options");
        core.write_reg(0, Value::Object(options)).expect("options");
        let Value::Object(request) = core
            .construct_http_client_request(RegRange { start: 0, count: 1 }, false)
            .expect("client request")
        else {
            panic!("expected request object")
        };
        core.write_reg(1, Value::str("x".repeat(MAX_HTTP_BODY_BYTES + 1)))
            .expect("oversize chunk");
        let before = core.estimated_memory_bytes();
        let error = core
            .http_client_write(
                Some(Value::Object(request)),
                RegRange { start: 1, count: 1 },
                None,
            )
            .expect_err("body ceiling");
        assert!(matches!(error, InterpreterError::RangeError { .. }));
        assert!(core.http_client_requests[&request].body.is_empty());
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(before, core.recompute_estimated_memory_bytes());

        let oversized_header_bytes = vec![b'h'; MAX_HTTP_HEADER_VALUE_BYTES + 1];
        let oversized_header_buffer = core
            .alloc_buffer_from_bytes(&oversized_header_bytes)
            .expect("oversized header Buffer");
        core.write_reg(2, Value::str("X-Oversized"))
            .expect("header name");
        core.write_reg(3, Value::Object(oversized_header_buffer))
            .expect("header value");
        let before_header = core.estimated_memory_bytes();
        let before_work = core.instructions_executed;
        let error = core
            .http_set_header(
                Some(Value::Object(request)),
                RegRange { start: 2, count: 2 },
                true,
                None,
            )
            .expect_err("Buffer header coercion must stay outside the bounded subset");
        assert!(matches!(error, InterpreterError::TypeError { .. }));
        assert!(
            !core.http_client_requests[&request]
                .headers
                .contains_key("x-oversized")
        );
        assert_eq!(core.instructions_executed, before_work);
        assert_eq!(core.estimated_memory_bytes(), before_header);
        assert_eq!(before_header, core.recompute_estimated_memory_bytes());
    }

    #[test]
    fn http_reset_clears_all_side_tables_but_not_generation_nonce_bd_d0n7u() {
        let mut core = InterpreterCore::new(test_quickjs_config(), "http-reset");
        let server = match core
            .construct_http_server(RegRange { start: 0, count: 0 })
            .expect("HTTP server")
        {
            Value::Object(server) => server,
            other => panic!("expected server object, got {other:?}"),
        };
        core.write_reg(0, Value::Int(42_323)).expect("port");
        core.loopback_server_listen(Value::Object(server), RegRange { start: 0, count: 1 })
            .expect("listen");
        let next_generation = core.next_loopback_listener_generation;
        core.clear_http_execution_state();
        core.clear_loopback_execution_state();
        assert!(core.http_servers.is_empty());
        assert!(core.http_client_requests.is_empty());
        assert!(core.http_incoming_messages.is_empty());
        assert!(core.http_server_responses.is_empty());
        assert!(core.pending_http_tasks.is_empty());
        assert!(core.loopback_ports.is_empty());
        assert_eq!(core.next_loopback_listener_generation, next_generation);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        #[test]
        fn incremental_memory_estimate_matches_eager(
            ops in prop::collection::vec(h8_memory_accounting_op_strategy(), 0..=256),
        ) {
            let mut config = test_quickjs_config();
            config.max_heap_objects = 10_000;
            config.max_total_memory_bytes = 256 * 1024 * 1024;
            config.max_scope_depth = 1024;
            let mut core = InterpreterCore::new(config, "h8-memory-proptest");
            let mut object_ids = Vec::new();

            for (index, op) in ops.iter().enumerate() {
                let result = op.apply(&mut core, &mut object_ids);
                prop_assert!(
                    result.is_ok(),
                    "memory accounting op {} failed unexpectedly: {:?}; error={:?}",
                    index,
                    op,
                    result,
                );
                let eager = core.recompute_estimated_memory_bytes();
                let incremental = core.estimated_memory_bytes();
                prop_assert_eq!(
                    incremental,
                    eager,
                    "incremental memory estimate drift after op {}: {:?}",
                    index,
                    op,
                );
            }
        }
    }
}

#[cfg(test)]
mod object_copy_runtime_regression {
    #[allow(unused_imports)]
    use super::*;
    #[allow(unused_imports)]
    use crate::baseline_interpreter::*;

    /// Same grants as the shared `test_interpreter` fixture: object
    /// allocation needs HeapAllocate, execution needs VmDispatch.
    fn copy_config() -> InterpreterConfig {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities.extend([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        config
    }

    #[test]
    fn copy_preserves_stored_property_labels() {
        let mut core = InterpreterCore::new(copy_config(), "copy-property-label");
        let source = core.alloc_object_with_prototype(None).unwrap();
        let target = core.alloc_object_with_prototype(None).unwrap();
        let key = RuntimePropertyKey::String("secret".into());
        core.set_object_runtime_property(source, key.clone(), Value::Int(7))
            .unwrap();
        core.set_own_runtime_property_label(source, &key, &Label::Secret)
            .unwrap();
        core.copy_data_properties(None, target, Value::Object(source), &BTreeSet::new(), false)
            .unwrap();
        assert_eq!(
            core.own_stored_runtime_property_label(target, &key),
            Label::Secret
        );
        assert_eq!(
            core.heap[target.0 as usize].own_runtime_property_value(&key),
            Some(Value::Int(7))
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn excluded_property_is_not_copied_or_read() {
        let mut core = InterpreterCore::new(copy_config(), "copy-excluded-accessor");
        let source = core.alloc_object_with_prototype(None).unwrap();
        let target = core.alloc_object_with_prototype(None).unwrap();
        let key = RuntimePropertyKey::String("excluded".into());
        // Without exclusion this needs a real module-backed invocation and
        // fails; no fabricated accessor result is installed in the test.
        core.set_object_runtime_property(
            source,
            key.clone(),
            Value::Accessor {
                get: Some(Arc::new(Value::Function(u32::MAX))),
                set: None,
            },
        )
        .unwrap();
        core.copy_data_properties(
            None,
            target,
            Value::Object(source),
            &BTreeSet::from([key.clone()]),
            false,
        )
        .unwrap();
        assert!(!core.heap[target.0 as usize].contains_own_runtime_property(&key));
    }

    #[test]
    fn native_copy_charges_work_and_stops_at_budget() {
        let mut config = copy_config();
        config.instruction_budget = 1;
        let mut core = InterpreterCore::new(config, "copy-instruction-budget");
        let target = core.alloc_object_with_prototype(None).unwrap();
        let result =
            core.copy_data_properties(None, target, Value::str("abc"), &BTreeSet::new(), false);
        assert!(matches!(
            result,
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(core.instructions_executed, 1);
        assert!(core.heap[target.0 as usize].properties.contains_key("0"));
        assert!(!core.heap[target.0 as usize].properties.contains_key("1"));
    }
}

/// bd-9vouw.167: what a pending async call holds, on both lanes.
#[cfg(test)]
mod pending_async_register_cost_bd_9vouw_167 {
    #[allow(unused_imports)]
    use super::*;
    use crate::ast::ParseGoal;
    #[allow(unused_imports)]
    use crate::baseline_interpreter::*;
    use crate::ir_contract::Ir0Module;
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    pub(super) fn module_for(source: &str) -> Ir3Module {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "pending.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("source parses");
        lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "pending.js"),
            &LoweringContext::new("pending-trace", "pending-decision", "pending-policy"),
        )
        .expect("source lowers")
        .ir3
    }

    /// The estimate after `n` async calls parked on a promise that never
    /// settles, checked against the full walk.
    fn parked_estimate(config: &InterpreterConfig, n: usize) -> u64 {
        let module = module_for(&format!(
            "var never = new Promise(function () {{}}); var ps = [];\n\
             async function wait(i) {{ var a = i, b = 'k' + i; await never; return a + b.length; }}\n\
             for (var i = 0; i < {n}; i++) ps.push(wait(i));\n\
             ps.length;"
        ));
        let mut config = config.clone();
        config.instruction_budget = 1_000_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "pending");
        let result = core.execute(&module).expect("the calls park");
        assert_eq!(result.value, Value::Int(n as i64));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "estimate after {n} parked calls"
        );
        core.estimated_memory_bytes()
    }

    /// A parked async call held three register windows: its isolated
    /// activation's file (the wrapper's window and its own) and the copy of
    /// its window it saved at the await, about 55 KB on the deterministic
    /// lane and 885 KB on the throughput lane. It now holds its live
    /// registers: each extra pending call costs less than 8 KiB on either.
    #[test]
    fn a_pending_async_call_holds_its_live_registers() {
        for (lane, config) in [
            ("deterministic", InterpreterConfig::quickjs_defaults()),
            ("throughput", InterpreterConfig::v8_defaults()),
        ] {
            let ten = parked_estimate(&config, 10);
            let twenty = parked_estimate(&config, 20);
            let per_call = (twenty - ten) / 10;
            eprintln!("bd-9vouw.167 {lane}: {per_call} bytes per pending async call");
            assert!(
                per_call < 8 * 1024,
                "{lane}: a pending async call costs {per_call} bytes"
            );
        }
    }
}

/// bd-9vouw.497: a call fills reused argument vectors, and the call stack
/// measures its top frame at most once between changes.
#[cfg(test)]
mod call_setup_reuse_bd_9vouw_497 {
    use super::pending_async_register_cost_bd_9vouw_167::module_for;
    #[allow(unused_imports)]
    use super::*;
    #[allow(unused_imports)]
    use crate::baseline_interpreter::*;

    fn run(source: &str) -> (InterpreterCore, Value) {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "call-setup-reuse");
        let value = core
            .execute(&module_for(source))
            .expect("the program runs")
            .value;
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        (core, value)
    }

    /// Calls and method calls with no, fewer, more, rest and 70 arguments;
    /// a 70-argument call drops its vectors and the next call keeps new ones.
    /// Node v22.2.0 and Bun 1.4.3 print the value, as did the n66 frankenctl.
    #[test]
    fn calls_reuse_their_argument_vectors() {
        let wide_arguments = (0..70)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let wide_parameters = (0..70).map(|i| format!("p{i}")).collect::<Vec<_>>();
        let source = format!(
            "function zero() {{ return 0; }}\n\
             function one(a) {{ return a; }}\n\
             function three(a, b, c) {{ return a + b + c; }}\n\
             function fewer(a, b, c) {{ return String(c) + String(a); }}\n\
             function more(a) {{ return a + arguments.length; }}\n\
             function rest(a, ...r) {{ return a + r.length * 10; }}\n\
             const o = {{ m(a, b) {{ return a * b; }} }};\n\
             function wide({}) {{ return {}; }}\n\
             let t = 0, s = '';\n\
             for (let i = 0; i < 3; i++) {{\n\
               t += zero() + one(i) + three(i, 1, 2) + more(i, 7, 8) + rest(i, 1, 2, 3) + o.m(i, 3) + wide({wide_arguments});\n\
               s += fewer(i) + '|';\n\
             }}\n\
             t + ':' + s + ':' + three(1, 2, 3);",
            wide_parameters.join(", "),
            wide_parameters.join(" + "),
        );
        let (core, value) = run(&source);
        assert_eq!(
            value,
            Value::str("7374:undefined0|undefined1|undefined2|:6")
        );
        for capacity in [
            core.call_argument_value_scratch.capacity(),
            core.call_argument_label_scratch.capacity(),
        ] {
            assert!(
                (1..=CALL_ARGUMENT_SCRATCH_MAX_CAPACITY).contains(&capacity),
                "the last call kept its vectors: capacity {capacity}"
            );
        }
        assert!(core.call_argument_value_scratch.is_empty());
        assert!(core.call_argument_label_scratch.is_empty());
    }

    /// The top frame changes in place when super() initializes a derived
    /// constructor's `this`, when its instance fields run and when a sloppy
    /// callee boxes a primitive `this`; recursion and try/finally returns
    /// push and pop frames over it. The test build checks the call stack's
    /// total against a full walk at every measurement and each popped-to
    /// frame's kept estimate against a new one. Node v22.2.0 prints the
    /// value, as did the n66 frankenctl (Bun runs the file as a module, where
    /// `this` stays a string).
    #[test]
    fn the_top_frame_estimate_follows_its_changes() {
        let (core, value) = run("class Base { constructor(n) { this.n = n; } }\n\
             class Derived extends Base {\n\
               label = 'field-' + this.n;\n\
               constructor(n) { super(n * 2); this.extra = 'x'.repeat(n); }\n\
             }\n\
             function sloppy() { return typeof this + this.length; }\n\
             String.prototype.sloppy = sloppy;\n\
             function rec(d, s) { return d === 0 ? s.length : rec(d - 1, s + 'ab'); }\n\
             function tf(n) { try { if (n > 1) return 'early' + n; } finally { var z = n; } return 'late' + z; }\n\
             const out = [];\n\
             for (let i = 0; i < 4; i++) {\n\
               const d = new Derived(i);\n\
               out.push(d.n + d.label + d.extra.length, 'str'.sloppy(), rec(i, 'q'), tf(i));\n\
             }\n\
             out.join(',');");
        assert_eq!(
            value,
            Value::str(
                "0field-00,object3,1,late0,2field-21,object3,3,late1,\
                 4field-42,object3,5,early2,6field-63,object3,7,early3"
            )
        );
        assert!(core.call_stack.is_empty());
        assert!(core.call_stack.below_top_frame_bytes.is_empty());
    }
}

#[cfg(test)]
mod ifc_taint_closures_rc_c1 {
    use super::pending_async_register_cost_bd_9vouw_167::module_for;
    #[allow(unused_imports)]
    use super::*;
    #[allow(unused_imports)]
    use crate::baseline_interpreter::*;
    use crate::ir_contract::CapabilityTag;

    fn ifc_test_config() -> InterpreterConfig {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 10_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
            RuntimeCapability::NetworkEgress,
        ]
        .into_iter()
        .collect();
        config
    }

    fn core_with_secret_box(secret_value: &str) -> InterpreterCore {
        let mut core = InterpreterCore::new(ifc_test_config(), "rc-c1-ifc");
        let box_id = core
            .alloc_object_with_prototype(None)
            .expect("alloc secret box");
        core.set_object_property(box_id, "payload".to_string(), Value::str(secret_value))
            .expect("set secret payload");
        core.set_own_property_label(box_id, "payload", &Label::Secret)
            .expect("label secret payload");
        let global_scope = core.scope_chain.current_mut().expect("global scope");
        global_scope.insert_binding(
            "__secretBox".to_string(),
            ScopeBinding::with_labeled_state(
                BindingKind::Const,
                Value::Object(box_id),
                Label::Public,
                true,
            ),
        );
        global_scope.insert_binding(
            "__secretPayload".to_string(),
            ScopeBinding::with_labeled_state(
                BindingKind::Const,
                Value::str(secret_value),
                Label::Secret,
                true,
            ),
        );
        core.sync_estimated_memory_bytes()
            .expect("secret fixture fits memory budget");
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        core
    }

    #[test]
    fn generator_yield_and_return_preserve_value_property_taint_label() {
        let mut core = core_with_secret_box("classified-token");
        let yield_err = core
            .execute(&module_for(
                "function* gen() { yield __secretBox.payload; return 'ok'; }\n\
                 const it = gen();\n\
                 const step1 = it.next();\n\
                 console.log(step1.value);",
            ))
            .expect_err("generator yield .value must retain Secret taint at console sink");
        assert!(
            matches!(
                &yield_err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"
            ),
            "unexpected error for yielded value: {yield_err:?}"
        );
        assert!(core.console_output.is_empty());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        let mut core_ret = core_with_secret_box("classified-return");
        let return_err = core_ret
            .execute(&module_for(
                "function* gen() { return __secretBox.payload; }\n\
                 const step = gen().next();\n\
                 console.log(step.value);",
            ))
            .expect_err("generator return .value must retain Secret taint at console sink");
        assert!(
            matches!(
                &return_err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"
            ),
            "unexpected error for returned value: {return_err:?}"
        );
        assert!(core_ret.console_output.is_empty());
        assert_eq!(
            core_ret.estimated_memory_bytes(),
            core_ret.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn dynamic_function_and_nested_closure_preserve_secret_source_label() {
        let mut core = core_with_secret_box("return () => 'derived-from-secret';");
        let err = core
            .execute(&module_for(
                "const outer = Function(__secretPayload);\n\
                 const nested = outer();\n\
                 const leaked = nested();\n\
                 console.log(leaked);",
            ))
            .expect_err("Function(secret) and its nested closure must preserve Secret taint");
        assert!(
            matches!(
                &err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"
            ),
            "unexpected error for dynamic function nested closure: {err:?}"
        );
        assert!(core.console_output.is_empty());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn ifc_check_flow_blocks_secret_flow_to_public_network_sink() {
        let mut core = InterpreterCore::new(ifc_test_config(), "rc-c1-ifc-check-flow");
        let mut module = Ir3Module::new(ContentHash::compute(b"ifc-check-flow-test"), "ifc.js");
        module.required_capabilities.push(CapabilityTag(
            crate::lowering_pipeline::IFC_RUNTIME_GUARD_CAPABILITY.to_string(),
        ));
        module
            .required_capabilities
            .push(CapabilityTag("net:request".to_string()));
        module.instructions = vec![
            Ir3Instruction::HostCall {
                capability: CapabilityTag(
                    crate::lowering_pipeline::IFC_RUNTIME_GUARD_CAPABILITY.to_string(),
                ),
                args: RegRange { start: 1, count: 1 },
                dst: 0,
            },
            Ir3Instruction::HostCall {
                capability: CapabilityTag("net:request".to_string()),
                args: RegRange { start: 1, count: 1 },
                dst: 0,
            },
            Ir3Instruction::Return { value: 0 },
        ];
        core.write_reg_with_label(1, Value::str("secret-payload"), Label::Secret)
            .expect("seed secret register");
        let err = core
            .run_loop(&module)
            .expect_err("ifc.check_flow must enforce confidentiality before sink hostcall");
        assert!(
            matches!(
                &err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "net:request:confidentiality"
            ),
            "unexpected error from ifc.check_flow guard: {err:?}"
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[derive(Default)]
    struct ThreadIdHook {
        seen: std::sync::Mutex<Vec<std::thread::ThreadId>>,
    }

    impl InterpreterHook for ThreadIdHook {
        fn pre_property_access(
            &self,
            _ctx: &HookContext,
            _target: &ObjectRef,
            _key: &PropertyKey,
        ) -> HookAction {
            HookAction::Allow
        }
        fn pre_call(
            &self,
            _ctx: &HookContext,
            _callee: &FunctionRef,
            _args: &[Value],
        ) -> HookAction {
            HookAction::Allow
        }
        fn pre_allocation(
            &self,
            _ctx: &HookContext,
            _kind: AllocKind,
            _size_hint: usize,
        ) -> HookAction {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push(std::thread::current().id());
            }
            HookAction::Allow
        }
        fn pre_import(&self, _ctx: &HookContext, _specifier: &str) -> HookAction {
            HookAction::Allow
        }
    }

    #[test]
    fn pooled_baseline_worker_reuses_provisioned_os_thread_and_fast_path_tracks_taint() {
        // Clear any idle workers first so the two sequential runs deterministically
        // exercise the same pooled OS thread when concurrency == 1.
        if let Ok(mut pool) = baseline_worker_pool().lock() {
            pool.clear();
        }
        let mut module = Ir3Module::new(ContentHash::compute(b"pooled-worker-test"), "pool.js");
        module.instructions = vec![
            Ir3Instruction::NewObject { dst: 0 },
            Ir3Instruction::LoadInt { dst: 1, value: 42 },
            Ir3Instruction::Return { value: 1 },
        ];
        let hook = Arc::new(ThreadIdHook::default());
        let lane = QuickJsLane::new();
        let first = lane
            .execute_with_hook(&module, "pool-1", Some(hook.clone()))
            .expect("first pooled run");
        let second = lane
            .execute_with_hook(&module, "pool-2", Some(hook.clone()))
            .expect("second pooled run");
        assert_eq!(first.value, Value::Int(42));
        assert_eq!(second.value, Value::Int(42));
        let seen = hook.seen.lock().expect("hook lock");
        assert_eq!(seen.len(), 2);
        assert_eq!(
            seen[0], seen[1],
            "consecutive single-threaded lane executions must reuse the pooled OS worker thread"
        );

        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "fast-flag");
        assert!(core.all_register_labels_public);
        core.write_reg(0, Value::Int(7)).expect("public write");
        assert!(core.all_register_labels_public);
        core.write_reg_with_label(1, Value::Int(9), Label::Secret)
            .expect("secret write");
        assert!(!core.all_register_labels_public);
        assert_eq!(
            core.binary_operation_label(0, 1).expect("join label"),
            Label::Secret
        );
    }

    #[test]
    fn provisioned_execution_thread_lends_one_stack_and_recovers_after_unwind() {
        use crate::parser::{run_with_provisioned_stack, spawn_with_stack_reserve};
        const SIZE: usize = 4 * 1024 * 1024;
        let current = || std::thread::current().id();
        let stage = move |size| run_with_provisioned_stack("stage", size, current);
        assert_ne!(stage(SIZE), current(), "ordinary caller has no reserve");
        let invalid = spawn_with_stack_reserve("overflow", usize::MAX, 1, || {});
        assert!(matches!(invalid, Err(e) if e.kind() == std::io::ErrorKind::InvalidInput));
        spawn_with_stack_reserve("host", SIZE, SIZE, move || {
            assert_eq!(stage(SIZE), current());
            assert_ne!(stage(SIZE + 1), current());
            run_with_provisioned_stack("outer", SIZE / 2, || {
                assert_ne!(stage(SIZE / 2), current(), "reserve already in use");
            });
            let failure = std::panic::catch_unwind(|| {
                run_with_provisioned_stack("fail", SIZE, || panic!("stage panic"));
            });
            let payload = failure.expect_err("panic must reach host");
            assert_eq!(payload.downcast_ref::<&str>(), Some(&"stage panic"));
            assert_eq!(stage(SIZE), current());
        })
        .expect("host thread")
        .join()
        .expect("host completion");
    }

    #[test]
    fn provisioned_execution_thread_lends_only_idle_bytes_to_synchronous_compilation() {
        use crate::ast::ParseGoal;
        use crate::parser::{
            CanonicalEs2020Parser, ParseErrorCode, ParserOptions, ParserSource,
            run_with_provisioned_stack, spawn_with_stack_reserve, with_execution_stack,
        };
        const MIB: usize = 1024 * 1024;
        const RESERVE: usize = 96 * MIB;
        const DECODER: &str = include_str!("../lowering_pipeline/string_decoder_module.js");
        let expected = module_for(DECODER);
        let depth_error = || {
            let mut options = ParserOptions::default();
            options.budget.max_recursion_depth = 1;
            CanonicalEs2020Parser
                .parse_with_options(
                    ParserSource {
                        label: "decoder.js".into(),
                        text: DECODER.into(),
                    },
                    ParseGoal::Script,
                    &options,
                )
                .expect_err("depth is still enforced")
        };
        let refusal = depth_error();
        assert_eq!(refusal.code, ParseErrorCode::BudgetExceeded);
        spawn_with_stack_reserve("compiler-host", 8 * MIB, RESERVE, move || {
            let current = || std::thread::current().id();
            let host = current();
            let stage = |bytes| run_with_provisioned_stack("dependency", bytes, current);
            with_execution_stack(RESERVE, |available| {
                assert!(available);
                assert!(!with_execution_stack(MIB, |nested| nested));
                assert_ne!(stage(RESERVE - MIB), host, "keep unwind headroom");
                #[cfg(any(unix, windows))]
                let can_lend = stacker::remaining_stack().is_some_and(|bytes| bytes >= 86 * MIB);
                #[cfg(not(any(unix, windows)))]
                let can_lend = false;
                #[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
                assert!(can_lend, "known Linux worker stack");
                assert_eq!(stage(84 * MIB) == host, can_lend);
                assert_eq!(module_for(DECODER), expected);
                assert_eq!(depth_error(), refusal);

                #[cfg(all(target_os = "linux", target_arch = "x86_64", not(miri)))]
                stacker::grow(16 * MIB, || {
                    assert_ne!(stage(20 * MIB), host, "on a smaller stack segment");
                });
                let failure = std::panic::catch_unwind(|| {
                    run_with_provisioned_stack("dependency", 20 * MIB, || {
                        assert_ne!(stage(MIB), current(), "compiler cannot lend twice");
                        assert!(!with_execution_stack(MIB, |nested| nested));
                        panic!("dependency panic");
                    });
                });
                let payload = failure.expect_err("panic must reach interpreter");
                assert_eq!(payload.downcast_ref::<&str>(), Some(&"dependency panic"));
                assert_eq!(stage(84 * MIB) == host, can_lend);
                assert!(!with_execution_stack(MIB, |nested| nested));
            });
            assert_eq!(stage(RESERVE), host, "whole reserve returned to host");
        })
        .expect("compiler host")
        .join()
        .expect("compiler host completion");
    }

    #[test]
    fn provisioned_execution_thread_executes_both_lanes_on_the_host_and_preserves_limits() {
        let mut module = Ir3Module::new(ContentHash::compute(b"host-worker-test"), "host.js");
        module.instructions = vec![
            Ir3Instruction::NewObject { dst: 0 },
            Ir3Instruction::LoadInt { dst: 1, value: 42 },
            Ir3Instruction::Return { value: 1 },
        ];
        let hook = Arc::new(ThreadIdHook::default());
        let reference = QuickJsLane::new()
            .execute_with_hook(&module, "reference", Some(hook.clone()))
            .expect("ordinary lane");
        assert_eq!(reference.value, Value::Int(42));
        assert_eq!(reference.instructions_executed, 3);
        let pooled = *hook
            .seen
            .lock()
            .expect("hook lock")
            .first()
            .expect("ordinary allocation observed");
        assert_ne!(pooled, std::thread::current().id());
        spawn_execution_thread("dedicated", 8 * 1024 * 1024, move || {
            let host = std::thread::current().id();
            for result in [
                QuickJsLane::new().execute_with_hook(&module, "quick", Some(hook.clone())),
                V8Lane::new().execute_with_hook(&module, "v8", Some(hook.clone())),
            ] {
                let result = result.expect("dedicated execution");
                assert_eq!(result.value, reference.value);
                assert_eq!(
                    result.instructions_executed,
                    reference.instructions_executed
                );
                assert_eq!(result.completion_label, reference.completion_label);
            }
            assert_eq!(*hook.seen.lock().expect("hook lock"), [pooled, host, host]);
            let mut config = InterpreterConfig::quickjs_defaults();
            config.instruction_budget = 1;
            let denied = QuickJsLane::with_config(config.clone());
            assert!(matches!(
                denied.execute_with_hook(&module, "denied", None),
                Err(InterpreterError::CapabilityDenied { .. })
            ));
            let limited = QuickJsLane::with_config(execution_profile_config(config));
            assert_eq!(
                limited
                    .execute_with_hook(&module, "limited", None)
                    .expect_err("the host must stop after the allocation"),
                InterpreterError::BudgetExhausted {
                    executed: 1,
                    budget: 1
                }
            );
        })
        .expect("dedicated thread")
        .join()
        .expect("dedicated completion");
    }

    #[test]
    fn console_sink_clearance_is_internal_and_network_is_public() {
        assert_eq!(
            crate::lowering_pipeline::sink_clearance_from_capability("console:log"),
            Label::Internal
        );
        assert_eq!(
            crate::lowering_pipeline::sink_clearance_from_capability("console"),
            Label::Internal
        );
        assert_eq!(
            crate::lowering_pipeline::sink_clearance_from_capability("net:request"),
            Label::Public
        );
    }

    #[test]
    fn disallow_dynamic_codegen_refuses_function_constructor_at_runtime() {
        let mut config = ifc_test_config();
        config.disallow_dynamic_codegen = true;
        for snippet in [
            r#"Function("return 1")();"#,
            r#"new Function("return 1")();"#,
        ] {
            let mut core = InterpreterCore::new(config.clone(), "rc-c1-no-codegen");
            let err = core
                .execute(&module_for(snippet))
                .expect_err("disallow_dynamic_codegen must refuse Function constructor");
            assert!(
                matches!(
                    &err,
                    InterpreterError::CapabilityDenied { capability } if capability == "eval"
                ),
                "expected CapabilityDenied(eval) for `{snippet}`, got: {err:?}"
            );
        }
    }

    #[test]
    fn tainted_callee_and_constructor_propagate_secret_label_to_results() {
        let mut core = core_with_secret_box("top-secret-token");
        let err = core
            .execute(&module_for(
                "const f = () => 'alpha';\n\
                 const g = () => 'beta';\n\
                 const pick = __secretPayload ? f : g;\n\
                 const leaked = pick();\n\
                 console.log(leaked);",
            ))
            .expect_err("calling a Secret-selected callee must taint the return value");
        assert!(
            matches!(
                &err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"
            ),
            "unexpected error for tainted callee: {err:?}"
        );

        let mut ctor_core = core_with_secret_box("top-secret-token");
        let ctor_err = ctor_core
            .execute(&module_for(
                "function A() { this.tag = 'a'; }\n\
                 function B() { this.tag = 'b'; }\n\
                 const Ctor = __secretPayload ? A : B;\n\
                 const inst = new Ctor();\n\
                 console.log(inst.tag);",
            ))
            .expect_err(
                "constructing via a Secret-selected constructor must taint instance properties",
            );
        assert!(
            matches!(
                &ctor_err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"
            ),
            "unexpected error for tainted constructor: {ctor_err:?}"
        );
    }

    // Independent definition for small graphs. A strict postdominator cuts
    // every route to the exit when removed. The closest such vertex is the
    // immediate postdominator. No reverse edges or dominator solver involved.
    fn check_implicit_flow_postdominators(module: &Ir3Module, edges: &[Vec<usize>]) {
        let exit = edges.len();
        assert_eq!(module.instructions.len(), exit);
        let distances = |start: usize, removed: Option<usize>| {
            let mut distance = vec![usize::MAX; exit + 1];
            let mut pending = std::collections::VecDeque::from([start]);
            distance[start] = 0;
            while let Some(node) = pending.pop_front() {
                if node == exit {
                    continue;
                }
                for &next in &edges[node] {
                    if Some(next) != removed && distance[next] == usize::MAX {
                        distance[next] = distance[node] + 1;
                        pending.push_back(next);
                    }
                }
            }
            distance
        };
        let actual = InterpreterCore::compute_ipdom_table(module);
        assert_eq!(actual.len(), exit);
        for (start, &slot) in actual.iter().enumerate() {
            let distance = distances(start, None);
            let expected = if distance[exit] == usize::MAX {
                exit
            } else {
                (0..exit)
                    .filter(|&v| v != start && distance[v] != usize::MAX)
                    .filter(|&v| distances(start, Some(v))[exit] == usize::MAX)
                    .min_by_key(|&v| distance[v])
                    .unwrap_or(exit)
            };
            assert_eq!(slot, expected, "branch {start}, successors {edges:?}");
            if let Some(joins) = InterpreterCore::forward_ipdoms(module, start) {
                assert_eq!(joins[0], expected, "forward branch {start}, {edges:?}");
                assert_eq!(joins.as_ref(), &actual[start..start + joins.len()]);
            }
        }
    }

    #[test]
    fn implicit_flow_postdominators_match_all_small_jump_graphs() {
        let mut module = module_for("0;");
        module.instructions.clear();
        check_implicit_flow_postdominators(&module, &[]);
        // Every combination of conditional and unconditional transfers to
        // any instruction, the exit, or one past it. Includes nonterminating
        // regions and branches whose targets equal their fallthrough.
        // Run every case both directly and with straight-line interiors.
        // The latter exercise the block solver even for three transfers.
        for width in [1, 6] {
            for mut code in 0..1_000u32 {
                let mut edges = Vec::new();
                module.instructions.clear();
                for _ in 0..3 {
                    for _ in 1..width {
                        module
                            .instructions
                            .push(Ir3Instruction::LoadUndefined { dst: 0 });
                        edges.push(vec![edges.len() + 1]);
                    }
                    let target = (code % 10) / 2 * width;
                    let end = target.min(3 * width) as usize;
                    if code.is_multiple_of(2) {
                        module.instructions.push(Ir3Instruction::Jump { target });
                        edges.push(vec![end]);
                    } else {
                        module
                            .instructions
                            .push(Ir3Instruction::JumpIf { cond: 0, target });
                        edges.push(vec![edges.len() + 1, end]);
                    }
                    code /= 10;
                }
                check_implicit_flow_postdominators(&module, &edges);
            }
        }
    }

    #[test]
    fn implicit_flow_postdominators_split_inside_runs_and_keep_closed_cycles_unreachable() {
        use Ir3Instruction as Op;

        let mut module = module_for("0;");
        let exit = 48;
        module.instructions = vec![Op::LoadUndefined { dst: 0 }; exit];
        let mut edges: Vec<_> = (1..=exit).map(|ip| vec![ip]).collect();
        module.instructions[2] = Op::BeginTry {
            catch_target: 10,
            finally_target: Some(19),
        };
        module.instructions[4] = Op::JumpIf {
            cond: 0,
            target: 14,
        };
        edges[4].push(14);
        module.instructions[9] = Op::Throw { value: 0 };
        edges[9] = vec![19];
        module.instructions[15] = Op::EndTry;
        module.instructions[23] = Op::ForOfNext {
            iterator: 0,
            value_dst: 1,
            done_target: 39,
        };
        edges[23].push(39);
        // This arm cannot reach exit. Even 25..32, with only one
        // successor each, must map to exit instead of the next IP.
        module.instructions[33] = Op::Jump { target: 25 };
        edges[33] = vec![25];
        module.instructions[44] = Op::JumpIfNot {
            cond: 1,
            target: 19,
        };
        edges[44].push(19);
        check_implicit_flow_postdominators(&module, &edges);
    }

    #[test]
    fn implicit_flow_postdominators_follow_nested_handlers_iterators_and_terminals() {
        use Ir3Instruction as Op;

        let mut module = module_for("0;");
        module.instructions = vec![
            Op::BeginTry {
                catch_target: 8,
                finally_target: None,
            },
            Op::JumpIfNot { cond: 0, target: 5 },
            Op::BeginTry {
                catch_target: 7,
                finally_target: Some(4),
            },
            Op::Throw { value: 0 },
            Op::EndTry,
            Op::Throw { value: 0 },
            Op::EndTry,
            Op::Throw { value: 0 },
            Op::ForInNext {
                iterator: 0,
                value_dst: 1,
                done_target: 11,
            },
            Op::ForOfNext {
                iterator: 1,
                value_dst: 0,
                done_target: 8,
            },
            Op::EndFinally,
            Op::JumpIfNullish {
                cond: 0,
                target: u32::MAX,
            },
            Op::Jump { target: 12 },
            Op::Halt,
            Op::Return { value: 0 },
            Op::ReturnUndefined,
            Op::AsyncReturn { value_reg: 0 },
            Op::AsyncThrow { error_reg: 0 },
        ];
        let exit = module.instructions.len();
        check_implicit_flow_postdominators(
            &module,
            &[
                vec![1],
                vec![2, 5],
                vec![3],
                vec![4],
                vec![5],
                vec![8],
                vec![7],
                vec![exit],
                vec![9, 11],
                vec![10, 8],
                vec![exit],
                vec![12, exit],
                vec![12],
                vec![exit],
                vec![exit],
                vec![exit],
                vec![exit],
                vec![exit],
            ],
        );
    }

    #[test]
    fn implicit_flow_postdominators_handle_long_chains_and_dense_exit_fan_in() {
        let mut module = module_for("0;");
        const LEN: u32 = 65_536;
        module.instructions = (1..=LEN)
            .map(|target| Ir3Instruction::Jump { target })
            .collect();
        let chain = InterpreterCore::compute_ipdom_table(&module);
        assert!(chain.iter().copied().eq(1..=LEN as usize));
        module.instructions.fill(Ir3Instruction::ReturnUndefined);
        let fan_in = InterpreterCore::compute_ipdom_table(&module);
        assert_eq!(fan_in.len(), LEN as usize);
        assert!(fan_in.iter().all(|&target| target == LEN as usize));
    }

    #[test]
    fn implicit_flow_forward_region_recovers_outer_handler_and_honors_finally() {
        use Ir3Instruction as Op;

        let mut module = module_for("0;");
        module.instructions = vec![
            Op::EndTry,
            Op::BeginTry {
                catch_target: 10,
                finally_target: Some(8),
            },
            Op::BeginTry {
                catch_target: 1,
                finally_target: None,
            },
            Op::EndTry,
            Op::JumpIf { cond: 0, target: 7 },
            Op::Throw { value: 0 },
            Op::ReturnUndefined,
            Op::Jump { target: 8 },
            Op::EndFinally,
            Op::EndTry,
            Op::Halt,
        ];
        let joins = InterpreterCore::forward_ipdoms(&module, 4).unwrap();
        assert_eq!(&*joins, &[8, 8, 11, 8, 11]);
        assert!(InterpreterCore::forward_ipdoms(&module, 3).is_none());
        module.instructions[1] = Op::BeginTry {
            catch_target: 7,
            finally_target: None,
        };
        let joins = InterpreterCore::forward_ipdoms(&module, 4).unwrap();
        assert_eq!(&*joins, &[7, 7, 11, 8, 11]);
        module.instructions[1] = Op::BeginTry {
            catch_target: 4,
            finally_target: None,
        };
        assert!(InterpreterCore::forward_ipdoms(&module, 4).is_none());
    }

    #[test]
    fn implicit_flow_forward_limits_and_promotion_preserve_nonterminating_edges() {
        use Ir3Instruction as Op;
        use core_streams_and_ifc::DispatchControlFlow;

        let mut module = module_for("0;");
        module.instructions = (1..=2048).map(|target| Op::Jump { target }).collect();
        assert!(InterpreterCore::forward_ipdoms(&module, 2048).is_none());
        assert!(InterpreterCore::forward_ipdoms(&module, usize::MAX).is_none());
        assert!(InterpreterCore::forward_ipdoms(&module, 1791).is_none());
        let tail = InterpreterCore::forward_ipdoms(&module, 1792).unwrap();
        assert!(tail.iter().copied().eq(1793..=2048));
        // Every fork either runs the same long tail or can return early.
        // Without a cap each intersection would walk that tail again.
        module.instructions[..64].fill(Op::JumpIf {
            cond: 0,
            target: 65,
        });
        module.instructions[64] = Op::ReturnUndefined;
        module.instructions[128] = Op::ReturnUndefined;
        assert!(InterpreterCore::forward_ipdoms(&module, 0).is_none());
        module.instructions[512] = Op::JumpIf {
            cond: 0,
            target: 515,
        };
        module.instructions[514] = Op::Jump { target: 513 };
        module.instructions[515] = Op::ReturnUndefined;
        assert!(InterpreterCore::forward_ipdoms(&module, 512).is_none());
        let expected = InterpreterCore::compute_ipdom_table(&module);
        assert_eq!(expected[512], 515);
        assert_eq!(expected[513], 2048);
        let mut core = InterpreterCore::new(ifc_test_config(), "partial-joins");
        let flow = DispatchControlFlow::new(&module);
        for ip in [2000, 1950, 1900, 1850, 2004, 1792, 512, 0, 513, 1951] {
            assert_eq!(core.ipdom_for(&flow, ip), expected[ip], "ip {ip}");
        }
        assert_eq!(core.ipdom_for(&flow, usize::MAX), 2048);
        for ip in (0..2048).rev() {
            assert_eq!(core.ipdom_for(&flow, ip), expected[ip], "ip {ip}");
        }
    }

    #[test]
    fn implicit_flow_forward_joins_reject_output_leaks_in_large_modules() {
        let prefix = format!("let n = 0; {}", "n += 1; ".repeat(600));
        for output in ["bit", "n"] {
            let module = module_for(&format!(
                "{prefix} let bit = 0;
                 if (__secretPayload) bit = 1; else bit = 2;
                 console.log({output}); n;"
            ));
            assert!(module.instructions.len() >= 1024);
            let compact = CompactTier1Program::compile(&module).expect("large module");
            for value in ["selected", ""] {
                for use_compact in [false, true] {
                    let mut core = core_with_secret_box(value);
                    let result = if use_compact {
                        core.execute_ephemeral_with_compact_tier1(&module, &compact)
                    } else {
                        core.execute(&module)
                    };
                    if output == "bit" {
                        assert!(matches!(
                            result,
                            Err(InterpreterError::CapabilityDenied { capability })
                                if capability == "console:log:confidentiality"
                        ));
                    } else {
                        let result = result.expect("public output after merge");
                        assert_eq!(result.completion_label, Label::Public);
                        assert_eq!(result.value, Value::Int(600));
                    }
                }
            }
        }
    }

    #[test]
    fn implicit_flow_fingerprint_follows_the_dispatch_borrow_and_survives_table_eviction() {
        use core_streams_and_ifc::DispatchControlFlow;

        let mut core = InterpreterCore::new(ifc_test_config(), "branch-digest");
        let mut module = module_for("0;");
        module.instructions = vec![
            Ir3Instruction::JumpIf { cond: 0, target: 2 },
            Ir3Instruction::Jump { target: 3 },
            Ir3Instruction::Jump { target: 3 },
            Ir3Instruction::Halt,
        ];
        let flow = DispatchControlFlow::new(&module);
        core.ip = 0;
        core.write_reg_with_label(0, Value::Bool(true), Label::Public)
            .unwrap();
        core.push_branch_pc_label_if_tainted(&flow, 0).unwrap();
        assert!(!flow.has_fingerprint());
        assert!(core.pc_label_stack.is_empty());
        core.write_reg_with_label(0, Value::Bool(true), Label::Secret)
            .unwrap();
        for _ in 0..128 {
            core.push_branch_pc_label_if_tainted(&flow, 0).unwrap();
            assert!(flow.has_fingerprint());
            assert_eq!(core.pc_label_stack.len(), 1);
            assert_eq!(core.pc_label_stack[0].reconvergence_ip, 3);
            assert_eq!(core.pc_label_stack[0].label, Label::Secret);
        }
        assert_eq!(core.ipdom_cache.len(), 1);

        // Nested dispatches can fill and clear the table cache while the
        // outer call is suspended. Its digest must still select the right CFG.
        let mut child = module.clone();
        child.instructions[0] = Ir3Instruction::JumpIf { cond: 0, target: 1 };
        for _ in 0..16 {
            child.instructions.push(Ir3Instruction::Halt);
            let nested = DispatchControlFlow::new(&child);
            assert_eq!(core.ipdom_for(&nested, 0), 1);
        }
        assert_eq!(core.ipdom_cache.len(), 1);
        assert_eq!(core.ipdom_for(&flow, 0), 3);
        assert_eq!(core.ipdom_for(&flow, usize::MAX), 4);
        assert_eq!(core.ipdom_cache.len(), 2);

        // Same address, instruction count and source ID, different edge.
        module.instructions[0] = Ir3Instruction::JumpIf { cond: 0, target: 1 };
        let updated = DispatchControlFlow::new(&module);
        assert!(!updated.has_fingerprint());
        assert_eq!(core.ipdom_for(&updated, 0), 1);
        assert_eq!(core.ipdom_cache.len(), 3);
    }

    #[test]
    fn implicit_flow_fingerprint_covers_the_first_import_evaluation() {
        use core_streams_and_ifc::{DispatchControlFlow, IPDOM_FINGERPRINTS};

        let mut core = InterpreterCore::new(ifc_test_config(), "initial-import");
        let mut caller = module_for("0;");
        caller.header.source_label = "entry.cjs".into();
        let program = Arc::new(module_for(
            "let result = 1; if (globalThis.enabled) { result = 2; } result;",
        ));
        let id = &program.header.source_label;
        // As in load_module_resolved, install the placeholder with the
        // caller, then evaluate the exact Arc that came out of lowering.
        core.ensure_module_record(&caller, id).unwrap();
        assert!(core.module_state.modules[id].compiled_module.is_none());
        let baseline = core.estimated_memory_bytes();
        core.retain_module_program(id, &program).unwrap();
        let charge = InterpreterCore::retained_module_program_bytes(&program, id);
        assert_eq!(core.estimated_memory_bytes(), baseline + charge);
        let ip = program
            .instructions
            .iter()
            .position(|op| {
                matches!(
                    op,
                    Ir3Instruction::JumpIf { .. } | Ir3Instruction::JumpIfNot { .. }
                )
            })
            .expect("a real branch in the imported program");
        let expected = InterpreterCore::compute_ipdom_table(&program)[ip];
        let before = IPDOM_FINGERPRINTS.get();
        for _ in 0..64 {
            assert_eq!(
                core.ipdom_for(&DispatchControlFlow::new(&program), ip),
                expected
            );
        }
        assert_eq!(IPDOM_FINGERPRINTS.get() - before, 1);
        let retained = core.retained_closure_module(0, id).unwrap();
        assert!(Arc::ptr_eq(&retained, &program));
        drop(program);
        assert_eq!(
            core.ipdom_for(&DispatchControlFlow::new(&retained), ip),
            expected
        );
        assert_eq!(IPDOM_FINGERPRINTS.get() - before, 1);
    }

    #[test]
    fn implicit_flow_fingerprint_reuses_only_the_live_retained_program() {
        use core_streams_and_ifc::{DispatchControlFlow, IPDOM_FINGERPRINTS};

        let mut core = InterpreterCore::new(ifc_test_config(), "retained-branch");
        let mut module = module_for("0;");
        module.instructions = vec![
            Ir3Instruction::JumpIf { cond: 0, target: 2 },
            Ir3Instruction::Jump { target: 3 },
            Ir3Instruction::Jump { target: 3 },
            Ir3Instruction::Halt,
        ];
        let id = module.header.source_label.clone();
        core.ensure_module_record(&module, &id).unwrap();
        let program = core.retained_closure_module(0, &id).unwrap();
        let weak = Arc::downgrade(&program);
        let before = IPDOM_FINGERPRINTS.get();
        core.write_reg_with_label(0, Value::Bool(true), Label::Secret)
            .unwrap();
        for _ in 0..128 {
            core.ip = 0;
            let flow = DispatchControlFlow::new(&program);
            core.push_branch_pc_label_if_tainted(&flow, 0).unwrap();
            assert_eq!(core.pc_label_stack.len(), 1);
            assert_eq!(core.pc_label_stack[0].reconvergence_ip, 3);
            assert_eq!(core.pc_label_stack[0].label, Label::Secret);
        }
        assert_eq!(IPDOM_FINGERPRINTS.get() - before, 1);

        // Same label and module length, different allocation and branch.
        module.instructions[0] = Ir3Instruction::JumpIf { cond: 0, target: 1 };
        assert_eq!(core.ipdom_for(&DispatchControlFlow::new(&module), 0), 1);
        assert_eq!(core.ipdom_for(&DispatchControlFlow::new(&program), 0), 3);
        assert_eq!(IPDOM_FINGERPRINTS.get() - before, 2);

        // No cache entry keeps the old IR alive. Mutating the sole retained
        // copy must sever its weak identity before changing the graph.
        drop(program);
        let entry = core
            .module_state
            .modules
            .get_mut(&id)
            .unwrap()
            .compiled_module
            .as_mut()
            .unwrap();
        Arc::make_mut(entry).instructions[0] = module.instructions[0].clone();
        assert!(weak.upgrade().is_none());
        let updated = core.retained_closure_module(0, &id).unwrap();
        for _ in 0..16 {
            assert_eq!(core.ipdom_for(&DispatchControlFlow::new(&updated), 0), 1);
        }
        assert_eq!(IPDOM_FINGERPRINTS.get() - before, 3);
        assert_eq!(core.ipdom_cache.len(), 2);
    }

    #[test]
    fn uncaught_constructed_values_use_only_public_source_metadata() {
        for (body, expected) in [
            ("throw new BatchIssue();", "[object BatchIssue]"),
            (
                "const box = { get selected() { throw new BatchIssue('missing'); } };
                 box.selected;",
                "[object BatchIssue]: missing",
            ),
            (
                "const box = { get selected() { throw new BatchIssue(); } };
                 box[__secretPayload];",
                "[object]",
            ),
            (
                "let item = new BatchIssue();
                 try { throw item; } finally { item.detail = __secretPayload; }",
                "[object]",
            ),
            (
                "try { throw new BatchIssue('missing'); } finally { void 0; }",
                "[object BatchIssue]: missing",
            ),
            (
                "let e = new BatchIssue('missing'); e.constructor = Date; throw e;",
                "[object BatchIssue]: missing",
            ),
            (
                "Object.defineProperty(BatchIssue, 'name', {get(){throw 1;}});
                 BatchIssue.prototype.toString = function(){throw 2;};
                 let e = new BatchIssue();
                 Object.defineProperty(e, 'message', {get(){throw 3;}});
                 throw e;",
                "[object BatchIssue]",
            ),
            (
                "Object.defineProperty(BatchIssue.prototype, 'constructor', {get(){throw 4;}});
                 throw new BatchIssue('missing');",
                "[object]: missing",
            ),
            (
                "BatchIssue.prototype = {constructor: BatchIssue}; throw new BatchIssue();",
                "[object]",
            ),
            (
                "function Impostor(){} BatchIssue.prototype.constructor=Impostor;
                 throw new BatchIssue();",
                "[object]",
            ),
            (
                "throw {constructor:BatchIssue, message:'missing'};",
                "[object]: missing",
            ),
            ("throw Object.create(BatchIssue.prototype);", "[object]"),
            ("throw new RangeError('missing');", "RangeError: missing"),
            (
                "if (__secretPayload === 'selected') throw new BatchIssue();",
                "[object]",
            ),
            (
                "let e = new BatchIssue(); e.detail=__secretPayload; throw e;",
                "[object]",
            ),
        ] {
            let module = module_for(&format!(
                "function BatchIssue(text){{this.message=text||'';}} {body}"
            ));
            let compact = CompactTier1Program::compile(&module).expect("compile throw");
            for use_compact in [false, true] {
                let mut core = core_with_secret_box("selected");
                let result = if use_compact {
                    core.execute_ephemeral_with_compact_tier1(&module, &compact)
                } else {
                    core.execute(&module)
                };
                let Err(InterpreterError::UncaughtException { value }) = result else {
                    panic!("{body}: {result:?}");
                };
                assert_eq!(value, expected, "{body}, compact={use_compact}");
            }
        }
    }

    #[test]
    fn run_label_survives_reconvergence_and_return_in_both_lanes() {
        const CHOOSE: &str = "function work(n) { for (let i=0; i<n; ++i) {} }
             function choose() { work(__secretPayload === 'selected' ? 3 : 7); }
             choose();";
        let branch = module_for(&format!("{CHOOSE} 42;"));
        let compact = CompactTier1Program::compile(&branch).expect("compile branch");
        let printing = module_for(&format!("{CHOOSE} console.log('public'); 42;"));
        let printing_compact = CompactTier1Program::compile(&printing).expect("compile printing");
        let public = module_for("for (let i=0; i<3; ++i) {} 42;");
        for value in ["selected", "other"] {
            for use_compact in [false, true] {
                let mut core = core_with_secret_box(value);
                let result = if use_compact {
                    core.execute_ephemeral_with_compact_tier1(&branch, &compact)
                } else {
                    core.execute(&branch)
                }
                .expect("a branch without output completes");
                assert_eq!(result.completion_label, Label::Public);
                assert_eq!(core.run_label, Label::Secret);

                // The message is public, but that it is printed here, and
                // when, follows the branch (kbhh6.63).
                let mut printer = core_with_secret_box(value);
                let printed = if use_compact {
                    printer.execute_ephemeral_with_compact_tier1(&printing, &printing_compact)
                } else {
                    printer.execute(&printing)
                };
                assert!(matches!(
                    printed,
                    Err(InterpreterError::CapabilityDenied { capability })
                        if capability == "console:log:confidentiality"
                ));

                // Use the same public request on each side of a top-level
                // execution boundary. No provider is installed in this test.
                let request = |core: &mut InterpreterCore| {
                    core.perform_net_request_bytes(
                        "http://127.0.0.1:9/".to_string(),
                        "GET".to_string(),
                        Vec::new(),
                        None,
                        EgressPermit::Labels,
                    )
                };
                assert!(matches!(
                    request(&mut core),
                    Err(InterpreterError::CapabilityDenied { capability })
                        if capability == "net:request:confidentiality"
                ));
                let denial = core.ifc_runtime_flow_audit().last().unwrap();
                assert_eq!(denial.source_label, Label::Secret);
                assert_eq!(denial.decision, IfcRuntimeFlowDecision::Denied);
                assert_eq!(denial.sink_clearance, Label::Public);
                core.execute(&public).expect("fresh execution");
                assert_eq!(core.run_label, Label::Public);
                assert!(matches!(
                    request(&mut core),
                    Ok(fetch::NetworkRequestOutcome::Unavailable)
                ));
            }
        }
    }

    /// kbhh6.63: a builtin nobody has classified counts as changing state.
    #[test]
    fn unlisted_builtin_with_a_labeled_operand_raises_the_run_label() {
        for (tag, raised) in [
            ("builtin:StringFromCharCode", false),
            ("builtin:JsonParse", false),
            ("builtin:ArrayPrototypeFill", true),
            ("builtin:NobodyHasClassifiedThis", true),
            ("nobody.has.classified.this", true),
        ] {
            let mut core = core_with_secret_box("other");
            let mut module = Ir3Module::new(ContentHash::compute(b"unlisted"), "unlisted.js");
            module.instructions = vec![Ir3Instruction::HostCall {
                capability: CapabilityTag(tag.to_string()),
                args: RegRange { start: 0, count: 1 },
                dst: 1,
            }];
            let instruction = module.instructions[0].clone();
            core.write_reg_with_label(0, Value::str("1"), Label::Public)
                .unwrap();
            core.raise_for_steering_operands(&module, &instruction)
                .unwrap();
            assert_eq!(core.run_label, Label::Public, "{tag} with public operands");
            core.write_reg_with_label(0, Value::str("1"), Label::Secret)
                .unwrap();
            core.raise_for_steering_operands(&module, &instruction)
                .unwrap();
            let expected = if raised { Label::Secret } else { Label::Public };
            assert_eq!(core.run_label, expected, "{tag} with a secret operand");
        }
    }

    /// kbhh6.63: Tier I and the ordinary dispatcher must refuse at the same
    /// place, after the same work, with the same label.
    #[test]
    fn steering_refusals_agree_between_the_lanes() {
        const BIT: &str = "const b = __secretPayload.charCodeAt(0) & 1; let n = 0;";
        for body in [
            "if (b) { n = 1; }",
            "for (let i = 0; i < 3 + b; i++) { n += i; }",
            "[() => 0, () => { n = 1; }][b]();",
            "[{ p: 0 }, { get p() { n = 1; return 0; } }][b].p;",
            "const a = [0, 0]; a[b] = 1; n = a[0];",
            "try { [{}, null][b].x; } catch (e) { n = 1; }",
            "+[{ valueOf() { return 0; } }, { valueOf() { n = 1; return 0; } }][b];",
            "for (const x of [[], [1]][b]) { n = 1; }",
            "n = [1, 2].filter(() => b === 1).length;",
            "const o = { b }; n = 2;",
        ] {
            for payload in ["a", "b"] {
                let module = module_for(&format!("{BIT} {body} console.log(n);"));
                let compact = CompactTier1Program::compile(&module).expect("compile");
                let mut ordinary = core_with_secret_box(payload);
                let mut tier_one = core_with_secret_box(payload);
                let expected = ordinary.execute(&module);
                let actual = tier_one.execute_ephemeral_with_compact_tier1(&module, &compact);
                assert_eq!(
                    actual.as_ref().map(|result| &result.console_output),
                    expected.as_ref().map(|result| &result.console_output),
                    "{body} {payload}"
                );
                assert_eq!(
                    tier_one.instructions_executed, ordinary.instructions_executed,
                    "{body} {payload}"
                );
                assert_eq!(tier_one.run_label, ordinary.run_label, "{body} {payload}");
                assert_eq!(
                    ordinary.estimated_memory_bytes(),
                    ordinary.recompute_estimated_memory_bytes(),
                    "{body} {payload}"
                );
            }
        }
    }

    #[test]
    fn run_label_joins_custom_labels_and_accounts_for_retained_names() {
        let mut core = core_with_secret_box("other");
        let mut module = Ir3Module::new(ContentHash::compute(b"timing"), "timing.js");
        module.instructions = vec![
            Ir3Instruction::JumpIfNot { cond: 0, target: 2 },
            Ir3Instruction::Jump { target: 2 },
            Ir3Instruction::Halt,
        ];
        let flow = core_streams_and_ifc::DispatchControlFlow::new(&module);
        let high = Label::Custom {
            name: "restricted-source".to_string(),
            level: 7,
        };
        for label in [Label::Internal, high.clone(), Label::Secret, Label::Public] {
            core.write_reg_with_label(0, Value::Bool(false), label)
                .expect("label branch");
            core.push_branch_pc_label_if_tainted(&flow, 0).unwrap();
            core.pc_label_stack.clear();
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
        assert_eq!(core.run_label, high);
        core.execute(&module_for("42;")).expect("fresh execution");
        assert_eq!(core.run_label, Label::Public);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn implicit_flow_repeated_conditions_retain_the_label_until_the_join() {
        for output in ["score", "42"] {
            let module = module_for(&format!(
                "let score = 0;
                 for (let i = 0; i < 128; ++i) {{
                   if (__secretPayload === 'selected') score++; else score--;
                 }}
                 console.log({output});
                 42;"
            ));
            let compact = CompactTier1Program::compile(&module).expect("compile loop");
            for value in ["selected", "other"] {
                for use_compact in [false, true] {
                    let mut core = core_with_secret_box(value);
                    let result = if use_compact {
                        core.execute_ephemeral_with_compact_tier1(&module, &compact)
                    } else {
                        core.execute(&module)
                    };
                    if output == "score" {
                        assert!(matches!(
                            result,
                            Err(InterpreterError::CapabilityDenied { capability })
                                if capability == "console:log:confidentiality"
                        ));
                    } else {
                        let result = result.expect("public output after reconvergence");
                        assert_eq!(result.completion_label, Label::Public);
                        assert_eq!(result.value, Value::Int(42));
                    }
                }
            }
        }
    }

    #[test]
    fn implicit_flow_branch_pc_taint_blocks_leaks_and_reconverges_at_ipdom() {
        // 1. Direct conditional mutation under Secret branch condition -> blocked at sink.
        let mut core = core_with_secret_box("top-secret-token");
        let err = core
            .execute(&module_for(
                "let out = 'no';\n\
                 if (__secretPayload === 'top-secret-token') { out = 'yes'; }\n\
                 console.log(out);",
            ))
            .expect_err("implicit flow through Secret branch must taint mutated binding");
        assert!(
            matches!(
                &err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"
            ),
            "unexpected error for implicit branch flow: {err:?}"
        );

        // 2. Early-return implicit flow inside helper function -> return value carries Secret!
        let mut early_core = core_with_secret_box("top-secret-token");
        let early_err = early_core
            .execute(&module_for(
                "function probe(s) {\n\
                   if (s === 'top-secret-token') { return 1; }\n\
                   return 0;\n\
                 }\n\
                 const bit = probe(__secretPayload);\n\
                 console.log(bit);",
            ))
            .expect_err("early return conditioned on Secret must taint return value");
        assert!(
            matches!(
                &early_err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"
            ),
            "unexpected error for early-return implicit flow: {early_err:?}"
        );

        // 3. Post-dominator reconvergence: code AFTER the Secret branch merges stays Public!
        let post_module = module_for(
            "let secretBit = 0;\n\
             if (__secretPayload === 'top-secret-token') { secretBit = 1; }\n\
             let publicAfter = 42;\n\
             console.log(publicAfter);\n\
             publicAfter;",
        );
        let compact_plan =
            CompactTier1Program::compile(&post_module).expect("compile compact tier1");
        for compact in [false, true] {
            let mut post_core = core_with_secret_box("top-secret-token");
            let result = if compact {
                post_core.execute_ephemeral_with_compact_tier1(&post_module, &compact_plan)
            } else {
                post_core.execute(&post_module)
            }
            .expect("post-dominator reconvergence must not overtaint subsequent Public code");
            assert_eq!(result.value, Value::Int(42));
            assert_eq!(result.completion_label, Label::Public);
            assert_eq!(result.console_output.len(), 1);
        }
    }

    #[test]
    fn runtime_flow_policy_enforces_signed_declassification_receipt_and_records_audit() {
        use crate::ifc_artifacts::{
            ContentBinding, DeclassificationDecision, DeclassificationReceipt,
            DeclassificationRoute, FlowPolicy, FlowPolicyEnforcement, IfcSchemaVersion,
        };
        use crate::signature_preimage::{SIGNATURE_SENTINEL, Signature, SigningKey};

        let signing_key = SigningKey::from_bytes([7u8; 32]).expect("deterministic signing key");
        let policy = FlowPolicy {
            policy_id: "policy-rc-c1".to_string(),
            extension_id: "ext-rc-c1".to_string(),
            label_classes: [Label::Public, Label::Internal, Label::Secret]
                .into_iter()
                .collect(),
            clearance_classes: [Label::Public, Label::Internal].into_iter().collect(),
            allowed_flows: vec![],
            prohibited_flows: vec![],
            declassification_routes: vec![DeclassificationRoute {
                route_id: "route-secret-console".to_string(),
                source_label: Label::Secret,
                target_clearance: Label::Internal,
                conditions: vec!["audit_logged".to_string()],
            }],
            enforcement_mode: FlowPolicyEnforcement::LatticeOpen,
            epoch_id: 1,
            schema_version: IfcSchemaVersion::CURRENT,
            signature: Signature::from_bytes(SIGNATURE_SENTINEL),
        };

        // Case A: Policy requires declassification route, but no receipt is supplied -> DENIED + audited.
        let mut denied_core = core_with_secret_box("top-secret-token");
        denied_core.config.ifc_flow_policy = Some(policy.clone());
        let err = denied_core
            .execute(&module_for("console.log(__secretPayload);"))
            .expect_err("missing declassification receipt must deny Secret -> console:log");
        assert!(matches!(
            &err,
            InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"
        ));
        let denied_audit = denied_core.ifc_runtime_flow_audit();
        assert_eq!(denied_audit.len(), 1);
        assert_eq!(denied_audit[0].decision, IfcRuntimeFlowDecision::Denied);
        assert_eq!(
            denied_audit[0].route_id.as_deref(),
            Some("route-secret-console")
        );
        assert_eq!(denied_audit[0].receipt_id, None);

        // Build a valid signed DeclassificationReceipt.
        let binding =
            ContentBinding::new(b"top-secret-token", Label::Secret, &signing_key).expect("binding");
        let mut valid_receipt = DeclassificationReceipt {
            receipt_id: "rcpt-secret-console-1".to_string(),
            source_label: Label::Secret,
            sink_clearance: Label::Internal,
            content_binding: Some(binding),
            declassification_route_ref: "route-secret-console".to_string(),
            decision_contract_id: "contract-rc-c1".to_string(),
            policy_evaluation_summary: "approved console diagnostic redaction".to_string(),
            loss_assessment_milli: 100,
            decision: DeclassificationDecision::Allow,
            authorized_by: signing_key.verification_key(),
            replay_linkage: "trace-rc-c1".to_string(),
            timestamp_ms: 1_700_000_000_000,
            not_before_ms: 1_699_000_000_000,
            not_after_ms: 1_701_000_000_000,
            schema_version: IfcSchemaVersion::CURRENT,
            signature: Signature::from_bytes(SIGNATURE_SENTINEL),
        };
        valid_receipt.sign(&signing_key).expect("sign receipt");

        // Case B: Tampered signature receipt -> DENIED.
        let mut forged_receipt = valid_receipt.clone();
        forged_receipt.signature = Signature::from_bytes([0xAA; 64]);
        let mut forged_core = core_with_secret_box("top-secret-token");
        forged_core.config.ifc_flow_policy = Some(policy.clone());
        forged_core.config.trusted_declassification_authorizers =
            vec![signing_key.verification_key()];
        forged_core.config.declassification_receipts = vec![forged_receipt];
        assert!(
            forged_core
                .execute(&module_for("console.log(__secretPayload);"))
                .is_err(),
            "forged signature on DeclassificationReceipt must fail closed"
        );
        assert_eq!(
            forged_core.ifc_runtime_flow_audit()[0].decision,
            IfcRuntimeFlowDecision::Denied
        );

        // Case B2: Validly self-signed receipt from an UNPINNED attacker key -> DENIED!
        let attacker_key = SigningKey::from_bytes([0xEE; 32]).unwrap();
        let mut self_signed_receipt = valid_receipt.clone();
        self_signed_receipt.receipt_id = "rcpt-attacker-self-signed".to_string();
        self_signed_receipt.authorized_by = attacker_key.verification_key();
        self_signed_receipt
            .sign(&attacker_key)
            .expect("attacker self-signs receipt");
        let mut untrusted_core = core_with_secret_box("top-secret-token");
        untrusted_core.config.ifc_flow_policy = Some(policy.clone());
        untrusted_core.config.trusted_declassification_authorizers =
            vec![signing_key.verification_key()];
        untrusted_core.config.declassification_receipts = vec![self_signed_receipt];
        assert!(
            untrusted_core
                .execute(&module_for("console.log(__secretPayload);"))
                .is_err(),
            "self-signed receipt from unpinned authorizer key must fail closed"
        );
        assert_eq!(
            untrusted_core.ifc_runtime_flow_audit()[0].decision,
            IfcRuntimeFlowDecision::Denied
        );

        // Case C: Valid cryptographically signed receipt from PINNED authorizer -> ALLOWED + audited!
        let mut allowed_core = core_with_secret_box("top-secret-token");
        allowed_core.config.ifc_flow_policy = Some(policy);
        allowed_core.config.trusted_declassification_authorizers =
            vec![signing_key.verification_key()];
        allowed_core.config.declassification_receipts = vec![valid_receipt];
        let allowed_res = allowed_core
            .execute(&module_for("console.log(__secretPayload);"))
            .expect("valid signed DeclassificationReceipt must authorize route-secret-console");
        assert_eq!(allowed_res.console_output.len(), 1);
        let allowed_audit = allowed_core.ifc_runtime_flow_audit();
        assert_eq!(allowed_audit.len(), 1);
        assert_eq!(
            allowed_audit[0].decision,
            IfcRuntimeFlowDecision::Declassified
        );
        assert_eq!(
            allowed_audit[0].receipt_id.as_deref(),
            Some("rcpt-secret-console-1")
        );
    }

    #[test]
    fn typescript_typed_hostcall_executes_with_exact_capability_and_ifc_sink_enforcement() {
        use crate::ast::ParseGoal;
        use crate::parser::ParserOptions;
        use crate::ts_normalization::{
            TsIngestionProvenance, TsNormalizationConfig, ingest_typescript_to_pipeline_artifacts,
        };

        let read_artifacts = ingest_typescript_to_pipeline_artifacts(
            r#"hostcall<"env.has">("HOME");"#,
            &TsNormalizationConfig::default(),
            "ts-env-test.ts",
            ParseGoal::Script,
            &ParserOptions::default(),
            TsIngestionProvenance::new("trace-ts-exec", "decision-ts-exec", "policy-ts-exec"),
        )
        .expect("ingest env.has TS");

        // Without EnvRead -> CapabilityDenied.
        let mut ungranted = InterpreterCore::new(ifc_test_config(), "ts-env-denied");
        let denied_err = ungranted
            .execute(&read_artifacts.lowering_output.ir3)
            .expect_err("env.has without RuntimeCapability::EnvRead must fail closed");
        assert!(matches!(
            denied_err,
            InterpreterError::CapabilityDenied { .. }
        ));

        // With EnvRead -> executes cleanly through HostcallDispatchBinding::HostIo!
        #[derive(Debug)]
        struct TestEnvHostIo;
        impl frankenengine_extension_host::host_io::HostIoProvider for TestEnvHostIo {
            fn name(&self) -> &str {
                "test-env-host-io"
            }
            fn perform(
                &self,
                request: &frankenengine_extension_host::host_io::HostIoRequest,
                granted: &[frankenengine_extension_host::host_io::HostIoCapability],
            ) -> frankenengine_extension_host::host_io::HostIoOutcome {
                use frankenengine_extension_host::host_io::{
                    HostIoCapability, HostIoError, HostIoRequest, HostIoResponse,
                };
                if !granted.contains(&HostIoCapability::EnvRead) {
                    return Err(HostIoError::Denied {
                        reason: "missing env_read".to_string(),
                    });
                }
                match request {
                    HostIoRequest::EnvRead { name } => Ok(HostIoResponse::EnvRead {
                        value: (name == "HOME").then(|| "/sandbox".to_string()),
                    }),
                    other => Err(HostIoError::NotImplemented {
                        what: format!("{other:?}"),
                    }),
                }
            }
        }
        let mut granted_cfg = ifc_test_config();
        granted_cfg
            .granted_capabilities
            .insert(RuntimeCapability::EnvRead);
        let mut granted = InterpreterCore::new(granted_cfg, "ts-env-allowed");
        granted.set_host_io(std::sync::Arc::new(TestEnvHostIo), None);
        let res = granted
            .execute(&read_artifacts.lowering_output.ir3)
            .expect("env.has with EnvRead granted should execute cleanly");
        assert_eq!(res.value, Value::Bool(true));

        // Non-public binding flowing into typed `hostcall<"net.send">` (Public sink)
        // must fail closed statically during lowering (`Internal -> Public`).
        let net_err = ingest_typescript_to_pipeline_artifacts(
            r#"hostcall<"net.send">(__secretPayload);"#,
            &TsNormalizationConfig::default(),
            "ts-net-test.ts",
            ParseGoal::Script,
            &ParserOptions::default(),
            TsIngestionProvenance::new("trace-ts-net", "decision-ts-net", "policy-ts-net"),
        )
        .expect_err(
            "non-public argument to typed hostcall<\"net.send\"> must be blocked statically",
        );
        assert!(
            net_err.to_string().contains("unauthorized flow"),
            "unexpected lowering error for __secretPayload -> net.send: {net_err}"
        );

        // Runtime Secret property flowing into typed `hostcall<"fs.write">` (Internal sink)
        // passes static `Internal -> Internal` lowering and is blocked at runtime by IFC!
        let fs_artifacts = ingest_typescript_to_pipeline_artifacts(
            r#"hostcall<"fs.write">("/tmp/out", __secretBox.payload);"#,
            &TsNormalizationConfig::default(),
            "ts-fs-test.ts",
            ParseGoal::Script,
            &ParserOptions::default(),
            TsIngestionProvenance::new("trace-ts-fs", "decision-ts-fs", "policy-ts-fs"),
        )
        .expect("ingest fs.write TS");
        let mut secret_fs_core = core_with_secret_box("top-secret-token");
        secret_fs_core
            .config
            .granted_capabilities
            .insert(RuntimeCapability::FsWrite);
        let fs_err = secret_fs_core
            .execute(&fs_artifacts.lowering_output.ir3)
            .expect_err("Secret argument to typed hostcall<\"fs.write\"> must be blocked by IFC");
        assert!(
            matches!(
                &fs_err,
                InterpreterError::CapabilityDenied { capability }
                    if capability == "fs.write:confidentiality"
            ),
            "unexpected error for Secret -> fs.write: {fs_err:?}"
        );
    }

    #[test]
    fn compact_tier1_forward_branches_need_no_loop_tables_and_keep_budget_cuts() {
        let mut module = Ir3Module::new(ContentHash::compute(b"forward"), "forward.js");
        module.instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 1 },
            Ir3Instruction::JumpIf { cond: 0, target: 3 },
            Ir3Instruction::LoadInt { dst: 0, value: -1 },
        ];
        module
            .instructions
            .extend((0..512).map(|_| Ir3Instruction::Inc { dst: 0, src: 0 }));
        module
            .instructions
            .push(Ir3Instruction::Return { value: 0 });
        let plan = CompactTier1Program::compile(&module).unwrap();
        assert!(plan.loops.by_ip.is_empty());
        assert!(plan.loops.headers.is_empty());
        assert!(plan.loop_scc_ids.is_empty());
        assert!(plan.fast_loop_scc_ids.is_empty());
        for budget in [1, 2, 3, 254, 255, 256, 257, 512, 513, 514, 515, 1024] {
            let mut cfg = ifc_test_config();
            cfg.instruction_budget = budget;
            let compact = QuickJsLane::with_config(cfg.clone())
                .execute_with_compact_tier1(&module, "forward", &plan);
            let scalar = QuickJsLane::with_config(cfg).execute(&module, "forward");
            if budget == 1024 {
                assert_eq!(compact.as_ref().unwrap().value, Value::Int(513));
            }
            assert_eq!(
                compact.map(|run| (run.value, run.instructions_executed)),
                scalar.map(|run| (run.value, run.instructions_executed)),
                "budget {budget}"
            );
        }
    }

    #[test]
    fn compact_tier1_retains_self_edges_and_lane_specific_catch_edges() {
        let mut module = Ir3Module::new(ContentHash::compute(b"self-edge"), "self-edge.js");
        module.instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 1 },
            Ir3Instruction::JumpIf { cond: 0, target: 1 },
            Ir3Instruction::Return { value: 0 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        assert_eq!(plan.loops.headers.len(), 1);
        assert_eq!(plan.loop_quantum_at(1).unwrap().max_iter_cost, 1);
        assert_eq!(plan.fast_loop_quantum_at(1).unwrap().max_iter_cost, 1);
        assert!(plan.loops.get(usize::MAX).is_none());
        let mut cfg = ifc_test_config();
        cfg.instruction_budget = 47;
        let error = QuickJsLane::with_config(cfg)
            .execute_with_compact_tier1(&module, "self-edge", &plan)
            .unwrap_err();
        assert_eq!(
            error,
            InterpreterError::BudgetExhausted {
                executed: 47,
                budget: 47
            }
        );

        // The only backward edge here is an exceptional successor of BeginTry.
        // The ordinary fallthrough path exits the protected region normally.
        module.instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 7 },
            Ir3Instruction::Jump { target: 3 },
            Ir3Instruction::EnterCatch { dst: 1 },
            Ir3Instruction::BeginTry {
                catch_target: 2,
                finally_target: None,
            },
            Ir3Instruction::EndTry,
            Ir3Instruction::Return { value: 0 },
        ];
        let plan = CompactTier1Program::compile(&module).unwrap();
        assert!(plan.loop_quantum_at(3).is_none());
        assert_eq!(plan.fast_loop_quantum_at(3).unwrap().max_iter_cost, 2);
        let compact = QuickJsLane::with_config(ifc_test_config())
            .execute_with_compact_tier1(&module, "catch-edge", &plan)
            .unwrap();
        let scalar = QuickJsLane::with_config(ifc_test_config())
            .execute(&module, "catch-edge")
            .unwrap();
        assert_eq!(compact.value, Value::Int(7));
        assert_eq!(compact.value, scalar.value);
        assert_eq!(compact.instructions_executed, scalar.instructions_executed);
    }

    #[test]
    fn compact_tier1_aara_block_hoisting_preserves_exact_budget_and_loop_semantics_rc_e1() {
        let mut module = Ir3Module::new(ContentHash::compute(b"rc-e1-aara"), "rc-e1.js");
        // Tight loop: r0 = 0; r1 = 0; r2 = 10; loop: r0 = r0 + r1; r1 = r1 + 1; r3 = r1 < r2; JumpIf r3 -> 3; Return r0
        module.instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 0 },
            Ir3Instruction::LoadInt { dst: 1, value: 0 },
            Ir3Instruction::LoadInt { dst: 2, value: 10 },
            Ir3Instruction::Add {
                dst: 0,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Inc { dst: 1, src: 1 },
            Ir3Instruction::Lt {
                dst: 3,
                lhs: 1,
                rhs: 2,
            },
            Ir3Instruction::JumpIf { cond: 3, target: 3 },
            Ir3Instruction::Return { value: 0 },
        ];
        let program = CompactTier1Program::compile(&module).expect("compact program compiles");
        assert_eq!(program.instructions[0].aara_block_run, 7);
        assert_eq!(program.instructions[3].aara_block_run, 4);
        assert_eq!(program.instructions[6].aara_block_run, 1);

        let mut full_cfg = ifc_test_config();
        full_cfg.instruction_budget = 1_000;
        let compact = QuickJsLane::with_config(full_cfg.clone())
            .execute_with_compact_tier1(&module, "rc-e1-compact", &program)
            .expect("compact loop completes");
        let baseline = QuickJsLane::with_config(full_cfg)
            .execute(&module, "rc-e1-baseline")
            .expect("baseline loop completes");
        assert_eq!(compact.value, Value::Int(45));
        assert_eq!(baseline.value, Value::Int(45));
        assert_eq!(
            compact.instructions_executed,
            baseline.instructions_executed
        );
        // 3 init + 10 * 4 loop ops = 43 compact Tier-I ops; Return + Writable drain stay Tier-R.
        assert_eq!(compact.tier_i_instructions_executed, 43);

        // Mid-block budget expiry must fail at exact budget count (budget = 9, inside IP 3..7).
        let mut tight_cfg = ifc_test_config();
        tight_cfg.instruction_budget = 9;
        let compact_err = QuickJsLane::with_config(tight_cfg.clone())
            .execute_with_compact_tier1(&module, "rc-e1-tight-compact", &program)
            .expect_err("compact mid-block budget must exhaust at exact boundary");
        let baseline_err = QuickJsLane::with_config(tight_cfg)
            .execute(&module, "rc-e1-tight-baseline")
            .expect_err("baseline mid-block budget must exhaust at exact boundary");
        assert_eq!(
            compact_err,
            InterpreterError::BudgetExhausted {
                executed: 9,
                budget: 9,
            }
        );
        assert_eq!(compact_err, baseline_err);
    }

    #[test]
    fn compact_tier1_tarjan_distinguishes_one_entry_from_two_in_both_lanes() {
        use Ir3Instruction::{Jump, JumpIf, LoadInt};

        for width in 1..=12_u32 {
            for entry in 2..2 + width {
                let mut module = Ir3Module::new(ContentHash::compute(b"ring"), "ring.js");
                // Fallthrough enters IP 2. A second edge to the same IP
                // is harmless, while entering elsewhere breaks the bound.
                module.instructions = vec![
                    LoadInt { dst: 0, value: 1 },
                    JumpIf {
                        cond: 0,
                        target: entry,
                    },
                ];
                module
                    .instructions
                    .extend((3..2 + width).map(|target| Jump { target }));
                module.instructions.push(Jump { target: 2 });
                let program = CompactTier1Program::compile(&module).expect("ring program");
                let expected = (entry == 2).then_some(CompactLoopQuantum {
                    max_iter_cost: u16::try_from(width).unwrap(),
                    header_scc_id: 1,
                    scc_lo: 2,
                    scc_contiguous_len: width,
                });
                for ip in 0..module.instructions.len() {
                    let at_header = if ip == 2 { expected } else { None };
                    assert_eq!(program.loop_quantum_at(ip), at_header);
                    assert_eq!(program.fast_loop_quantum_at(ip), at_header);
                    let tag = u32::from(ip >= 2 && entry == 2);
                    assert_eq!(program.loop_scc_ids[ip], tag);
                    assert_eq!(program.fast_loop_scc_ids[ip], tag);
                }
            }
        }
    }

    #[test]
    fn compact_tier1_tarjan_keeps_dfs_tags_holes_and_lane_reachability() {
        use Ir3Instruction::{Halt, Jump, JumpIf, LoadInt};

        let mut module = Ir3Module::new(ContentHash::compute(b"holes"), "holes.js");
        module.instructions = vec![
            LoadInt { dst: 0, value: 1 },
            JumpIf { cond: 0, target: 5 },
            Jump { target: 4 },
            Halt,
            Jump { target: 2 },
            JumpIf { cond: 0, target: 5 },
            Halt,
        ];
        let plan = CompactTier1Program::compile(&module).expect("two loops");
        // The jump target is visited before fallthrough. The second loop
        // cannot use the range shortcut across the hole at IP 3.
        let tags = &[0_u32, 0, 2, 0, 2, 1, 0];
        assert_eq!(plan.loop_scc_ids.as_ref(), tags);
        assert_eq!(plan.fast_loop_scc_ids.as_ref(), tags);
        let sparse = CompactLoopQuantum {
            max_iter_cost: 2,
            header_scc_id: 2,
            scc_lo: 0,
            scc_contiguous_len: 0,
        };
        assert_eq!(plan.loop_quantum_at(2), Some(sparse));
        assert_eq!(plan.fast_loop_quantum_at(2), Some(sparse));

        // Only the fast graph filters unreachable branch sources.
        module.instructions[3] = Jump { target: 4 };
        let dead = CompactTier1Program::compile(&module).expect("dead forwarder");
        assert_eq!(dead.loop_scc_ids.as_ref(), &[0, 0, 0, 0, 0, 1, 0]);
        assert_eq!(dead.loop_quantum_at(2), None);
        assert_eq!(dead.fast_loop_scc_ids.as_ref(), tags);
        assert_eq!(dead.fast_loop_quantum_at(2), Some(sparse));
    }

    #[test]
    fn compact_tier1_tarjan_weights_only_paths_before_a_scalar_exit() {
        use Ir3Instruction::{DeleteProperty, Jump, JumpIf, SetProperty};

        let mut module = Ir3Module::new(ContentHash::compute(b"weights"), "weights.js");
        let store = SetProperty {
            obj: 0,
            key: 1,
            val: 2,
        };
        let exit = DeleteProperty {
            obj: 0,
            key: 1,
            dst: 2,
        };
        module.instructions = vec![
            JumpIf { cond: 2, target: 3 },
            store.clone(),
            Jump { target: 6 },
            exit.clone(),
            store.clone(),
            store,
            Jump { target: 0 },
        ];
        let plan = CompactTier1Program::compile(&module).expect("weighted fork");
        assert_eq!(plan.loop_quantum_at(0), None);
        // JumpIf + one store + two jumps. The longer path is interrupted
        // at DeleteProperty and the two following stores never run fast.
        assert_eq!(plan.fast_loop_quantum_at(0).unwrap().max_iter_cost, 11);
        assert_eq!(plan.fast_loop_scc_ids.as_ref(), &[1; 7]);
        module.instructions[1] = exit;
        let stopped = CompactTier1Program::compile(&module).expect("two scalar exits");
        assert_eq!(stopped.fast_loop_quantum_at(0), None);
        assert_eq!(stopped.fast_loop_scc_ids.as_ref(), &[0; 7]);
    }

    #[test]
    fn compact_tier1_tarjan_rejects_an_unrepresentable_weight_instead_of_truncating() {
        use Ir3Instruction::{Jump, LoadInt, SetProperty};

        let mut module = Ir3Module::new(ContentHash::compute(b"bound"), "bound.js");
        module.instructions = vec![
            SetProperty {
                obj: 0,
                key: 1,
                val: 2
            };
            8191
        ];
        module
            .instructions
            .extend(vec![LoadInt { dst: 2, value: 3 }; 6]);
        module.instructions.push(Jump { target: 0 });
        let exact = CompactTier1Program::compile(&module).expect("maximum loop");
        // 8191 stores at 8 ticks, six loads and a jump.
        assert_eq!(
            exact.fast_loop_quantum_at(0).unwrap().max_iter_cost,
            u16::MAX
        );
        module.instructions.insert(0, LoadInt { dst: 2, value: 4 });
        let over = CompactTier1Program::compile(&module).expect("oversized loop");
        assert_eq!(over.fast_loop_quantum_at(0), None);
        assert!(over.fast_loop_scc_ids.iter().all(|tag| *tag == 0));
    }

    #[test]
    fn compact_tier1_tarjan_loop_quantum_hoists_multi_chunk_loops_with_exact_budget_g2vrp_15() {
        let mut module = Ir3Module::new(
            ContentHash::compute(b"g2vrp-15-tarjan-single"),
            "g2vrp-15-single.js",
        );
        // Canonical while-loop:
        // 0: r0 = 0 (acc)
        // 1: r1 = 0 (i)
        // 2: r2 = 5000 (limit)
        // 3: r3 = r1 >= r2   [header]
        // 4: JumpIf r3 -> 8  [exit if i >= 5000]
        // 5: r0 = r0 + r1
        // 6: r1 = r1 + 1
        // 7: Jump -> 3
        // 8: Return r0
        module.instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 0 },
            Ir3Instruction::LoadInt { dst: 1, value: 0 },
            Ir3Instruction::LoadInt {
                dst: 2,
                value: 5_000,
            },
            Ir3Instruction::Gte {
                dst: 3,
                lhs: 1,
                rhs: 2,
            },
            Ir3Instruction::JumpIf { cond: 3, target: 8 },
            Ir3Instruction::Add {
                dst: 0,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Inc { dst: 1, src: 1 },
            Ir3Instruction::Jump { target: 3 },
            Ir3Instruction::Return { value: 0 },
        ];
        let program = CompactTier1Program::compile(&module).expect("compact program compiles");
        assert!(program.loop_quantum_at(0).is_none());
        assert!(program.loop_quantum_at(5).is_none());
        let header_q = program
            .loop_quantum_at(3)
            .expect("Tarjan SCC pass must discover single-entry loop header at IP 3");
        assert_eq!(program.loops.headers.len(), 1);
        assert_eq!(program.fast_loop_quantum_at(3).unwrap().max_iter_cost, 5);
        assert_eq!(header_q.max_iter_cost, 5);
        for ip in 3..=7 {
            assert!(program.ip_in_loop_scc(header_q.header_scc_id, ip));
        }
        assert!(!program.ip_in_loop_scc(header_q.header_scc_id, 8));

        let mut full_cfg = ifc_test_config();
        full_cfg.instruction_budget = 100_000;
        let compact = QuickJsLane::with_config(full_cfg.clone())
            .execute_with_compact_tier1(&module, "g2vrp-15-compact", &program)
            .expect("multi-chunk hoisted loop completes");
        let baseline = QuickJsLane::with_config(full_cfg)
            .execute(&module, "g2vrp-15-baseline")
            .expect("baseline loop completes");
        // sum(0..5000) = 4999 * 5000 / 2 = 12_497_500
        assert_eq!(compact.value, Value::Int(12_497_500));
        assert_eq!(baseline.value, Value::Int(12_497_500));
        assert_eq!(
            compact.instructions_executed,
            baseline.instructions_executed
        );

        // Cross two 2048-iteration chunks (2 * 2048 * 5 = 20_480) plus partial tail:
        let mut cross_chunk_cfg = ifc_test_config();
        cross_chunk_cfg.instruction_budget = 20_492;
        let compact_err = QuickJsLane::with_config(cross_chunk_cfg.clone())
            .execute_with_compact_tier1(&module, "g2vrp-15-tight-compact", &program)
            .expect_err("compact must exhaust at exact instruction boundary");
        let baseline_err = QuickJsLane::with_config(cross_chunk_cfg)
            .execute(&module, "g2vrp-15-tight-baseline")
            .expect_err("baseline must exhaust at exact instruction boundary");
        assert_eq!(
            compact_err,
            InterpreterError::BudgetExhausted {
                executed: 20_492,
                budget: 20_492,
            }
        );
        assert_eq!(compact_err, baseline_err);
    }

    #[test]
    fn compact_tier1_tarjan_nested_loop_decomposes_outer_scc_to_hoist_innermost_header_g2vrp_15() {
        let mut module = Ir3Module::new(
            ContentHash::compute(b"g2vrp-15-tarjan-nested"),
            "g2vrp-15-nested.js",
        );
        // 2D nested loop:
        // 0: r0 = 0 (acc)
        // 1: r1 = 0 (i)
        // 2: r2 = 20 (outer_limit)
        // 3: r3 = 30 (inner_limit)
        // 4: r4 = r1 >= r2        [outer header]
        // 5: JumpIf r4 -> 14      [exit outer]
        // 6: r5 = 0 (j)
        // 7: r6 = r5 >= r3        [inner header]
        // 8: JumpIf r6 -> 12      [exit inner]
        // 9: r0 = r0 + r5
        // 10: r5 = r5 + 1
        // 11: Jump -> 7           [inner backedge]
        // 12: r1 = r1 + 1
        // 13: Jump -> 4           [outer backedge]
        // 14: Return r0
        module.instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 0 },
            Ir3Instruction::LoadInt { dst: 1, value: 0 },
            Ir3Instruction::LoadInt { dst: 2, value: 20 },
            Ir3Instruction::LoadInt { dst: 3, value: 30 },
            Ir3Instruction::Gte {
                dst: 4,
                lhs: 1,
                rhs: 2,
            },
            Ir3Instruction::JumpIf {
                cond: 4,
                target: 14,
            },
            Ir3Instruction::LoadInt { dst: 5, value: 0 },
            Ir3Instruction::Gte {
                dst: 6,
                lhs: 5,
                rhs: 3,
            },
            Ir3Instruction::JumpIf {
                cond: 6,
                target: 12,
            },
            Ir3Instruction::Add {
                dst: 0,
                lhs: 0,
                rhs: 5,
            },
            Ir3Instruction::Inc { dst: 5, src: 5 },
            Ir3Instruction::Jump { target: 7 },
            Ir3Instruction::Inc { dst: 1, src: 1 },
            Ir3Instruction::Jump { target: 4 },
            Ir3Instruction::Return { value: 0 },
        ];
        let program = CompactTier1Program::compile(&module).expect("compact program compiles");
        assert!(
            program.loop_quantum_at(4).is_none(),
            "outer loop body contains inner cycle and must decompose rather than claim flat bound"
        );
        let inner_q = program
            .loop_quantum_at(7)
            .expect("recursive Tarjan decomposition must isolate and hoist innermost header IP 7");
        assert_eq!(inner_q.max_iter_cost, 5);
        assert_eq!(program.fast_loop_quantum_at(7), Some(inner_q));
        assert_eq!(program.fast_loop_quantum_at(4), None);

        let mut full_cfg = ifc_test_config();
        full_cfg.instruction_budget = 50_000;
        let compact = QuickJsLane::with_config(full_cfg.clone())
            .execute_with_compact_tier1(&module, "g2vrp-15-nested-compact", &program)
            .expect("nested loop completes");
        let baseline = QuickJsLane::with_config(full_cfg)
            .execute(&module, "g2vrp-15-nested-baseline")
            .expect("baseline nested loop completes");
        // 20 * (29 * 30 / 2) = 20 * 435 = 8700
        assert_eq!(compact.value, Value::Int(8_700));
        assert_eq!(baseline.value, Value::Int(8_700));
        assert_eq!(
            compact.instructions_executed,
            baseline.instructions_executed
        );
    }
}
