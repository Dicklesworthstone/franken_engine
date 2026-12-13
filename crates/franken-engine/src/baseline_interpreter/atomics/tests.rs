//! Exercise the real promise store and waiter table, not an alternate scheduler.
use super::*;
use crate::promise_model::{PromiseHandle, PromiseState};

fn lower_pause_script(source: &str) -> Ir3Module {
    let tree = crate::parser_api_stability::parse_script(source).unwrap();
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "pause.js"),
        &LoweringContext::new("pause", "pause", "builtin-only"),
    )
    .unwrap()
    .ir3
}

#[test]
fn atomics_pause_is_versioned_in_both_lanes_and_leaves_waiters_alone() {
    let module = lower_pause_script(
        r#"
        let result = typeof Atomics.pause;
        if (result === 'function') {
            let coercions = 0;
            let caught = 0;
            const pause = Atomics.pause;
            try { pause({ valueOf() { ++coercions; return 2; } }); }
            catch (e) { if (e instanceof TypeError) ++caught; }
            try { pause(1.25); } catch (e) { if (e instanceof TypeError) ++caught; }
            try { new pause(); } catch (e) { if (e instanceof TypeError) ++caught; }
            result = [pause.name, pause.length, pause() === undefined,
                pause(-10) === undefined, pause(Number.MAX_VALUE) === undefined,
                coercions, caught, Object.prototype.toString.call(Reflect)].join('|');
        }
        result;
        "#,
    );
    let available = "pause|0|true|true|true|0|3|[object Reflect]";
    for (target, expected) in [
        (NodeBuiltinTarget::Node22, "undefined"),
        (NodeBuiltinTarget::Node24, available),
        (NodeBuiltinTarget::Node26, available),
    ] {
        let execution = ExecutionConfig {
            node_builtins: target,
            ..ExecutionConfig::default()
        };
        for mut config in [
            InterpreterConfig::deterministic_from_config(&execution),
            InterpreterConfig::throughput_from_config(&execution),
        ] {
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, "pause");
            let outcome = core.execute(&module).unwrap();
            assert_eq!(outcome.value, Value::str(expected), "{target:?}");
            assert!(core.atomics_async_waiters.is_empty());
        }
    }
}

#[test]
fn atomics_pause_observes_argument_labels_even_on_type_error() {
    let (mut core, _, _) = fixture(false);
    core.config.node_builtins = NodeBuiltinTarget::Node26;
    let pause = BuiltinFunction::atomics_method("pause").unwrap();
    let module = lower_pause_script("Atomics.pause();");
    for (value, succeeds) in [(Value::Int(3), true), (Value::str("3"), false)] {
        core.write_reg_with_label(1, value, Label::Secret).unwrap();
        core.clear_pending_hostcall_result_label();
        let result = core.atomics_method_call(&module, &pause, RegRange { start: 1, count: 1 });
        if succeeds {
            assert_eq!(result.unwrap(), Value::Undefined);
        } else {
            assert!(matches!(result, Err(InterpreterError::TypeError { .. })));
        }
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );
    }
}

fn fixture(throughput: bool) -> (InterpreterCore, TypedArrayView, TypedArrayView) {
    let tree = crate::parser_api_stability::parse_script(
        "({ a: new Int32Array(new SharedArrayBuffer(32)), b: new Int32Array(new SharedArrayBuffer(32)) });",
    )
    .expect("fixture parses");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "atomics-notify-state.js"),
        &LoweringContext::new("atomics-notify", "waiter-ownership", "builtin-only"),
    )
    .expect("fixture lowers")
    .ir3;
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
    let mut core = InterpreterCore::new(config, "atomics-notify-state");
    let Value::Object(root) = core.execute(&module).expect("fixture executes").value else {
        panic!("fixture root");
    };
    core.seed_register(0, Value::Object(root)).unwrap();
    let view = |name: &str| {
        let Some(Value::Object(id)) = core.heap[root.0 as usize].properties.get(name) else {
            panic!("fixture view");
        };
        core.heap[id.0 as usize]
            .typed_array
            .as_deref()
            .expect("native typed array")
            .clone()
    };
    let a = view("a");
    let b = view("b");
    (core, a, b)
}

fn queue(core: &InterpreterCore) -> Vec<PromiseHandle> {
    core.atomics_async_waiters
        .iter()
        .map(|w| w.promise)
        .collect()
}

fn pending(core: &InterpreterCore, promise: PromiseHandle) {
    assert_eq!(
        core.promise_store.get(promise).unwrap().state,
        PromiseState::Pending
    );
}

fn fulfilled(core: &InterpreterCore, promise: PromiseHandle, value: &str) {
    assert_eq!(
        core.promise_store.get(promise).unwrap().state,
        PromiseState::Fulfilled(crate::object_model::JsValue::Str(value.to_string()))
    );
}

fn accounted(core: &InterpreterCore) {
    assert_eq!(core.json_parse_temporary_bytes, 0);
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes()
    );
}

#[test]
fn partial_notifications_preserve_fifo_across_interleaved_buffers_and_offsets() {
    for throughput in [false, true] {
        let (mut core, a, b) = fixture(throughput);
        let mut original = Vec::new();
        for index in 0..36 {
            let (view, offset) = match index % 3 {
                0 => (&a, 0),
                1 => (&b, 0),
                _ => (&a, 1),
            };
            original.push(
                core.atomics_add_async_waiter(view, offset, f64::INFINITY, &Label::Public)
                    .unwrap(),
            );
        }
        assert_eq!(
            core.notify_atomics_waiters(a.buffer, 0, 3.0, &Label::Public)
                .unwrap(),
            3
        );
        let expected: Vec<_> = original
            .iter()
            .enumerate()
            .filter(|(i, _)| ![0, 3, 6].contains(i))
            .map(|(_, p)| *p)
            .collect();
        assert_eq!(queue(&core), expected);
        for (index, promise) in original.iter().enumerate() {
            if [0, 3, 6].contains(&index) {
                fulfilled(&core, *promise, "ok");
            } else {
                pending(&core, *promise);
            }
        }
        assert_eq!(
            core.notify_atomics_waiters(a.buffer, 4, f64::INFINITY, &Label::Public)
                .unwrap(),
            12
        );
        assert_eq!(
            core.notify_atomics_waiters(b.buffer, 0, f64::INFINITY, &Label::Public)
                .unwrap(),
            12
        );
        assert_eq!(
            core.notify_atomics_waiters(a.buffer, 0, f64::INFINITY, &Label::Public)
                .unwrap(),
            9
        );
        assert!(core.atomics_async_waiters.is_empty());
        for promise in original {
            fulfilled(&core, promise, "ok");
        }
        accounted(&core);
    }
}

#[test]
fn notification_reuses_the_queue_allocation_and_releases_all_waiter_charges() {
    for throughput in [false, true] {
        let (mut core, a, _) = fixture(throughput);
        let mut promises = Vec::new();
        for _ in 0..512 {
            promises.push(
                core.atomics_add_async_waiter(&a, 0, f64::INFINITY, &Label::Public)
                    .unwrap(),
            );
        }
        let pointer = core.atomics_async_waiters.as_ptr();
        let capacity = core.atomics_async_waiters.capacity();
        assert_eq!(
            core.atomics_async_waiters_memory_bytes(),
            512 * ATOMICS_WAITER_BYTES
        );
        assert_eq!(
            core.notify_atomics_waiters(a.buffer, 0, f64::INFINITY, &Label::Public)
                .unwrap(),
            512
        );
        assert_eq!(core.atomics_async_waiters.as_ptr(), pointer);
        assert_eq!(core.atomics_async_waiters.capacity(), capacity);
        assert_eq!(core.atomics_async_waiters_memory_bytes(), 0);
        for promise in promises {
            fulfilled(&core, promise, "ok");
        }
        accounted(&core);
    }
}

#[test]
fn completed_waiters_retire_both_timer_indexes_but_leave_live_timeouts_owned() {
    for throughput in [false, true] {
        let (mut core, a, b) = fixture(throughput);
        let first = core
            .atomics_add_async_waiter(&a, 0, 100_000.0, &Label::Public)
            .unwrap();
        let first_timer = core.atomics_async_waiters.last().unwrap().timer_id.unwrap();
        let other = core
            .atomics_add_async_waiter(&b, 0, 100_000.0, &Label::Public)
            .unwrap();
        let other_timer = core.atomics_async_waiters.last().unwrap().timer_id.unwrap();
        let expired = core
            .atomics_add_async_waiter(&a, 0, 100_000.0, &Label::Public)
            .unwrap();
        let expired_timer = core.atomics_async_waiters.last().unwrap().timer_id.unwrap();
        // Inject the timer's actual terminal promise state, without relying on
        // wall-clock sleeps or pretending this unit test drives the event loop.
        core.fulfill_promise(
            expired,
            crate::object_model::JsValue::Str("timed-out".into()),
            Label::Public,
        )
        .unwrap();
        assert_eq!(
            core.notify_atomics_waiters(a.buffer, 0, f64::INFINITY, &Label::Public)
                .unwrap(),
            1
        );
        fulfilled(&core, first, "ok");
        fulfilled(&core, expired, "timed-out");
        pending(&core, other);
        assert_eq!(queue(&core), [other]);
        for timer in [first_timer, expired_timer] {
            assert!(!core.active_timers.contains_key(&timer));
            assert!(!core.unref_timer_ids.contains(&timer));
        }
        assert!(core.active_timers.contains_key(&other_timer));
        assert!(core.unref_timer_ids.contains(&other_timer));
        let before = core.estimated_memory_bytes();
        core.prune_settled_atomics_waiters();
        assert_eq!(
            core.estimated_memory_bytes(),
            before,
            "retirement is idempotent"
        );
        accounted(&core);
    }
}

#[test]
fn work_refusal_does_not_unlink_a_pending_waiter_or_cancel_its_timeout() {
    for throughput in [false, true] {
        let (mut core, a, _) = fixture(throughput);
        let promise = core
            .atomics_add_async_waiter(&a, 0, 100_000.0, &Label::Public)
            .unwrap();
        let timer = core.atomics_async_waiters[0].timer_id.unwrap();
        let limit = core.config.instruction_budget;
        core.config.instruction_budget = 0;
        let outcome = core.notify_atomics_waiters(a.buffer, 0, f64::INFINITY, &Label::Public);
        assert!(
            matches!(outcome, Err(InterpreterError::BudgetExhausted { .. })),
            "{outcome:?}"
        );
        assert_eq!(queue(&core), [promise]);
        pending(&core, promise);
        assert!(core.active_timers.contains_key(&timer));
        assert!(core.unref_timer_ids.contains(&timer));
        assert!(core.pending_exception.is_none());
        core.config.instruction_budget = limit;
        assert_eq!(
            core.notify_atomics_waiters(a.buffer, 0, 1.0, &Label::Public)
                .unwrap(),
            1
        );
        fulfilled(&core, promise, "ok");
        accounted(&core);
    }
}

#[test]
fn settlement_admission_failure_keeps_the_waiter_available_for_retry() {
    for throughput in [false, true] {
        let (mut core, a, _) = fixture(throughput);
        let promise = core
            .atomics_add_async_waiter(&a, 0, 100_000.0, &Label::Public)
            .unwrap();
        let timer = core.atomics_async_waiters[0].timer_id.unwrap();
        let limit = core.config.max_total_memory_bytes;
        core.config.max_total_memory_bytes = core.estimated_memory_bytes();
        let label = Label::Custom {
            name: "notification-context".repeat(1024),
            level: 2,
        };
        let outcome = core.notify_atomics_waiters(a.buffer, 0, 1.0, &label);
        assert!(
            matches!(outcome, Err(InterpreterError::MemoryBudgetExceeded { .. })),
            "{outcome:?}"
        );
        assert_eq!(queue(&core), [promise]);
        pending(&core, promise);
        assert!(core.active_timers.contains_key(&timer));
        assert!(core.unref_timer_ids.contains(&timer));
        assert!(core.pending_exception.is_none());
        core.config.max_total_memory_bytes = limit;
        assert_eq!(
            core.notify_atomics_waiters(a.buffer, 0, 1.0, &Label::Secret)
                .unwrap(),
            1
        );
        fulfilled(&core, promise, "ok");
        assert_eq!(
            core.promise_store.get(promise).unwrap().label,
            Label::Secret
        );
        accounted(&core);
    }
}

#[test]
fn zero_count_never_settles_a_live_waiter() {
    let (mut core, a, _) = fixture(false);
    let promise = core
        .atomics_add_async_waiter(&a, 0, f64::INFINITY, &Label::Public)
        .unwrap();
    assert_eq!(
        core.notify_atomics_waiters(a.buffer, 0, 0.0, &Label::Public)
            .unwrap(),
        0
    );
    assert_eq!(queue(&core), [promise]);
    pending(&core, promise);
    accounted(&core);
}

#[test]
fn enormous_finite_wait_timeout_cannot_saturate_the_virtual_clock() {
    // JS accepts huge finite timeouts, even those beyond the range of u64.
    // waitAsync already bounds them to 2^53 ms; the synchronous path must
    // obey the same bound so later timers remain representable.
    for throughput in [false, true] {
        let tree = crate::parser_api_stability::parse_script(
            "const a = new Int32Array(new SharedArrayBuffer(4)); \
             Atomics.wait(a, 0, 0, 1e300);",
        )
        .expect("wait program parses");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "atomics-large-wait.js"),
            &LoweringContext::new("atomics-large-wait", "bounded-timeout", "builtin-only"),
        )
        .expect("wait program lowers")
        .ir3;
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
        let mut core = InterpreterCore::new(config, "atomics-large-wait");
        let result = core.execute(&module).expect("finite wait completes");
        assert_eq!(result.value, Value::str("timed-out"));
        let now = core.event_loop.clock.now_ms();
        assert!(
            (ATOMICS_MAX_TIMEOUT_MS..ATOMICS_MAX_TIMEOUT_MS + 1000).contains(&now),
            "large finite wait advanced virtual time to {now}"
        );
        accounted(&core);
    }
}

#[test]
fn wait_async_timeout_and_notify_preserve_ifc_labels() {
    for expected_label in [Label::Public, Label::Secret] {
        // 1. Timeout path: PendingTimerTaskKind::PromiseResolve must carry the
        //    waiter's creation label when fulfilling with "timed-out".
        let (mut core, a, _) = fixture(false);
        let timed_out_promise = core
            .atomics_add_async_waiter(&a, 0, 10.0, &expected_label)
            .unwrap();
        accounted(&core);
        assert_eq!(
            core.promise_store.get(timed_out_promise).unwrap().label,
            expected_label
        );
        let (&seq, _) = core
            .pending_timer_tasks
            .iter()
            .next()
            .expect("scheduled timeout task");
        let task = core.pending_timer_tasks.remove(&seq).unwrap();
        core.execute_pending_timer_task(task, None).unwrap();
        fulfilled(&core, timed_out_promise, "timed-out");
        assert_eq!(
            core.promise_store.get(timed_out_promise).unwrap().label,
            expected_label,
            "waitAsync timeout must preserve waiter IFC label"
        );
        core.prune_settled_atomics_waiters();
        accounted(&core);

        // 2. Notify path: a Public Atomics.notify waking a Secret waiter must
        //    preserve the waiter's Secret label on the fulfilled "ok" promise.
        let (mut core, a, _) = fixture(false);
        let notified_promise = core
            .atomics_add_async_waiter(&a, 0, f64::INFINITY, &expected_label)
            .unwrap();
        assert_eq!(
            core.notify_atomics_waiters(a.buffer, 0, 1.0, &Label::Public)
                .unwrap(),
            1
        );
        fulfilled(&core, notified_promise, "ok");
        assert_eq!(
            core.promise_store.get(notified_promise).unwrap().label,
            expected_label,
            "Public notify must not erase waiter IFC label"
        );
        accounted(&core);
    }
}
