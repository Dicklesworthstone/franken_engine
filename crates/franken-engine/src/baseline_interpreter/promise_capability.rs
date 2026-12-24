//! NewPromiseCapability for any constructor, and the Promise combinators'
//! spec algorithm (bd-9vouw.282).
//!
//! A capability is a promise with its resolve and reject functions (ES2020
//! 25.6.1.1). For %Promise% it is an engine promise and its own resolving
//! functions. For any other constructor C it is whatever `new C(executor)`
//! returns, with the functions C passed to the GetCapabilitiesExecutor
//! (25.6.1.5.1), a built-in bound to a holder object that records them, so
//! a constructor that calls the executor itself and returns any object
//! works. A Promise subclass reaches %Promise% through `super(executor)`,
//! and its capability is again an engine promise with its own functions.
//!
//! The combinators (25.6.4.1-3, ES2021 Promise.any) run the spec algorithm
//! whenever the inputs or the constructor can run observable guest code:
//! Get(C, "resolve") once, then per element Call(resolve, C, « value ») and
//! Invoke(nextPromise, "then", « onFulfilled, onRejected »), with element
//! functions bound to per-element holders that share the values, the
//! remaining count and the capability. Dense intrinsic arrays of primitives
//! and unmodified intrinsic promises use native element reactions in the
//! same registration and microtask order, with IFC label accumulation and
//! exact memory accounting (bd-9vouw.295).

use super::*;

mod reactions;

/// ES2020 25.6.1.1 PromiseCapability Record.
#[derive(Clone, Debug)]
pub(super) struct PromiseCapabilityRecord {
    pub(super) promise: Value,
    pub(super) resolve: Value,
    pub(super) reject: Value,
}

/// What every iteration of a combinator's spec algorithm uses: C, the
/// resolve read from it once, the capability and the shared holder.
struct CombinatorRun {
    constructor: Value,
    promise_resolve: Value,
    capability: PromiseCapabilityRecord,
    shared: ObjectId,
}

// Slots of the engine-owned holder objects (never reachable from guest code).
const CAPABILITY_RESOLVE: &str = "resolve";
const CAPABILITY_REJECT: &str = "reject";
const ELEMENT_INDEX: &str = "index";
const ELEMENT_ALREADY_CALLED: &str = "alreadyCalled";
const ELEMENT_SHARED: &str = "shared";
const SHARED_VALUES: &str = "values";
const SHARED_LENGTH: &str = "length";
const SHARED_REMAINING: &str = "remaining";

impl InterpreterCore {
    /// A fresh intrinsic result Array can bypass Get(then) only while its
    /// CURRENT canonical prototype chain proves the read inert. Any changed
    /// link, labeled metadata, or own then requires the observable path.
    /// Inspect only the two intrinsic objects: never walk a guest-supplied
    /// chain or invoke a Proxy merely to select the native implementation.
    fn fresh_array_resolution_is_inert(&self) -> bool {
        let then = RuntimePropertyKey::String(JsString::from("then"));
        let object_prototype = self.builtin_prototypes.get("Object").copied();
        for name in ["Array", "Object"] {
            let Some(&id) = self.builtin_prototypes.get(name) else {
                continue;
            };
            let Some(object) = self.heap.get(id.0 as usize) else {
                return false;
            };
            let expected_parent = if name == "Array" {
                object_prototype
            } else {
                None
            };
            if !self.promise_combinator_metadata_is_public(id)
                || object.contains_own_runtime_property(&then)
                || self.observable_prototype_link(object, id) != expected_parent
            {
                return false;
            }
        }
        true
    }

    /// Native element jobs call the aggregate's resolve function, not
    /// FulfillPromise. Recheck a newly built Array at SETTLEMENT time: guest
    /// code may have changed its prototypes since combinator registration.
    /// Race/any may likewise deliver an object whose then changed after its
    /// input promise fulfilled. Keep direct primitive/pristine-Array settlement
    /// and the existing native element jobs; only observable reads enter the
    /// shared resolver, with no extra reaction or hidden promise.
    pub(super) fn resolve_native_combinator_result(
        &mut self,
        module: Option<&Ir3Module>,
        promise: crate::promise_model::PromiseHandle,
        value: crate::object_model::JsValue,
        label: Label,
        fresh_array: bool,
    ) -> Result<(), InterpreterError> {
        // A Function carrier may hold a primitive (BigInt or an exact
        // malformed string). Inspect its borrowed value before decoding:
        // primitive winners reuse their carrier without copying its payload.
        let (object_like, value_bytes) = match &value {
            crate::object_model::JsValue::Object(_) => (true, 0),
            crate::object_model::JsValue::Function(id) if *id >= PROMISE_VALUE_CARRIER_BASE => {
                let carried = self
                    .promise_value_carriers
                    .get(id)
                    .expect("native result carrier remains retained by its input");
                let object_like = carried.is_object_like();
                (
                    object_like,
                    if object_like {
                        Self::estimate_value_bytes(carried)
                    } else {
                        0
                    },
                )
            }
            crate::object_model::JsValue::Function(_) => (true, 0),
            _ => (false, 0),
        };
        if !object_like || (fresh_array && self.fresh_array_resolution_is_inert()) {
            return self.fulfill_promise(promise, value, label);
        }
        // The decoded local and its GC root are separate logical owners.
        // Reserve both payloads and the scoped label clone before creating
        // them; the carrier stored in the input remains independently owned.
        let temporary_bytes = value_bytes
            .saturating_mul(2)
            .saturating_add(Self::estimate_label_bytes(&label));
        self.json_reserve_temporary(temporary_bytes)?;
        let value = self.js_value_to_value(&value);
        // The aggregate has not yet retained its new result. A then getter
        // may collect, so root both native locals through that observation.
        let held = vec![Value::Promise(promise.0), value.clone()];
        let outcome = self.with_event_job_gc_request(held, |core| {
            core.in_promise_resolution_context(&label, |core| {
                core.resolve_promise_with_value(module, promise, value, label.clone())
            })
        });
        drop(label);
        self.json_release_temporary(temporary_bytes);
        outcome
    }

    /// PromiseResolve reads run under the triggering observation's label.
    /// Shared by observable then reads, async-generator awaits and native
    /// combinator completion so
    /// getters, traps, throws and zero-argument effects retain that floor.
    /// Restore the caller's context and temporary ownership on every exit.
    pub(super) fn in_promise_resolution_context<T>(
        &mut self,
        floor: &Label,
        read: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        let context = self.json_parse_context_label()?;
        let context = self.join_owned_label_with_temporary_budget(context, floor)?;
        let saved_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        self.json_reserve_temporary(saved_bytes)?;
        if let Err(error) =
            self.apply_memory_component_delta(saved_bytes, Self::estimate_label_bytes(&context))
        {
            self.json_release_temporary(saved_bytes);
            return Err(error);
        }
        let saved_context = self.active_inline_callback_context_label.replace(context);
        let outcome = read(self);
        let context = self
            .active_inline_callback_context_label
            .take()
            .expect("nested then getters restore the Promise resolution context");
        self.active_inline_callback_context_label = saved_context;
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(Self::estimate_label_bytes(&context))
            .saturating_add(saved_bytes);
        self.json_release_temporary(saved_bytes);
        outcome
    }

    /// Whether `value` is this realm's %Promise%. Disposal and the default
    /// species of finally carry an internal constructor reference. Promise
    /// has its own global object, so it is absent from the table used by
    /// standard_constructor_name. Never consult a replaced global here.
    pub(super) fn is_intrinsic_promise_constructor(value: &Value) -> bool {
        matches!(value, Value::BuiltinFunction(builtin)
            if Self::materialized_global_prototype_name(builtin) == Some("Promise")
                || (builtin.kind == BuiltinFunctionKind::StandardConstructor
                    && &*builtin.module_specifier == "Promise"))
    }

    /// The engine promise of `record` when its resolve and reject are that
    /// promise's own resolving functions (%Promise%, or a subclass that
    /// reached it through `super(executor)`): reactions can settle it
    /// directly.
    pub(super) fn capability_native_promise(
        record: &PromiseCapabilityRecord,
    ) -> Option<crate::promise_model::PromiseHandle> {
        match (&record.promise, &record.resolve, &record.reject) {
            (
                Value::Promise(handle),
                Value::BuiltinFunction(resolve),
                Value::BuiltinFunction(reject),
            ) if resolve.kind == BuiltinFunctionKind::PromiseResolve
                && reject.kind == BuiltinFunctionKind::PromiseReject
                && resolve.bound_object == Some(*handle)
                && reject.bound_object == Some(*handle) =>
            {
                Some(crate::promise_model::PromiseHandle(*handle))
            }
            _ => None,
        }
    }

    /// The `this` of a Promise static: NewPromiseCapability(C) and
    /// PromiseResolve(C, x) need an object (ES2020 25.6.4), so a detached
    /// `const r = Promise.resolve; r(1)` is a TypeError, as in Node.
    pub(super) fn promise_static_this(
        receiver: Option<&Value>,
        name: &str,
    ) -> Result<Value, InterpreterError> {
        match receiver {
            Some(value) if value.is_object_like() => Ok(value.clone()),
            other => Err(InterpreterError::TypeError {
                expected: format!("object receiver for Promise.{name}"),
                got: other.map_or("undefined", Value::type_name).to_string(),
            }),
        }
    }

    /// ES2020 25.6.1.5 NewPromiseCapability(C). `roots` stay reachable
    /// while C runs.
    pub(super) fn new_promise_capability_record(
        &mut self,
        module: &Ir3Module,
        constructor: Value,
        roots: Vec<Value>,
    ) -> Result<PromiseCapabilityRecord, InterpreterError> {
        if Self::is_intrinsic_promise_constructor(&constructor) {
            let promise = self.create_promise()?;
            return Ok(PromiseCapabilityRecord {
                promise: Value::Promise(promise.0),
                resolve: self.make_promise_capability(BuiltinFunctionKind::PromiseResolve, promise),
                reject: self.make_promise_capability(BuiltinFunctionKind::PromiseReject, promise),
            });
        }
        if !self.is_constructible_value(&constructor) {
            return Err(InterpreterError::TypeError {
                expected: "constructor for NewPromiseCapability".to_string(),
                got: constructor.type_name().to_string(),
            });
        }
        let holder = self.alloc_object_with_properties(&[
            (CAPABILITY_RESOLVE, Value::Undefined),
            (CAPABILITY_REJECT, Value::Undefined),
        ])?;
        let executor = Value::BuiltinFunction(BuiltinFunction::bound_to(
            BuiltinFunctionKind::PromiseCapabilityExecutor,
            holder,
        ));
        let mut held = roots;
        held.push(Value::Object(holder));
        let (promise, label) = self.with_gc_nested_request(held, |core| {
            core.invoke_inline_construct_with_labels(
                Some(module),
                constructor,
                vec![executor],
                None,
                None,
            )
        })?;
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        let resolve = self.capability_holder_slot(holder, CAPABILITY_RESOLVE);
        let reject = self.capability_holder_slot(holder, CAPABILITY_REJECT);
        if !resolve.is_callable() || !reject.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable resolve and reject from a promise capability executor"
                    .to_string(),
                got: format!("{}, {}", resolve.type_name(), reject.type_name()),
            });
        }
        Ok(PromiseCapabilityRecord {
            promise,
            resolve,
            reject,
        })
    }

    fn capability_holder_slot(&self, holder: ObjectId, key: &str) -> Value {
        self.heap
            .get(holder.0 as usize)
            .and_then(|object| {
                object.own_runtime_property_value(&RuntimePropertyKey::String(JsString::from(key)))
            })
            .unwrap_or(Value::Undefined)
    }

    /// ES2020 25.6.1.5.1 GetCapabilitiesExecutor Functions: records resolve
    /// and reject once; a second call after either was set to something
    /// other than undefined is a TypeError.
    pub(super) fn promise_capability_executor_call(
        &mut self,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let Some(holder) = builtin.bound_object.map(ObjectId) else {
            return Ok(Value::Undefined);
        };
        for key in [CAPABILITY_RESOLVE, CAPABILITY_REJECT] {
            if !matches!(self.capability_holder_slot(holder, key), Value::Undefined) {
                return Err(InterpreterError::TypeError {
                    expected: "a promise capability executor whose resolve and reject are unset"
                        .to_string(),
                    got: format!("{key} already set"),
                });
            }
        }
        let resolve = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let reject = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        self.set_object_property(holder, CAPABILITY_RESOLVE.to_string(), resolve)?;
        self.set_object_property(holder, CAPABILITY_REJECT.to_string(), reject)?;
        Ok(Value::Undefined)
    }

    /// Node 24 and 26 implement the ES2025 order. Construct the capability
    /// before the synchronous callback, even when it returns a native promise.
    /// Only the callback's JavaScript exception becomes a rejection.
    pub(super) fn promise_try_call(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        receiver: Option<&Value>,
    ) -> Result<Value, InterpreterError> {
        let constructor = Self::promise_static_this(receiver, "try")?;
        let label = self.join_arg_range_with_object_mutation_label(args)?;
        self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
        let roots = if Self::is_intrinsic_promise_constructor(&constructor) {
            Vec::new()
        } else {
            self.check_temporary_memory_budget(
                u64::from(args.count).saturating_mul(size_of::<Value>() as u64),
            )?;
            self.call_arguments(args)?
        };
        let capability = self.new_promise_capability_record(module, constructor, roots)?;
        let context = self.promise_rejection_context(label)?;
        let callback = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let completion = if callback.is_callable() {
            let count = args.count.saturating_sub(1);
            self.preflight_inline_method_call_with_argument_label_and_temporary(
                Some(module),
                &callback,
                count as usize,
                Some(&context),
                (u64::from(count) + 3).saturating_mul(size_of::<Value>() as u64),
            )?;
            let arguments = self.call_arguments(RegRange {
                start: args.start.saturating_add(1),
                count,
            })?;
            let held = vec![
                capability.promise.clone(),
                capability.resolve.clone(),
                capability.reject.clone(),
            ];
            self.with_gc_nested_request(held, |core| {
                core.invoke_inline_method_call_with_argument_label_preflighted(
                    Some(module),
                    callback,
                    Value::Undefined,
                    arguments,
                    Some(context.clone()),
                )
            })
        } else {
            Err(InterpreterError::TypeError {
                expected: "callable Promise.try callback".to_owned(),
                got: callback.type_name().to_owned(),
            })
        };
        let (settle, value, label) = match completion {
            Ok((value, label)) => (capability.resolve, value, label),
            Err(error) => {
                let (thrown, label) = self.promise_rejection_completion(error)?;
                (capability.reject, thrown, label)
            }
        };
        let label = context.join(&label);
        self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
        let (_, settlement_label) =
            self.with_gc_nested_request(vec![capability.promise.clone()], |core| {
                core.invoke_inline_method_call_with_argument_label(
                    Some(module),
                    settle,
                    Value::Undefined,
                    vec![value],
                    Some(label),
                )
            })?;
        self.join_into_pending_hostcall_result_label(Some(settlement_label))?;
        Ok(capability.promise)
    }

    /// ES2020 25.6.4.5.1 PromiseResolve(C, x):
    /// a promise whose `constructor` is C is returned as is; anything else
    /// resolves a new capability of C.
    pub(super) fn promise_resolve_with_constructor(
        &mut self,
        module: &Ir3Module,
        constructor: Value,
        value: Value,
        label: Label,
    ) -> Result<Value, InterpreterError> {
        if matches!(value, Value::Promise(_)) {
            let value_constructor = self.get_v(
                module,
                &value,
                &RuntimePropertyKey::String(JsString::from("constructor")),
            )?;
            // Either representation of %Promise% is the same constructor
            // (see await_keeps_promise): Promise.prototype.finally's default C
            // is the standard-constructor reference, the promise's
            // `constructor` the materialized global.
            if Self::values_equal(&value_constructor, &constructor)
                || (Self::is_intrinsic_promise_constructor(&value_constructor)
                    && Self::is_intrinsic_promise_constructor(&constructor))
            {
                return Ok(value);
            }
        }
        let capability =
            self.new_promise_capability_record(module, constructor, vec![value.clone()])?;
        let label = label.join(
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
        );
        if let Some(promise) = Self::capability_native_promise(&capability)
            && value.is_object_like()
        {
            // A native capability can resolve every ECMAScript object through
            // the existing observable thenable path. Callable and iterator
            // values use dedicated Value variants; routing only native Promise
            // values here skipped their Get(then) entirely.
            let Value::BuiltinFunction(resolve) = &capability.resolve else {
                unreachable!("a native capability has native resolving functions")
            };
            if self.promise_is_settled(promise)
                || resolve
                    .iterator_handle
                    .is_some_and(|epoch| epoch != self.promise_resolver_epoch(promise))
            {
                // A custom constructor can return an already-resolved native
                // capability. Calling its original resolve is then a no-op,
                // including when it is still pending while adopting a value.
                return Ok(capability.promise);
            }
            if value == Value::Promise(promise.0) {
                self.resolve_promise_to_native(promise, promise, label)?;
            } else {
                self.resolve_promise_with_observable_then(Some(module), promise, value, label)?;
            }
            return Ok(capability.promise);
        }
        self.invoke_inline_method_call_with_argument_label(
            Some(module),
            capability.resolve.clone(),
            Value::Undefined,
            vec![value],
            Some(label),
        )?;
        Ok(capability.promise)
    }

    /// Await's PromiseResolve(%Promise%, promise) step 2 (ES2020 6.2.3.1,
    /// 25.6.4.5.1; bd-9vouw.352): whether Get(promise, "constructor") is
    /// %Promise%, so the promise itself is awaited. The read is observable
    /// (an own property, a subclass prototype's, a redefined
    /// Promise.prototype.constructor) and its abrupt completion is the
    /// await's; any other constructor awaits a fresh %Promise% resolved with
    /// the promise, which reads its `then`.
    pub(super) fn await_keeps_promise(
        &mut self,
        module: &Ir3Module,
        promise: u32,
    ) -> Result<bool, InterpreterError> {
        if self.promise_constructor_read_is_inert(module, &Value::Promise(promise))? {
            return Ok(true);
        }
        let constructor = self.get_v(
            module,
            &Value::Promise(promise),
            &RuntimePropertyKey::String(JsString::from("constructor")),
        )?;
        // The realm's %Promise% has two representations (the materialized
        // global and a standard-constructor reference); comparing with one of
        // them by value missed the other and wrapped every awaited native
        // promise, two jobs late.
        Ok(Self::is_intrinsic_promise_constructor(&constructor))
    }

    /// Promise.reject(r) for a C other than %Promise% (ES2020 25.6.4.4).
    pub(super) fn promise_reject_with_constructor(
        &mut self,
        module: &Ir3Module,
        constructor: Value,
        reason: Value,
    ) -> Result<Value, InterpreterError> {
        let mut label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }
        if let Value::Object(reason_id) = &reason
            && let Some(reason_label) = self.object_mutation_labels.get(reason_id)
        {
            label = label.join(reason_label);
        }
        let capability =
            self.new_promise_capability_record(module, constructor, vec![reason.clone()])?;
        if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
            label = label.join(pending);
        }
        self.invoke_inline_method_call_with_argument_label(
            Some(module),
            capability.reject.clone(),
            Value::Undefined,
            vec![reason],
            Some(label),
        )?;
        Ok(capability.promise)
    }

    /// A guest-visible error as the value a `catch` would see, with its
    /// label; a resource refusal or host fault stays an interpreter error.
    pub(super) fn catchable_thrown_value(
        &mut self,
        error: InterpreterError,
    ) -> Result<(Value, Label), InterpreterError> {
        if matches!(error, InterpreterError::UncaughtException { .. }) {
            return self.take_pending_exception_slot().ok_or(error);
        }
        if Self::js_catchable_error_name(&error).is_some() {
            return Ok((self.native_error_to_thrown_value(&error)?, Label::Public));
        }
        Err(error)
    }

    /// IfAbruptRejectPromise: a catchable error rejects the capability's
    /// promise, which is returned.
    fn reject_capability_with_error(
        &mut self,
        module: &Ir3Module,
        capability: &PromiseCapabilityRecord,
        error: InterpreterError,
    ) -> Result<Value, InterpreterError> {
        let completion = self.promise_rejection_completion(error)?;
        self.reject_capability_with_completion(module, capability, completion)
    }

    /// Capture the thrown value AND the observation context before any other
    /// guest call can replace the pending exception/result-label slots. Fatal
    /// runtime errors are not JavaScript completions and leave those slots alone.
    fn promise_rejection_completion(
        &mut self,
        error: InterpreterError,
    ) -> Result<(Value, Label), InterpreterError> {
        let (thrown, label) = self.catchable_thrown_value(error)?;
        let label = self.promise_rejection_context(label)?;
        Ok((thrown, label))
    }

    fn promise_rejection_context(&mut self, label: Label) -> Result<Label, InterpreterError> {
        Ok(label
            .join(&self.clone_active_execution_context_label()?)
            .join(
                self.pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public),
            ))
    }

    fn reject_capability_with_completion(
        &mut self,
        module: &Ir3Module,
        capability: &PromiseCapabilityRecord,
        (thrown, label): (Value, Label),
    ) -> Result<Value, InterpreterError> {
        // Retain the captured failure's floor and any additional observations
        // made during cleanup. Public cleanup must not declassify the failure.
        let label = self.promise_rejection_context(label)?;
        self.invoke_inline_method_call_with_argument_label(
            Some(module),
            capability.reject.clone(),
            Value::Undefined,
            vec![thrown],
            Some(label),
        )?;
        Ok(capability.promise.clone())
    }

    fn reject_combinator_step(
        &mut self,
        module: &Ir3Module,
        capability: &PromiseCapabilityRecord,
        iterator: Value,
        error: InterpreterError,
    ) -> Result<Value, InterpreterError> {
        // UncaughtException carries a description, not the thrown Value.
        // Capture the real completion before IteratorClose can overwrite it.
        // This also refuses cancellation, budget exhaustion and host faults
        // BEFORE invoking a guest return getter, return method or reject hook.
        let completion = self.promise_rejection_completion(error)?;
        self.with_event_job_gc_request(
            vec![
                completion.0.clone(),
                iterator.clone(),
                capability.promise.clone(),
                capability.resolve.clone(),
                capability.reject.clone(),
            ],
            |this| {
                if let Err(close_error) =
                    this.close_iterator(module, iterator, IteratorCloseReason::Throw)
                {
                    // A guest cleanup error loses to the original throw. A
                    // fatal cleanup failure still stops native execution.
                    if !matches!(close_error, InterpreterError::UncaughtException { .. })
                        && Self::js_catchable_error_name(&close_error).is_none()
                    {
                        return Err(close_error);
                    }
                }
                // A close implementation may restore its saved exception slot.
                // This path owns its original completion separately; no cleanup
                // exception may leak into the capability's reject invocation.
                let _ = this.take_pending_exception_slot();
                this.reject_capability_with_completion(module, capability, completion)
            },
        )
    }

    /// Whether %Promise.prototype%.then is still the intrinsic one (an
    /// accessor or any other value is a replacement). Reads no guest code.
    fn promise_prototype_then_is_intrinsic(&self) -> bool {
        let Some(&prototype) = self.builtin_prototypes.get("Promise") else {
            return true;
        };
        match self.heap.get(prototype.0 as usize).and_then(|object| {
            object.own_runtime_property_value(&RuntimePropertyKey::String(JsString::from("then")))
        }) {
            None => !self.virtual_own_property_deleted(
                prototype,
                &RuntimePropertyKey::String(JsString::from("then")),
            ),
            Some(Value::BuiltinFunction(builtin)) => {
                builtin.kind == BuiltinFunctionKind::PromiseThen
            }
            Some(_) => false,
        }
    }

    /// A no-guest-code proof for the native combinator lane. Custom iterables
    /// must interleave `next`, PromiseResolve and `then`; collecting them first
    /// changes observable order. Likewise a promise's own properties, a
    /// subclass prototype, indexed accessors, or changed intrinsics must use
    /// the ordinary algorithm below, with every Get performed exactly once.
    fn promise_combinator_has_native_inputs(
        &mut self,
        module: &Ir3Module,
        constructor: &Value,
        iterable: &Value,
    ) -> Result<bool, InterpreterError> {
        let Value::Object(array_id) = iterable else {
            return Ok(false);
        };
        let Some(array) = self.heap.get(array_id.0 as usize) else {
            return Ok(false);
        };
        // The label of an element goes with the element.
        if self.own_stored_runtime_property_label(*array_id, &Self::generic_length_key())
            != Label::Public
            || !array.is_array
            || array.is_null_prototype
            || array
                .prototype
                .is_some_and(|prototype| self.builtin_prototypes.get("Array") != Some(&prototype))
            || array.contains_own_runtime_property(&RuntimePropertyKey::Symbol(
                WellKnownSymbol::Iterator.id(),
            ))
        {
            return Ok(false);
        }
        for (prototype, key, kind) in [
            (
                "Array",
                RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id()),
                BuiltinFunctionKind::ArrayValues,
            ),
            (
                ARRAY_ITERATOR_PROTOTYPE,
                RuntimePropertyKey::String(JsString::from("next")),
                BuiltinFunctionKind::IteratorNext,
            ),
        ] {
            if let Some(&id) = self.builtin_prototypes.get(prototype) {
                if !self.promise_combinator_metadata_is_public(id)
                    || self.virtual_own_property_deleted(id, &key)
                {
                    return Ok(false);
                }
                if let Some(value) = self
                    .heap
                    .get(id.0 as usize)
                    .and_then(|object| object.own_runtime_property_value(&key))
                    && !matches!(value, Value::BuiltinFunction(builtin)
                        if builtin.kind == kind && builtin.bound_object.is_none()
                            && builtin.iterator_handle.is_none())
                {
                    return Ok(false);
                }
            }
        }
        let constructor_key = RuntimePropertyKey::String(JsString::from("constructor"));
        if let Some(&prototype) = self.builtin_prototypes.get("Promise") {
            if !self.promise_combinator_metadata_is_public(prototype)
                || self.virtual_own_property_deleted(prototype, &constructor_key)
            {
                return Ok(false);
            }
            if let Some(value) = self
                .heap
                .get(prototype.0 as usize)
                .and_then(|object| object.own_runtime_property_value(&constructor_key))
                && !Self::is_intrinsic_promise_constructor(&value)
            {
                return Ok(false);
            }
        }
        // Promise.prototype.then performs SpeciesConstructor even when its
        // constructor is %Promise%. Only the actual native getter is inert.
        if let Value::BuiltinFunction(builtin) = constructor
            && let Some(properties) = Self::builtin_function_property_object(builtin)
                .or(self.function_own_property_object(module, constructor)?)
        {
            if !self.promise_combinator_metadata_is_public(properties) {
                return Ok(false);
            }
            let species_key = RuntimePropertyKey::Symbol(WellKnownSymbol::Species.id());
            let species = self
                .heap
                .get(properties.0 as usize)
                .and_then(|object| object.own_runtime_property_value(&species_key));
            let native_getter = Value::BuiltinFunction(BuiltinFunction::prototype_getter(
                "Promise",
                prototype_getters::SPECIES_GETTER_KEY,
            ));
            if !matches!(species, Some(Value::Accessor { get: Some(getter), set: None })
                if *getter == native_getter)
            {
                return Ok(false);
            }
        }
        let length = self.array_like_length(*array_id)?;
        for index in 0..length {
            self.json_charge_work()?;
            let key = Self::generic_index_key(index as u64);
            let value = self
                .heap
                .get(array_id.0 as usize)
                .and_then(|array| array.own_runtime_property_value(&key));
            match value {
                Some(value @ Value::Promise(_)) => {
                    // Backing storage can carry an own constructor/then or a
                    // subclass prototype. Do not read either speculatively.
                    if self.function_own_property_object(module, &value)?.is_some() {
                        return Ok(false);
                    }
                }
                Some(
                    Value::Undefined
                    | Value::Null
                    | Value::Bool(_)
                    | Value::Int(_)
                    | Value::Float(_)
                    | Value::Str(_)
                    | Value::Symbol(_)
                    | Value::BigInt(_),
                ) => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Whether %Promise.prototype%.then called on the native promise
    /// `source` (a PromiseResolveThenableJob's call) has no effect beyond
    /// its reaction, so resolving with `source` may adopt it directly:
    /// `source` has no own properties and no subclass prototype, and
    /// %Promise.prototype%.constructor and the realm's Promise[@@species]
    /// are unchanged and unlabeled, so SpeciesConstructor reads no guest code
    /// and constructs nothing. A Promise subclass instance's `then` constructs
    /// the subclass, which `count` in Promise.prototype.finally's steps
    /// observes (bd-9vouw.349). Reads no guest code.
    pub(super) fn native_then_is_inert(
        &self,
        module: &Ir3Module,
        source: &Value,
    ) -> Result<bool, InterpreterError> {
        if !self.promise_constructor_read_is_inert(module, source)? {
            return Ok(false);
        }
        // An unseeded realm Promise has no property object to redefine
        // @@species on.
        let Some(binding) = self.realm_dynamic_globals.get("Promise") else {
            return Ok(true);
        };
        let promise = binding.state()?.value.clone();
        let Value::BuiltinFunction(builtin) = &promise else {
            return Ok(false);
        };
        let Some(properties) = Self::builtin_function_property_object(builtin)
            .filter(|_| builtin.kind == BuiltinFunctionKind::PromiseConstructor)
        else {
            return Ok(false);
        };
        if !self.promise_combinator_metadata_is_public(properties) {
            return Ok(false);
        }
        let species = self.heap.get(properties.0 as usize).and_then(|object| {
            object.own_runtime_property_value(&RuntimePropertyKey::Symbol(
                WellKnownSymbol::Species.id(),
            ))
        });
        let native_getter = Value::BuiltinFunction(BuiltinFunction::prototype_getter(
            "Promise",
            prototype_getters::SPECIES_GETTER_KEY,
        ));
        let native = matches!(species, Some(Value::Accessor { get: Some(getter), set: None })
            if *getter == native_getter);
        Ok(native)
    }

    /// Whether Get(source, "constructor") on the native promise `source` is
    /// %Promise% with nothing to observe: `source` has no own properties and
    /// no subclass prototype, and %Promise.prototype%'s `constructor` is the
    /// intrinsic, not deleted and unlabeled. Await and PromiseResolve then
    /// keep `source` without the read, which allocated (bd-9vouw.352: an
    /// exactly budgeted async generator await ran out by 199 bytes). Reads
    /// no guest code.
    pub(super) fn promise_constructor_read_is_inert(
        &self,
        module: &Ir3Module,
        source: &Value,
    ) -> Result<bool, InterpreterError> {
        if self.function_own_property_object(module, source)?.is_some() {
            return Ok(false);
        }
        let constructor_key = RuntimePropertyKey::String(JsString::from("constructor"));
        if let Some(&prototype) = self.builtin_prototypes.get("Promise") {
            if !self.promise_combinator_metadata_is_public(prototype)
                || self.virtual_own_property_deleted(prototype, &constructor_key)
            {
                return Ok(false);
            }
            if let Some(value) = self
                .heap
                .get(prototype.0 as usize)
                .and_then(|object| object.own_runtime_property_value(&constructor_key))
                && !Self::is_intrinsic_promise_constructor(&value)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Identity alone cannot justify skipping a Get: an unchanged intrinsic
    /// can have a secret property label. Let the ordinary algorithm perform
    /// those reads, including symbol metadata, without speculative getters.
    fn promise_combinator_metadata_is_public(&self, object: ObjectId) -> bool {
        self.object_mutation_labels
            .get(&object)
            .is_none_or(|label| *label == Label::Public)
            && self
                .heap
                .get(object.0 as usize)
                .is_some_and(HeapObject::property_labels_is_empty)
    }

    /// Promise.all / allSettled / any / race with `this` (ES2020 25.6.4.1-3,
    /// ES2021 27.2.4.3). `capability_tag` is the native combinator's.
    pub(super) fn promise_combinator_call(
        &mut self,
        module: &Ir3Module,
        kind: PromiseCombinatorKind,
        capability_tag: &str,
        name: &str,
        args: RegRange,
        receiver: Option<&Value>,
    ) -> Result<Value, InterpreterError> {
        let constructor = Self::promise_static_this(receiver, name)?;
        let iterable = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let observed = self.pending_hostcall_result_label.clone();
        let mut registration_label = self.join_arg_range_with_object_mutation_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            registration_label = registration_label.join(exec_ctx);
        }
        self.replace_pending_hostcall_result_label(Some(
            registration_label.join(
                self.pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public),
            ),
        ))?;
        // Guest code (C, its `resolve` getter, iterators, `then`) runs while
        // native locals hold values: no collection until this returns.
        self.gc_nested_request = None;
        // Step 2: NewPromiseCapability(C), observable only for a C other
        // than %Promise%, before step 3's GetPromiseResolve(C).
        let intrinsic = Self::is_intrinsic_promise_constructor(&constructor);
        let capability = if intrinsic {
            None
        } else {
            self.raise_run_label(&registration_label)?;
            Some(self.new_promise_capability_record(
                module,
                constructor.clone(),
                vec![iterable.clone()],
            )?)
        };
        let resolve_key = RuntimePropertyKey::String(JsString::from("resolve"));
        let promise_resolve = self.get_v(module, &constructor, &resolve_key);
        if intrinsic
            && matches!(&promise_resolve, Ok(Value::BuiltinFunction(builtin))
                if builtin.kind == BuiltinFunctionKind::PromiseResolve
                    && builtin.bound_object.is_none())
            && self.promise_prototype_then_is_intrinsic()
            && self.fresh_array_resolution_is_inert()
            && self.promise_combinator_has_native_inputs(module, &constructor, &iterable)?
        {
            self.replace_pending_hostcall_result_label(observed)?;
            return self.dispatch_promise_hostcall(capability_tag, args, Some(module));
        }
        // The general algorithm runs code of the program between the inputs.
        self.raise_run_label(&registration_label)?;
        let capability = match capability {
            Some(capability) => capability,
            None => self.new_promise_capability_record(
                module,
                constructor.clone(),
                vec![iterable.clone()],
            )?,
        };
        let promise_resolve = match promise_resolve {
            Ok(value) if value.is_callable() => value,
            Ok(value) => {
                let error = InterpreterError::TypeError {
                    expected: format!("callable resolve of the Promise.{name} constructor"),
                    got: value.type_name().to_string(),
                };
                return self.reject_capability_with_error(module, &capability, error);
            }
            Err(error) => return self.reject_capability_with_error(module, &capability, error),
        };
        let iterator = match self.init_for_of_iterator(Some(module), iterable) {
            Ok(iterator) => iterator,
            Err(error) => return self.reject_capability_with_error(module, &capability, error),
        };
        let shared = self.alloc_object_with_properties(&[
            (SHARED_LENGTH, Value::Int(0)),
            (SHARED_REMAINING, Value::Int(1)),
            (CAPABILITY_RESOLVE, capability.resolve.clone()),
            (CAPABILITY_REJECT, capability.reject.clone()),
        ])?;
        let values = self.alloc_object_with_prototype(None)?;
        self.set_object_property(shared, SHARED_VALUES.to_string(), Value::Object(values))?;
        let registration_label = registration_label.join(
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
        );
        self.join_direct_object_mutation_label(shared, &registration_label)?;
        let run = CombinatorRun {
            constructor,
            promise_resolve,
            capability,
            shared,
        };
        let mut index = 0_i64;
        loop {
            // An error of the iterator itself leaves it done: no close.
            let value = match self.advance_for_of_iterator(Some(module), iterator.clone()) {
                Ok(Some(value)) => value,
                Ok(None) => break,
                Err(error) => {
                    return self.reject_capability_with_error(module, &run.capability, error);
                }
            };
            if let Err(error) = self.promise_combinator_step(module, kind, &run, index, value) {
                return self.reject_combinator_step(module, &run.capability, iterator, error);
            }
            index += 1;
        }
        if kind != PromiseCombinatorKind::Race
            && let Err(error) = self.promise_combinator_element_done(module, kind, run.shared)
        {
            return self.reject_capability_with_error(module, &run.capability, error);
        }
        Ok(run.capability.promise)
    }

    /// One iteration of PerformPromiseAll / AllSettled / Any / Race: the
    /// values slot, Call(promiseResolve, C, « value »), the element
    /// functions, and Invoke(nextPromise, "then", « onFulfilled, onRejected »).
    fn promise_combinator_step(
        &mut self,
        module: &Ir3Module,
        kind: PromiseCombinatorKind,
        run: &CombinatorRun,
        index: i64,
        value: Value,
    ) -> Result<(), InterpreterError> {
        let CombinatorRun {
            constructor,
            promise_resolve,
            capability,
            shared,
        } = run;
        let shared = *shared;
        let mut label = self
            .object_mutation_labels
            .get(&shared)
            .unwrap_or(&Label::Public)
            .join(
                self.pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public),
            );
        if kind != PromiseCombinatorKind::Race {
            let Value::Object(values) = self.capability_holder_slot(shared, SHARED_VALUES) else {
                return Err(InterpreterError::TypeError {
                    expected: "combinator values list".to_string(),
                    got: "missing".to_string(),
                });
            };
            self.set_object_property(values, index.to_string(), Value::Undefined)?;
            self.set_object_property(shared, SHARED_LENGTH.to_string(), Value::Int(index + 1))?;
        }
        let (next_promise, resolve_label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            promise_resolve.clone(),
            constructor.clone(),
            vec![value],
            Some(label.clone()),
        )?;
        label = label.join(&resolve_label);
        let element = |element_kind: BuiltinFunctionKind, holder: ObjectId| {
            Value::BuiltinFunction(BuiltinFunction::bound_to(element_kind, holder))
        };
        let (on_fulfilled, on_rejected) = if kind == PromiseCombinatorKind::Race {
            (capability.resolve.clone(), capability.reject.clone())
        } else {
            let holder = self.alloc_object_with_properties(&[
                (ELEMENT_INDEX, Value::Int(index)),
                (ELEMENT_ALREADY_CALLED, Value::Bool(false)),
                (ELEMENT_SHARED, Value::Object(shared)),
            ])?;
            let remaining = self.combinator_remaining(shared)?;
            self.set_object_property(
                shared,
                SHARED_REMAINING.to_string(),
                Value::Int(remaining + 1),
            )?;
            match kind {
                PromiseCombinatorKind::All => (
                    element(BuiltinFunctionKind::PromiseAllResolveElement, holder),
                    capability.reject.clone(),
                ),
                PromiseCombinatorKind::AllSettled => (
                    element(BuiltinFunctionKind::PromiseAllSettledResolveElement, holder),
                    element(BuiltinFunctionKind::PromiseAllSettledRejectElement, holder),
                ),
                _ => (
                    capability.resolve.clone(),
                    element(BuiltinFunctionKind::PromiseAnyRejectElement, holder),
                ),
            }
        };
        let then = self.get_v(
            module,
            &next_promise,
            &RuntimePropertyKey::String(JsString::from("then")),
        )?;
        label = label.join(
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
        );
        self.join_direct_object_mutation_label(shared, &label)?;
        self.invoke_inline_method_call_with_argument_label(
            Some(module),
            then,
            next_promise,
            vec![on_fulfilled, on_rejected],
            Some(label),
        )?;
        Ok(())
    }

    fn combinator_remaining(&self, shared: ObjectId) -> Result<i64, InterpreterError> {
        match self.capability_holder_slot(shared, SHARED_REMAINING) {
            Value::Int(remaining) => Ok(remaining),
            other => Err(InterpreterError::TypeError {
                expected: "combinator remaining count".to_string(),
                got: other.type_name().to_string(),
            }),
        }
    }

    /// remainingElementsCount - 1; at zero, the capability settles with the
    /// gathered values (all, allSettled) or an AggregateError of the
    /// reasons (any).
    fn promise_combinator_element_done(
        &mut self,
        module: &Ir3Module,
        kind: PromiseCombinatorKind,
        shared: ObjectId,
    ) -> Result<(), InterpreterError> {
        let remaining = self.combinator_remaining(shared)? - 1;
        self.set_object_property(shared, SHARED_REMAINING.to_string(), Value::Int(remaining))?;
        if remaining != 0 {
            return Ok(());
        }
        let Value::Object(values) = self.capability_holder_slot(shared, SHARED_VALUES) else {
            return Ok(());
        };
        let length = match self.capability_holder_slot(shared, SHARED_LENGTH) {
            Value::Int(length) => length,
            _ => 0,
        };
        let gathered: Vec<Value> = (0..length)
            .map(|index| self.capability_holder_slot(values, &index.to_string()))
            .collect();
        let label = self
            .object_mutation_labels
            .get(&shared)
            .unwrap_or(&Label::Public)
            .join(&self.clone_active_execution_context_label()?);
        if kind == PromiseCombinatorKind::Any {
            // Rejection reasons are arbitrary Values, not just ordinary heap
            // objects and primitives supported by the legacy display carrier.
            // Do not turn functions, iterators, native promises or exact scalar
            // values into strings while constructing AggregateError.errors.
            let errors = gathered
                .iter()
                .map(|value| self.promise_value(value))
                .collect::<Result<Vec<_>, _>>()?;
            let error = self.build_aggregate_error(errors)?;
            let error = self.js_value_to_value(&error);
            let reject = self.capability_holder_slot(shared, CAPABILITY_REJECT);
            self.invoke_inline_method_call_with_argument_label(
                Some(module),
                reject,
                Value::Undefined,
                vec![error],
                Some(label),
            )?;
        } else {
            let array = self.alloc_array_from_values(&gathered)?;
            if label != Label::Public {
                self.join_object_mutation_label(array, &label)?;
                let length_key = RuntimePropertyKey::String(JsString::from("length"));
                self.set_own_runtime_property_label(array, &length_key, &label)?;
                for index in 0..gathered.len() {
                    let key = RuntimePropertyKey::String(JsString::from(index.to_string()));
                    self.set_own_runtime_property_label(array, &key, &label)?;
                }
            }
            let resolve = self.capability_holder_slot(shared, CAPABILITY_RESOLVE);
            self.invoke_inline_method_call_with_argument_label(
                Some(module),
                resolve,
                Value::Undefined,
                vec![Value::Object(array)],
                Some(label),
            )?;
        }
        Ok(())
    }

    /// Promise.all Resolve Element, Promise.allSettled Resolve / Reject
    /// Element and Promise.any Reject Element Functions (ES2020 25.6.4.1.2,
    /// 25.6.4.2.2-3, ES2021 27.2.4.3.2): the first call of an element's
    /// pair records its value (a `{ status, value | reason }` object for
    /// allSettled) and counts the element as done; later calls do nothing.
    pub(super) fn promise_combinator_element_call(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let Some(holder) = builtin.bound_object.map(ObjectId) else {
            return Ok(Value::Undefined);
        };
        if matches!(
            self.capability_holder_slot(holder, ELEMENT_ALREADY_CALLED),
            Value::Bool(true)
        ) {
            return Ok(Value::Undefined);
        }
        // Argument and provenance admission can fail under containment limits.
        // Do not consume the one-shot element until those reads have succeeded:
        // a failed admission must not silently turn a later invocation into a
        // successful no-op with the aggregate permanently pending.
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let mut label = self.join_arg_range_with_object_mutation_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }
        let (Value::Int(index), Value::Object(shared)) = (
            self.capability_holder_slot(holder, ELEMENT_INDEX),
            self.capability_holder_slot(holder, ELEMENT_SHARED),
        ) else {
            return Ok(Value::Undefined);
        };
        self.join_direct_object_mutation_label(shared, &label)?;
        self.set_object_property(
            holder,
            ELEMENT_ALREADY_CALLED.to_string(),
            Value::Bool(true),
        )?;
        let (kind, element) = match builtin.kind {
            BuiltinFunctionKind::PromiseAllSettledResolveElement => {
                let entry = self.alloc_object_with_properties(&[
                    ("status", Value::str("fulfilled")),
                    ("value", value),
                ])?;
                if label != Label::Public {
                    self.join_object_mutation_label(entry, &label)?;
                    for prop_name in ["status", "value"] {
                        let key = RuntimePropertyKey::String(JsString::from(prop_name));
                        self.set_own_runtime_property_label(entry, &key, &label)?;
                    }
                }
                (PromiseCombinatorKind::AllSettled, Value::Object(entry))
            }
            BuiltinFunctionKind::PromiseAllSettledRejectElement => {
                let entry = self.alloc_object_with_properties(&[
                    ("status", Value::str("rejected")),
                    ("reason", value),
                ])?;
                if label != Label::Public {
                    self.join_object_mutation_label(entry, &label)?;
                    for prop_name in ["status", "reason"] {
                        let key = RuntimePropertyKey::String(JsString::from(prop_name));
                        self.set_own_runtime_property_label(entry, &key, &label)?;
                    }
                }
                (PromiseCombinatorKind::AllSettled, Value::Object(entry))
            }
            BuiltinFunctionKind::PromiseAnyRejectElement => (PromiseCombinatorKind::Any, value),
            _ => (PromiseCombinatorKind::All, value),
        };
        if let Value::Object(values) = self.capability_holder_slot(shared, SHARED_VALUES) {
            self.set_object_property(values, index.to_string(), element)?;
        }
        self.promise_combinator_element_done(module, kind, shared)?;
        Ok(Value::Undefined)
    }
}

#[cfg(test)]
mod tests;
