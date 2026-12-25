//! Observable, bounded Reflect invocation and property operations.
//!
//! Unlike Function.prototype.apply, Reflect requires an object argumentsList.
//! Validate the callable/constructor (and newTarget) before touching that list;
//! extract it once before invoking the existing native call/construct machinery.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum ReflectPropertyOperation {
    Get,
    Set,
    Has,
    Delete,
}

/// Labels owned by the caller while a direct property write observes its
/// descriptor and any key-conversion, setter or Proxy callbacks.
pub(super) struct PropertyWriteObservation {
    context: Option<Label>,
    pending_result: Option<Label>,
    temporary_bytes: u64,
}

impl InterpreterCore {
    /// Direct SetProperty has no hostcall scope. Install one for descriptor
    /// selection, preserving the caller's pending result separately so a
    /// completed store cannot taint a later, unrelated instruction.
    pub(super) fn begin_property_write_observation(
        &mut self,
        object: u32,
        key: u32,
        value: u32,
    ) -> Result<PropertyWriteObservation, InterpreterError> {
        self.begin_property_observation([object, key, value])
    }

    /// Observe a native property operation that may have no register operands.
    /// Its descriptor and callback observations use the same owned scope as a
    /// direct property write, starting from the active execution context.
    #[inline]
    pub(super) fn begin_property_observation(
        &mut self,
        registers: impl IntoIterator<Item = u32>,
    ) -> Result<PropertyWriteObservation, InterpreterError> {
        let mut context = self
            .active_execution_context_label()
            .unwrap_or(&Label::Public);
        for register in registers {
            let label = self.get_register_label(register)?;
            if label > context {
                context = label;
            }
        }
        if matches!(context, Label::Public)
            && self.active_inline_callback_context_label.is_none()
            && self.pending_hostcall_result_label.is_none()
            && self.json_parse_temporary_bytes == 0
        {
            let context_bytes = Self::estimate_label_bytes(&Label::Public);
            let requested = self.estimated_memory_bytes.saturating_add(context_bytes);
            if self.memory_request_exceeds_budget(requested, self.config.max_total_memory_bytes) {
                return Err(self.memory_budget_error(requested, self.heap_object_count_u32()));
            }
            self.estimated_memory_bytes = requested;
            self.active_inline_callback_context_label = Some(Label::Public);
            return Ok(PropertyWriteObservation {
                context: None,
                pending_result: None,
                temporary_bytes: 0,
            });
        }
        let context_bytes = Self::estimate_label_bytes(context);
        let saved_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0)
            .saturating_add(
                self.pending_hostcall_result_label
                    .as_ref()
                    .map(Self::estimate_label_bytes)
                    .unwrap_or(0),
            );
        let temporary_bytes = self
            .json_parse_temporary_bytes
            .checked_add(saved_bytes)
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        // The only new allocation is the winning label's clone. The saved
        // labels move from retained slots to tracked temporaries; they are
        // never duplicated or left outside accounting during a callback.
        self.check_temporary_memory_budget(context_bytes)?;
        let context = context.clone();
        self.apply_memory_component_delta(saved_bytes, context_bytes)?;
        let saved_context = self.active_inline_callback_context_label.replace(context);
        let saved_result = self.pending_hostcall_result_label.take();
        self.json_parse_temporary_bytes = temporary_bytes;
        Ok(PropertyWriteObservation {
            context: saved_context,
            pending_result: saved_result,
            temporary_bytes: saved_bytes,
        })
    }

    /// Close every direct-write exit, including strict refusal and guest
    /// throws. Top-level native errors keep their existing variant and carry
    /// observations through the pending-result slot used by native routing.
    /// Isolated callback returns transport guest exceptions instead.
    /// Resource failures do no further observation work and remain uncatchable.
    pub(super) fn finish_property_write_observation(
        &mut self,
        saved: PropertyWriteObservation,
        outcome: Result<(), InterpreterError>,
    ) -> Result<(), InterpreterError> {
        self.finish_property_observation(saved, outcome, false)
    }

    /// A native read publishes its observed descriptor, shape and callback
    /// labels into the hostcall result. A write only needs them on failure.
    /// Both forms restore the caller's scope without allocating on cleanup.
    pub(super) fn finish_property_read_observation<T>(
        &mut self,
        saved: PropertyWriteObservation,
        outcome: Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        self.finish_property_observation(saved, outcome, true)
    }

    #[inline]
    fn finish_property_observation<T>(
        &mut self,
        saved: PropertyWriteObservation,
        mut outcome: Result<T, InterpreterError>,
        publish_result: bool,
    ) -> Result<T, InterpreterError> {
        // Common un-tainted Ok path: avoid scanning call/try/async stacks and
        // recomputing 6 label-byte estimates when nothing raised above Public.
        if outcome.is_ok()
            && saved.context.is_none()
            && saved.pending_result.is_none()
            && saved.temporary_bytes == 0
            && self.pending_hostcall_result_label.is_none()
            && matches!(
                self.active_inline_callback_context_label,
                Some(Label::Public)
            )
        {
            self.active_inline_callback_context_label = None;
            if publish_result {
                // `active_inline_callback_context_label` (`Label::Public`) moves
                // directly into `pending_hostcall_result_label`: net byte delta 0.
                self.pending_hostcall_result_label = Some(Label::Public);
            } else {
                self.estimated_memory_bytes = self
                    .estimated_memory_bytes
                    .saturating_sub(Self::estimate_label_bytes(&Label::Public));
            }
            return outcome;
        }
        let observable = match &outcome {
            Ok(_) | Err(InterpreterError::UncaughtException { .. }) => true,
            Err(error) => Self::js_catchable_error_name(error).is_some(),
        };
        let has_new_callback_observation =
            self.pending_hostcall_result_label
                .as_ref()
                .is_some_and(|label| {
                    self.active_inline_callback_context_label
                        .as_ref()
                        .is_none_or(|context| label > context)
                });
        if observable
            && has_new_callback_observation
            && let Err(error) = self.observe_scoped_callback_result()
        {
            outcome = Err(error);
        }
        // An isolated execution snapshot restores the caller's pending-result
        // slot. Seal the label into its transported exception before crossing
        // that boundary; a bare native error would lose this observation.
        if let Err(error) = &outcome
            && Self::js_catchable_error_name(error).is_some()
            && (self.native_run_loop_depth > 1 || self.native_boundary_frame().is_some())
            && !self.has_active_catch_frame()
            && self.nearest_async_call_depth().is_none()
        {
            outcome = match self.scoped_native_error(error) {
                Ok(error) | Err(error) => Err(error),
            };
        }
        let context = self
            .active_inline_callback_context_label
            .take()
            .expect("property callbacks restore the write's observation scope");
        let callback_result = self.pending_hostcall_result_label.take();
        let previous_bytes = Self::estimate_label_bytes(&context)
            .saturating_add(
                callback_result
                    .as_ref()
                    .map(Self::estimate_label_bytes)
                    .unwrap_or(0),
            )
            .saturating_add(Self::estimate_label_bytes(&self.pending_exception_label));
        let mut pending_result = saved.pending_result;
        match &outcome {
            Ok(_) if publish_result => {
                if pending_result.as_ref().is_none_or(|label| &context > label) {
                    pending_result = Some(context);
                }
            }
            Err(InterpreterError::UncaughtException { .. })
                if self.pending_exception.is_some() && context > self.pending_exception_label =>
            {
                self.pending_exception_label = context;
            }
            Err(error) if Self::js_catchable_error_name(error).is_some() => {
                if pending_result.as_ref().is_none_or(|label| &context > label) {
                    pending_result = Some(context);
                }
            }
            _ => {}
        }
        self.active_inline_callback_context_label = saved.context;
        self.pending_hostcall_result_label = pending_result;
        let restored_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0)
            .saturating_add(
                self.pending_hostcall_result_label
                    .as_ref()
                    .map(Self::estimate_label_bytes)
                    .unwrap_or(0),
            )
            .saturating_add(Self::estimate_label_bytes(&self.pending_exception_label));
        // All output labels are moved from already-admitted carriers. Cleanup
        // cannot fail or allocate, even after a budget/cancellation refusal.
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(previous_bytes)
            .saturating_add(restored_bytes);
        self.json_release_temporary(saved.temporary_bytes);
        outcome
    }

    /// Validate the target before ToPropertyKey, then retain the converted key,
    /// receiver and callback provenance through the actual internal method.
    /// This uses the existing object/Proxy storage, not fabricated backing for
    /// function value carriers that do not implement ordinary properties yet.
    /// `Date` and `Promise` get an own `prototype` (the realm intrinsic that
    /// `Date.prototype` reads, bd-9vouw.34) before Reflect observes their
    /// property storage.
    pub(super) fn reflect_property_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        operation: ReflectPropertyOperation,
    ) -> Result<Value, InterpreterError> {
        let target_value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        // A function is an object (bd-9vouw.132: `Reflect.get(fn, key,
        // receiver)` in a callable proxy's trap): Set and Delete act on its
        // own-property storage, created on demand; Get and Has also see its
        // synthesized members and Function.prototype. So is a promise,
        // generator or iterator object, whose storage is its backing object
        // and whose [[Get]] continues on its intrinsic prototype
        // (bd-9vouw.149).
        let exotic = Self::has_exotic_backing_object(&target_value);
        let plain_function = module.is_some()
            && (target_value.is_callable() || exotic)
            && self
                .iterator_carrier_backing_id(&target_value, "object target")?
                .is_none();
        let target = match self.own_property_holder(
            module.filter(|_| plain_function),
            &target_value,
            true,
        )? {
            Some(storage) if plain_function => storage,
            _ => self.reflection_target_object(&target_value)?,
        };
        if let Value::BuiltinFunction(builtin) = &target_value
            && let Some(name) = Self::materialized_global_prototype_name(builtin)
        {
            self.ensure_materialized_prototype_property(target, name)?;
        }
        let input_key = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let is_set = matches!(operation, ReflectPropertyOperation::Set);
        let value = if is_set {
            self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined)
        } else {
            Value::Undefined
        };
        let receiver = if matches!(operation, ReflectPropertyOperation::Get) || is_set {
            // The storage object is not the callable's observable identity.
            self.builtin_arg(args, if is_set { 3 } else { 2 })?
                .unwrap_or_else(|| target_value.clone())
        } else {
            Value::Undefined
        };
        let mut context = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            context = context.join(exec_ctx);
        }
        let saved_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        let roots_bytes = Self::estimate_value_bytes(&target_value)
            .saturating_add(Self::estimate_value_bytes(&input_key))
            .saturating_add(Self::estimate_value_bytes(&value))
            .saturating_add(Self::estimate_value_bytes(&receiver));
        let scratch = saved_bytes.saturating_add(roots_bytes);
        self.json_reserve_temporary(scratch)?;
        if let Err(error) =
            self.apply_memory_component_delta(saved_bytes, Self::estimate_label_bytes(&context))
        {
            self.json_release_temporary(scratch);
            return Err(error);
        }
        let saved_context = self.active_inline_callback_context_label.replace(context);
        let mut key_bytes = 0;
        let mut outcome = (|| {
            self.json_charge_work()?;
            // No guest Get occurs here. A revoked target Proxy is checked by
            // its internal method only AFTER property conversion has run.
            if !matches!(&target_value, Value::Object(_)) {
                self.json_observe_reachable_value(&target_value)?;
            }
            for root in [&Value::Object(target), &input_key, &value, &receiver] {
                self.json_observe_reachable_value(root)?;
            }
            let converted = self.coerce_runtime_property_key(module, input_key)?;
            if let Value::Str(text) = &converted {
                self.check_string_limit(text.len())?;
                for _ in 0..text.len().div_ceil(64) {
                    self.json_charge_work()?;
                }
            }
            let bytes = Self::estimate_value_bytes(&converted);
            self.json_reserve_temporary(bytes)?;
            key_bytes = bytes;
            let key = self.executable_property_key_from_value(&converted);
            drop(converted);
            self.observe_scoped_callback_result()?;
            self.join_pending_hostcall_stream_label(target)?;
            self.observe_scoped_callback_result()?;
            self.reflect_observe_selected_property(target, &key)?;
            let result = match operation {
                ReflectPropertyOperation::Get => match module {
                    Some(module) if plain_function => {
                        self.get_v_with_receiver(module, &target_value, &key, receiver, 0)?
                    }
                    _ => self.iterator_protocol_property(module, target, &key, receiver)?,
                },
                ReflectPropertyOperation::Has => match module {
                    Some(module) if plain_function && exotic => {
                        Value::Bool(self.exotic_has_property(module, &target_value, &key)?)
                    }
                    Some(module) if plain_function => {
                        Value::Bool(self.function_has_property(module, &target_value, &key)?)
                    }
                    _ => {
                        Value::Bool(self.proxy_aware_has_runtime_property(module, target, &key, 0)?)
                    }
                },
                ReflectPropertyOperation::Set => {
                    // Admit provenance BEFORE guest state can change. Refused
                    // writes may keep a conservative floor; successful writes
                    // must never outlive a refused label allocation.
                    self.reflect_admit_mutation_label(target)?;
                    if receiver.is_object_like()
                        && let Some(receiver_object) =
                            self.iterator_carrier_backing_id(&receiver, "Reflect receiver")?
                    {
                        self.reflect_admit_mutation_label(receiver_object)?;
                    }
                    // A setter or Proxy trap must receive the original
                    // callable/exotic identity. OrdinarySet resolves storage
                    // only after descriptor selection reaches a data write.
                    let receiver = self.reflect_data_property_receiver(target, &key, receiver)?;
                    let receiver_object_id = match &receiver {
                        Value::Object(id) => Some(*id),
                        _ => None,
                    };
                    let assigned = self.json_parse_context_label()?;
                    let written = self.proxy_aware_set_labelled(
                        module,
                        target,
                        &key,
                        value,
                        receiver,
                        0,
                        Some(&assigned),
                    )?;
                    if written {
                        let write_label = self.json_parse_context_label()?;
                        if write_label != Label::Public {
                            let mut dest = receiver_object_id.unwrap_or(target);
                            for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
                                if self
                                    .heap
                                    .get(dest.0 as usize)
                                    .is_some_and(|obj| obj.contains_own_runtime_property(&key))
                                {
                                    let prev = self.own_stored_runtime_property_label(dest, &key);
                                    let next = prev.join(&write_label);
                                    self.set_own_runtime_property_label(dest, &key, &next)?;
                                }
                                match self.proxy_record(dest)? {
                                    Some((inner, _, false)) => dest = inner,
                                    _ => break,
                                }
                            }
                        }
                    }
                    Value::Bool(written)
                }
                ReflectPropertyOperation::Delete => {
                    self.reflect_admit_mutation_label(target)?;
                    let deleted =
                        self.proxy_aware_delete_runtime_property(module, target, &key, 0)?;
                    Value::Bool(deleted)
                }
            };
            self.observe_scoped_callback_result()?;
            self.json_observe_reachable_value(&result)?;
            Ok(result)
        })();
        // Native TypeErrors caused by a getter's result must retain the same
        // observations as guest throws. Resource refusals stay uncatchable.
        if let Err(error) = self.observe_scoped_callback_result() {
            outcome = Err(error);
        }
        if let Err(error) = &outcome
            && Self::js_catchable_error_name(error).is_some()
        {
            outcome = match self.scoped_native_error(error) {
                Ok(error) | Err(error) => Err(error),
            };
        }
        let context = self
            .active_inline_callback_context_label
            .take()
            .expect("nested property operations restore callback context");
        if outcome.is_ok() {
            if let Err(error) = self
                .clone_dominant_label_with_temporary_budget(
                    &context,
                    self.pending_hostcall_result_label
                        .as_ref()
                        .unwrap_or(&Label::Public),
                    0,
                )
                .and_then(|label| self.replace_pending_hostcall_result_label(Some(label)))
            {
                outcome = Err(error);
            }
        } else if matches!(outcome, Err(InterpreterError::UncaughtException { .. }))
            && let Err(error) = self.join_pending_exception_label(&context)
        {
            outcome = Err(error);
        }
        self.active_inline_callback_context_label = saved_context;
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(Self::estimate_label_bytes(&context))
            .saturating_add(saved_bytes);
        self.json_release_temporary(key_bytes);
        self.json_release_temporary(scratch);
        outcome
    }

    /// Materialize `C.prototype` as an own ES2020 data property (non-writable,
    /// non-enumerable, non-configurable) on a materialized constructor's
    /// property storage, pointing at the intrinsic the direct read returns.
    pub(super) fn ensure_materialized_prototype_property(
        &mut self,
        backing: ObjectId,
        name: &'static str,
    ) -> Result<(), InterpreterError> {
        let key = RuntimePropertyKey::String(JsString::from("prototype"));
        if self
            .heap
            .get(backing.0 as usize)
            .is_some_and(|object| object.contains_own_runtime_property(&key))
        {
            return Ok(());
        }
        let prototype = self.builtin_prototype_value(name)?;
        self.set_object_property(backing, "prototype".to_string(), prototype)?;
        self.set_own_property_attributes(
            backing,
            &key,
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        )
    }

    /// The ordinary data-property write path stores through an ObjectId, while
    /// getters, setters and Proxy traps must observe the original callable.
    /// Normalize a backed builtin receiver only after a private, bounded walk
    /// proves that this Set cannot invoke an accessor or cross a Proxy boundary.
    /// The canonical setter still decides writability, extensibility and labels.
    fn reflect_data_property_receiver(
        &mut self,
        target: ObjectId,
        key: &RuntimePropertyKey,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        let Value::BuiltinFunction(builtin) = &receiver else {
            return Ok(receiver);
        };
        let Some(backing) = Self::builtin_function_property_object(builtin) else {
            return Ok(receiver);
        };
        let mut current = target;
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            self.json_charge_work()?;
            // Inspect private records without GetMethod or a revocation check.
            // The actual Set operation retains its validation and trap order.
            if self.proxy_record(current)?.is_some() {
                return Ok(receiver);
            }
            let object = self
                .heap
                .get(current.0 as usize)
                .ok_or(InterpreterError::ObjectNotFound { id: current.0 })?;
            // Inspect borrowed descriptors: a preflight must not clone a
            // potentially large data value or allocate accessor carriers.
            let own_accessor = match key {
                RuntimePropertyKey::String(key) => object
                    .properties
                    .get_exact(key)
                    .map(|value| matches!(value, Value::Accessor { .. })),
                RuntimePropertyKey::Symbol(symbol) => object
                    .properties
                    .baseline_symbol_property(core_symbol_id(*symbol))
                    .map(|property| match property {
                        BaselineSymbolProperty::Data(value) => {
                            matches!(value, Value::Accessor { .. })
                        }
                        BaselineSymbolProperty::Accessor { .. } => true,
                    }),
            };
            match own_accessor {
                Some(true) => return Ok(receiver),
                Some(false) => return Ok(Value::Object(backing)),
                // OrdinarySet also follows the implicit Object/Array link.
                // An inherited setter must retain the callable receiver.
                None => match self.observable_prototype_link(object, current) {
                    Some(prototype) => current = prototype,
                    None => return Ok(Value::Object(backing)),
                },
            }
        }
        // Leave cycle/depth refusal to the canonical Set implementation.
        Ok(receiver)
    }

    /// Save selected callback/getter labels before nested invocation replaces
    /// the pending result carrier. Do not create unowned context for callers
    /// that have not installed a scoped boundary.
    pub(super) fn observe_scoped_callback_result(&mut self) -> Result<(), InterpreterError> {
        if self.active_inline_callback_context_label.is_some() {
            let label = self.json_parse_context_label()?;
            self.json_observe_label(label)?;
        }
        Ok(())
    }

    /// Materialize a language error while its observation context is live.
    /// Do not roll back the heap: conversion/getter effects and any intrinsic
    /// prototypes allocated by error construction must remain valid on every
    /// exit, including a subsequent resource refusal.
    pub(super) fn scoped_native_error(
        &mut self,
        error: &InterpreterError,
    ) -> Result<InterpreterError, InterpreterError> {
        let thrown = self.native_error_to_thrown_value(error)?;
        let label = self.json_parse_context_label()?;
        // That it failed can depend on whatever it observed.
        self.raise_run_label(&label)?;
        self.replace_pending_abrupt_slots(Some((thrown.clone(), label)), None)?;
        Ok(InterpreterError::UncaughtException {
            value: self.uncaught_exception_description(&thrown),
        })
    }

    /// A native fault can depend on observations that exist only in the
    /// callback scope (for example a secret array-like length). Materialize
    /// its exception before restoring that scope: the outer dispatch cannot
    /// reconstruct it from public argument aliases or a consumed result slot.
    /// Guest throws already carry their original value. Containment failures
    /// must remain uncatchable and must not allocate an Error object here.
    fn seal_scoped_native_failure<T>(
        &mut self,
        outcome: Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        match outcome {
            Err(error) if Self::js_catchable_error_name(&error).is_some() => {
                self.observe_scoped_callback_result()?;
                Err(self.scoped_native_error(&error)?)
            }
            other => other,
        }
    }

    pub(super) fn reflect_observe_selected_property(
        &mut self,
        object: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        let mut current = object;
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            self.reflect_observe_property_shape(current, Some(key))?;
            match self.proxy_record(current)? {
                Some((target, _, false)) => current = target,
                // Revocation is still checked by the requested internal
                // method, not by this non-observable provenance inspection.
                Some((_, _, true)) => return Ok(()),
                None => {
                    let object = self
                        .heap
                        .get(current.0 as usize)
                        .ok_or(InterpreterError::ObjectNotFound { id: current.0 })?;
                    if object.contains_own_runtime_property(key) {
                        let label = self.own_stored_runtime_property_label(current, key);
                        self.json_observe_label(label)?;
                        return Ok(());
                    }
                    // Descriptor selection follows the same observable chain
                    // as the internal method, including implicit prototypes.
                    match self.observable_prototype_link(object, current) {
                        Some(prototype) => current = prototype,
                        None => return Ok(()),
                    }
                }
            }
        }
        Err(InterpreterError::StackOverflow {
            depth: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
            max: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
        })
    }

    /// [`Self::reflect_observe_selected_property`] where its walk stops at
    /// depth 0: an own data property of a non-proxy object whose stored label
    /// the caller has read (the own-property fast read). The same charge and
    /// the same observations, the shape label then the stored label, without
    /// the proxy check and the two key lookups that find the property again
    /// (bd-9vouw.504).
    #[inline]
    pub(super) fn reflect_observe_own_data_property(
        &mut self,
        object: ObjectId,
        stored_label: &Label,
    ) -> Result<(), InterpreterError> {
        self.reflect_observe_property_shape(object, None)?;
        if self
            .active_inline_callback_context_label
            .as_ref()
            .is_some_and(|current| current >= stored_label)
        {
            return Ok(());
        }
        self.json_observe_label(stored_label.clone())
    }

    /// Which properties an object has is public: storing, defining or deleting
    /// under a protected key has raised the run label, and so has choosing the
    /// object by protected data. The label in `object_mutation_labels` says
    /// what is inside the values, so it does not count here. The bytes of a
    /// buffer share one label, and that one does unless `key` names something
    /// other than an element. Charge every visited object.
    #[inline]
    pub(super) fn reflect_observe_property_shape(
        &mut self,
        object: ObjectId,
        key: Option<&RuntimePropertyKey>,
    ) -> Result<(), InterpreterError> {
        self.json_charge_work()?;
        let storage = match key {
            Some(key) => self.binary_read_label_ref(object, key),
            None => self.binary_storage_label_ref(object),
        };
        if let Some(bytes) = storage {
            self.check_temporary_memory_budget(Self::estimate_label_bytes(bytes))?;
            let bytes = bytes.clone();
            self.json_observe_label(bytes)?;
        }
        Ok(())
    }

    pub(super) fn reflect_admit_mutation_label(
        &mut self,
        object: ObjectId,
    ) -> Result<(), InterpreterError> {
        let label = self.json_parse_context_label()?;
        let bytes = Self::estimate_label_bytes(&label);
        // The context clone just checked the same temporary budget. With
        // no payload to reserve, a direct receiver has exactly one visit.
        // Every visit still charges work, admits the label delta and crosses
        // the seed write barrier, even on consecutive writes to one object.
        if bytes == 0
            && self
                .heap
                .get(object.0 as usize)
                .is_some_and(|receiver| receiver.brand() != Some(PROXY_TYPE_TAG))
            && self.array_buffer_id_for_object(object).is_none()
        {
            self.json_charge_work()?;
            return self.join_direct_object_mutation_label(object, &label);
        }
        self.json_reserve_temporary(bytes)?;
        let outcome = (|| {
            // Include transparent Proxy targets and aliased binary storage.
            // Inspect private slots only: receiver traps or revocation must
            // not run here, ahead of a possible inherited setter.
            let mut current = object;
            for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
                self.json_charge_work()?;
                self.join_direct_object_mutation_label(current, &label)?;
                self.join_written_bytes_label(current, &label)?;
                match self.proxy_record(current)? {
                    Some((target, _, false)) => current = target,
                    _ => return Ok(()),
                }
            }
            Err(InterpreterError::StackOverflow {
                depth: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
                max: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
            })
        })();
        drop(label);
        self.json_release_temporary(bytes);
        outcome
    }
}

impl InterpreterCore {
    pub(super) fn reflect_invocation_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        construct: bool,
    ) -> Result<Value, InterpreterError> {
        let target = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let valid_target = if construct {
            self.is_constructible_value(&target)
        } else {
            target.is_callable()
        };
        if !valid_target {
            return Err(InterpreterError::TypeError {
                expected: if construct { "constructor" } else { "callable" }.into(),
                got: target.type_name().into(),
            });
        }
        // Supplying undefined explicitly is not the same as omitting newTarget.
        // Its constructibility check precedes even Get(argumentsList, "length").
        let explicit_new_target = if construct && args.count >= 3 {
            let value = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
            if !self.is_constructible_value(&value) {
                return Err(InterpreterError::TypeError {
                    expected: "constructible Reflect.construct newTarget".into(),
                    got: value.type_name().into(),
                });
            }
            Some((
                value,
                self.clone_register_label_with_temporary_budget(args.start + 2)?,
            ))
        } else {
            None
        };
        let this_arg = if construct {
            Value::Undefined
        } else {
            self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined)
        };
        let source = self
            .builtin_arg(args, if construct { 1 } else { 2 })?
            .unwrap_or(Value::Undefined);
        if !source.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "Reflect argumentsList object".into(),
                got: source.type_name().into(),
            });
        }
        let labels = self.clone_isolated_call_labels_from_registers(
            Some(if construct {
                args.start
            } else {
                args.start + 1
            }),
            RegRange {
                start: args.start,
                count: 0,
            },
        )?;
        let mut context = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            context = context.join(exec_ctx);
        }
        self.invoke_with_argument_list(
            module,
            target,
            this_arg,
            source,
            labels,
            context,
            explicit_new_target,
            construct,
        )
    }

    /// `super(...args)` (ES2020 12.3.7.1 SuperCall with a spread argument
    /// list). The lowering builds the argument array; this constructs the
    /// active derived constructor's parent with the frame's new.target, like
    /// `ConstructSuper`, and then initializes the frame's `this` binding with
    /// the result. The parent runs through the same bounded native construct
    /// as `Reflect.construct(parent, args, new.target)`.
    pub(super) fn construct_super_spread_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (super_value, super_label, new_target_value, new_target_label) =
            if let Some(binding_id) = self.call_stack.top_derived_this_binding() {
                let binding = self.derived_this_bindings.get(&binding_id).ok_or_else(|| {
                    InterpreterError::TypeError {
                        expected: "active derived constructor".to_string(),
                        got: "missing derived constructor this binding".to_string(),
                    }
                })?;
                if binding.initialized {
                    // ES2020 8.1.1.3.1 BindThisValue step 3.
                    return Err(self.throw_js_error(
                        "ReferenceError",
                        "Super constructor may only be called once".to_string(),
                    ));
                }
                (
                    binding.super_value.clone(),
                    binding.super_label.clone(),
                    binding.new_target_value.clone(),
                    binding.new_target_label.clone(),
                )
            } else {
                let frame = self
                    .call_stack
                    .last()
                    .ok_or_else(|| InterpreterError::TypeError {
                        expected: "active derived constructor".to_string(),
                        got: "super() outside a constructor".to_string(),
                    })?;
                if frame.derived_constructor && frame.this_initialized {
                    // ES2020 8.1.1.3.1 BindThisValue step 3.
                    return Err(self.throw_js_error(
                        "ReferenceError",
                        "Super constructor may only be called once".to_string(),
                    ));
                }
                if !frame.derived_constructor {
                    return Err(InterpreterError::TypeError {
                        expected: "uninitialized derived-constructor this binding".to_string(),
                        got: "super() in a base constructor".to_string(),
                    });
                }
                (
                    frame.super_value.clone(),
                    frame.super_label.clone(),
                    frame.new_target_value.clone(),
                    frame.new_target_label.clone(),
                )
            };
        // A builtin parent (`extends Array`, `extends Error`, ...) is
        // registered by its canonical constructor name.
        let parent = match super_value {
            Value::Str(name) => {
                let name = name.to_string();
                STANDARD_CONSTRUCTOR_GLOBALS
                    .iter()
                    .copied()
                    .find(|candidate| *candidate == name)
                    .map(|name| Value::BuiltinFunction(BuiltinFunction::standard_constructor(name)))
                    .ok_or_else(|| InterpreterError::TypeError {
                        expected: "constructible superclass".to_string(),
                        got: format!("builtin superclass {name}"),
                    })?
            }
            parent => parent,
        };
        // The others can return an object that existed before.
        let fresh = matches!(&parent, Value::BuiltinFunction(builtin) if !matches!(
            builtin.kind,
            BuiltinFunctionKind::BoundFunction
                | BuiltinFunctionKind::CallableProxy
                | BuiltinFunctionKind::GeneratedFunction
        ));
        let labels = IsolatedCallLabels {
            receiver: super_label,
            arguments: IsolatedArgumentLabels::Public,
        };
        let new_target = (new_target_value, new_target_label);
        let source = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let mut context = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            context = context.join(exec_ctx);
        }
        let value = self.invoke_with_argument_list(
            module,
            parent,
            Value::Undefined,
            source,
            labels,
            context,
            Some(new_target),
            true,
        )?;
        let label = self
            .pending_hostcall_result_label
            .clone()
            .unwrap_or(Label::Public);
        self.initialize_active_derived_this(value.clone(), label)?;
        // The derived class's instance fields initialize once super() returns
        // (ES2022 SuperCall step 11), whichever form the call took.
        self.run_derived_class_instance_fields(module, fresh)?;
        Ok(value)
    }

    /// The context of guest code that native code enters while it observes.
    /// A protected label that was observed goes on to all the guest writes.
    /// Nothing else does: guest code labels each value it reads itself, so a
    /// property it only looks at must not label its result.
    pub(super) fn context_of_guest_code(observed: Option<Label>) -> Option<Label> {
        observed.filter(|label| *label != Label::Public)
    }

    /// Run `call` outside the current observation context, whose label stays
    /// charged and is back afterwards. `call` must label what it passes on.
    pub(super) fn outside_observation<T>(
        &mut self,
        call: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        let bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map_or(0, Self::estimate_label_bytes);
        self.json_reserve_temporary(bytes)?;
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(bytes);
        let observed = self
            .active_inline_callback_context_label
            .replace(Label::Public);
        let outcome = call(self);
        self.active_inline_callback_context_label = observed;
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_add(bytes);
        self.json_release_temporary(bytes);
        outcome
    }

    /// The shared tail of `Reflect.apply`, `Reflect.construct` and
    /// `super(...args)`: CreateListFromArrayLike(`source`) under `context`,
    /// then call or construct `target` with that list.
    #[allow(clippy::too_many_arguments)]
    fn invoke_with_argument_list(
        &mut self,
        module: Option<&Ir3Module>,
        target: Value,
        this_arg: Value,
        source: Value,
        mut labels: IsolatedCallLabels,
        context: Label,
        explicit_new_target: Option<(Value, Label)>,
        construct: bool,
    ) -> Result<Value, InterpreterError> {
        let context_bytes = Self::estimate_label_bytes(&context);
        let saved_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        // Root references and label carriers survive every indexed getter and
        // nested invocation. Keep that ownership in the resync-safe component.
        let roots_bytes = Self::estimate_value_bytes(&target)
            .saturating_add(Self::estimate_value_bytes(&this_arg))
            .saturating_add(Self::estimate_value_bytes(&source))
            .saturating_add(Self::estimate_label_bytes(&labels.receiver))
            .saturating_add(explicit_new_target.as_ref().map_or(0, |(value, label)| {
                Self::estimate_value_bytes(value).saturating_add(Self::estimate_label_bytes(label))
            }));
        let scratch = saved_bytes.saturating_add(roots_bytes);
        self.json_reserve_temporary(scratch)?;
        if let Err(error) = self.apply_memory_component_delta(saved_bytes, context_bytes) {
            self.json_release_temporary(scratch);
            return Err(error);
        }
        let saved_context = self.active_inline_callback_context_label.replace(context);
        let mut reserved = 0;
        let mut outcome = (|| {
            self.json_charge_work()?;
            // A guest function's parameters keep the labels of the list's
            // elements, and so does a new error. What chose the function and
            // the list counts for the run.
            let to_guest = if construct {
                matches!(target, Value::Closure(_) | Value::Function(_))
                    || Self::constructs_error(&target)
            } else {
                !matches!(target, Value::BuiltinFunction(_))
            };
            let entry_label = self.json_parse_context_label()?;
            let source_label = if to_guest {
                self.raise_run_label(&entry_label)?;
                self.join_list_storage_label(entry_label.clone(), &source)?
            } else {
                // Do not use the legacy recursive argument-provenance scan before
                // the native work/memory guards have had a chance to run.
                self.json_observe_reachable_value(&source)?;
                self.json_parse_context_label()?
            };
            let (arguments, argument_labels, selection_label) = self.observable_apply_arguments(
                module,
                source,
                source_label,
                &mut reserved,
                false,
                MAX_CALL_ARGUMENTS,
            )?;
            labels.arguments = IsolatedArgumentLabels::Exact(argument_labels);
            self.json_observe_label(selection_label)?;
            // Reflect.apply's Call(target, ...) after the list is built.
            if !construct {
                Self::reject_promise_constructor_call(&target)?;
            }
            // bd-9vouw.50: a list that does not fit a register frame goes to a
            // vector-variadic builtin as a vector.
            let vector_tag = (!construct)
                .then(|| Self::vector_variadic_builtin_tag(&target))
                .flatten()
                .filter(|_| arguments.len() > self.config.max_registers.saturating_sub(2) as usize);
            let (value, label) = if let Some(vector_tag) = vector_tag {
                let context = self.json_parse_context_label()?;
                self.apply_vector_variadic_builtin(
                    module,
                    vector_tag,
                    arguments,
                    &labels.arguments,
                    context,
                )?
            } else if construct {
                let construct = |core: &mut Self| {
                    // bd-9vouw.77: past argument collection this frame holds
                    // nothing the call does not pin, so the callee may collect.
                    core.with_gc_nested_request(Vec::new(), |core| {
                        core.forward_inline_construct(
                            module,
                            target,
                            arguments,
                            Some(labels),
                            explicit_new_target,
                        )
                    })
                };
                if to_guest {
                    self.outside_observation(construct)?
                } else {
                    construct(self)?
                }
            } else if to_guest {
                self.outside_observation(|core| {
                    core.with_gc_nested_request(Vec::new(), |core| {
                        core.invoke_callback_with_labels(
                            module,
                            target,
                            this_arg,
                            arguments,
                            labels,
                            CallbackResult::ByInstruction,
                        )
                    })
                })?
            } else {
                let context = self.json_parse_context_label()?;
                self.with_gc_nested_request(Vec::new(), |core| {
                    core.forward_inline_method_call(
                        module,
                        target,
                        this_arg,
                        arguments,
                        Some(context),
                        labels,
                    )
                })?
            };
            let context = if to_guest {
                entry_label
            } else {
                self.json_parse_context_label()?
            };
            let label = self.join_owned_label_with_temporary_budget(label, &context)?;
            self.replace_pending_hostcall_result_label(Some(label))?;
            Ok(value)
        })();
        self.simple_callback_temporary_bytes = self
            .simple_callback_temporary_bytes
            .saturating_sub(reserved);
        // `Reflect.apply(method, receiver, list)` refuses its receiver here.
        // Once sealed, the error keeps the text it has.
        if let Some(module) = module.filter(|_| !construct) {
            outcome = outcome.map_err(|error| self.name_failed_callee(module, error));
        }
        outcome = self.seal_scoped_native_failure(outcome);
        let context = self
            .active_inline_callback_context_label
            .take()
            .expect("nested invocations restore the active callback context");
        if matches!(outcome, Err(InterpreterError::UncaughtException { .. }))
            && let Err(error) = self.join_pending_exception_label(&context)
        {
            outcome = Err(error);
        }
        self.active_inline_callback_context_label = saved_context;
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(Self::estimate_label_bytes(&context))
            .saturating_add(saved_bytes);
        self.json_release_temporary(scratch);
        outcome
    }
}

impl InterpreterCore {
    /// Proxy [[OwnPropertyKeys]] consumes an array-like result, not necessarily
    /// an Array, and applies its restricted elementTypes during indexed Get.
    pub(super) fn observable_proxy_own_keys_list(
        &mut self,
        module: Option<&Ir3Module>,
        source: Value,
    ) -> Result<Vec<Value>, InterpreterError> {
        if !source.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "array-like object returned by Proxy.ownKeys".into(),
                got: source.type_name().into(),
            });
        }
        let context = self.json_parse_context_label()?;
        let saved_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        let scratch = saved_bytes.saturating_add(Self::estimate_value_bytes(&source));
        self.json_reserve_temporary(scratch)?;
        if let Err(error) =
            self.apply_memory_component_delta(saved_bytes, Self::estimate_label_bytes(&context))
        {
            self.json_release_temporary(scratch);
            return Err(error);
        }
        let saved_context = self.active_inline_callback_context_label.replace(context);
        let mut reserved = 0;
        let mut outcome = (|| {
            self.json_observe_reachable_value(&source)?;
            let source_label = self.json_parse_context_label()?;
            let limit = self.config.max_registers.saturating_sub(2);
            let (keys, labels, selection_label) = self.observable_apply_arguments(
                module,
                source,
                source_label,
                &mut reserved,
                true,
                limit,
            )?;
            self.json_observe_label(selection_label)?;
            for label in labels {
                self.json_observe_label(label)?;
            }
            let label = self.json_parse_context_label()?;
            self.replace_pending_hostcall_result_label(Some(label))?;
            Ok(keys)
        })();
        self.simple_callback_temporary_bytes = self
            .simple_callback_temporary_bytes
            .saturating_sub(reserved);
        outcome = self.seal_scoped_native_failure(outcome);
        let context = self
            .active_inline_callback_context_label
            .take()
            .expect("nested key-list reads restore the active callback context");
        if matches!(outcome, Err(InterpreterError::UncaughtException { .. }))
            && let Err(error) = self.join_pending_exception_label(&context)
        {
            outcome = Err(error);
        }
        self.active_inline_callback_context_label = saved_context;
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(Self::estimate_label_bytes(&context))
            .saturating_add(saved_bytes);
        self.json_release_temporary(scratch);
        outcome
    }
}

impl InterpreterCore {
    /// A materialized intrinsic property shares the function's ordinary
    /// descriptor storage. The default instance prototype remains separate:
    /// replacing this value must preserve old instances and class metadata.
    pub(super) fn constructor_prototype_override(
        &self,
        module: &Ir3Module,
        function: &Value,
    ) -> Result<Option<(Value, Label)>, InterpreterError> {
        // Bound/generated constructors keep their observable [[Get]] path;
        // their ordinary prototype property may be a guest accessor.
        if !matches!(
            function,
            Value::Function(_)
                | Value::Closure(_)
                | Value::GeneratorFunction(_)
                | Value::AsyncGeneratorFunction(_)
        ) || !self.function_has_intrinsic_prototype(function)
        {
            return Ok(None);
        }
        let Some(backing) = self.function_own_property_object(module, function)? else {
            return Ok(None);
        };
        let object = self
            .heap
            .get(backing.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: backing.0 })?;
        let Some(value) = object.properties.get("prototype") else {
            return Ok(None);
        };
        let label = object
            .property_labels()
            .and_then(|labels| labels.get("prototype"))
            .unwrap_or(&Label::Public);
        let mutation_label = self
            .object_mutation_labels
            .get(&backing)
            .unwrap_or(&Label::Public);
        self.check_temporary_memory_budget(
            Self::estimate_value_bytes(value)
                .saturating_add(Self::estimate_label_bytes(label))
                .saturating_add(Self::estimate_label_bytes(mutation_label)),
        )?;
        Ok(Some((value.clone(), label.join(mutation_label))))
    }

    pub(super) fn set_constructor_prototype_override(
        &mut self,
        module: &Ir3Module,
        function: &Value,
        value: Value,
        label: Label,
    ) -> Result<(), InterpreterError> {
        let backing = self
            .own_property_holder(Some(module), function, true)?
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "ordinary function prototype property".into(),
                got: function.type_name().into(),
            })?;
        let previous = &self.heap[backing.0 as usize];
        let previous_bytes = Self::estimate_heap_object_bytes(previous);
        self.check_temporary_memory_budget(
            previous_bytes
                .saturating_add(Self::estimate_value_bytes(&value))
                .saturating_add(Self::estimate_label_bytes(&label)),
        )?;
        let mut projected = previous.clone();
        projected.properties.insert("prototype".into(), value);
        projected
            .property_labels_mut()
            .insert("prototype".into(), label);
        self.apply_memory_component_delta(
            previous_bytes,
            Self::estimate_heap_object_bytes(&projected),
        )?;
        self.mutate_heap(|heap| heap[backing.0 as usize] = projected);
        Ok(())
    }
}

#[cfg(test)]
mod constructor_property_tests {
    use super::*;
    use crate::ast::ParseGoal;
    use crate::capability::RuntimeCapability;
    use crate::ir_contract::{Ir0Module, Ir3FunctionDesc, IrHeader, IrLevel, IrSchemaVersion};
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    const PROCESS_ARGUMENT_READS: [(&str, &str); 2] = [
        (crate::capability::UTIL_PROCESS_ARGV_CAPABILITY, "argv"),
        (
            crate::capability::UTIL_PROCESS_EXEC_ARGV_CAPABILITY,
            "execArgv",
        ),
    ];

    fn assert_native_true(source: &str) {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "constructor-reflect.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("constructor reflection source must parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "constructor-reflect.js"),
            &LoweringContext::new("reflect-trace", "reflect-decision", "reflect-policy"),
        )
        .expect("constructor reflection source must lower")
        .ir3;
        for mut config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, "constructor-reflect");
            let result = core
                .execute(&module)
                .expect("constructor reflection must execute");
            assert_eq!(result.value, Value::Bool(true), "{source}");
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "constructor reflection must release callback and key reservations"
            );
        }
    }

    #[test]
    fn reflect_reads_existing_constructor_property_storage() {
        assert_native_true(
            r#"
            Reflect.get(Date, 'now') === Date.now && Reflect.has(Date, 'now') &&
                Reflect.get(Promise, 'resolve') === Promise.resolve &&
                Reflect.has(Promise, 'resolve') && !Reflect.has(Promise, 'now') &&
                Reflect.get(Date, 'prototype') === Date.prototype;
            "#,
        );
    }

    #[test]
    fn constructor_getters_keep_default_and_explicit_receivers() {
        assert_native_true(
            r#"
            const parent = { get receiver() { return this; } };
            Object.setPrototypeOf(Date, parent);
            const other = {};
            Reflect.get(Date, 'receiver') === Date &&
                Reflect.get(Date, 'receiver', other) === other &&
                Reflect.has(Date, 'receiver') && typeof Date === 'function';
            "#,
        );
    }

    #[test]
    fn constructor_inherited_setters_keep_callable_this() {
        assert_native_true(
            r#"
            let seen;
            let argument;
            const parent = { set value(next) { seen = this; argument = next; } };
            Object.setPrototypeOf(Date, parent);
            const first = Reflect.set(Date, 'value', 17);
            const original = seen === Date && argument === 17;
            const other = {};
            const second = Reflect.set(Date, 'value', 23, other);
            first && original && second && seen === other && argument === 23;
            "#,
        );
    }

    #[test]
    fn constructor_data_writes_honor_distinct_object_receiver() {
        assert_native_true(
            r#"
            const other = {};
            const stored = Reflect.set(Date, 'extra', 42, other);
            const absent = !Reflect.has(Date, 'extra');
            const frozen = Object.preventExtensions(other);
            stored && absent && frozen === other && other.extra === 42 &&
                !Reflect.set(Date, 'newKey', 7, other) &&
                Reflect.set(Date, 'extra', 43, other) && other.extra === 43;
            "#,
        );
    }

    #[test]
    fn constructor_deletion_updates_the_same_live_property_store() {
        assert_native_true(
            r#"
            const present = Reflect.has(Date, 'now');
            const deleted = Reflect.deleteProperty(Date, 'now');
            present && deleted && !Reflect.has(Date, 'now') &&
                Reflect.get(Date, 'now') === undefined &&
                Reflect.deleteProperty(Date, 'now') &&
                Reflect.has(Promise, 'resolve') && typeof Date === 'function';
            "#,
        );
    }

    #[test]
    fn constructor_symbol_lookup_and_deletion_respect_inheritance() {
        assert_native_true(
            r#"
            const key = Symbol('inherited');
            const parent = { [key]: 33 };
            Object.setPrototypeOf(Promise, parent);
            Reflect.get(Promise, key) === 33 && Reflect.has(Promise, key) &&
                Reflect.deleteProperty(Promise, key) &&
                Reflect.get(Promise, key) === 33 && parent[key] === 33;
            "#,
        );
    }

    #[test]
    fn constructor_key_conversion_runs_once_after_target_validation() {
        assert_native_true(
            r#"
            let count = 0;
            const key = { [Symbol.toPrimitive](hint) { count += 1; return 'now'; } };
            const method = Reflect.get(Date, key);
            const valid = method === Date.now && count === 1;
            let rejected = 0;
            try { Reflect.get(1, key); } catch (e) { rejected += e.name === 'TypeError'; }
            try { Reflect.set(null, key, 7); } catch (e) { rejected += e.name === 'TypeError'; }
            try { Reflect.has(undefined, key); } catch (e) { rejected += e.name === 'TypeError'; }
            try { Reflect.deleteProperty(false, key); } catch (e) { rejected += e.name === 'TypeError'; }
            valid && rejected === 4 && count === 1;
            "#,
        );
    }

    #[test]
    fn constructor_getter_throw_preserves_identity_and_restores_context() {
        assert_native_true(
            r#"
            const failure = {};
            const parent = { get value() { throw failure; } };
            Object.setPrototypeOf(Promise, parent);
            let caught = false;
            try { Reflect.get(Promise, 'value'); } catch (error) { caught = error === failure; }
            caught && Reflect.has(Promise, 'value') &&
                Reflect.get(Date, 'now') === Date.now;
            "#,
        );
    }

    #[test]
    fn constructor_data_writes_preserve_identity_and_live_storage() {
        assert_native_true(
            r#"
            const first = Reflect.set(Date, 'extra', 17);
            const second = Reflect.set(Date, 'extra', 23);
            first && second && Reflect.get(Date, 'extra') === 23 &&
                Reflect.has(Date, 'extra') && typeof Date === 'function' &&
                Reflect.deleteProperty(Date, 'extra') && !Reflect.has(Date, 'extra');
            "#,
        );
    }

    #[test]
    fn constructor_non_extensibility_allows_only_existing_data_writes() {
        assert_native_true(
            r#"
            const stored = Reflect.set(Date, 'extra', 17);
            Object.preventExtensions(Date);
            stored && Reflect.set(Date, 'extra', 23) &&
                Reflect.get(Date, 'extra') === 23 &&
                !Reflect.set(Date, 'newKey', 7) && !Reflect.has(Date, 'newKey') &&
                !Reflect.isExtensible(Date);
            "#,
        );
    }

    #[test]
    fn constructor_symbol_data_writes_keep_exact_key_identity() {
        assert_native_true(
            r#"
            const first = Symbol('key');
            const second = Symbol('key');
            const stored = Reflect.set(Promise, first, 31);
            stored && Reflect.get(Promise, first) === 31 &&
                !Reflect.has(Promise, second) && Reflect.get(Promise, second) === undefined &&
                Reflect.deleteProperty(Promise, first) && !Reflect.has(Promise, first);
            "#,
        );
    }

    #[test]
    fn ordinary_target_can_write_to_a_distinct_constructor_receiver() {
        assert_native_true(
            r#"
            const target = { value: 1 };
            const stored = Reflect.set(target, 'value', 41, Promise);
            stored && target.value === 1 && Reflect.get(Promise, 'value') === 41 &&
                Reflect.get(Date, 'value') === undefined && typeof Promise === 'function' &&
                !Reflect.set(target, 'value', 2, 0) && target.value === 1;
            "#,
        );
    }

    #[test]
    fn constructor_data_writes_respect_frozen_inherited_properties() {
        assert_native_true(
            r#"
            const parent = Object.freeze({ value: 17 });
            Object.setPrototypeOf(Date, parent);
            !Reflect.set(Date, 'value', 23) && Reflect.get(Date, 'value') === 17 &&
                Reflect.deleteProperty(Date, 'value') && parent.value === 17;
            "#,
        );
    }

    #[test]
    fn mutation_admission_preserves_charges_and_error_order() -> Result<(), InterpreterError> {
        for mut config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            config
                .granted_capabilities
                .insert(RuntimeCapability::HeapAllocate);
            let mut core = InterpreterCore::new(config, "direct-mutation");
            let target = core.alloc_object_with_properties(&[])?;
            core.active_inline_callback_context_label = Some(Label::Internal);
            core.replace_pending_hostcall_result_label(Some(Label::Secret))?;
            core.json_reserve_temporary(13)?;
            let before = core.estimated_memory_bytes();
            let start = core.instructions_executed;
            let epoch = core.seed_epoch;
            let token = CancellationToken::new();
            token.cancel();
            core.config.cancellation_token = Some(token);
            core.config.max_total_memory_bytes = before - 1;
            assert!(matches!(
                core.reflect_admit_mutation_label(target),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            core.config.max_total_memory_bytes = before;
            assert_eq!(
                core.reflect_admit_mutation_label(target),
                Err(InterpreterError::Cancelled)
            );
            assert_eq!(core.instructions_executed, start);
            core.config.cancellation_token = None;
            // The context fits, but the new entry needs additional memory.
            assert!(matches!(
                core.reflect_admit_mutation_label(target),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(core.instructions_executed, start + 1);
            assert!(!core.object_mutation_labels.contains_key(&target));
            assert_eq!(core.seed_epoch, epoch);
            core.config.max_total_memory_bytes = u64::MAX;
            core.config.instruction_budget = start + 3;
            core.reflect_admit_mutation_label(target)?;
            let retained = core.estimated_memory_bytes();
            assert!(retained > before);
            core.reflect_admit_mutation_label(target)?;
            assert!(matches!(
                core.reflect_admit_mutation_label(target),
                Err(InterpreterError::BudgetExhausted { .. })
            ));
            assert_eq!(core.instructions_executed, start + 3);
            assert_eq!(core.seed_epoch, epoch.wrapping_add(2));
            assert_eq!(
                core.object_mutation_labels.get(&target),
                Some(&Label::Secret)
            );
            assert_eq!(core.estimated_memory_bytes(), retained);
            assert_eq!(core.json_parse_temporary_bytes, 13);
            core.json_release_temporary(13);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
        Ok(())
    }

    #[test]
    fn mutation_admission_follows_proxy_and_binary_aliases() -> Result<(), InterpreterError> {
        for kind in 0..3 {
            let mut config = InterpreterConfig::quickjs_defaults();
            config
                .granted_capabilities
                .insert(RuntimeCapability::HeapAllocate);
            let mut core = InterpreterCore::new(config, "mutation-aliases");
            let buffer = core.alloc_array_buffer_object(8)?;
            let view = match kind {
                0 => buffer,
                1 => core.alloc_typed_array_view_object(TypedArrayKind::Uint8, buffer, 1, 4, 4)?,
                _ => core.alloc_data_view_object(buffer, 2, 4)?,
            };
            let handler = core.alloc_object_with_properties(&[])?;
            let proxy = core.create_proxy_object(view, Value::Object(handler))?;
            core.active_inline_callback_context_label = Some(Label::Confidential);
            let start = core.instructions_executed;
            core.reflect_admit_mutation_label(proxy)?;
            assert_eq!(core.instructions_executed, start + 2);
            for id in [proxy, view] {
                assert_eq!(
                    core.object_mutation_labels.get(&id),
                    Some(&Label::Confidential)
                );
            }
            assert_eq!(core.binary_storage_label(buffer), Label::Confidential);
            assert!(!core.object_mutation_labels.contains_key(&handler));
            assert_eq!(core.json_parse_temporary_bytes, 0);
        }
        Ok(())
    }

    #[test]
    fn reflect_set_observes_implicit_prototype_descriptor_labels_bd_9vouw_280() {
        for config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            for (shape_label, null_prototype) in [
                (Label::Public, false),
                (Label::Secret, false),
                (Label::Secret, true),
            ] {
                let mut config = config.clone();
                config.granted_capabilities = [
                    RuntimeCapability::VmDispatch,
                    RuntimeCapability::HeapAllocate,
                    RuntimeCapability::Builtin,
                ]
                .into_iter()
                .collect();
                let mut core = InterpreterCore::new(config, "implicit-prototype-ifc");
                let prototype = core.ensure_builtin_prototype("Object").unwrap();
                let key = RuntimePropertyKey::String("locked".into());
                core.set_object_runtime_property(prototype, key.clone(), Value::Int(1))
                    .unwrap();
                core.set_own_property_attributes(
                    prototype,
                    &key,
                    PropertyAttributes {
                        writable: false,
                        enumerable: true,
                        configurable: true,
                    },
                )
                .unwrap();
                core.set_own_runtime_property_label(prototype, &key, &shape_label)
                    .unwrap();
                let target = core.alloc_object_with_properties(&[]).unwrap();
                if null_prototype {
                    core.store_prototype_link(target, None);
                }
                core.write_reg_with_label(0, Value::Object(target), Label::Public)
                    .unwrap();
                core.write_reg_with_label(1, Value::str("locked"), Label::Public)
                    .unwrap();
                core.write_reg_with_label(2, Value::Int(9), Label::Public)
                    .unwrap();

                let result = core
                    .dispatch_builtin_hostcall(
                        "builtin:ReflectSet",
                        RegRange { start: 0, count: 3 },
                        None,
                    )
                    .unwrap();
                assert_eq!(result, Value::Bool(null_prototype));
                let expected_label = if null_prototype {
                    Label::Public
                } else {
                    shape_label
                };
                assert_eq!(
                    core.pending_hostcall_result_label
                        .as_ref()
                        .unwrap_or(&Label::Public),
                    &expected_label,
                    "the selected prototype descriptor controls the Set result"
                );
                assert_eq!(
                    core.heap[target.0 as usize].contains_own_runtime_property(&key),
                    null_prototype,
                );
                assert!(core.active_inline_callback_context_label.is_none());
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes(),
                    "inherited descriptor observations must release reservations"
                );
            }
        }
    }

    #[test]
    fn direct_write_observation_restores_owned_labels_on_every_exit_bd_9vouw_280() {
        let outer = Label::Custom {
            name: "outer-context".repeat(8),
            level: 2,
        };
        let pending = Label::Custom {
            name: "outer-result".repeat(7),
            level: 3,
        };
        let operand = Label::Custom {
            name: "assigned-value".repeat(6),
            level: 4,
        };
        let callback = Label::Custom {
            name: "selected-setter".repeat(9),
            level: 6,
        };
        for config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            for exit in 0..4 {
                let mut core = InterpreterCore::new(config.clone(), "direct-write-scope");
                core.set_register_label(2, operand.clone()).unwrap();
                core.apply_memory_component_delta(0, InterpreterCore::estimate_label_bytes(&outer))
                    .unwrap();
                core.active_inline_callback_context_label = Some(outer.clone());
                core.replace_pending_hostcall_result_label(Some(pending.clone()))
                    .unwrap();
                core.json_reserve_temporary(37).unwrap();
                let baseline = core.estimated_memory_bytes();
                let scope = core.begin_property_write_observation(0, 1, 2).unwrap();
                assert_eq!(
                    core.active_inline_callback_context_label,
                    Some(operand.clone())
                );
                assert!(core.pending_hostcall_result_label.is_none());
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
                core.replace_pending_hostcall_result_label(Some(callback.clone()))
                    .unwrap();
                let outcome = match exit {
                    0 => Ok(()),
                    1 => Err(InterpreterError::TypeError {
                        expected: "writable property".into(),
                        got: "inherited read-only property".into(),
                    }),
                    2 => {
                        core.replace_pending_abrupt_slots(
                            Some((Value::Int(77), Label::Public)),
                            None,
                        )
                        .unwrap();
                        Err(InterpreterError::UncaughtException { value: "77".into() })
                    }
                    _ => Err(InterpreterError::Cancelled),
                };
                let outcome = core.finish_property_write_observation(scope, outcome);
                match exit {
                    0 => outcome.expect("successful write"),
                    1 => assert!(matches!(outcome, Err(InterpreterError::TypeError { .. }))),
                    2 => {
                        assert!(matches!(
                            outcome,
                            Err(InterpreterError::UncaughtException { .. })
                        ));
                        assert_eq!(core.pending_exception, Some(Value::Int(77)));
                        assert_eq!(core.pending_exception_label, callback);
                    }
                    _ => assert!(matches!(outcome, Err(InterpreterError::Cancelled))),
                }
                assert_eq!(
                    core.active_inline_callback_context_label,
                    Some(outer.clone())
                );
                assert_eq!(
                    core.pending_hostcall_result_label,
                    Some(if exit == 1 {
                        callback.clone()
                    } else {
                        pending.clone()
                    })
                );
                assert_eq!(core.json_parse_temporary_bytes, 37);
                if matches!(exit, 0 | 3) {
                    assert_eq!(core.estimated_memory_bytes(), baseline);
                }
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
                core.json_release_temporary(37);
            }
        }
    }

    #[test]
    fn direct_write_observation_admission_and_cleanup_are_memory_atomic_bd_9vouw_280() {
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "write-budget");
        let outer = Label::Custom {
            name: "outer".repeat(16),
            level: 2,
        };
        let pending = Label::Custom {
            name: "saved".repeat(12),
            level: 3,
        };
        let operand = Label::Custom {
            name: "operand".repeat(20),
            level: 4,
        };
        core.set_register_label(2, operand.clone()).unwrap();
        core.apply_memory_component_delta(0, InterpreterCore::estimate_label_bytes(&outer))
            .unwrap();
        core.active_inline_callback_context_label = Some(outer.clone());
        core.replace_pending_hostcall_result_label(Some(pending.clone()))
            .unwrap();
        let baseline = core.estimated_memory_bytes();
        let context_bytes = InterpreterCore::estimate_label_bytes(&operand);
        core.config.max_total_memory_bytes = baseline + context_bytes - 1;
        assert!(matches!(
            core.begin_property_write_observation(0, 1, 2),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(outer.clone())
        );
        assert_eq!(core.pending_hostcall_result_label, Some(pending.clone()));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(core.estimated_memory_bytes(), baseline);

        core.config.max_total_memory_bytes = baseline + context_bytes;
        let scope = core.begin_property_write_observation(0, 1, 2).unwrap();
        assert_eq!(core.estimated_memory_bytes(), baseline + context_bytes);
        core.finish_property_write_observation(scope, Ok(()))
            .unwrap();
        assert_eq!(core.estimated_memory_bytes(), baseline);

        core.config.max_total_memory_bytes = u64::MAX;
        let scope = core.begin_property_write_observation(0, 1, 2).unwrap();
        core.replace_pending_hostcall_result_label(Some(Label::Custom {
            name: "late-callback".repeat(24),
            level: 7,
        }))
        .unwrap();
        core.config.max_total_memory_bytes = core.estimated_memory_bytes();
        assert!(matches!(
            core.finish_property_write_observation(scope, Ok(())),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.active_inline_callback_context_label, Some(outer));
        assert_eq!(core.pending_hostcall_result_label, Some(pending));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn native_util_argv_reads_count_the_property_label_only() {
        for mut config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            config.granted_capabilities = [RuntimeCapability::HeapAllocate].into_iter().collect();
            config.process_argv = vec!["runtime".into(), "app.cjs".into(), "private".into()];
            for (tag, field, label_shape) in PROCESS_ARGUMENT_READS
                .into_iter()
                .flat_map(|(tag, field)| [(tag, field, false), (tag, field, true)])
            {
                let mut core = InterpreterCore::new(config.clone(), "util-argv-label");
                core.inject_runtime_globals().expect("seed runtime globals");
                let process = core.process_global_object.expect("realm process object");
                let argv = core.heap[process.0 as usize]
                    .properties
                    .get("argv")
                    .expect("configured argv")
                    .clone();
                core.set_object_property(process, field.into(), argv.clone())
                    .expect("install realm arguments");
                if label_shape {
                    core.join_object_mutation_label(process, &Label::Secret)
                        .expect("label process shape");
                } else {
                    core.set_own_runtime_property_label(
                        process,
                        &RuntimePropertyKey::String(field.into()),
                        &Label::Secret,
                    )
                    .expect("label replaced argv property");
                }
                let read = core
                    .dispatch_builtin_hostcall(tag, RegRange { start: 0, count: 0 }, None)
                    .expect("read labeled argv");
                assert_eq!(read, argv);
                // The read counts the property's label, not that of the contents.
                let expected = if label_shape {
                    Label::Public
                } else {
                    Label::Secret
                };
                assert_eq!(
                    core.pending_hostcall_result_label
                        .as_ref()
                        .unwrap_or(&Label::Public),
                    &expected
                );
                assert!(core.active_inline_callback_context_label.is_none());
                assert_eq!(core.json_parse_temporary_bytes, 0);
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
                core.inject_runtime_globals()
                    .expect("next module's globals");
                assert_eq!(core.process_global_object, Some(process));
                assert_eq!(
                    core.load_runtime_name("process", false).unwrap(),
                    Value::Object(process)
                );
            }
        }
    }

    #[test]
    fn native_util_argv_getter_labels_survive_success_and_throw() {
        for (tag, field, throws) in PROCESS_ARGUMENT_READS
            .into_iter()
            .flat_map(|(tag, field)| [(tag, field, false), (tag, field, true)])
        {
            let module = Ir3Module {
                header: IrHeader {
                    schema_version: IrSchemaVersion::CURRENT,
                    level: IrLevel::Ir3,
                    source_hash: None,
                    source_label: "util-argv-getter".into(),
                },
                instructions: vec![
                    Ir3Instruction::LoadInt { dst: 0, value: 77 },
                    if throws {
                        Ir3Instruction::Throw { value: 0 }
                    } else {
                        Ir3Instruction::Return { value: 0 }
                    },
                ],
                constant_pool: Vec::new(),
                function_table: vec![Ir3FunctionDesc {
                    entry: 0,
                    arity: 0,
                    frame_size: 1,
                    name: Some("argv_getter".into()),
                    is_generator: false,
                    rest_param_index: None,
                }],
                specialization: None,
                required_capabilities: Vec::new(),
                function_lengths: Default::default(),
                function_sources: Default::default(),
                sloppy_functions: Default::default(),
                instruction_locations: Vec::new(),
            };
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, "util-argv-getter");
            core.inject_runtime_globals().expect("seed runtime globals");
            let process = core.process_global_object.expect("realm process object");
            core.set_object_property(
                process,
                field.into(),
                Value::Accessor {
                    get: Some(Arc::new(Value::Function(0))),
                    set: None,
                },
            )
            .expect("install argv getter");
            core.set_own_runtime_property_label(
                process,
                &RuntimePropertyKey::String(field.into()),
                &Label::Secret,
            )
            .expect("label getter selection");
            let outcome =
                core.dispatch_builtin_hostcall(tag, RegRange { start: 0, count: 0 }, Some(&module));
            if throws {
                assert!(matches!(
                    outcome,
                    Err(InterpreterError::UncaughtException { .. })
                ));
                assert_eq!(core.pending_exception, Some(Value::Int(77)));
                assert_eq!(core.pending_exception_label, Label::Secret);
            } else {
                assert_eq!(outcome.unwrap(), Value::Int(77));
                assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
            }
            assert!(core.active_inline_callback_context_label.is_none());
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn native_util_argv_grants_are_checked_at_each_invocation() {
        for (tag, _) in PROCESS_ARGUMENT_READS {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = [RuntimeCapability::Builtin].into_iter().collect();
            let mut core = InterpreterCore::new(config, "util-argv-grant");
            assert!(matches!(
                check_hostcall_capability_gate(&mut core, tag, 0),
                Err(InterpreterError::CapabilityDenied { capability }) if capability == tag
            ));
            core.config.process_shape_read_allowed = true;
            assert_eq!(check_hostcall_capability_gate(&mut core, tag, 1), Ok(true));
            assert_eq!(check_hostcall_capability_gate(&mut core, tag, 2), Ok(true));
            core.config.process_shape_read_allowed = false;
            assert!(matches!(
                check_hostcall_capability_gate(&mut core, tag, 3),
                Err(InterpreterError::CapabilityDenied { capability }) if capability == tag
            ));
            core.config.process_shape_read_allowed = true;
            core.config.granted_capabilities.clear();
            assert!(matches!(
                check_hostcall_capability_gate(&mut core, tag, 4),
                Err(InterpreterError::CapabilityDenied { capability }) if capability == tag
            ));
            assert_eq!(core.hostcall_decisions.len(), 5);
            assert!(!hostcall_is_effect_free(tag));
            assert_eq!(
                hostcall_result_contract(tag),
                HostcallResultContract::SourceFloor(Label::Internal)
            );
        }
    }

    #[test]
    fn constructor_proxy_prototype_traps_observe_the_callable_receiver() {
        assert_native_true(
            r#"
            let seen;
            let received;
            const parent = new Proxy({}, {
                set(target, key, value, receiver) { seen = receiver; received = value; return true; }
            });
            Object.setPrototypeOf(Date, parent);
            Reflect.set(Date, 'extra', 29) && seen === Date && received === 29 &&
                !Reflect.has(Date, 'extra') && typeof Date === 'function';
            "#,
        );
    }
}
