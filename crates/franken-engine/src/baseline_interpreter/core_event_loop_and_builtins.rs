use super::*;

/// Keep integer comparisons exact until the first non-integer argument.
/// Converting the winning prefix to f64 at that point is sufficient because
/// integer-to-double rounding is monotone. No previous argument is revisited.
#[derive(Clone, Copy)]
enum MathExtremum {
    Empty,
    Integer(i64),
    Number(f64),
}

impl MathExtremum {
    #[inline]
    fn push_numeric(&mut self, value: &Value, is_max: bool) -> bool {
        match value {
            Value::Int(integer) => match *self {
                Self::Empty => *self = Self::Integer(*integer),
                Self::Integer(best) => {
                    *self = Self::Integer(if is_max {
                        best.max(*integer)
                    } else {
                        best.min(*integer)
                    });
                }
                Self::Number(_) => self.push_number(*integer as f64, is_max),
            },
            Value::Float(number) => self.push_number(number.inner(), is_max),
            _ => return false,
        }
        true
    }

    fn push_number(&mut self, number: f64, is_max: bool) {
        let best = match *self {
            Self::Empty => {
                if is_max {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }
            }
            Self::Integer(integer) => integer as f64,
            Self::Number(best) => best,
        };
        // A NaN stays the winner while later ToNumber calls still run.
        *self = Self::Number(if number.is_nan() {
            f64::NAN
        } else if (is_max && number > best)
            || (!is_max && number < best)
            || (number == 0.0 && best == 0.0 && number.is_sign_positive() == is_max)
        {
            number
        } else {
            best
        });
    }

    fn finish(self, is_max: bool) -> Value {
        match self {
            Self::Empty => Value::Float(Float64::new(if is_max {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            })),
            Self::Integer(integer) => Value::Int(integer),
            Self::Number(number) => Value::Float(Float64::new(number)),
        }
    }
}

/// TypedArray slice reads a live source. Buffer.copy, like memmove,
/// observes the bytes present before any of the writes.
enum OverlappingCopy {
    Forward,
    Snapshot,
}

impl HostObjectSlots {
    // Keep the storage proof and the graph walk on the same label sources.
    fn dynamic_value_label(&self) -> Option<&Label> {
        match self {
            Self::DisposableStack(stack) => Some(&stack.label),
            Self::RegExpStringIterator(iterator) => Some(&iterator.subject_label),
            _ => None,
        }
    }
}

impl HeapObject {
    #[inline]
    pub(super) fn has_non_public_storage_label(&self) -> bool {
        // A view's label lives on its backing object, which has its own slot.
        self.array_buffer
            .as_ref()
            .is_some_and(|backing| backing.label != Label::Public)
            || self
                .host_slots()
                .and_then(HostObjectSlots::dynamic_value_label)
                .is_some_and(|label| *label != Label::Public)
    }
}

impl Heap {
    #[inline]
    pub(super) fn may_have_labeled_storage(&self) -> bool {
        match self.storage_labels {
            HeapStorageLabels::Public => false,
            HeapStorageLabels::CheckSlot(index) => self
                .get(index)
                .is_some_and(HeapObject::has_non_public_storage_label),
            HeapStorageLabels::PossiblyLabeled => true,
        }
    }

    // Whole-object writes go through get_mut. Plain property fast paths
    // can change edges, but cannot create storage labels. A removed slot
    // carries no label, and push checks a replacement independently.
    #[inline]
    pub(super) fn note_storage_borrow(&mut self, index: usize) {
        match self.storage_labels {
            HeapStorageLabels::PossiblyLabeled => return,
            HeapStorageLabels::CheckSlot(previous) if previous == index => return,
            _ => {}
        }
        self.storage_labels = if self.may_have_labeled_storage() {
            HeapStorageLabels::PossiblyLabeled
        } else {
            HeapStorageLabels::CheckSlot(index)
        };
    }

    /// Simultaneously borrow two existing, distinct backing stores. Go
    /// through the ordinary mutation barrier before splitting the arena so
    /// the target is dirty and loses its cached shape and move proofs.
    fn distinct_buffer_bytes(
        &mut self,
        source: ObjectId,
        target: ObjectId,
    ) -> Option<(&[u8], &mut [u8])> {
        let (from, to) = (source.0 as usize, target.0 as usize);
        self.get_mut(to)?;
        let chunks = [from / HEAP_CHUNK_SLOTS, to / HEAP_CHUNK_SLOTS];
        let slots = [from % HEAP_CHUNK_SLOTS, to % HEAP_CHUNK_SLOTS];
        let [read, write] = if chunks[0] == chunks[1] {
            let chunk = self.chunks.get_mut(chunks[0])?.as_mut()?;
            let rows = slots.map(|offset| chunk.position(offset));
            chunk.slots.get_disjoint_mut(rows).ok()?
        } else {
            let [a, b] = self.chunks.get_disjoint_mut(chunks).ok()?;
            [
                a.as_mut()?.get_mut(slots[0])?,
                b.as_mut()?.get_mut(slots[1])?,
            ]
        };
        Some((
            &read.object.array_buffer.as_ref()?.bytes,
            &mut write.object.array_buffer.as_mut()?.bytes,
        ))
    }
}

impl InterpreterCore {
    pub(super) fn execute_pending_dynamic_import(
        &mut self,
        sequence: u64,
    ) -> Option<Result<(), InterpreterError>> {
        // Keep the map entry until completion. Nested module evaluation can
        // collect, and both the Promise and the CJS context must stay rooted.
        let task = Arc::clone(self.pending_dynamic_imports.get(&sequence)?);
        let retained_bytes = Self::pending_dynamic_import_task_bytes(&task);
        let frame_bytes = Self::estimate_string_bytes(&task.referrer).saturating_add(
            task.cjs_context
                .as_ref()
                .map(|context| Self::estimate_string_bytes(&context.module_specifier))
                .unwrap_or(0),
        );
        let next_context_bytes = task
            .inline_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        let additional_bytes = frame_bytes.saturating_add(next_context_bytes);
        if let Err(error) = self.apply_memory_component_delta(0, additional_bytes) {
            self.pending_dynamic_imports.remove(&sequence);
            self.estimated_memory_bytes =
                self.estimated_memory_bytes.saturating_sub(retained_bytes);
            return Some(Err(error));
        }
        let previous_context_bytes = self.active_inline_callback_context_memory_bytes();
        // The old label remains owned by this frame while the captured one
        // occupies the accounted interpreter slot. Keep both live in the oracle.
        let suspended_bytes = frame_bytes.saturating_add(previous_context_bytes);
        self.module_snapshot_in_flight_bytes = self
            .module_snapshot_in_flight_bytes
            .saturating_add(suspended_bytes);
        let previous_referrer = self.current_module_specifier.replace(task.referrer.clone());
        let previous_cjs =
            std::mem::replace(&mut self.active_cjs_context, task.cjs_context.clone());
        let previous_context = std::mem::replace(
            &mut self.active_inline_callback_context_label,
            task.inline_context_label.clone(),
        );
        let previous_ip = std::mem::replace(&mut self.ip, task.source_ip);
        let result = self.complete_dynamic_import(&task);
        self.current_module_specifier = previous_referrer;
        self.active_cjs_context = previous_cjs;
        self.active_inline_callback_context_label = previous_context;
        self.ip = previous_ip;
        self.module_snapshot_in_flight_bytes = self
            .module_snapshot_in_flight_bytes
            .saturating_sub(suspended_bytes);
        self.pending_dynamic_imports.remove(&sequence);
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(retained_bytes.saturating_add(additional_bytes));
        Some(result)
    }

    pub(super) fn complete_dynamic_import(
        &mut self,
        task: &PendingDynamicImportTask,
    ) -> Result<(), InterpreterError> {
        // Admission at import() time does not authorize a later host effect
        // after revocation. Do this before hooks, resolution or cache access.
        if !live_hostcall_decision(
            crate::capability::DYNAMIC_IMPORT_CAPABILITY,
            &self.config.granted_capabilities,
        ) {
            return Err(InterpreterError::CapabilityDenied {
                capability: RuntimeCapability::ModuleLoad.to_string(),
            });
        }
        check_hostcall_capability_gate(
            self,
            crate::capability::DYNAMIC_IMPORT_CAPABILITY,
            u32::try_from(task.source_ip).unwrap_or(u32::MAX),
        )?;
        self.pending_async_module_import = None;
        let module = task.owner_module.as_ref();
        // This host job starts a fresh observation. The initiating specifier
        // and execution context are retained by the task, independently of a
        // preceding job's temporary hostcall-result publication.
        self.clear_pending_hostcall_result_label();
        let mut loaded_from = LoadedFrom::Host;
        let outcome = self
            .dynamic_import_namespace(
                module,
                &task.specifier,
                &task.import_attributes,
                &mut loaded_from,
            )
            .and_then(|namespace| {
                let label = if loaded_from == LoadedFrom::EngineEffects
                    && let Value::Object(object) = &namespace
                {
                    // As for static imports and require, authenticated native
                    // factories read no host source bytes. Keep selection,
                    // cached mutations and accessor observations.
                    let state =
                        self.native_builtin_state_label_with_floor(module, *object, Label::Public)?;
                    let label = self.join_owned_label_with_temporary_budget(state, &task.label)?;
                    let observed = self
                        .take_pending_hostcall_result_label()
                        .unwrap_or(Label::Public);
                    self.join_owned_label_with_temporary_budget(label, &observed)?
                } else {
                    let observed = self
                        .take_pending_hostcall_result_label()
                        .unwrap_or(Label::Public);
                    Self::module_load_label(
                        crate::capability::DYNAMIC_IMPORT_CAPABILITY,
                        loaded_from,
                        &task.label,
                    )
                    .join(&observed)
                    .join(&self.module_names_label(&namespace))
                };
                Ok((namespace, label))
            });
        let async_evaluation = self.pending_async_module_import.take();
        // A module's own Promise jobs precede FinishDynamicImport. Avoid the
        // intermediate evaluation record when there is no competing work.
        let immediate =
            self.event_loop.microtasks.is_empty() && self.pending_dynamic_imports.len() == 1;
        let (evaluation, label) = match (outcome, async_evaluation) {
            (Ok((_, label)), Some((_, evaluation))) => (evaluation, label),
            (Ok((namespace, label)), None) => {
                if immediate {
                    return self.resolve_promise_with_value(
                        Some(module),
                        task.promise,
                        namespace,
                        label,
                    );
                }
                let value = self.promise_value(&namespace)?;
                (self.create_fulfilled_promise(value, label)?, Label::Public)
            }
            (Err(error), _) => {
                let (reason, label) = self.dynamic_import_rejection(error, &task.label)?;
                if immediate {
                    return self.reject_promise(task.promise, reason, label);
                }
                (self.create_rejected_promise(reason, label)?, Label::Public)
            }
        };
        // Use the import's actual resolving functions. This observes a
        // namespace export called "then" once, including after top-level
        // await, without exposing the internal evaluation Promise to a
        // guest replacement of Promise.prototype.then.
        let capability = promise_capability::PromiseCapabilityRecord {
            promise: Value::Promise(task.promise.0),
            resolve: self
                .make_promise_capability(BuiltinFunctionKind::PromiseResolve, task.promise),
            reject: self.make_promise_capability(BuiltinFunctionKind::PromiseReject, task.promise),
        };
        self.register_promise_capability_reaction(evaluation, None, None, capability, label)?;
        Ok(())
    }

    /// Load the module an ImportCall names and return its namespace. The
    /// format is Node's: `.mjs` is an ES module, `.cjs` is CommonJS, and
    /// `.json` is intrinsic data requiring the JSON import attribute. Other
    /// files follow package.json `"type"` or their syntax. A CommonJS module's
    /// namespace holds `default: module.exports` beside its own properties.
    pub(super) fn dynamic_import_namespace(
        &mut self,
        module: &Ir3Module,
        specifier: &str,
        import_attributes: &ImportAttributes,
        loaded_from: &mut LoadedFrom,
    ) -> Result<Value, InterpreterError> {
        *loaded_from = LoadedFrom::Host;
        self.run_pre_import_hook(module, specifier)?;
        // bd-j8f7q: a unit lowered under the bounded-imports contract assumed
        // every ImportCall yields at most IFC_BOUNDED_IMPORT_LABEL, whatever
        // its specifier. Native providers check their live export state, and
        // source modules check their lowered flow ceiling before evaluation.
        let import_bound = Self::unit_declares_bounded_imports(module)
            .then_some(crate::lowering_pipeline::IFC_BOUNDED_IMPORT_LABEL);
        if self.module_resolver.is_some() {
            let delivered = self.resolve_installed_module_with_attribute_rejection(
                specifier,
                ImportStyle::Import,
                import_attributes,
                true,
            )?;
            let resolved = delivered.module.record.id.clone();
            if let Some(native) = NativeBuiltinModule::from_record(&delivered.module.record) {
                let namespace = self.load_native_builtin_namespace(
                    module,
                    &delivered,
                    native,
                    import_bound.as_ref(),
                )?;
                *loaded_from = native.loaded_from();
                return Ok(namespace);
            }
            return self.load_module_resolved(
                module,
                &resolved,
                ModuleLoadKind::DynamicImport(import_attributes),
                import_bound.as_ref(),
                Some(delivered.module),
            );
        }
        if NativeBuiltinModule::from_specifier(specifier).is_none()
            && import_bound.is_some()
            && !crate::lowering_pipeline::is_bounded_import_specifier(specifier)
            && !package_resolution::names_no_core_module(specifier)
        {
            return Err(InterpreterError::ModuleResolutionFailed {
                specifier: specifier.to_string(),
                reason: ModuleResolutionFailureReason::Other(
                    "a core module is opaque to the bounded-imports contract".to_string(),
                ),
            });
        }
        let target = self.resolve_module_specifier(specifier)?;
        if let package_resolution::ModuleResolutionTarget::Native(native) = target {
            Self::check_dynamic_import_attributes(
                specifier,
                ModuleSyntax::EsModule,
                import_attributes,
            )?;
            let namespace = self.load_ordinary_native_builtin_namespace(
                module,
                specifier,
                native,
                import_bound.as_ref(),
            )?;
            *loaded_from = native.loaded_from();
            return Ok(namespace);
        }
        let package_resolution::ModuleResolutionTarget::File(path) = target else {
            unreachable!("native import targets returned their namespace above");
        };
        let resolved = self.module_key_for_canonical_path(&path);
        *loaded_from = self.module_file_origin(&resolved);
        self.load_module_resolved(
            module,
            &resolved,
            ModuleLoadKind::DynamicImport(import_attributes),
            import_bound.as_ref(),
            None,
        )
    }

    /// The rejection reason of a failed ImportCall: the value a guest throw
    /// left in the pending-exception slot, a JS error for a catchable native
    /// fault, or an `Error` for a module that cannot be found (code
    /// `ERR_MODULE_NOT_FOUND`, as Node's loader reports), read or evaluated.
    /// Any other failure is not the guest's to catch and is returned as is.
    pub(super) fn dynamic_import_rejection(
        &mut self,
        error: InterpreterError,
        specifier_label: &Label,
    ) -> Result<(crate::object_model::JsValue, Label), InterpreterError> {
        let thrown = match error {
            InterpreterError::UncaughtException { .. } => {
                return match self.take_pending_exception_slot() {
                    Some((thrown, thrown_label)) => Ok((
                        self.promise_value(&thrown)?,
                        thrown_label.join(specifier_label),
                    )),
                    None => Ok((
                        Self::promise_rejection_from_error(&error),
                        specifier_label.clone(),
                    )),
                };
            }
            InterpreterError::ModuleResolutionFailed { specifier, reason } => {
                let failure =
                    self.throw_module_resolution_failure(&specifier, &reason, ImportStyle::Import);
                // Allocating the error or its code may exhaust a runtime
                // budget. A partially constructed pending exception cannot
                // turn that engine failure into a guest-catchable rejection.
                if !matches!(failure, InterpreterError::UncaughtException { .. }) {
                    return Err(failure);
                }
                let Some((thrown, _)) = self.take_pending_exception_slot() else {
                    return Err(failure);
                };
                thrown
            }
            native @ (InterpreterError::ModuleReadFailed { .. }
            | InterpreterError::ModuleEvaluationFailed { .. }) => {
                self.native_error_to_thrown_value(&native)?
            }
            native if Self::js_catchable_error_name(&native).is_some() => {
                self.native_error_to_thrown_value(&native)?
            }
            other => return Err(other),
        };
        Ok((self.promise_value(&thrown)?, specifier_label.clone()))
    }

    /// Preserve the static loader's exact format rules. Resource bounds and
    /// authority refusals remain engine errors; format failures are the host's
    /// TypeError rejection of an ImportCall.
    pub(super) fn check_dynamic_import_attributes(
        specifier: &str,
        syntax: ModuleSyntax,
        attributes: &ImportAttributes,
    ) -> Result<(), InterpreterError> {
        validate_import_attributes(ImportStyle::Import, syntax, attributes).map_err(|error| {
            if matches!(
                error,
                crate::module_resolver::ImportAttributeValidationError::Malformed(_)
            ) {
                InterpreterError::ModuleLoweringFailed {
                    specifier: specifier.to_string(),
                    error: error.to_string(),
                }
            } else {
                Self::dynamic_import_attribute_error(error.to_string())
            }
        })
    }

    /// Called only after typed attribute validation (or the resolver's typed
    /// InvalidImportAttributes result). Message text selects the Node code,
    /// never whether a policy or provenance failure is catchable.
    pub(super) fn dynamic_import_attribute_error(message: String) -> InterpreterError {
        let code = match message.split_once(':').map(|(code, _)| code) {
            Some("ERR_IMPORT_ATTRIBUTE_MISSING") => "ERR_IMPORT_ATTRIBUTE_MISSING",
            Some("ERR_IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE") => {
                "ERR_IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE"
            }
            _ => "ERR_IMPORT_ATTRIBUTE_UNSUPPORTED",
        };
        InterpreterError::DynamicImportAttributeRejected {
            code: code.to_string(),
            message,
        }
    }

    pub(super) fn dispatch_promise_hostcall_inner(
        &mut self,
        cap: &str,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        // What is inside a value keeps its own label.
        let label = self.join_arg_range_label(args)?;
        match cap {
            "promise:constructor" => {
                // Create a new pending promise and return its handle.
                let handle = self.create_promise()?;
                Ok(Value::Promise(handle.0))
            }
            "promise:resolve" => {
                // ES2020 25.6.4.5 Promise.resolve(x) (PromiseResolve with
                // %Promise%): a promise is returned as it is, any other value
                // settles a new promise. Extra arguments are ignored. This
                // never settles an existing promise: only that promise's own
                // resolving functions may, so `Promise.resolve(p, v)` cannot
                // settle someone else's pending `p`, and `Promise.resolve(p)`
                // no longer tries to fulfill `p` with undefined (a TypeError
                // once `p` had settled, e.g. `Promise.resolve(asyncFn())`).
                let arg0 = if args.count > 0 {
                    self.read_reg(args.start)?
                } else {
                    Value::Undefined
                };
                match arg0 {
                    Value::Promise(h) => Ok(Value::Promise(h)),
                    _ => {
                        // Promise.resolve(value): a pending promise resolved
                        // with `value`. Thenable assimilation (ES 25.6.4.5.1)
                        // is applied — a thenable adopts its eventual state
                        // through a PromiseResolveThenableJob rather than
                        // fulfilling with the object itself (bd-iio0f). A
                        // non-thenable fulfills synchronously here, so the
                        // observable result for ordinary values is unchanged.
                        let handle = self.create_promise()?;
                        self.resolve_promise_with_value(module, handle, arg0, label.clone())?;
                        Ok(Value::Promise(handle.0))
                    }
                }
            }
            "promise:reject" => {
                // ES2020 25.6.4.4 Promise.reject(r): always a new promise
                // rejected with `r`, even when `r` is itself a promise; extra
                // arguments are ignored (see promise:resolve).
                let arg0 = if args.count > 0 {
                    self.read_reg(args.start)?
                } else {
                    Value::Undefined
                };
                let js_reason = self.promise_value(&arg0)?;
                let handle = self.create_rejected_promise(js_reason, label.clone())?;
                Ok(Value::Promise(handle.0))
            }
            "promise:then" => {
                // arg0 = promise handle, arg1 = onFulfilled (optional),
                // arg2 = onRejected (optional).
                let arg0 = if args.count > 0 {
                    self.read_reg(args.start)?
                } else {
                    return Err(InterpreterError::TypeError {
                        expected: "promise".to_string(),
                        got: "undefined".to_string(),
                    });
                };
                let handle = match arg0 {
                    Value::Promise(h) => crate::promise_model::PromiseHandle(h),
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "promise".to_string(),
                            got: arg0.type_name().to_string(),
                        });
                    }
                };
                let on_fulfilled = match self.promise_reaction_arg(args, 1)? {
                    Some(value) => {
                        self.promise_reaction_handler_from_value(value, "onFulfilled")?
                    }
                    None => None,
                };
                let on_rejected = match self.promise_reaction_arg(args, 2)? {
                    Some(value) => self.promise_reaction_handler_from_value(value, "onRejected")?,
                    None => None,
                };
                let result =
                    self.register_promise_then(handle, on_fulfilled, on_rejected, label)?;
                Ok(Value::Promise(result.0))
            }
            "promise:catch" => {
                // Sugar for .then(undefined, onRejected).
                let arg0 = if args.count > 0 {
                    self.read_reg(args.start)?
                } else {
                    return Err(InterpreterError::TypeError {
                        expected: "promise".to_string(),
                        got: "undefined".to_string(),
                    });
                };
                let handle = match arg0 {
                    Value::Promise(h) => crate::promise_model::PromiseHandle(h),
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "promise".to_string(),
                            got: arg0.type_name().to_string(),
                        });
                    }
                };
                let on_rejected = match self.promise_reaction_arg(args, 1)? {
                    Some(value) => self.promise_reaction_handler_from_value(value, "onRejected")?,
                    None => None,
                };
                let result = self.register_promise_then(handle, None, on_rejected, label)?;
                Ok(Value::Promise(result.0))
            }
            "promise:finally" => {
                let arg0 = if args.count > 0 {
                    self.read_reg(args.start)?
                } else {
                    return Err(InterpreterError::TypeError {
                        expected: "promise".to_string(),
                        got: "undefined".to_string(),
                    });
                };
                let handle = match arg0 {
                    Value::Promise(h) => crate::promise_model::PromiseHandle(h),
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "promise".to_string(),
                            got: arg0.type_name().to_string(),
                        });
                    }
                };
                let on_finally = self.promise_reaction_arg(args, 1)?;
                // The internal hostcall has no observable species: %Promise%.
                let (then_finally, catch_finally) = self.promise_finally_handlers(
                    on_finally,
                    Value::BuiltinFunction(BuiltinFunction::standard_constructor("Promise")),
                )?;
                let result =
                    self.register_promise_then(handle, then_finally, catch_finally, label)?;
                Ok(Value::Promise(result.0))
            }
            "promise:all" => {
                self.dispatch_promise_combinator(PromiseCombinatorKind::All, args, module)
            }
            "promise:race" => {
                self.dispatch_promise_combinator(PromiseCombinatorKind::Race, args, module)
            }
            "promise:allSettled" => {
                self.dispatch_promise_combinator(PromiseCombinatorKind::AllSettled, args, module)
            }
            "promise:any" => {
                self.dispatch_promise_combinator(PromiseCombinatorKind::Any, args, module)
            }
            _ => {
                // Unknown promise sub-capability — return undefined.
                Ok(Value::Undefined)
            }
        }
    }

    /// Run the event loop until no pending work remains.
    ///
    /// Executes the standard event loop cycle:
    /// 1. Select and execute a macrotask (if any)
    /// 2. Drain all microtasks
    /// 3. Repeat until no pending macrotasks or microtasks
    ///
    /// This is called after top-level script evaluation to handle any
    /// pending timers or other async work before the interpreter exits.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn run_event_loop_until_idle(&mut self) {
        let _ = self.run_event_loop_until_idle_with_module(None);
    }

    /// Native Promise reactions, next-tick callbacks and Writable lifecycle
    /// work can finish without entering the bytecode dispatch loop. Poll the
    /// same live authority before taking ownership of each queued job so a
    /// cancelled execution cannot settle more promises or invoke callbacks.
    pub(super) fn check_event_job_cancellation(&mut self) -> Result<(), InterpreterError> {
        if self
            .config
            .cancellation_token
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.cancel_all_pending_timer_tasks();
            return Err(InterpreterError::Cancelled);
        }
        Ok(())
    }

    fn ready_dynamic_import(&self) -> Option<u64> {
        let (&first, _) = self.pending_dynamic_imports.first_key_value()?;
        (self.event_loop.ready_io_registration() == Some(first)).then_some(first)
    }

    /// Module evaluation runs within a Promise checkpoint. Run its queued
    /// jobs before returning to Writable/nextTick callbacks. A newly ready
    /// import continues the same checkpoint unless a rejection needs the
    /// normal end-of-tick checks first.
    pub(super) fn continue_module_checkpoint(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<bool, InterpreterError> {
        if !self.event_loop.microtasks.is_empty() {
            self.drain_microtask_rounds(module, false)?;
        }
        Ok(self.ready_dynamic_import().is_some()
            && !self.promise_store.has_pending_unhandled_rejection())
    }

    pub(super) fn run_event_loop_until_idle_with_module(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<(), InterpreterError> {
        self.run_event_loop_until(module, |_| false)
    }

    /// Run event-loop turns until `done` holds between two of them, or nothing
    /// is left to do.
    pub(super) fn run_event_loop_until(
        &mut self,
        module: Option<&Ir3Module>,
        done: impl Fn(&Self) -> bool,
    ) -> Result<(), InterpreterError> {
        // bd-9vouw.58: a run gets as many event-loop turns as instructions
        // (at least the historical 10,000), so the operator's
        // --instruction-budget bounds timer-driven work as it bounds straight
        // code. A turn can run no IR instruction (a builtin interval callback),
        // so turns keep their own bound. A fixed 10,000 failed 10,001
        // setTimeout callbacks that Node runs, as an internal invariant
        // violation.
        let allowance = if self.export_calls.is_some() {
            // The budget is counted from the start of the instance.
            self.config
                .instruction_budget
                .saturating_sub(self.instructions_executed)
        } else {
            self.config.instruction_budget
        };
        let max_turns = allowance.max(10_000);
        let mut turns: u64 = 0;
        let mut import_batch_end = None;

        while (self.event_loop.has_pending_work() || !self.next_tick_queue.is_empty())
            && turns < max_turns
        {
            if done(self) {
                return Ok(());
            }
            self.check_event_job_cancellation()?;
            // bd-suwvw: unref'd timers do not keep the loop alive. When every
            // remaining macrotask is an unref'd (or cancelled) timer and no
            // microtasks are queued, the program is done — exactly Node's
            // process-exit rule (an unref'd timer may simply never fire).
            if self.event_loop.microtasks.is_empty()
                && self.next_tick_queue.is_empty()
                && self.only_unref_or_cancelled_timers_pending()
            {
                break;
            }

            // Collector safe point between event-loop turns (bd-9vouw.57).
            self.gc_event_loop_safe_point();
            turns += 1;

            // Phase 1: Execute one macrotask (if ready)
            let previous_promise_bytes = self.promise_runtime_memory_bytes();
            let import = self.ready_dynamic_import();
            if import.is_some() && import_batch_end.is_none() {
                // Only imports already requested together share the evaluation
                // phase. A nested import cannot keep extending the batch.
                import_batch_end = self
                    .pending_dynamic_imports
                    .last_key_value()
                    .map(|(&seq, _)| seq);
            }
            let turn_result = self.event_loop.turn_with_ready_io(import);
            let transferred_bytes = self.begin_promise_task_transfer(previous_promise_bytes);
            let mut macrotask_error = None;
            let mut failed_readable = None;
            if let Some(macrotask) = turn_result.macrotask {
                let readable_listener_target = matches!(
                    macrotask.source,
                    crate::promise_model::MacrotaskSource::MessageChannel
                        | crate::promise_model::MacrotaskSource::IoCompletion
                )
                .then(|| {
                    self.pending_readable_from_pumps
                        .get(&macrotask.registration_seq)
                        .copied()
                })
                .flatten()
                .filter(|object_id| {
                    self.readable_from_streams
                        .get(object_id)
                        .is_some_and(|state| {
                            matches!(
                                state.phase,
                                ReadableFromPumpPhase::Data | ReadableFromPumpPhase::End
                            )
                        })
                });
                // Execute the macrotask's handler closure. An error escaping a
                // timer, immediate or I/O callback is an uncaught exception
                // that ends the program, as in Node (bd-xzemw, bd-7qwej): it
                // used to be printed and dropped for timers and immediates,
                // and the run exited 0.
                let previous = self.enter_job_frame(macrotask.async_frame);
                let result = self.execute_macrotask_callback(&macrotask, module);
                self.leave_job_frame(previous);
                if let Err(err) = result {
                    failed_readable = readable_listener_target;
                    macrotask_error = Some(err);
                }
            }
            self.finish_promise_task_transfer(transferred_bytes);
            if let Some(error) = macrotask_error {
                if let Some(object_id) = failed_readable {
                    self.abort_readable_after_async_failure(object_id);
                }
                return Err(error);
            }

            if let Some(end) = import_batch_end {
                if self.ready_dynamic_import().is_some_and(|next| next <= end) {
                    continue;
                }
                import_batch_end = None;
                if self.continue_module_checkpoint(module)? {
                    continue;
                }
            }

            // Phase 2: settle internal Writable work, then drain microtasks.
            self.drain_runtime_checkpoint(module)?;
            self.raise_unhandled_rejection()?;
        }
        if turns >= max_turns
            && self.event_loop.has_pending_work()
            && !(self.event_loop.microtasks.is_empty()
                && self.only_unref_or_cancelled_timers_pending())
        {
            return Err(InterpreterError::BudgetExhausted {
                executed: turns,
                budget: max_turns,
            });
        }
        Ok(())
    }

    /// Node's default `--unhandled-rejections=throw` (bd-xzemw): a Promise
    /// rejected with no handler attached by the end of a microtask checkpoint
    /// is an uncaught exception that ends the program. Before this check an
    /// async failure (`Promise.reject(e)`, a throwing async function nobody
    /// awaited) was dropped and the run exited 0.
    pub(super) fn raise_unhandled_rejection(&mut self) -> Result<(), InterpreterError> {
        let Some(handle) = self
            .promise_store
            .take_unhandled_rejections()
            .into_iter()
            .next()
        else {
            return Ok(());
        };
        let Ok(crate::promise_model::PromiseRecord {
            state: crate::promise_model::PromiseState::Rejected(reason),
            label,
            ..
        }) = self.promise_store.get(handle)
        else {
            return Ok(());
        };
        let label = label.clone();
        let reason = self.js_value_to_value(reason);
        let value = self.uncaught_exception_description(&reason);
        self.replace_pending_abrupt_slots(Some((reason, label)), None)?;
        Err(InterpreterError::UncaughtException { value })
    }

    /// Drain engine-internal stream lifecycle work before the ordinary
    /// microtask checkpoint. Writable readiness and its monotonic FIFO sequence
    /// live in each accounted state, so selecting the minimum sequence retains
    /// no separate queue allocation or capacity. A microtask may complete a
    /// delayed `_write`, so repeat until both phases reach a fixed point
    /// (bounded like the surrounding event loop).
    pub(super) fn drain_runtime_checkpoint(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<(), InterpreterError> {
        const MAX_CHECKPOINT_ROUNDS: u32 = 10_000;
        let mut first_error = None;
        for _ in 0..MAX_CHECKPOINT_ROUNDS {
            loop {
                self.check_event_job_cancellation()?;
                if self.writable_streams.is_empty() && self.pending_writable_terminal_ticks == 0 {
                    break;
                }
                let Some(object_id) = self.next_scheduled_writable_tick()? else {
                    break;
                };
                if let Some(state) = self.writable_streams.get_mut(&object_id) {
                    state.tick_sequence = None;
                    let emitting_terminal_error =
                        self.writable_streams.get(&object_id).is_some_and(|state| {
                            state.tick_phase == WritableTickPhase::Error
                                && state.finished_end_callback_batch_remaining == 0
                                && !(matches!(
                                    state.terminal_error_origin,
                                    Some(WritableErrorOrigin::Write | WritableErrorOrigin::Destroy)
                                ) && state.end_callback_batch_remaining > 0)
                        });
                    if let Err(error) = self.drive_writable_tick(object_id, module) {
                        if emitting_terminal_error || Self::stops_guest_execution(&error) {
                            // An unhandled stream `error` is process-fatal in
                            // the reference runtime. Do not run close handlers,
                            // other Writable ticks, or the ordinary microtask
                            // queue. Runtime/security failures have the same
                            // stop boundary even outside the stream-error phase.
                            return Err(error);
                        }
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                    continue;
                }

                if let Some(state) = self.writable_terminal_states.get_mut(&object_id) {
                    if state.tick_sequence.take().is_some() {
                        self.pending_writable_terminal_ticks =
                            self.pending_writable_terminal_ticks.saturating_sub(1);
                    }
                    if let Err(error) = self.drive_writable_terminal_tick(object_id, module) {
                        if Self::stops_guest_execution(&error) {
                            return Err(error);
                        }
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                } else {
                    return Err(InterpreterError::InternalError {
                        details: "scheduled Writable tick lost both live and terminal state"
                            .to_string(),
                    });
                }
            }
            self.drain_microtasks(module)?;
            if self.pending_writable_terminal_ticks == 0
                && !self
                    .writable_streams
                    .values()
                    .any(|state| state.tick_sequence.is_some())
            {
                return match first_error {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            }
        }
        Err(
            first_error.unwrap_or_else(|| InterpreterError::InternalError {
                details: "Writable runtime checkpoint round limit exhausted".to_string(),
            }),
        )
    }

    /// The callable a Promise reaction or thenable-job handle names.
    /// Synthetic handles at/above the base name a retained non-closure
    /// callable (builtin, async/generator function object); everything
    /// below is a real closure-table id.
    pub(super) fn promise_reaction_callee(
        &self,
        handler: crate::closure_model::ClosureHandle,
    ) -> Result<Value, InterpreterError> {
        if handler.0 >= PROMISE_REACTION_CALLABLE_BASE {
            self.promise_reaction_callables
                .get(&handler.0)
                .cloned()
                .ok_or_else(|| InterpreterError::TypeError {
                    expected: "registered Promise reaction callable handler".to_string(),
                    got: format!("unknown reaction callable #{}", handler.0),
                })
        } else {
            Ok(Value::Closure(handler.0))
        }
    }

    pub(super) fn execute_promise_reaction_handler(
        &mut self,
        module: Option<&Ir3Module>,
        handler: crate::closure_model::ClosureHandle,
        arguments: Vec<Value>,
        task_label: Label,
        result: CallbackResult,
    ) -> Result<(Value, Label), InterpreterError> {
        let callee = self.promise_reaction_callee(handler)?;
        self.execute_promise_reaction_callee(module, callee, arguments, task_label, result)
    }

    pub(super) fn execute_promise_reaction_callee(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        arguments: Vec<Value>,
        task_label: Label,
        result: CallbackResult,
    ) -> Result<(Value, Label), InterpreterError> {
        let module = module.ok_or_else(|| InterpreterError::TypeError {
            expected: "module-backed Promise reaction handler dispatch".to_string(),
            got: "missing module context".to_string(),
        })?;
        // A handler runs whatever the promise was fulfilled with: a rejection,
        // and a promise or thenable that settles later, have raised the run
        // label already. So only its argument is labelled.
        let result = self.invoke_callback_with_labeled_arguments(
            Some(module),
            callee,
            Value::Undefined,
            arguments,
            task_label,
            result,
        );
        match &result {
            Ok(_) => self.push_component_event(
                "promise_reaction",
                "reaction_handler_executed",
                "ok",
                None,
            ),
            Err(error) => {
                let detail = error.to_string();
                self.push_component_event(
                    "promise_reaction",
                    "reaction_handler_executed",
                    "error",
                    Some(&detail),
                );
            }
        }
        // The callback can read classified captures independently of the
        // queued task's label. Keep its returned provenance with the Value
        // through the derived promise's resolution and thenable observations.
        result
    }

    /// Whether a promise handle has left the pending state.
    pub(super) fn promise_is_settled(&self, handle: crate::promise_model::PromiseHandle) -> bool {
        self.promise_store
            .get(handle)
            .map(|record| record.state.is_settled())
            .unwrap_or(false)
    }

    /// Resolve `target` to a native promise `source` (ES2020 25.6.3.2 promise
    /// resolution specialized to internal promises): a settled source copies
    /// its state directly, a pending source registers identity-forwarding
    /// reactions via [`crate::promise_model::PromiseStore::register_native_adoption`],
    /// and self-resolution rejects with a TypeError per spec.
    pub(super) fn resolve_promise_to_native(
        &mut self,
        target: crate::promise_model::PromiseHandle,
        source: crate::promise_model::PromiseHandle,
        label: crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        if target == source {
            // ES2020 25.6.1.3.2 step 6: a TypeError object, as V8 reports it.
            let prototype = self.ensure_builtin_prototype("TypeError")?;
            let error_id = self.alloc_object_with_prototype(Some(prototype))?;
            self.initialize_error_like_object(
                error_id,
                "TypeError",
                "Chaining cycle detected for promise #<Promise>".to_string(),
            )?;
            let reason = self.promise_value(&Value::Object(error_id))?;
            return self.reject_promise(target, reason, label);
        }
        let (source_state, label) = self
            .promise_store
            .get(source)
            .map(|record| (record.state.clone(), label.join(&record.label)))
            .map_err(|_| InterpreterError::TypeError {
                expected: "valid promise handle".to_string(),
                got: "invalid promise resolution source".to_string(),
            })?;
        match source_state {
            crate::promise_model::PromiseState::Fulfilled(value) => {
                self.fulfill_promise(target, value, label)
            }
            crate::promise_model::PromiseState::Rejected(reason) => {
                // Adopting a settled source handles its rejection, as the
                // pending-source path does through its forwarding reaction.
                self.promise_store
                    .mark_rejection_handled(source)
                    .map_err(|error| InterpreterError::TypeError {
                        expected: "valid promise handle".to_string(),
                        got: error.to_string(),
                    })?;
                self.reject_promise(target, reason, label)
            }
            crate::promise_model::PromiseState::Pending => {
                // Claim this pair before registering any adoption. If its
                // generation space is exhausted, no forwarding reaction may
                // survive the failed resolution attempt.
                self.retire_promise_resolvers(target)?;
                let previous_promise_bytes = self.promise_runtime_memory_bytes();
                let next_store_bytes = self
                    .promise_store
                    .projected_native_adoption_memory_bytes(source, &label)
                    .map_err(|error| InterpreterError::TypeError {
                        expected: "pending native promise adoption source".to_string(),
                        got: error.to_string(),
                    })?;
                // Registration enqueues nothing; the queue term is carried
                // through unchanged so the composition mirrors
                // [`Self::register_promise_then`].
                let next_queue_bytes = self.event_loop.microtasks.estimated_memory_bytes();
                let next_promise_bytes = next_store_bytes
                    .saturating_add(
                        self.event_loop
                            .estimated_memory_bytes()
                            .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                            .saturating_add(next_queue_bytes),
                    )
                    .saturating_add(self.promise_combinators_memory_bytes())
                    .saturating_add(self.promise_combinator_watchers_memory_bytes())
                    .saturating_add(self.promise_in_flight_task_bytes);
                self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
                self.promise_store
                    .register_native_adoption(source, target, label)
                    .expect("preflighted native promise adoption must remain valid");
                self.settle_projected_promise_bytes(next_promise_bytes)
            }
        }
    }

    /// ES2020 25.6.1.3.2 Promise Resolve Function: resolve `promise` with
    /// `value`. If `value` is a thenable (an object exposing a callable `then`),
    /// adopt its eventual state by enqueuing a PromiseResolveThenableJob rather
    /// than fulfilling with the object itself; otherwise fulfill directly.
    ///
    /// `then` is read once with the full [[Get]] (bd-9vouw.174): a method a
    /// class or prototype defines, a getter and a Proxy trap all count, and
    /// any callable qualifies. A Get that throws rejects `promise` with the
    /// thrown value (step 10).
    pub(super) fn resolve_promise_with_value(
        &mut self,
        module: Option<&Ir3Module>,
        promise: crate::promise_model::PromiseHandle,
        value: Value,
        label: crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        if let Value::Promise(source_handle) = value {
            return self.resolve_promise_with_native(module, promise, source_handle, label);
        }
        if !value.is_object_like() {
            let value = self.promise_value(&value)?;
            return self.fulfill_promise(promise, value, label);
        }
        self.resolve_promise_with_observable_then(module, promise, value, label)
    }

    /// The observable part of Promise Resolve Functions, also used when
    /// PromiseResolve must wrap a native promise with a different constructor.
    pub(super) fn resolve_promise_with_observable_then(
        &mut self,
        module: Option<&Ir3Module>,
        promise: crate::promise_model::PromiseHandle,
        value: Value,
        label: Label,
    ) -> Result<(), InterpreterError> {
        // Resolve functions claim their once-only pair before Get(then): an
        // own getter can re-enter a saved resolver while the promise is still
        // pending. The eventual thenable job gets a fresh pair for this epoch.
        self.retire_promise_resolvers(promise)?;
        // The Get may run a getter or a trap; what it reads labels the
        // resolution. The enclosing HostCall's pending result label is set
        // aside so this read neither joins into nor clears it.
        let saved_result_label = self.take_pending_hostcall_result_label();
        let key = RuntimePropertyKey::String(JsString::from("then"));
        // Resolution can resume after a reaction's callback context has been
        // restored. The value's label must govern the Get itself, including
        // getters that ignore their receiver and perform zero-argument effects.
        let then = self.in_promise_resolution_context(&label, |core| match &value {
            Value::Object(object) => {
                core.iterator_protocol_property(module, *object, &key, value.clone())
            }
            _ => match module {
                Some(module) => core.get_v(module, &value, &key),
                None => Err(InterpreterError::TypeError {
                    expected: "module-backed PromiseResolve property read".to_string(),
                    got: "missing module context".to_string(),
                }),
            },
        });
        let observed = self.take_pending_hostcall_result_label();
        if let Some(saved) = saved_result_label {
            self.replace_pending_hostcall_result_label(Some(saved))?;
        }
        let label = match observed {
            Some(observed) => label.join(&observed),
            None => label,
        };
        let then = match then {
            Ok(then) => then,
            Err(error) => {
                let (reason, reason_label) = self.thrown_completion_value(error, &label)?;
                let reason = self.promise_value(&reason)?;
                return self.reject_promise(promise, reason, reason_label);
            }
        };
        match self.promise_reaction_handler_from_value(then, "thenable then")? {
            Some(handler) => {
                // Calling `then` takes extra steps.
                self.raise_run_label(&label)?;
                self.enqueue_resolve_thenable(promise, handler, value, label)
            }
            None => {
                let value = self.promise_value(&value)?;
                self.fulfill_promise(promise, value, label)
            }
        }
    }

    /// The Promise Resolve Function with a native promise (ES2020 25.6.1.3.2
    /// steps 6-12). Resolving with itself is a TypeError at once. Otherwise
    /// `then` is read now: the intrinsic %Promise.prototype.then% makes the
    /// PromiseResolveThenableJob an adoption of the native promise, which
    /// settles `promise` two jobs later, as in Node; adopting at once settled
    /// it two ticks early (an async function returning a promise, `resolve(p)`
    /// in an executor, a `then` callback returning a promise). An own or
    /// patched `then` runs as any thenable's, and a non-callable one
    /// fulfills `promise` with the source itself (bd-9vouw.323).
    pub(super) fn resolve_promise_with_native(
        &mut self,
        module: Option<&Ir3Module>,
        promise: crate::promise_model::PromiseHandle,
        source_handle: u32,
        label: crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        let source = crate::promise_model::PromiseHandle(source_handle);
        let Some(module) = module.filter(|_| source != promise) else {
            return self.resolve_promise_to_native(promise, source, label);
        };
        // Claim the resolving pair before the observable Get, just as for
        // other thenables. A native promise's own getter can call the saved
        // resolve/reject functions while the target is still pending.
        self.retire_promise_resolvers(promise)?;
        // As for any thenable, what the Get reads labels the resolution, and
        // the enclosing HostCall's pending result label is set aside.
        let saved_result_label = self.take_pending_hostcall_result_label();
        let then = self.in_promise_resolution_context(&label, |core| {
            core.get_v(
                module,
                &Value::Promise(source_handle),
                &RuntimePropertyKey::String(JsString::from("then")),
            )
        });
        let observed = self.take_pending_hostcall_result_label();
        if let Some(saved) = saved_result_label {
            self.replace_pending_hostcall_result_label(Some(saved))?;
        }
        let label = match observed {
            Some(observed) => label.join(&observed),
            None => label,
        };
        let then = match then {
            Ok(then) => then,
            Err(error) => {
                let (reason, reason_label) = self.thrown_completion_value(error, &label)?;
                let reason = self.promise_value(&reason)?;
                return self.reject_promise(promise, reason, reason_label);
            }
        };
        // Settling with another promise takes as long as that promise does.
        self.raise_run_label(&label)?;
        // The adoption stands in for the job's `then` call only when that
        // call is unobservable: a subclass instance's `then` constructs the
        // subclass, so it runs as any thenable's (bd-9vouw.349).
        if matches!(&then, Value::BuiltinFunction(builtin)
            if builtin.kind == BuiltinFunctionKind::PromiseThen && builtin.bound_object.is_none())
            && self.native_then_is_inert(module, &Value::Promise(source_handle))?
        {
            return self.enqueue_adopt_native(promise, source, false, label);
        }
        match self.promise_reaction_handler_from_value(then, "thenable then")? {
            Some(handler) => self.enqueue_resolve_thenable(
                promise,
                handler,
                Value::Promise(source_handle),
                label,
            ),
            None => {
                let value = self.promise_value(&Value::Promise(source_handle))?;
                self.fulfill_promise(promise, value, label)
            }
        }
    }

    /// Enqueue an [`crate::promise_model::Microtask::AdoptNative`] job
    /// (memory-preflighted, as [`Self::enqueue_resolve_thenable`]). The
    /// first (`settle` false) is the resolving functions' resolution: the
    /// caller has already claimed the pair before its observable Get(then).
    pub(super) fn enqueue_adopt_native(
        &mut self,
        promise: crate::promise_model::PromiseHandle,
        source: crate::promise_model::PromiseHandle,
        settle: bool,
        label: crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let task = crate::promise_model::Microtask::AdoptNative {
            promise,
            source,
            settle,
            label,
        };
        let next_queue_bytes = self
            .event_loop
            .microtasks
            .projected_enqueue_memory_bytes(&task);
        let next_promise_bytes = self
            .promise_store
            .estimated_memory_bytes()
            .saturating_add(
                self.event_loop
                    .estimated_memory_bytes()
                    .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                    .saturating_add(next_queue_bytes),
            )
            .saturating_add(self.promise_combinators_memory_bytes())
            .saturating_add(self.promise_combinator_watchers_memory_bytes())
            .saturating_add(self.promise_in_flight_task_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        self.event_loop.microtasks.enqueue(task);
        self.settle_projected_promise_bytes(next_promise_bytes)
    }

    /// Enqueue a PromiseResolveThenableJob (memory-preflighted, mirroring
    /// [`Self::queue_microtask_from_value_with_label`]).
    pub(super) fn enqueue_resolve_thenable(
        &mut self,
        promise: crate::promise_model::PromiseHandle,
        then_handler: crate::closure_model::ClosureHandle,
        thenable: Value,
        label: crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        let thenable = self.promise_value(&thenable)?;
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let task = crate::promise_model::Microtask::ResolveThenable {
            promise,
            then_handler,
            thenable,
            label,
        };
        let next_queue_bytes = self
            .event_loop
            .microtasks
            .projected_enqueue_memory_bytes(&task);
        let next_promise_bytes = self
            .promise_store
            .estimated_memory_bytes()
            .saturating_add(
                self.event_loop
                    .estimated_memory_bytes()
                    .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                    .saturating_add(next_queue_bytes),
            )
            .saturating_add(self.promise_combinators_memory_bytes())
            .saturating_add(self.promise_combinator_watchers_memory_bytes())
            .saturating_add(self.promise_in_flight_task_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        self.event_loop.microtasks.enqueue(task);
        self.settle_projected_promise_bytes(next_promise_bytes)
    }

    /// Build a single-use resolve/reject capability function bound to
    /// `promise` (ES CreateResolvingFunctions). The bound promise handle rides
    /// in `bound_object`; the [`BuiltinFunctionKind::PromiseResolve`] /
    /// `PromiseReject` apply arms interpret a bound handle as a capability call
    /// rather than the static `Promise.resolve`/`Promise.reject` constructor
    /// methods. `iterator_handle` (a per-kind slot) carries the pair's
    /// resolver epoch (bd-9vouw.174).
    pub(super) fn make_promise_capability(
        &self,
        kind: BuiltinFunctionKind,
        promise: crate::promise_model::PromiseHandle,
    ) -> Value {
        let mut builtin = BuiltinFunction::new_kind(kind);
        builtin.bound_object = Some(promise.0);
        builtin.iterator_handle = Some(self.promise_resolver_epoch(promise));
        Value::BuiltinFunction(builtin)
    }

    pub(super) fn promise_resolver_epoch(
        &self,
        promise: crate::promise_model::PromiseHandle,
    ) -> u32 {
        self.promise_store.resolver_epoch(promise).unwrap_or(0)
    }

    /// Whether the resolving-function pair of `epoch` may still settle
    /// `promise`: it is pending and the pair has not resolved it already
    /// (ES2020 25.6.1.3 `alreadyResolved`).
    pub(super) fn promise_resolvers_live(
        &self,
        promise: crate::promise_model::PromiseHandle,
        epoch: u32,
    ) -> bool {
        !self.promise_is_settled(promise) && self.promise_resolver_epoch(promise) == epoch
    }

    /// The pair of `promise`'s current resolving functions has resolved it to
    /// a promise or thenable it now follows: their later calls do nothing.
    pub(super) fn retire_promise_resolvers(
        &mut self,
        promise: crate::promise_model::PromiseHandle,
    ) -> Result<(), InterpreterError> {
        self.promise_store
            .retire_resolving_functions(promise)
            .map_err(|error| match error {
                crate::promise_model::PromiseError::ResolverEpochExhausted { .. } => {
                    // Native resolving-function identities are a bounded
                    // resource. Abort before Get(then) or queued adoption:
                    // a guest-catchable error would let execution continue
                    // with a pair that could not be retired safely.
                    InterpreterError::InternalError {
                        details: error.to_string(),
                    }
                }
                _ => InterpreterError::TypeError {
                    expected: "valid promise handle".to_string(),
                    got: error.to_string(),
                },
            })
    }

    /// Apply a resolve/reject capability bound to `promise`. Settling is
    /// once-only (ES `alreadyResolved`): a call after the promise has left the
    /// pending state, or after this pair resolved it to a promise or thenable
    /// it now follows, is a silent no-op returning `undefined`. `epoch` is the
    /// pair's (None for an engine-internal application).
    pub(super) fn apply_promise_capability(
        &mut self,
        module: Option<&Ir3Module>,
        promise: crate::promise_model::PromiseHandle,
        epoch: Option<u32>,
        args: RegRange,
        is_resolve: bool,
    ) -> Result<Value, InterpreterError> {
        let argument = if args.count > 0 {
            self.read_reg(args.start)?
        } else {
            Value::Undefined
        };
        if self.promise_is_settled(promise)
            || epoch.is_some_and(|epoch| epoch != self.promise_resolver_epoch(promise))
        {
            return Ok(Value::Undefined);
        }
        let label = self.join_arg_range_label(args)?;
        if is_resolve {
            self.resolve_promise_with_value(module, promise, argument, label)?;
        } else {
            let reason = self.promise_value(&argument)?;
            self.reject_promise(promise, reason, label)?;
        }
        Ok(Value::Undefined)
    }

    /// `new Promise(executor)` (ES2020 25.6.3.1, bd-auy04): create a pending
    /// promise, call `executor(resolve, reject)` synchronously with its
    /// one-shot resolving functions, and reject the promise when the executor
    /// throws. Only guest-catchable errors become rejections; engine faults
    /// and resource limits (budget, memory, containment) keep propagating.
    pub(super) fn construct_promise(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let executor = if args.count > 0 {
            self.read_reg(args.start)?
        } else {
            Value::Undefined
        };
        if !executor.is_callable() {
            return Err(self.refused_executor(Some(module), &executor));
        }
        let executor_label = self.join_arg_range_label(args)?;
        let promise = self.create_promise()?;
        let executor_epoch = self.promise_resolver_epoch(promise);
        let resolve = self.make_promise_capability(BuiltinFunctionKind::PromiseResolve, promise);
        let reject = self.make_promise_capability(BuiltinFunctionKind::PromiseReject, promise);
        if let Err(error) = self.invoke_callback(
            Some(module),
            executor,
            Value::Undefined,
            vec![resolve, reject],
            Some(executor_label.clone()),
            CallbackResult::Unused,
        ) {
            // The rejection reason is the thrown value itself (an explicit
            // `throw`, taken from the isolated run's pending slot so the slot
            // never stays armed) or the JS error object for a catchable native
            // fault.
            let (reason, reason_label) = match &error {
                InterpreterError::UncaughtException { .. } => {
                    match self.take_pending_exception_slot() {
                        Some((thrown, thrown_label)) => (
                            self.promise_value(&thrown)?,
                            thrown_label.join(&executor_label),
                        ),
                        None => (
                            Self::promise_rejection_from_error(&error),
                            executor_label.clone(),
                        ),
                    }
                }
                native if Self::js_catchable_error_name(native).is_some() => {
                    let thrown = self.native_error_to_thrown_value(native)?;
                    (self.promise_value(&thrown)?, executor_label.clone())
                }
                _ => return Err(error),
            };
            // A resolving function already called by the executor wins: a
            // later throw is inert (ES `alreadyResolved`), also when it
            // resolved the promise to one it now follows.
            if self.promise_resolvers_live(promise, executor_epoch) {
                self.reject_promise(promise, reason, reason_label)?;
            }
        }
        Ok(Value::Promise(promise.0))
    }

    pub(super) fn promise_rejection_from_error(
        error: &InterpreterError,
    ) -> crate::object_model::JsValue {
        match error {
            InterpreterError::UncaughtException { value } => {
                crate::object_model::JsValue::Str(value.clone())
            }
            other => crate::object_model::JsValue::Str(other.to_string()),
        }
    }

    /// Drain all pending microtasks from the queue.
    ///
    /// Each microtask may enqueue additional microtasks; the drain continues
    /// until the queue is empty, matching ES2020 semantics (microtask checkpoint).
    /// A safety bound prevents infinite loops from pathological promise chains.
    /// Drain the `process.nextTick` job queue until it is empty (bd-8nrud).
    ///
    /// Node semantics: the tick queue runs to exhaustion — including ticks
    /// enqueued by tick callbacks — before any Promise microtask. Each
    /// executed tick counts in the caller's `drained`. An uncaught exception
    /// in a tick callback aborts the drain fail-closed (Node's equivalent
    /// crashes the process).
    pub(super) fn drain_next_tick_queue(
        &mut self,
        module: Option<&Ir3Module>,
        drained: &mut u64,
    ) -> Result<(), InterpreterError> {
        loop {
            self.check_event_job_cancellation()?;
            // Collector safe point between nextTick callbacks (bd-9vouw.57).
            self.gc_event_loop_safe_point();
            let Some(task) = self.next_tick_queue.pop_front() else {
                break;
            };
            self.apply_memory_component_delta(Self::next_tick_task_memory_bytes(&task), 0)?;
            *drained += 1;
            let module = module.ok_or_else(|| InterpreterError::TypeError {
                expected: "module-backed process.nextTick dispatch".to_string(),
                got: "missing module context".to_string(),
            })?;
            let previous = self.enter_job_frame(task.async_frame);
            let result = self.invoke_callback(
                Some(module),
                task.callback,
                Value::Undefined,
                task.args,
                Some(task.label),
                CallbackResult::Unused,
            );
            self.leave_job_frame(previous);
            result?;
        }
        Ok(())
    }

    pub(super) fn drain_microtasks(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<(), InterpreterError> {
        self.drain_microtask_rounds(module, true)
    }

    fn drain_microtask_rounds(
        &mut self,
        module: Option<&Ir3Module>,
        include_ticks: bool,
    ) -> Result<(), InterpreterError> {
        // The checkpoint runs until both queues are empty, as Node's does: it
        // used to stop after 10,000 jobs and let a timer run ahead of the
        // jobs still queued (bd-9vouw.478: 20,000 reactions on one promise
        // printed "many 10000" from a setTimeout). It ends: a job that queues
        // another runs guest code, which the instruction budget bounds, and a
        // native job (a resolve function, a combinator element) only settles
        // promises that guest code created and registered reactions on.
        let mut drained = 0u64;
        #[cfg(test)]
        let entry_drift = self.memory_walk_drift();
        let mut dequeued_since_compaction = 0u32;
        // Node's processTicksAndRejections: drain the whole next-tick queue,
        // then let the microtask checkpoint run every queued job (jobs those
        // jobs queue included), and only then the ticks queued meanwhile;
        // repeat until both are empty. Draining the ticks before every job
        // ran a tick that a job queued ahead of the jobs already waiting
        // (bd-9vouw.319).
        let mut tick_round = include_ticks;

        loop {
            self.check_event_job_cancellation()?;
            // Collector safe point between microtasks (bd-9vouw.57).
            self.gc_event_loop_safe_point();
            // bd-9vouw.71: a consumed queue slot stays charged until the
            // queue compacts. A drain of thousands of chained jobs (an await
            // loop) releases them every MICROTASK_COMPACTION_INTERVAL jobs
            // rather than only when the drain returns.
            if dequeued_since_compaction >= MICROTASK_COMPACTION_INTERVAL {
                dequeued_since_compaction = 0;
                let previous_promise_bytes = self.promise_runtime_memory_bytes();
                self.event_loop.microtasks.compact();
                self.apply_promise_runtime_memory_delta(previous_promise_bytes)?;
            }
            // bd-8nrud: the next-tick queue drains completely before the
            // round's Promise microtasks.
            if tick_round {
                self.drain_next_tick_queue(module, &mut drained)?;
                tick_round = false;
            }
            let previous_promise_bytes = self.promise_runtime_memory_bytes();
            let Some((task, frame)) = self.event_loop.microtasks.dequeue_with_frame() else {
                if !include_ticks || self.next_tick_queue.is_empty() {
                    break;
                }
                // Ticks the round's jobs queued run now, then their jobs.
                tick_round = true;
                continue;
            };
            let transferred_bytes = self.begin_promise_task_transfer(previous_promise_bytes);
            drained += 1;
            dequeued_since_compaction += 1;
            let previous = self.enter_job_frame(frame);
            let task_result = (|| -> Result<(), InterpreterError> {
                match &task {
                    crate::promise_model::Microtask::PromiseCombinator {
                        combinator,
                        kind,
                        argument,
                        result_promise,
                        label,
                    } => {
                        let result = match kind {
                            crate::promise_model::ReactionKind::Fulfill => self
                                .update_combinator_fulfillment(
                                    module,
                                    combinator.combinator_id,
                                    combinator.index,
                                    argument,
                                    label,
                                ),
                            crate::promise_model::ReactionKind::Reject => self
                                .update_combinator_rejection(
                                    module,
                                    combinator.combinator_id,
                                    combinator.index,
                                    argument,
                                    label,
                                ),
                        };
                        if let Err(error) = result {
                            self.terminally_reject_native_combinator(*result_promise, label);
                            return Err(error);
                        }
                    }
                    crate::promise_model::Microtask::PromiseReaction {
                        handler,
                        argument,
                        result_promise,
                        label: task_label,
                    } => {
                        if let Some(builtin) =
                            handler.and_then(|handler| self.promise_capability_reaction(handler))
                        {
                            let outcome = self.execute_promise_capability_reaction(
                                module,
                                &builtin,
                                *result_promise,
                                argument,
                                task_label,
                            );
                            // This queue carrier is never observable by JS.
                            // Remove it even when a capability hook throws.
                            self.remove_pending_promise_at_execution_boundary(*result_promise)?;
                            return outcome;
                        }
                        if let Some((id, rejected)) =
                            handler.and_then(|h| self.disposal_reaction(h))
                        {
                            let held = vec![Value::Object(id), Value::Promise(result_promise.0)];
                            let outcome = self.with_event_job_gc_request(held, |core| {
                                core.resume_disposable_stack(
                                    module,
                                    id,
                                    *result_promise,
                                    rejected.then_some(argument),
                                    task_label,
                                )
                            });
                            // Await leaves no user-visible derived promise.
                            self.remove_pending_promise_at_execution_boundary(*result_promise)?;
                            return outcome;
                        }
                        // Check if this is an async function resumption
                        if handler.is_none() {
                            if let Some(context) = self.take_readable_from_await(result_promise.0) {
                                let held = vec![
                                    Value::Object(context.object_id),
                                    Value::Promise(context.source.0),
                                    Value::Promise(result_promise.0),
                                    self.js_value_to_value(argument),
                                ];
                                let outcome = self.with_event_job_gc_request(held, |core| {
                                    core.resume_readable_from_task(
                                        context,
                                        Ok(argument.clone()),
                                        task_label.clone(),
                                        module,
                                    )
                                });
                                self.release_await_carrier(*result_promise);
                                return outcome;
                            }
                            if let Some(context) =
                                self.take_async_generator_continuation(result_promise.0)
                            {
                                self.resume_async_generator_task(
                                    context,
                                    Ok(argument.clone()),
                                    task_label.clone(),
                                    module,
                                )?;
                                self.release_await_carrier(*result_promise);
                                return Ok(());
                            }
                            // Check if there's an async resumption context for this promise
                            if let Some(resumption_context) =
                                self.async_resumption_contexts.remove(&result_promise.0)
                            {
                                // Resume the async function. This loop holds the
                                // await carrier and the settled value
                                // (bd-9vouw.77).
                                let held = vec![
                                    Value::Promise(result_promise.0),
                                    self.js_value_to_value(argument),
                                ];
                                if let Err(err) = self.with_event_job_gc_request(held, |this| {
                                    this.resume_async_function_task(
                                        resumption_context,
                                        Ok(argument.clone()),
                                        task_label.clone(),
                                        module,
                                    )
                                }) {
                                    let reason = Self::promise_rejection_from_error(&err);
                                    let _ = self.reject_promise(
                                        *result_promise,
                                        reason,
                                        task_label.clone(),
                                    );
                                    return Err(err);
                                }
                                self.release_await_carrier(*result_promise);
                            } else if let Some(resumption_context) = self
                                .top_level_await_resumption_contexts
                                .remove(&result_promise.0)
                            {
                                self.resume_module_evaluation_task(
                                    resumption_context,
                                    Ok(argument.clone()),
                                    task_label.clone(),
                                    module,
                                )?;
                                self.release_await_carrier(*result_promise);
                            } else {
                                // With no closure handler, the identity transform propagates
                                // the argument to the result promise as a fulfillment value.
                                self.fulfill_promise(
                                    *result_promise,
                                    argument.clone(),
                                    task_label.clone(),
                                )?;
                            }
                        } else {
                            let Some(handler) = *handler else {
                                unreachable!("handler.is_some() checked above");
                            };
                            // This loop holds the derived promise it settles
                            // with the handler's result (bd-9vouw.77).
                            let held = vec![Value::Promise(result_promise.0)];
                            match self.with_event_job_gc_request(held, |this| {
                                let argument = this.js_value_to_value(argument);
                                this.execute_promise_reaction_handler(
                                    module,
                                    handler,
                                    vec![argument],
                                    task_label.clone(),
                                    CallbackResult::Settles,
                                )
                            }) {
                                // The chain result is resolved with the
                                // handler's result (ES2020 PromiseReactionJob):
                                // a native promise or a thenable is adopted,
                                // never used as the fulfillment value.
                                Ok((result, result_label)) => {
                                    self.resolve_promise_with_value(
                                        module,
                                        *result_promise,
                                        result,
                                        result_label,
                                    )?;
                                }
                                Err(err) => {
                                    // Budgets, containment and `process.exit`
                                    // (bd-my9hk) are not JS exceptions: they end
                                    // the run instead of rejecting the chain,
                                    // exactly as in the executor path.
                                    if !matches!(err, InterpreterError::UncaughtException { .. })
                                        && Self::js_catchable_error_name(&err).is_none()
                                    {
                                        return Err(err);
                                    }
                                    // A guest throw re-arms the thrown value in
                                    // the pending-exception slot; reject with it
                                    // (an Error object stays an object) instead
                                    // of its stringified message (bd-9vouw.38).
                                    let (reason, reason_label) =
                                        match self.take_pending_exception_slot() {
                                            Some((thrown, thrown_label)) => (
                                                self.promise_value(&thrown)?,
                                                thrown_label.join(task_label),
                                            ),
                                            None => (
                                                Self::promise_rejection_from_error(&err),
                                                task_label.clone(),
                                            ),
                                        };
                                    self.reject_promise(*result_promise, reason, reason_label)?;
                                }
                            }
                        }
                    }
                    // queueMicrotask(callback) (bd-9vouw.478): the callback
                    // gets no arguments, its value is dropped, and a throw is
                    // an uncaught exception that ends the run here, as in
                    // Node. It used to reject a promise nobody held, and the
                    // jobs after it still ran before that was reported.
                    crate::promise_model::Microtask::QueuedCallback {
                        handler,
                        label: task_label,
                    } => {
                        let held = vec![self.promise_reaction_callee(*handler)?];
                        self.with_event_job_gc_request(held, |this| {
                            this.execute_promise_reaction_handler(
                                module,
                                *handler,
                                Vec::new(),
                                task_label.clone(),
                                CallbackResult::Unused,
                            )
                        })?;
                    }
                    crate::promise_model::Microtask::PromiseRejection {
                        reason,
                        result_promise,
                        label: task_label,
                    } => {
                        if let Some(context) = self.take_readable_from_await(result_promise.0) {
                            let held = vec![
                                Value::Object(context.object_id),
                                Value::Promise(context.source.0),
                                Value::Promise(result_promise.0),
                                self.js_value_to_value(reason),
                            ];
                            let outcome = self.with_event_job_gc_request(held, |core| {
                                core.resume_readable_from_task(
                                    context,
                                    Err(reason.clone()),
                                    task_label.clone(),
                                    module,
                                )
                            });
                            self.release_await_carrier(*result_promise);
                            return outcome;
                        }
                        if let Some(context) =
                            self.take_async_generator_continuation(result_promise.0)
                        {
                            self.resume_async_generator_task(
                                context,
                                Err(reason.clone()),
                                task_label.clone(),
                                module,
                            )?;
                            self.release_await_carrier(*result_promise);
                            return Ok(());
                        }
                        if let Some(resumption_context) =
                            self.async_resumption_contexts.remove(&result_promise.0)
                        {
                            let held = vec![
                                Value::Promise(result_promise.0),
                                self.js_value_to_value(reason),
                            ];
                            if let Err(err) = self.with_event_job_gc_request(held, |this| {
                                this.resume_async_function_task(
                                    resumption_context,
                                    Err(reason.clone()),
                                    task_label.clone(),
                                    module,
                                )
                            }) {
                                let reason = Self::promise_rejection_from_error(&err);
                                let _ = self.reject_promise(
                                    *result_promise,
                                    reason,
                                    task_label.clone(),
                                );
                                return Err(err);
                            }
                            self.release_await_carrier(*result_promise);
                        } else if let Some(resumption_context) = self
                            .top_level_await_resumption_contexts
                            .remove(&result_promise.0)
                        {
                            self.resume_module_evaluation_task(
                                resumption_context,
                                Err(reason.clone()),
                                task_label.clone(),
                                module,
                            )?;
                            self.release_await_carrier(*result_promise);
                        } else {
                            self.reject_promise(
                                *result_promise,
                                reason.clone(),
                                task_label.clone(),
                            )?;
                        }
                    }
                    crate::promise_model::Microtask::AdoptNative {
                        promise,
                        source,
                        settle,
                        label: task_label,
                    } => {
                        // The PromiseResolveThenableJob's `then(resolve,
                        // reject)` on a native promise (bd-9vouw.323): a
                        // pending source gets the forwarding reaction, which
                        // settles `promise` when it settles; a settled one
                        // queues the reaction job, which settles it next.
                        let pending = matches!(
                            self.promise_store.get(*source).map(|record| &record.state),
                            Ok(crate::promise_model::PromiseState::Pending)
                        );
                        if *settle || pending {
                            self.resolve_promise_to_native(*promise, *source, task_label.clone())?;
                        } else {
                            self.enqueue_adopt_native(*promise, *source, true, task_label.clone())?;
                        }
                    }
                    crate::promise_model::Microtask::ResolveThenable {
                        promise,
                        then_handler,
                        thenable,
                        label: task_label,
                    } => {
                        // PromiseResolveThenableJob (ES2020 25.6.1.3.1): call
                        // `thenable.then(resolve, reject)` with resolve/reject
                        // capabilities bound to `promise`. The user `then` runs
                        // synchronously within this job; any microtasks it
                        // schedules (and the settle it performs) are enqueued in
                        // program order, preserving nested-microtask ordering.
                        let thenable_value = self.js_value_to_value(thenable);
                        let job_epoch = self.promise_resolver_epoch(*promise);
                        let resolve_fn = self
                            .make_promise_capability(BuiltinFunctionKind::PromiseResolve, *promise);
                        let reject_fn = self
                            .make_promise_capability(BuiltinFunctionKind::PromiseReject, *promise);
                        let then_callee = self.promise_reaction_callee(*then_handler)?;
                        let invocation = self.invoke_callback(
                            module,
                            then_callee,
                            thenable_value,
                            vec![resolve_fn, reject_fn],
                            Some(task_label.clone()),
                            CallbackResult::Unused,
                        );
                        if let Err(err) = invocation {
                            // ES 25.6.1.3.1 step 3: if calling `then` throws,
                            // reject the promise with the thrown value — unless
                            // the thenable already settled it via its resolve
                            // capability, in which case the throw is inert (the
                            // capability's once-guard has already fired). As in
                            // the PromiseReaction arm, a budget, containment or
                            // exit error ends the run instead.
                            let pending = self
                                .take_pending_hostcall_result_label()
                                .unwrap_or(Label::Public);
                            let job_error_label = task_label.join(&pending);
                            let (reason, reason_label) =
                                self.thrown_completion_value(err, &job_error_label)?;
                            if self.promise_resolvers_live(*promise, job_epoch) {
                                let reason = self.promise_value(&reason)?;
                                self.reject_promise(*promise, reason, reason_label)?;
                            }
                        }
                    }
                }
                Ok(())
            })();
            self.leave_job_frame(previous);
            self.finish_promise_task_transfer(transferred_bytes);
            task_result?;
        }
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        self.event_loop.microtasks.compact();
        self.apply_promise_runtime_memory_delta(previous_promise_bytes)?;
        if drained == 0 {
            // No next-tick callback or reaction ran, so only the compaction
            // above changed state and its delta is exact. The event loop
            // checkpoints after every macrotask; a whole-state reconcile
            // here walked the heap once per timer (bd-j9r60).
            #[cfg(test)]
            debug_assert_eq!(
                self.memory_walk_drift(),
                entry_drift,
                "an empty microtask checkpoint drifted from the full walk (bd-j9r60)"
            );
            return Ok(());
        }
        // A reaction can mutate both Promise-owned queues and arbitrary
        // interpreter state (registers, heap, scopes, async continuations).
        // Reconcile the checkpoint from every resident owner instead of
        // combining the final Promise estimate with a stale pre-drain
        // non-Promise subtotal.
        let requested_bytes = self.recompute_base_estimated_memory_bytes();
        if self.memory_request_exceeds_budget(requested_bytes, self.config.max_total_memory_bytes) {
            return Err(self.memory_budget_error(requested_bytes, self.heap_object_count_u32()));
        }
        self.estimated_memory_bytes = requested_bytes;
        Ok(())
    }

    pub(super) fn execute_pending_deferred_callback(
        &mut self,
        macrotask: &crate::promise_model::Macrotask,
        module: Option<&Ir3Module>,
    ) -> Option<Result<(), InterpreterError>> {
        let callback_args = self
            .pending_io_callbacks
            .remove(&macrotask.registration_seq)?;
        let retained_bytes = MEMORY_ESTIMATE_MAP_ENTRY_BYTES
            .saturating_add(Self::estimate_value_vec_bytes(&callback_args));
        let closure_id = macrotask.handler.0;
        if closure_id < PROMISE_REACTION_CALLABLE_BASE
            && self.closures.get(closure_id as usize).is_none()
        {
            self.estimated_memory_bytes =
                self.estimated_memory_bytes.saturating_sub(retained_bytes);
            return Some(Err(InterpreterError::TypeError {
                expected: "valid closure".to_string(),
                got: format!("closure#{closure_id} not found"),
            }));
        }
        // I/O completions may use an internal native callable registered in
        // the same synthetic handle table as Promise reactions. Its arguments
        // remain owned by this task, so one reusable callable does not retain
        // completed native operation state.
        let callee = match self.promise_reaction_callee(macrotask.handler) {
            Ok(callee) => callee,
            Err(error) => {
                self.estimated_memory_bytes =
                    self.estimated_memory_bytes.saturating_sub(retained_bytes);
                return Some(Err(error));
            }
        };
        self.deferred_callback_in_flight_bytes = self
            .deferred_callback_in_flight_bytes
            .saturating_add(retained_bytes);
        let result = match module {
            // The invocation pins its callee and full argument vector. No
            // other values are held by this dispatch frame after transfer.
            Some(module) => self.with_event_job_gc_request(Vec::new(), |core| {
                if matches!(callback_args.first(), Some(Value::Null)) {
                    // `callback(null, ...)`: nothing failed, whatever the
                    // answer is, so only the answer is labelled. A callback
                    // that gets an error runs under the label below.
                    let mut labels = vec![macrotask.label.clone(); callback_args.len()];
                    labels[0] = Label::Public;
                    return core
                        .invoke_callback_with_labels(
                            Some(module),
                            callee,
                            Value::Undefined,
                            callback_args,
                            IsolatedCallLabels {
                                receiver: Label::Public,
                                arguments: IsolatedArgumentLabels::Exact(labels),
                            },
                            CallbackResult::Unused,
                        )
                        .map(|_| ());
                }
                core.invoke_callback(
                    Some(module),
                    callee,
                    Value::Undefined,
                    callback_args,
                    Some(macrotask.label.clone()),
                    CallbackResult::Unused,
                )
                .map(|_| ())
            }),
            None => Ok(()),
        };
        self.deferred_callback_in_flight_bytes = self
            .deferred_callback_in_flight_bytes
            .saturating_sub(retained_bytes);
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(retained_bytes);
        Some(result)
    }

    /// Execute a macrotask callback (e.g., timer callbacks).
    ///
    /// This handles timer callbacks by invoking the associated closure.
    /// For setInterval timers, it also re-schedules the next execution.
    pub(super) fn execute_macrotask_callback(
        &mut self,
        macrotask: &crate::promise_model::Macrotask,
        module: Option<&Ir3Module>,
    ) -> Result<(), InterpreterError> {
        match macrotask.source {
            crate::promise_model::MacrotaskSource::Timer
            | crate::promise_model::MacrotaskSource::Immediate => {
                if let Some(task) = self.pending_http_tasks.remove(&macrotask.registration_seq) {
                    return self.execute_pending_http_task(task, module);
                }
                if let Some(result) = self.execute_pending_deferred_callback(macrotask, module) {
                    return result;
                }
                // bd-suwvw: a builtin-scheduled timer/immediate carries its
                // action in `pending_timer_tasks` (keyed by registration
                // seq) — cancellation, extra callback args, interval
                // re-scheduling, and timers/promises fulfillment all live
                // there. Dispatched BEFORE the raw-closure path so the
                // sentinel handler of a promise timer is never invoked.
                if let Some(task) = self.take_pending_timer_task(macrotask.registration_seq) {
                    return self.execute_pending_timer_task(task, module);
                }

                // Legacy path: a closure scheduled directly on the event loop
                // (`event_loop.set_timeout(...)` in tests) with no side-table
                // entry. Preserve the original behavior.
                let closure_id = macrotask.handler.0;
                // Validate the handler refers to a live closure before running
                // (preserves the clear diagnostic; the invocation path would
                // otherwise surface a less specific error).
                if self.closures.get(closure_id as usize).is_none() {
                    return Err(InterpreterError::TypeError {
                        expected: "valid closure".to_string(),
                        got: format!("closure#{closure_id} not found"),
                    });
                }

                // Execute the timer callback body (no arguments, undefined this).
                self.execute_timer_callback(
                    Value::Closure(closure_id),
                    module,
                    Vec::new(),
                    macrotask.label.clone(),
                )
                .map(|_| ())
            }
            crate::promise_model::MacrotaskSource::IoCompletion => {
                if let Some(result) = self.execute_pending_fs_promise_read(macrotask, module) {
                    return result;
                }
                if let Some(result) =
                    self.execute_pending_dynamic_import(macrotask.registration_seq)
                {
                    return result;
                }
                if let Some(task) = self
                    .pending_child_process_tasks
                    .remove(&macrotask.registration_seq)
                {
                    let retained_bytes = Self::pending_child_process_task_bytes(&task);
                    self.child_process_task_in_flight_bytes = self
                        .child_process_task_in_flight_bytes
                        .saturating_add(retained_bytes);
                    let gc_checkpoint = self.gc_pin_child_process_task(&task);
                    let result = self.execute_pending_child_process_task(task, module);
                    self.gc_unpin_network_values(gc_checkpoint);
                    self.child_process_task_in_flight_bytes = self
                        .child_process_task_in_flight_bytes
                        .saturating_sub(retained_bytes);
                    self.estimated_memory_bytes =
                        self.estimated_memory_bytes.saturating_sub(retained_bytes);
                    return result;
                }
                if let Some(task) = self.pending_http_tasks.remove(&macrotask.registration_seq) {
                    return self.execute_pending_http_task(task, module);
                }
                // bd-7qwej: interpreter-local `net` lifecycle/data actions use
                // the deterministic I/O lane with a sentinel handler. Dispatch
                // their engine-owned side-table entry before any raw closure
                // path can observe that sentinel.
                if let Some(task) = self
                    .pending_loopback_tasks
                    .remove(&macrotask.registration_seq)
                {
                    return self.execute_pending_loopback_task(task, module);
                }
                // bd-fw7zd: finite `Readable.from` pumps share the deterministic
                // I/O-completion lane but carry their state in an engine-owned
                // table, so the sentinel handler is never invoked as a closure.
                if let Some(object_id) =
                    self.remove_pending_readable_pump(macrotask.registration_seq)
                {
                    return self.drive_readable_from_pump(object_id, module);
                }
                // bd-201vt / bd-3894s slice (2c): an async host-I/O callback — a fs
                // callback (`fs.readFile`/`fs.writeFile`, err-first `cb(err[, data])`)
                // or an http response callback (`http.get`/`http.request`'s
                // `cb(res)`). The host effect already ran and was recorded at
                // dispatch; here we invoke the JS callback with the arguments stashed
                // by `schedule_io_callback`, keyed by this macrotask's registration
                // sequence. Draining the entry keeps the side-table bounded to
                // in-flight callbacks.
                self.execute_pending_deferred_callback(macrotask, module)
                    .unwrap_or_else(|| {
                        let closure_id = macrotask.handler.0;
                        if self.closures.get(closure_id as usize).is_none() {
                            return Err(InterpreterError::TypeError {
                                expected: "valid closure".to_string(),
                                got: format!("closure#{closure_id} not found"),
                            });
                        }
                        match module {
                            Some(module) => self
                                .invoke_callback(
                                    Some(module),
                                    Value::Closure(closure_id),
                                    Value::Undefined,
                                    Vec::new(),
                                    Some(macrotask.label.clone()),
                                    CallbackResult::Unused,
                                )
                                .map(|_| ()),
                            None => Ok(()),
                        }
                    })
            }
            crate::promise_model::MacrotaskSource::MessageChannel => {
                // Native `Readable.from` pumps run ahead of `setImmediate`,
                // timers, and host I/O completions (matching Node's nextTick
                // resume/pull ordering) while carrying their state in an
                // engine-owned table.
                if let Some(object_id) =
                    self.remove_pending_readable_pump(macrotask.registration_seq)
                {
                    return self.drive_readable_from_pump(object_id, module);
                }
                Ok(())
            }
        }
    }

    /// Execute a timer closure callback.
    ///
    /// This creates a minimal execution context to run the timer callback function.
    /// `args` carries the extra trailing `setTimeout(cb, ms, ...args)` arguments
    /// (empty for the legacy direct-scheduled path) (bd-suwvw).
    /// Run `call`, letting the collector run inside the inline call it makes
    /// (bd-9vouw.77). `held` are the values this frame and its callers keep in
    /// Rust locals across that call; the callee, receiver and arguments are
    /// pinned by the call itself. The request never outlives `call`.
    pub(super) fn with_gc_nested_request<T>(
        &mut self,
        held: Vec<Value>,
        call: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.gc_nested_request = Some(held);
        let result = call(self);
        self.gc_nested_request = None;
        result
    }

    /// `with_gc_nested_request` for an event-loop job dispatched between jobs;
    /// anywhere else `call` runs without one (bd-9vouw.77).
    pub(super) fn with_event_job_gc_request<T>(
        &mut self,
        held: Vec<Value>,
        call: impl FnOnce(&mut Self) -> T,
    ) -> T {
        if self.gc_in_event_loop_phase() {
            self.with_gc_nested_request(held, call)
        } else {
            call(self)
        }
    }

    pub(super) fn execute_timer_callback(
        &mut self,
        callback: Value,
        module: Option<&Ir3Module>,
        args: Vec<Value>,
        label: Label,
    ) -> Result<Value, InterpreterError> {
        // Bind every fired callback to the replay witness without retaining
        // an event per interval tick (bd-9vouw.76). Host effects performed by
        // the callback still emit their complete individual records.
        self.record_timer_callback_witness(&callback)?;

        // Run the callback body for real (bd-zqb1x): `setTimeout(() => { ... })`
        // must execute its closure, not merely emit a witness. Timer callbacks
        // receive the stashed extra arguments and an undefined `this`. Reuse
        // the audited synchronous closure-invocation path (the same one
        // Array.prototype callbacks use), which snapshots/restores execution
        // state around the call and runs the closure's IR3 body to completion
        // against its captured environment.
        match module {
            // Between event-loop jobs the timer queue owns nothing else the
            // callback could need; its callee and arguments are pinned by the
            // call (bd-9vouw.77). Elsewhere a caller may hold unpinned values.
            Some(module) if self.gc_in_event_loop_phase() => self
                .with_gc_nested_request(Vec::new(), |this| {
                    this.invoke_callback(
                        Some(module),
                        callback,
                        Value::Undefined,
                        args,
                        Some(label),
                        CallbackResult::Unused,
                    )
                })
                .map(|(value, _)| value),
            Some(module) => self
                .invoke_callback(
                    Some(module),
                    callback,
                    Value::Undefined,
                    args,
                    Some(label),
                    CallbackResult::Unused,
                )
                .map(|(value, _)| value),
            None => {
                // No module context is available only on the test-only
                // `run_event_loop_until_idle()` path (the production eval flow
                // always threads `Some(module)`). Without the module the
                // closure body cannot be run; preserve the prior witness-only
                // behaviour rather than fail the drain.
                Ok(Value::Undefined)
            }
        }
    }

    /// bd-suwvw: run one builtin-scheduled timer/immediate macrotask action.
    /// Skips cancelled timers, forwards stashed extra callback arguments,
    /// re-schedules still-active intervals after a successful fire, and
    /// fulfills timers/promises timers.
    pub(super) fn execute_pending_timer_task(
        &mut self,
        task: PendingTimerTask,
        module: Option<&Ir3Module>,
    ) -> Result<(), InterpreterError> {
        let retained_bytes = Self::estimate_pending_timer_task_bytes(&task);
        if !self.active_timers.contains_key(&task.timer_id) {
            // Cancelled (clearTimeout/clearInterval/clearImmediate) between
            // scheduling and firing: the macrotask is inert.
            self.unref_timer_ids.remove(&task.timer_id);
            self.estimated_memory_bytes =
                self.estimated_memory_bytes.saturating_sub(retained_bytes);
            return Ok(());
        }
        match task.kind {
            PendingTimerTaskKind::Callback {
                callback,
                args,
                repeating,
                delay_ms,
                label,
            } => {
                let (result, reschedule_args) = if repeating {
                    let clone_bytes = Self::estimate_value_vec_bytes(&args);
                    if let Err(error) = self.apply_memory_component_delta(0, clone_bytes) {
                        self.active_timers.remove(&task.timer_id);
                        self.unref_timer_ids.remove(&task.timer_id);
                        self.estimated_memory_bytes =
                            self.estimated_memory_bytes.saturating_sub(retained_bytes);
                        return Err(error);
                    }
                    let callback_args = args.clone();
                    // An enterWith inside the callback only affects new work
                    // it schedules. The interval retains its original frame.
                    let previous = self.enter_job_frame(self.event_loop.microtasks.async_frame);
                    let result = self
                        .execute_timer_callback(
                            callback.clone(),
                            module,
                            callback_args,
                            label.clone(),
                        )
                        .map(|_| ());
                    self.leave_job_frame(previous);
                    self.estimated_memory_bytes =
                        self.estimated_memory_bytes.saturating_sub(clone_bytes);
                    (result, Some(args))
                } else {
                    (
                        self.execute_timer_callback(callback.clone(), module, args, label.clone())
                            .map(|_| ()),
                        None,
                    )
                };
                if repeating && result.is_ok() {
                    // Re-schedule the next tick unless the callback (or
                    // anything it ran) cleared the interval.
                    if self.active_timers.contains_key(&task.timer_id) {
                        let previous_promise_bytes = self.promise_runtime_memory_bytes();
                        let handler_id = match &callback {
                            Value::Closure(id) | Value::Function(id) => *id,
                            _ => u32::MAX,
                        };
                        let seq = self.event_loop.set_timeout(
                            crate::closure_model::ClosureHandle(handler_id),
                            delay_ms,
                            label.clone(),
                        );
                        if let Err(error) =
                            self.apply_promise_runtime_memory_delta(previous_promise_bytes)
                        {
                            self.event_loop.rollback_last_scheduled(seq);
                            self.active_timers.remove(&task.timer_id);
                            self.unref_timer_ids.remove(&task.timer_id);
                            self.estimated_memory_bytes =
                                self.estimated_memory_bytes.saturating_sub(retained_bytes);
                            return Err(error);
                        }
                        self.pending_timer_tasks.insert(
                            seq,
                            PendingTimerTask {
                                timer_id: task.timer_id,
                                kind: PendingTimerTaskKind::Callback {
                                    callback,
                                    args: reschedule_args
                                        .expect("repeating timer retained its owned arguments"),
                                    repeating: true,
                                    delay_ms,
                                    label,
                                },
                            },
                        );
                    } else {
                        self.unref_timer_ids.remove(&task.timer_id);
                        self.estimated_memory_bytes =
                            self.estimated_memory_bytes.saturating_sub(retained_bytes);
                    }
                } else {
                    // One-shot timers/immediates (and errored intervals) are
                    // finished: drop the active entry so `hasRef()` reports
                    // false and cancellation state stays bounded.
                    self.active_timers.remove(&task.timer_id);
                    self.unref_timer_ids.remove(&task.timer_id);
                    self.estimated_memory_bytes =
                        self.estimated_memory_bytes.saturating_sub(retained_bytes);
                }
                result
            }
            PendingTimerTaskKind::PromiseResolve {
                promise,
                value,
                label,
                ..
            } => {
                self.active_timers.remove(&task.timer_id);
                self.unref_timer_ids.remove(&task.timer_id);
                let stored_label = self
                    .promise_store
                    .get(promise)
                    .map(|record| record.label.clone())
                    .unwrap_or(Label::Public);
                let label = label.join(&stored_label);
                // The task has left its queue. Keep its memory charge while
                // resolution runs guest getters. Ask the callback boundary
                // to pin its displaced caller snapshot together with the
                // target and payload before enabling nested collection.
                self.deferred_callback_in_flight_bytes = self
                    .deferred_callback_in_flight_bytes
                    .saturating_add(retained_bytes);
                let result = self.with_event_job_gc_request(
                    vec![Value::Promise(promise.0), value.clone()],
                    |core| core.resolve_promise_with_value(module, promise, value, label),
                );
                self.deferred_callback_in_flight_bytes = self
                    .deferred_callback_in_flight_bytes
                    .saturating_sub(retained_bytes);
                self.estimated_memory_bytes =
                    self.estimated_memory_bytes.saturating_sub(retained_bytes);
                result
            }
        }
    }

    /// bd-suwvw: Node's timer-delay coercion + clamp. `ToNumber`-style
    /// coercion of the delay argument; NaN, non-finite, negative, sub-1ms
    /// and over-`TIMEOUT_MAX_MS` delays all clamp to 1ms (Node prints a
    /// warning for the negative/NaN cases — see the corpus notes; the engine
    /// stays silent on stderr and matches the firing behavior).
    pub(super) fn timer_delay_ms_from_value(value: &Value) -> u64 {
        let ms = match value {
            Value::Int(n) => *n as f64,
            Value::Float(f) => f.inner(),
            Value::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            Value::Null => 0.0,
            Value::Str(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    0.0
                } else {
                    trimmed.parse::<f64>().unwrap_or(f64::NAN)
                }
            }
            _ => f64::NAN,
        };
        const TIMEOUT_MAX_MS: f64 = 2_147_483_647.0;
        if !ms.is_finite() || ms < 1.0 || ms > TIMEOUT_MAX_MS {
            1
        } else {
            ms as u64
        }
    }

    pub(super) fn timer_effect_error(error: EffectError) -> InterpreterError {
        match error {
            EffectError::CapabilityDenied { .. } => InterpreterError::CapabilityDenied {
                capability: RuntimeCapability::Timer.to_string(),
            },
            EffectError::HandlerError {
                message: _,
                code: Some(code),
                ..
            } if code == "TIMER_CELL_CANCELLED" => InterpreterError::Cancelled,
            EffectError::HandlerError {
                message: _,
                code: Some(code),
                ..
            } if code == "TIMER_CELL_CAPABILITY_DENIED" => InterpreterError::CapabilityDenied {
                capability: RuntimeCapability::Timer.to_string(),
            },
            other => InterpreterError::InternalError {
                details: format!("interpreter timer effect dispatch failed: {other}"),
            },
        }
    }

    pub(super) fn begin_interpreter_timer_effect(
        &self,
        request: InterpreterTimerRequest,
    ) -> Result<TimerEffectPermit, InterpreterError> {
        let capability_granted = self
            .config
            .granted_capabilities
            .contains(&RuntimeCapability::Timer);
        let mut stack = create_interpreter_timer_handler_stack(
            self.timer_effect_authority.clone(),
            capability_granted,
        );
        let effect = create_interpreter_timer_effect(request);
        stack
            .handle_effect(effect.as_ref())
            .map_err(Self::timer_effect_error)?
            .downcast::<TimerEffectPermit>()
            .map_err(Self::timer_effect_error)
    }

    pub(super) fn complete_interpreter_timer_effect(
        permit: TimerEffectPermit,
        outcome: &InterpreterTimerOutcome,
    ) -> Result<(), InterpreterError> {
        permit
            .complete(outcome)
            .map_err(|error| InterpreterError::InternalError {
                details: format!("interpreter timer evidence commit failed: {error}"),
            })
    }

    /// bd-suwvw: allocate a Timeout/Immediate handle object carrying the timer
    /// id plus bound `hasRef`/`ref`/`unref` methods. `typeof handle` is
    /// "object" and `clearTimeout(handle)` resolves the id via `__timerId`,
    /// matching bun's observable handle shape for the compat corpus.
    pub(super) fn alloc_timer_handle_object(
        &mut self,
        timer_id: u32,
        marker: &str,
    ) -> Result<Value, InterpreterError> {
        self.ensure_heap_allocation_allowed()?;
        let requested_heap_objects = self.heap_object_count_u32().saturating_add(1);
        if requested_heap_objects > self.config.max_heap_objects {
            return Err(
                self.memory_budget_error(self.estimated_memory_bytes, requested_heap_objects)
            );
        }
        let object_id =
            ObjectId(
                u32::try_from(self.heap.len()).map_err(|_| InterpreterError::TypeError {
                    expected: "heap capacity".into(),
                    got: format!("exceeded u32::MAX ({})", self.heap.len()),
                })?,
            );
        let mut object = HeapObject::new();
        object.set_brand(JsString::from(marker));
        object.set_host_slots(HostObjectSlots::TimerHandle(timer_id));
        for (name, kind) in [
            ("hasRef", BuiltinFunctionKind::TimerHasRef),
            ("ref", BuiltinFunctionKind::TimerRef),
            ("unref", BuiltinFunctionKind::TimerUnref),
        ] {
            object.properties.insert(
                name.to_string(),
                Value::BuiltinFunction(BuiltinFunction::timer_handle_method(kind, object_id)),
            );
        }
        let object_size = Self::estimate_heap_object_bytes(&object);
        let requested_bytes = self.estimated_memory_bytes.saturating_add(object_size);
        if self.memory_request_exceeds_budget(requested_bytes, self.config.max_total_memory_bytes) {
            return Err(self.memory_budget_error(requested_bytes, requested_heap_objects));
        }
        self.mutate_heap(|heap| heap.push(object));
        self.estimated_memory_bytes = requested_bytes;
        if let Some(profiler) = &mut self.profiling_data {
            profiler.record_object_allocation(object_size);
        }
        Ok(Value::Object(object_id))
    }

    /// bd-suwvw: shared setTimeout/setInterval/setImmediate scheduling core.
    /// Value-based so both the lowering hostcall arms and first-class
    /// `BuiltinFunction` dispatch reuse it.
    pub(super) fn timer_schedule_from_values(
        &mut self,
        callback: Value,
        delay: Option<Value>,
        extra_args: Vec<Value>,
        repeating: bool,
        immediate: bool,
        registration_label: Label,
    ) -> Result<Value, InterpreterError> {
        if !callback.is_callable() {
            return Err(self.refused_callback(&registration_label, &callback));
        }
        let registration_label = match self.active_execution_context_label() {
            Some(exec_ctx) => registration_label.join(exec_ctx),
            None => registration_label,
        };
        let delay_ms = if immediate {
            0
        } else {
            match &delay {
                Some(value) => Self::timer_delay_ms_from_value(value),
                None => 1,
            }
        };

        let timer_id = self.next_timer_id;
        // Async, generator and builtin callables (`setTimeout(resolve, ms)`,
        // `setTimeout(async () => ...)`) are ordinary callbacks too; the
        // stored `callback` is what runs. Non-closure callables record the
        // same sentinel handle `schedule_pending_timer_task` uses
        // (bd-9vouw.30).
        let callback_id = match &callback {
            Value::Closure(id) | Value::Function(id) => *id,
            _ => u32::MAX,
        };
        let effect_permit = if immediate {
            None
        } else {
            Some(
                self.begin_interpreter_timer_effect(InterpreterTimerRequest {
                    operation: if repeating {
                        TimerOperation::SetInterval
                    } else {
                        TimerOperation::SetTimeout
                    },
                    duration_ms: Some(delay_ms),
                    timer_id: None,
                    callback_id: Some(callback_id),
                    ifc_label: registration_label.clone(),
                })?,
            )
        };

        let pending_task = PendingTimerTask {
            timer_id,
            kind: PendingTimerTaskKind::Callback {
                callback,
                args: extra_args,
                repeating,
                delay_ms,
                label: registration_label,
            },
        };
        self.active_timers.insert(
            timer_id,
            ActiveTimer {
                handler: Some(callback_id),
                delay_ms,
                repeating,
            },
        );

        let scheduled_seq =
            match self.schedule_pending_timer_task(pending_task, immediate, delay_ms) {
                Ok(sequence) => sequence,
                Err(error) => {
                    self.active_timers.remove(&timer_id);
                    return Err(error);
                }
            };

        let (witness_tag, marker) = if immediate {
            ("builtin:setImmediate", TIMER_HANDLE_IMMEDIATE_TYPE)
        } else if repeating {
            ("builtin:setInterval", TIMER_HANDLE_TIMEOUT_TYPE)
        } else {
            ("builtin:setTimeout", TIMER_HANDLE_TIMEOUT_TYPE)
        };
        let handle = match self.alloc_timer_handle_object(timer_id, marker) {
            Ok(handle) => handle,
            Err(error) => {
                self.active_timers.remove(&timer_id);
                self.cancel_pending_timer_registration(scheduled_seq);
                return Err(error);
            }
        };
        if let Some(permit) = effect_permit
            && let Err(error) = Self::complete_interpreter_timer_effect(
                permit,
                &InterpreterTimerOutcome::Scheduled {
                    timer_id: u64::from(timer_id),
                    registration_sequence: scheduled_seq,
                },
            )
        {
            self.active_timers.remove(&timer_id);
            self.cancel_pending_timer_registration(scheduled_seq);
            self.rollback_timer_handle_object(&handle);
            return Err(error);
        }
        self.next_timer_id = self.next_timer_id.wrapping_add(1);
        self.emit_witness(
            WitnessEventKind::HostcallDispatched,
            Some(&format!("{witness_tag}:{timer_id}")),
        );

        Ok(handle)
    }

    pub(super) fn rollback_timer_handle_object(&mut self, handle: &Value) {
        let Value::Object(object_id) = handle else {
            return;
        };
        let is_last = object_id.0 as usize + 1 == self.heap.len();
        if !is_last {
            return;
        }
        if let Some(object) = self.mutate_heap(Heap::pop) {
            self.estimated_memory_bytes = self
                .estimated_memory_bytes
                .saturating_sub(Self::estimate_heap_object_bytes(&object));
        }
    }

    /// bd-suwvw: shared clearTimeout/clearInterval/clearImmediate core.
    /// Resolves the timer id from a handle object (`__timerId`) or a legacy
    /// integer id; every other value is a no-op (Node semantics).
    pub(super) fn timer_clear_from_value(
        &mut self,
        handle: &Value,
        witness_tag: &str,
        operation: Option<TimerOperation>,
        ifc_label: Label,
    ) -> Result<Value, InterpreterError> {
        let timer_id = match handle {
            Value::Int(id) => Some(*id as u32),
            Value::Object(object_id) => self
                .heap
                .get(object_id.0 as usize)
                .and_then(HeapObject::timer_handle_id),
            _ => None,
        };
        let Some(timer_id) = timer_id else {
            return Ok(Value::Undefined);
        };

        let effect_permit = match operation {
            Some(operation) => Some(self.begin_interpreter_timer_effect(
                InterpreterTimerRequest {
                    operation,
                    duration_ms: None,
                    timer_id: Some(u64::from(timer_id)),
                    callback_id: None,
                    ifc_label,
                },
            )?),
            None => None,
        };

        let was_active = self.active_timers.remove(&timer_id).is_some();
        self.unref_timer_ids.remove(&timer_id);
        let pending_sequences: Vec<u64> = self
            .pending_timer_tasks
            .iter()
            .filter_map(|(sequence, task)| (task.timer_id == timer_id).then_some(*sequence))
            .collect();
        for sequence in pending_sequences {
            self.cancel_pending_timer_registration(sequence);
        }
        if let Some(permit) = effect_permit {
            Self::complete_interpreter_timer_effect(
                permit,
                &InterpreterTimerOutcome::Cleared {
                    timer_id: u64::from(timer_id),
                    was_active,
                },
            )?;
        }
        if was_active {
            self.emit_witness(
                WitnessEventKind::HostcallDispatched,
                Some(&format!("{witness_tag}:{timer_id}")),
            );
        }
        Ok(Value::Undefined)
    }

    /// bd-suwvw: queueMicrotask(cb) core — enqueue a plain microtask that
    /// invokes `cb` with no arguments at the next microtask checkpoint.
    /// Preserves any active execution-context IFC label so `queueMicrotask`
    /// cannot launder secrets across a microtask boundary.
    #[cfg(test)]
    pub(super) fn queue_microtask_from_value(
        &mut self,
        callback: &Value,
    ) -> Result<Value, InterpreterError> {
        let registration_label = self
            .active_execution_context_label()
            .cloned()
            .unwrap_or(Label::Public);
        self.queue_microtask_from_value_with_label(callback, registration_label)
    }

    /// `queueMicrotask(cb)` with explicit caller argument provenance joined
    /// against any active execution-context (PC / inline callback / promise
    /// reaction) IFC label and callable-object mutation provenance.
    pub(super) fn queue_microtask_from_value_with_label(
        &mut self,
        callback: &Value,
        registration_label: Label,
    ) -> Result<Value, InterpreterError> {
        // Any callable, as Promise reactions take: a builtin (a promise's
        // resolve function, `console.log`, a bound function) or an async or
        // generator function object, not only a closure. Those were refused
        // with "expected function, got function" (bd-9vouw.478).
        let handler = if callback.is_callable() {
            self.promise_reaction_handler_from_value(callback.clone(), "queueMicrotask callback")?
        } else {
            None
        };
        let Some(handler) = handler else {
            return Err(self.refused_callback(&registration_label, callback));
        };
        let mut task_label = registration_label;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            task_label = task_label.join(exec_ctx);
        }
        if let Value::Object(object_id) = callback
            && let Some(callback_label) = self.object_mutation_labels.get(object_id)
        {
            task_label = task_label.join(callback_label);
        }
        // Hash only the callable identity (closure/function handle or typed
        // builtin binding), never its captured heap graph. Prepare the next
        // commitment before changing queue ownership and publish it only when
        // the enqueue succeeds, so rejected attempts do not claim delivery.
        let next_witness = self.callback_witness_step(
            callback,
            self.microtask_enqueue_witness,
            b"franken-engine.microtask-enqueue-chain.v1\0",
        )?;
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let task = crate::promise_model::Microtask::QueuedCallback {
            handler,
            label: task_label,
        };
        let next_queue_bytes = self
            .event_loop
            .microtasks
            .projected_enqueue_memory_bytes(&task);
        let next_promise_bytes = self
            .promise_store
            .estimated_memory_bytes()
            .saturating_add(
                self.event_loop
                    .estimated_memory_bytes()
                    .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                    .saturating_add(next_queue_bytes),
            )
            .saturating_add(self.promise_combinators_memory_bytes())
            .saturating_add(self.promise_combinator_watchers_memory_bytes())
            .saturating_add(self.promise_in_flight_task_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        self.event_loop.microtasks.enqueue(task);
        self.settle_projected_promise_bytes(next_promise_bytes)?;
        self.microtask_enqueue_witness = Some(next_witness);
        Ok(Value::Undefined)
    }

    pub(super) fn dispatch_promise_timer(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        immediate: bool,
    ) -> Result<Value, InterpreterError> {
        // No receiver slot. setImmediate(value, options) omits the delay.
        let delay = if immediate {
            None
        } else {
            self.builtin_arg(args, 0)?
        };
        let index = u32::from(!immediate);
        let value = self.builtin_arg(args, index)?.unwrap_or(Value::Undefined);
        let mut label = self.join_arg_range_label(args)?;
        let options = match self.builtin_arg(args, index + 1)? {
            None | Some(Value::Undefined) => PromiseTimerOptions::default(),
            Some(options) => match self.promise_timer_options(module, options, &mut label) {
                Ok(options) => options,
                // The same IfAbruptRejectPromise conversion used for iterable
                // acquisition preserves thrown values and propagates hard
                // capability, memory, cancellation and execution refusals.
                Err(error) => return self.reject_promise_combinator_input(error, label),
            },
        };
        self.timers_promises_schedule_from_values(delay, value, immediate, label, options)
    }

    fn promise_timer_options(
        &mut self,
        module: Option<&Ir3Module>,
        options: Value,
        label: &mut Label,
    ) -> Result<PromiseTimerOptions, InterpreterError> {
        fn invalid(core: &mut InterpreterCore, message: &str) -> InterpreterError {
            core.throw_buffer_node_error("TypeError", "ERR_INVALID_ARG_TYPE", message.to_string())
        }
        let id = match options {
            Value::Object(id) if !self.generic_is_array(id)? => id,
            _ => return Err(invalid(self, "The \"options\" argument must be an object")),
        };
        *label = self.join_value_intrinsic_ifc_label(
            std::mem::replace(label, Label::Public),
            &Value::Object(id),
        )?;
        let read = |core: &mut InterpreterCore, key: &str, label: &mut Label| {
            let key = RuntimePropertyKey::String(JsString::from(key));
            let property = core.runtime_property_label(id, &key);
            *label = core.join_owned_label_with_temporary_budget(
                std::mem::replace(label, Label::Public),
                &property,
            )?;
            core.clear_pending_hostcall_result_label();
            let value =
                core.proxy_aware_get_runtime_property(module, id, &key, Value::Object(id), 0)?;
            if let Some(observed) = core.take_pending_hostcall_result_label() {
                *label = core.join_owned_label_with_temporary_budget(
                    std::mem::replace(label, Label::Public),
                    &observed,
                )?;
            }
            *label = core
                .join_value_intrinsic_ifc_label(std::mem::replace(label, Label::Public), &value)?;
            Ok::<_, InterpreterError>(value)
        };
        let signal =
            |core: &mut InterpreterCore, label: &mut Label| match read(core, "signal", label)? {
                Value::Undefined => Ok(None),
                Value::Object(id) if core.is_abort_signal(id) => Ok(Some(id)),
                _ => Err(invalid(
                    core,
                    "The \"options.signal\" property must be an AbortSignal",
                )),
            };
        let unref = |core: &mut InterpreterCore, label: &mut Label| match read(core, "ref", label)?
        {
            Value::Undefined => Ok(false),
            Value::Bool(referenced) => Ok(!referenced),
            _ => Err(invalid(
                core,
                "The \"options.ref\" property must be a boolean",
            )),
        };
        // Node probes for each option before validation, then reads both for
        // use. Accessors and proxies can observe every read or throw midway.
        if !matches!(read(self, "signal", label)?, Value::Undefined) {
            signal(self, label)?;
        }
        if !matches!(read(self, "ref", label)?, Value::Undefined) {
            unref(self, label)?;
        }
        let signal = signal(self, label)?;
        let unref = match signal {
            Some(id) => {
                self.with_gc_nested_request(vec![Value::Object(id)], |core| unref(core, label))?
            }
            None => unref(self, label)?,
        };
        Ok(PromiseTimerOptions { signal, unref })
    }

    fn promise_timer_abort_error(
        &mut self,
        signal: ObjectId,
        label: &Label,
    ) -> Result<crate::object_model::JsValue, InterpreterError> {
        let prototype = self.ensure_builtin_prototype("Error")?;
        let error = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(error, "AbortError", "The operation was aborted".into())?;
        self.set_object_property(error, "code".into(), Value::str("ABORT_ERR"))?;
        self.set_object_property(error, "cause".into(), self.abort_signal_reason(signal))?;
        self.hide_internal_slots(error, &["cause"])?;
        if label != &Label::Public {
            self.join_object_mutation_label(error, label)?;
        }
        Ok(Self::value_to_js_value(&Value::Object(error)))
    }

    /// Detach the jobs in one pass over the timer lanes, then reject in
    /// registration order before guest listeners run. Even if constructing
    /// a rejection fails, release all the detached payloads and references.
    pub(super) fn abort_promise_timers(
        &mut self,
        signal: ObjectId,
        abort_label: &Label,
    ) -> Result<(), InterpreterError> {
        let registrations = (signal, 0)..=(signal, u64::MAX);
        if self
            .signal_timer_registrations
            .range(registrations.clone())
            .next()
            .is_none()
        {
            return Ok(());
        }
        self.unschedule_pending_timer_tasks(Some(signal));
        let mut result = Ok(());
        while let Some(&(_, sequence)) = self
            .signal_timer_registrations
            .range(registrations.clone())
            .next()
        {
            let Some(task) = self.take_pending_timer_task(sequence) else {
                return Err(InterpreterError::InternalError {
                    details: "signal lost its pending Promise timer".to_string(),
                });
            };
            self.estimated_memory_bytes = self
                .estimated_memory_bytes
                .saturating_sub(Self::estimate_pending_timer_task_bytes(&task));
            self.active_timers.remove(&task.timer_id);
            self.unref_timer_ids.remove(&task.timer_id);
            let (promise, label) = match task.kind {
                PendingTimerTaskKind::PromiseResolve {
                    promise,
                    label,
                    signal: Some(owner),
                    ..
                } if owner == signal => (promise, label),
                _ => {
                    return Err(InterpreterError::InternalError {
                        details: "signal does not own its pending Promise timer".to_string(),
                    });
                }
            };
            result = result.and_then(|()| {
                self.check_event_job_cancellation()?;
                let label = self.join_owned_label_with_temporary_budget(label, abort_label)?;
                let label = self.join_value_intrinsic_ifc_label(label, &Value::Object(signal))?;
                let label =
                    self.join_value_intrinsic_ifc_label(label, &Value::Promise(promise.0))?;
                let reason = self.promise_timer_abort_error(signal, &label)?;
                self.reject_promise(promise, reason, label)
            });
        }
        result
    }

    /// bd-suwvw: timers/promises setTimeout/setImmediate core — a pending
    /// promise fulfilled with `value` when the scheduled task fires. The
    /// macrotask handler is an inert sentinel; `execute_pending_timer_task`
    /// intercepts by registration seq before any closure dispatch.
    pub(super) fn timers_promises_schedule_from_values(
        &mut self,
        delay: Option<Value>,
        value: Value,
        immediate: bool,
        registration_label: Label,
        options: PromiseTimerOptions,
    ) -> Result<Value, InterpreterError> {
        let delay_ms = if immediate {
            0
        } else {
            match &delay {
                Some(value) => Self::timer_delay_ms_from_value(value),
                None => 1,
            }
        };
        let mut label = registration_label;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = self.join_owned_label_with_temporary_budget(label, exec_ctx)?;
        }
        label = self.join_value_intrinsic_ifc_label(label, &value)?;
        if let Some(signal) = options.signal {
            label = self.join_value_intrinsic_ifc_label(label, &Value::Object(signal))?;
            if self.abort_signal_is_aborted(signal) {
                let reason = self.promise_timer_abort_error(signal, &label)?;
                let rejected = self.create_rejected_promise(reason, label)?;
                return Ok(Value::Promise(rejected.0));
            }
        }
        let timer_id = self.next_timer_id;
        let promise = self.create_promise()?;
        if label != Label::Public
            && let Err(error) = self.join_pending_promise_label(promise, &label)
        {
            self.rollback_fresh_promise(promise);
            return Err(error);
        }
        let task = PendingTimerTask {
            timer_id,
            kind: PendingTimerTaskKind::PromiseResolve {
                promise,
                value,
                label,
                signal: options.signal,
            },
        };
        self.active_timers.insert(
            timer_id,
            ActiveTimer {
                handler: None,
                delay_ms,
                repeating: false,
            },
        );
        if let Err(error) = self.schedule_pending_timer_task(task, immediate, delay_ms) {
            self.active_timers.remove(&timer_id);
            self.rollback_fresh_promise(promise);
            return Err(error);
        }
        if options.unref {
            self.unref_timer_ids.insert(timer_id);
        }
        self.next_timer_id = self.next_timer_id.wrapping_add(1);
        self.emit_witness(
            WitnessEventKind::HostcallDispatched,
            Some(&format!("builtin:timersPromises:{timer_id}")),
        );
        Ok(Value::Promise(promise.0))
    }

    /// bd-suwvw: `next()` / `return()` of a `timers/promises` setInterval
    /// iterator. `next` advances the deterministic virtual clock by the
    /// interval delay and resolves `{ value, done: false }`; `return` ends the
    /// iteration, after which `next` resolves `{ value: undefined, done: true }`.
    /// The promise carries the receiver's and arguments' labels, since it
    /// hands out the value the interval was created with.
    pub(super) fn timers_promises_interval_step(
        &mut self,
        receiver: Option<Value>,
        receiver_register: Option<u32>,
        args: RegRange,
        finish: bool,
    ) -> Result<Value, InterpreterError> {
        let interval = match receiver {
            Some(Value::Object(object_id))
                if self.heap.get(object_id.0 as usize).is_some_and(|object| {
                    object.brand() == Some(TIMERS_PROMISES_INTERVAL_TYPE)
                }) =>
            {
                object_id
            }
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "timers/promises setInterval iterator receiver".to_string(),
                    got: other
                        .as_ref()
                        .map_or("undefined", Value::type_name)
                        .to_string(),
                });
            }
        };
        let (delay_ms, value, done) = {
            let Some(slots) = self.heap[interval.0 as usize].timers_promises_interval_slots()
            else {
                return Err(InterpreterError::TypeError {
                    expected: "timers/promises setInterval iterator receiver".to_string(),
                    got: "object without interval state".to_string(),
                });
            };
            (slots.delay_ms.max(1), slots.value.clone(), slots.done)
        };
        let mut label = self.join_arg_range_label(args)?;
        if let Some(register) = receiver_register {
            let receiver_label = self.get_register_label(register)?;
            if *receiver_label > label {
                label = receiver_label.clone();
            }
        }
        if let Some(interval_label) = self.object_mutation_labels.get(&interval) {
            label = self.join_owned_label_with_temporary_budget(label, interval_label)?;
        }
        label = self.join_value_intrinsic_ifc_label(label, &value)?;
        let next_value = if finish || done {
            if !done {
                self.mutate_heap(|heap| {
                    if let Some(slots) =
                        heap[interval.0 as usize].timers_promises_interval_slots_mut()
                    {
                        slots.done = true;
                    }
                });
            }
            None
        } else {
            let now = self.event_loop.clock.now_ms();
            self.event_loop
                .clock
                .advance_to(now.saturating_add(delay_ms));
            Some(value)
        };
        let result = self.alloc_iterator_result_object_with_label(next_value, &label, &label)?;
        let promise = self.create_fulfilled_promise(Self::value_to_js_value(&result), label)?;
        Ok(Value::Promise(promise.0))
    }

    /// Join any intrinsic/backing IFC label carried by an object or promise
    /// value onto `base`, preflighting any label growth against the temporary
    /// memory budget.
    pub(super) fn join_value_intrinsic_ifc_label(
        &self,
        mut base: Label,
        value: &Value,
    ) -> Result<Label, InterpreterError> {
        match value {
            Value::Object(object_id) => {
                if let Some(object_label) = self.object_mutation_labels.get(object_id) {
                    base = self.join_owned_label_with_temporary_budget(base, object_label)?;
                }
                if let Some(binary_label) = self.binary_storage_label_ref(*object_id) {
                    base = self.join_owned_label_with_temporary_budget(base, binary_label)?;
                }
                if let Some(url_label) = self.url_state_label_ref(*object_id) {
                    base = self.join_owned_label_with_temporary_budget(base, url_label)?;
                }
                if let Some(stream_label) = self.stream_state_label_ref(*object_id) {
                    base = self.join_owned_label_with_temporary_budget(base, stream_label)?;
                }
                if let Some(cluster_label) = self.cluster_state_label_ref(*object_id) {
                    base = self.join_owned_label_with_temporary_budget(base, cluster_label)?;
                }
            }
            Value::Promise(handle) => {
                if let Ok(record) = self
                    .promise_store
                    .get(crate::promise_model::PromiseHandle(*handle))
                {
                    base = self.join_owned_label_with_temporary_budget(base, &record.label)?;
                }
            }
            _ => {}
        }
        Ok(base)
    }

    /// The label that every entry of an argument list has beside its own: that
    /// of the bytes, if the list is a view of a buffer.
    pub(super) fn join_list_storage_label(
        &self,
        base: Label,
        list: &Value,
    ) -> Result<Label, InterpreterError> {
        match list {
            Value::Object(id) => match self.binary_storage_label_ref(*id) {
                Some(bytes) => self.join_owned_label_with_temporary_budget(base, bytes),
                None => Ok(base),
            },
            _ => Ok(base),
        }
    }

    /// bd-suwvw: true when every pending macrotask is a timer whose handle was
    /// unref'd (or that was already cancelled) — the idle drain exits instead
    /// of firing them, matching Node's "unref'd timers don't keep the event
    /// loop alive" semantics. Non-timer macrotasks (I/O completions, stream
    /// emissions, directly-scheduled closures) always keep the loop alive.
    pub(super) fn only_unref_or_cancelled_timers_pending(&self) -> bool {
        let mut saw_any = false;
        for task in self.event_loop.macrotasks.iter_pending() {
            saw_any = true;
            match self.pending_timer_tasks.get(&task.registration_seq) {
                Some(pending) => {
                    let cancelled = !self.active_timers.contains_key(&pending.timer_id);
                    let unrefd = self.unref_timer_ids.contains(&pending.timer_id);
                    if !cancelled && !unrefd {
                        return false;
                    }
                }
                None => return false,
            }
        }
        saw_any
    }

    pub(super) fn property_key(value: &Value) -> String {
        match value {
            Value::Str(s) => s.to_string(),
            Value::Int(n) => n.to_string(),
            _ => value.to_string(),
        }
    }

    pub(super) fn symbol_description_argument(
        &self,
        value: Option<Value>,
    ) -> Result<Option<JsString>, InterpreterError> {
        match value {
            None | Some(Value::Undefined) => Ok(None),
            Some(Value::Str(text)) => Ok(Some(text)),
            Some(Value::Symbol(_)) => Err(InterpreterError::TypeError {
                expected: "Symbol description coercible to string".to_string(),
                got: "symbol".to_string(),
            }),
            Some(value) => Ok(Some(JsString::from(self.value_to_string(&value)))),
        }
    }

    pub(super) fn symbol_registry_key_argument(
        &self,
        value: Value,
    ) -> Result<JsString, InterpreterError> {
        match value {
            Value::Str(text) => Ok(text),
            Value::Symbol(_) => Err(InterpreterError::TypeError {
                expected: "Symbol.for key coercible to string".to_string(),
                got: "symbol".to_string(),
            }),
            value => Ok(JsString::from(self.value_to_string(&value))),
        }
    }

    pub(super) fn allocate_private_symbol(
        &mut self,
        description: Option<JsString>,
    ) -> Result<SymbolId, InterpreterError> {
        self.allocate_charged_symbol(RuntimeSymbolKind::Private, description, None)
    }

    /// A class evaluation's Private Name `#x`, charged like any symbol.
    pub(super) fn allocate_class_private_name_symbol(
        &mut self,
        description: JsString,
    ) -> Result<SymbolId, InterpreterError> {
        self.allocate_charged_symbol(RuntimeSymbolKind::ClassPrivateName, Some(description), None)
    }

    /// Adds one symbol record within the memory budget and charges it. The
    /// record's bytes are known before it exists, so the budget is checked
    /// and charged first and the state changes only on success. This used to
    /// copy the whole symbol state and estimate it twice per allocation:
    /// O(symbols) for every Symbol(), Symbol.for and class private name, so
    /// a class with N private fields took O(N^2) to define (bd-9vouw.332).
    pub(super) fn allocate_charged_symbol(
        &mut self,
        kind: RuntimeSymbolKind,
        description: Option<JsString>,
        registry_key: Option<JsString>,
    ) -> Result<SymbolId, InterpreterError> {
        let record_bytes =
            Self::estimate_symbol_record_bytes(description.as_ref(), registry_key.as_ref());
        self.apply_memory_component_delta(0, record_bytes)?;
        match self.mutate_symbol_state(|state| state.allocate(kind, description, registry_key)) {
            Ok(symbol) => Ok(symbol),
            Err(error) => {
                self.estimated_memory_bytes =
                    self.estimated_memory_bytes.saturating_sub(record_bytes);
                Err(error)
            }
        }
    }

    pub(super) fn intern_global_symbol(
        &mut self,
        key: JsString,
    ) -> Result<SymbolId, InterpreterError> {
        if let Some(symbol) = self.symbol_state.global_symbol(&key) {
            return Ok(symbol);
        }
        self.allocate_charged_symbol(RuntimeSymbolKind::Global, Some(key.clone()), Some(key))
    }

    pub(super) fn symbol_description(&self, id: SymbolId) -> Option<JsString> {
        well_known_symbol_description(id)
            .map(JsString::from)
            .or_else(|| self.symbol_state.description(id).cloned())
    }

    /// The `got` of the TypeError for a property access on `value`: for
    /// `null` and `undefined` it carries the access as V8 words it,
    /// `null (reading 'x')` / `undefined (setting 'x')`, which
    /// `native_error_to_thrown_value` turns into Node's message (bd-9vouw.108);
    /// any other value is its type name.
    pub(super) fn nullish_access_subject(
        &self,
        value: &Value,
        key: &RuntimePropertyKey,
        verb: &str,
    ) -> String {
        if !matches!(value, Value::Null | Value::Undefined) {
            return value.type_name().to_string();
        }
        let key = match key {
            RuntimePropertyKey::String(text) => text.to_string(),
            RuntimePropertyKey::Symbol(id) => self.symbol_display_string(*id),
        };
        format!("{} ({verb} '{key}')", value.type_name())
    }

    pub(super) fn symbol_display_string(&self, id: SymbolId) -> String {
        self.symbol_description(id).map_or_else(
            || "Symbol()".to_string(),
            |description| format!("Symbol({description})"),
        )
    }

    pub(super) fn symbol_to_string(&self, id: SymbolId) -> JsString {
        let prefix = JsString::from("Symbol(");
        let suffix = JsString::from(")");
        self.symbol_description(id).map_or_else(
            || prefix.concat(&suffix),
            |description| prefix.concat(&description).concat(&suffix),
        )
    }

    /// Convert a dynamic IR value to the private exact string-key carrier.
    /// This is the executable key path for dynamic and builtin consumers.
    /// ToPropertyKey (ES2020 7.1.19) of a computed member key: an object is
    /// ToPrimitive'd with the string hint (its toString runs), so `o[k]`
    /// with `k = { toString() { return 'key' } }` reads "key"; it read
    /// "[object#13]" (the object's heap id). A primitive is returned as is.
    /// ToPropertyKey of a computed member's key after RequireObjectCoercible
    /// of its base (ES2020 12.3.2.1 EvaluatePropertyAccessWithExpressionKey
    /// steps 2-4): `null[key]` throws its TypeError before an object key's
    /// toString runs.
    pub(super) fn member_key_primitive(
        &mut self,
        module: &Ir3Module,
        base: &Value,
        key: Value,
    ) -> Result<Value, InterpreterError> {
        if key.is_object_like() && matches!(base, Value::Undefined | Value::Null) {
            return Err(InterpreterError::TypeError {
                expected: "object-coercible base of a computed member".to_string(),
                got: base.type_name().to_string(),
            });
        }
        self.property_key_primitive(module, key)
    }

    pub(super) fn property_key_primitive(
        &mut self,
        module: &Ir3Module,
        key: Value,
    ) -> Result<Value, InterpreterError> {
        if !key.is_object_like() {
            return Ok(key);
        }
        // Guest code may run: no collection while native locals hold values.
        self.gc_nested_request = None;
        self.coerce_runtime_primitive(Some(module), key, true)
    }

    pub(super) fn executable_property_key_from_value(&self, value: &Value) -> RuntimePropertyKey {
        if let Value::Symbol(symbol) = value {
            return RuntimePropertyKey::Symbol(*symbol);
        }

        let key = match value {
            Value::Str(key) => key.clone(),
            Value::Int(number) => {
                small_index_key(*number).unwrap_or_else(|| JsString::from(number.to_string()))
            }
            _ => JsString::from(Self::property_key(value)),
        };
        RuntimePropertyKey::String(key)
    }

    pub(super) fn validate_executable_property_key(
        &self,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        if let RuntimePropertyKey::Symbol(symbol) = key
            && !self.symbol_state.contains(*symbol)
        {
            return Err(InterpreterError::TypeError {
                expected: "resolved Symbol property key".to_string(),
                got: format!("unresolved Symbol id {}", symbol.0),
            });
        }
        Ok(())
    }

    /// Node's `process.exit(code)` / `process.exitCode` validation: an integer
    /// or a string holding one; `undefined`/`null` mean "not set". The status
    /// keeps the low 32 bits.
    pub(super) fn process_exit_code_from_value(
        &mut self,
        value: &Value,
    ) -> Result<Option<i32>, InterpreterError> {
        let is_integer = |number: &f64| number.is_finite() && number.fract() == 0.0;
        let number = match value {
            Value::Undefined | Value::Null => return Ok(None),
            Value::Int(number) => Some(*number as f64),
            Value::Float(number) => Some(number.inner()),
            Value::Str(text) if !text.is_empty() => {
                Some(primitive_conversion::string_number(text)).filter(is_integer)
            }
            _ => None,
        };
        let Some(number) = number else {
            let received = self.node_received_description(value);
            return Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_INVALID_ARG_TYPE",
                format!("The \"code\" argument must be of type number. Received {received}"),
            ));
        };
        let bounds = if !is_integer(&number) {
            "an integer"
        } else if number.abs() > MAX_SAFE_INTEGER as f64 {
            ">= -9007199254740991 && <= 9007199254740991"
        } else {
            return Ok(Some(number as i64 as i32));
        };
        Err(self.throw_buffer_node_error(
            "RangeError",
            "ERR_OUT_OF_RANGE",
            format!(
                "The value of \"code\" is out of range. It must be {bounds}. Received {}",
                node_out_of_range_received(number)
            ),
        ))
    }

    #[allow(dead_code)] // Kept for potential integer-only operations; tested below
    pub(super) fn coerce_to_number(value: &Value) -> Option<i64> {
        match value {
            Value::Int(n) => Some(*n),
            Value::BigInt(_) | Value::Symbol(_) => None,
            Value::Float(f) => {
                let v = f.inner();
                if v.is_nan() || v.is_infinite() {
                    None
                } else if v.fract() == 0.0 && v >= i64::MIN as f64 && v < (i64::MAX as f64) {
                    // `(i64::MAX as f64)` rounds up to `2^63`, which would saturate `as i64`
                    // to `i64::MAX` (`2^63 - 1`), so the upper bound must be strict.
                    Some(v as i64)
                } else {
                    None
                }
            }
            Value::Bool(b) => Some(i64::from(*b)),
            Value::Null => Some(0),
            Value::Str(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    Some(0)
                } else {
                    trimmed.parse::<i64>().ok()
                }
            }
            Value::Undefined
            | Value::Object(_)
            | Value::Function(_)
            | Value::Closure(_)
            | Value::Iterator(_)
            | Value::GeneratorFunction(_)
            | Value::Generator(_)
            | Value::Promise(_)
            | Value::BuiltinFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncFunctionObject(_)
            | Value::AsyncGeneratorFunction(_)
            | Value::AsyncGeneratorObject(_)
            | Value::Accessor { .. } => None,
        }
    }

    pub(super) fn array_buffer_byte_length_from_args(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<u64, InterpreterError> {
        let raw_length = if args.count == 0 {
            Value::Undefined
        } else {
            self.read_reg(args.start)?
        };

        if matches!(raw_length, Value::Undefined) {
            return Ok(0);
        }
        let raw_length = self.object_to_number_primitive(module, raw_length)?;

        let Some(length) = Self::to_index_value(&raw_length)? else {
            return Err(InterpreterError::RangeError {
                message: "Invalid array buffer length".to_string(),
            });
        };

        Ok(length)
    }

    /// Refuse a buffer that this run could never hold, with the error that Node
    /// throws for one the host cannot. The program may catch it: nothing has
    /// been allocated. A buffer that only does not fit beside what is live is
    /// left to the allocation, where running out of memory ends the run.
    ///
    /// The limit applies at CreateByteDataBlock, after the observable options
    /// and newTarget.prototype reads, even on a 32-bit host.
    pub(super) fn admit_buffer_length(&self, length: u64) -> Result<usize, InterpreterError> {
        usize::try_from(length)
            .ok()
            .filter(|_| length <= self.config.max_total_memory_bytes.min(MAX_BUFFER_BYTES))
            .ok_or_else(|| InterpreterError::RangeError {
                message: "Array buffer allocation failed".to_string(),
            })
    }

    pub(super) fn typed_array_index_from_value(
        &self,
        kind: TypedArrayKind,
        field: &str,
        value: &Value,
    ) -> Result<usize, InterpreterError> {
        let Some(index) = Self::to_index_value(value)? else {
            return Err(error_text::refused_view(
                field,
                "typed array",
                &self.value_to_string(value),
            ));
        };
        usize::try_from(index).map_err(|_| InterpreterError::RangeError {
            message: format!(
                "{} {field} {index} exceeds host addressable size",
                kind.type_name(),
            ),
        })
    }

    pub(super) fn typed_array_optional_index_arg(
        &mut self,
        module: Option<&Ir3Module>,
        kind: TypedArrayKind,
        args: RegRange,
        offset: u32,
        field: &str,
    ) -> Result<Option<usize>, InterpreterError> {
        if offset >= args.count {
            return Ok(None);
        }
        let value = self.read_reg(args.start + offset)?;
        if matches!(value, Value::Undefined) {
            return Ok(None);
        }
        let value = self.object_to_number_primitive(module, value)?;
        self.typed_array_index_from_value(kind, field, &value)
            .map(Some)
    }

    pub(super) fn checked_typed_array_byte_length(
        &self,
        kind: TypedArrayKind,
        length: usize,
    ) -> Result<usize, InterpreterError> {
        self.admit_buffer_length((length as u64).saturating_mul(kind.element_size() as u64))
    }

    pub(super) fn array_buffer_byte_length(
        &self,
        object_id: ObjectId,
    ) -> Result<usize, InterpreterError> {
        self.with_array_buffer_bytes(object_id, |bytes| bytes.len())
    }

    /// ES2024 23.2.5.1.3 InitializeTypedArrayFromArrayBuffer's checks, in
    /// order: byteOffset, its alignment, length, a detached buffer, then
    /// the bounds against the buffer's byte length after those coercions
    /// (which may have resized it). Over a resizable buffer the view also
    /// takes bounds: without a length it tracks the buffer (bd-9vouw.256).
    pub(super) fn typed_array_buffer_view_shape(
        &mut self,
        module: Option<&Ir3Module>,
        kind: TypedArrayKind,
        buffer_id: ObjectId,
        args: RegRange,
    ) -> Result<(usize, usize, usize, Option<ViewBounds>), InterpreterError> {
        let byte_offset = self
            .typed_array_optional_index_arg(module, kind, args, 1, "byteOffset")?
            .unwrap_or(0);
        let offset_label = self.pending_hostcall_result_label.clone();
        let element_size = kind.element_size();

        if byte_offset % element_size != 0 {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "start offset of {} should be a multiple of {element_size}",
                    kind.type_name(),
                ),
            });
        }
        let explicit_length =
            self.typed_array_optional_index_arg(module, kind, args, 2, "length")?;
        if let Some(offset_label) = offset_label
            && offset_label != Label::Public
        {
            self.join_into_pending_hostcall_result_label(Some(offset_label))?;
        }
        self.typed_array_view_shape_over(kind, buffer_id, byte_offset, explicit_length)
    }

    /// The shape of a `kind` view at `byte_offset` over `buffer_id`, with an
    /// explicit element count or none (the rest of the buffer, or tracking
    /// it when the buffer is resizable): the coercion-free tail of
    /// InitializeTypedArrayFromArrayBuffer, also used by `subarray`.
    pub(super) fn typed_array_view_shape_over(
        &self,
        kind: TypedArrayKind,
        buffer_id: ObjectId,
        byte_offset: usize,
        explicit_length: Option<usize>,
    ) -> Result<(usize, usize, usize, Option<ViewBounds>), InterpreterError> {
        let element_size = kind.element_size();
        let (resizable, detached) = self.buffer_resizability(buffer_id)?;
        if detached {
            return Err(InterpreterError::TypeError {
                expected: format!("an attached ArrayBuffer for a {}", kind.type_name()),
                got: "a detached ArrayBuffer".to_string(),
            });
        }
        let buffer_len = self.array_buffer_byte_length(buffer_id)?;
        if byte_offset > buffer_len {
            return Err(error_text::refused_view(
                "byteOffset",
                "typed array",
                &byte_offset.to_string(),
            ));
        }

        let remaining = buffer_len - byte_offset;
        let length = match explicit_length {
            Some(length) => length,
            None if resizable => remaining / element_size,
            None => {
                if !remaining.is_multiple_of(element_size) {
                    return Err(InterpreterError::RangeError {
                        message: format!(
                            "byte length of {} should be a multiple of {element_size}",
                            kind.type_name(),
                        ),
                    });
                }
                remaining / element_size
            }
        };
        let byte_length = self.checked_typed_array_byte_length(kind, length)?;
        let end =
            byte_offset
                .checked_add(byte_length)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: format!(
                        "{} byteOffset {byte_offset} plus byteLength {byte_length} overflows",
                        kind.type_name(),
                    ),
                })?;
        if end > buffer_len {
            return Err(InterpreterError::RangeError {
                message: format!("Invalid typed array length: {length}"),
            });
        }

        let bounds = self.new_view_bounds(buffer_id, explicit_length)?;
        Ok((byte_offset, byte_length, length, bounds))
    }

    /// ES2020 7.1.21 CanonicalNumericIndexString: "-0", or a string that
    /// ToNumber and Number::toString return unchanged ("1.1", "Infinity",
    /// "NaN"; not "01" or "1.0").
    pub(super) fn canonical_numeric_index_string(key: &str) -> bool {
        let number = primitive_conversion::string_number(&JsString::from(key));
        key == "-0" || ryu_js::Buffer::new().format(number) == key
    }

    pub(super) fn typed_array_integer_index_key(key: &str) -> Option<usize> {
        if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        if key.len() > 1 && key.starts_with('0') {
            return None;
        }
        key.parse::<usize>().ok()
    }

    pub(super) fn typed_array_element_range(
        kind: TypedArrayKind,
        byte_offset: usize,
        index: usize,
    ) -> Result<(usize, usize), InterpreterError> {
        let element_size = kind.element_size();
        let relative_start =
            index
                .checked_mul(element_size)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: format!("{} element index {index} overflows", kind.type_name()),
                })?;
        let start = byte_offset.checked_add(relative_start).ok_or_else(|| {
            InterpreterError::RangeError {
                message: format!("{} element index {index} overflows", kind.type_name()),
            }
        })?;
        let end = start
            .checked_add(element_size)
            .ok_or_else(|| InterpreterError::RangeError {
                message: format!("{} element index {index} overflows", kind.type_name()),
            })?;
        Ok((start, end))
    }

    pub(super) fn typed_array_unsigned_mod_i64(value: i64, modulus: u64) -> u64 {
        i128::from(value).rem_euclid(i128::from(modulus)) as u64
    }

    pub(super) fn typed_array_unsigned_mod_f64(value: f64, modulus: u64) -> u64 {
        if !value.is_finite() || value == 0.0 {
            return 0;
        }
        value.trunc().rem_euclid(modulus as f64) as u64
    }

    pub(super) fn typed_array_unsigned_mod(value: &Value, modulus: u64) -> u64 {
        match value {
            Value::Int(n) => Self::typed_array_unsigned_mod_i64(*n, modulus),
            Value::Bool(true) => 1 % modulus,
            Value::Bool(false) | Value::Null => 0,
            _ => Self::coerce_to_float(value)
                .map(|number| Self::typed_array_unsigned_mod_f64(number, modulus))
                .unwrap_or(0),
        }
    }

    pub(super) fn typed_array_u8_value(value: &Value) -> u8 {
        Self::typed_array_unsigned_mod(value, 256) as u8
    }

    pub(super) fn typed_array_i32_value(value: &Value) -> i32 {
        (Self::typed_array_unsigned_mod(value, 1u64 << 32) as u32) as i32
    }

    pub(super) fn typed_array_u32_value(value: &Value) -> u32 {
        Self::typed_array_unsigned_mod(value, 1u64 << 32) as u32
    }

    /// ES2020 7.1.4 ToNumber for a typed-array element store (primitives only;
    /// anything else stores NaN).
    pub(super) fn typed_array_number(value: &Value) -> f64 {
        match value {
            Value::Int(n) => *n as f64,
            Value::Bool(true) => 1.0,
            Value::Bool(false) | Value::Null => 0.0,
            Value::Undefined => f64::NAN,
            _ => Self::coerce_to_float(value).unwrap_or(f64::NAN),
        }
    }

    /// ES2020 7.1.12 ToUint8Clamp: clamp to [0, 255], ties to even.
    pub(super) fn typed_array_u8_clamped_value(value: &Value) -> u8 {
        let number = Self::typed_array_number(value);
        if number.is_nan() || number <= 0.0 {
            return 0;
        }
        if number >= 255.0 {
            return 255;
        }
        let floor = number.floor();
        let rounded = if number - floor > 0.5 {
            floor + 1.0
        } else if number - floor < 0.5 {
            floor
        } else if floor % 2.0 == 0.0 {
            floor
        } else {
            floor + 1.0
        };
        rounded as u8
    }

    pub(super) fn read_typed_array_element_bytes(
        view: &TypedArrayView,
        bytes: &[u8],
        index: usize,
    ) -> Result<Value, InterpreterError> {
        let (start, end) = Self::typed_array_element_range(view.kind, view.byte_offset, index)?;
        let Some(slot) = bytes.get(start..end) else {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "{} element index {index} is out of bounds",
                    view.kind.type_name()
                ),
            });
        };
        match view.kind {
            TypedArrayKind::Uint8 => Ok(Value::Int(i64::from(slot[0]))),
            TypedArrayKind::Int32 => {
                let mut raw = [0u8; 4];
                raw.copy_from_slice(slot);
                Ok(Value::Int(i64::from(i32::from_le_bytes(raw))))
            }
            TypedArrayKind::Uint32 => {
                let mut raw = [0u8; 4];
                raw.copy_from_slice(slot);
                Ok(Value::Int(i64::from(u32::from_le_bytes(raw))))
            }
            TypedArrayKind::Int8 => Ok(Value::Int(i64::from(slot[0] as i8))),
            TypedArrayKind::Uint8Clamped => Ok(Value::Int(i64::from(slot[0]))),
            TypedArrayKind::Int16 => Ok(Value::Int(i64::from(i16::from_le_bytes([
                slot[0], slot[1],
            ])))),
            TypedArrayKind::Uint16 => Ok(Value::Int(i64::from(u16::from_le_bytes([
                slot[0], slot[1],
            ])))),
            TypedArrayKind::Float16 => {
                Ok(js_number_to_value(binary16::decode(u16::from_le_bytes([
                    slot[0], slot[1],
                ]))))
            }
            TypedArrayKind::Float32 => {
                let mut raw = [0u8; 4];
                raw.copy_from_slice(slot);
                Ok(js_number_to_value(f64::from(f32::from_le_bytes(raw))))
            }
            TypedArrayKind::Float64 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(slot);
                Ok(js_number_to_value(f64::from_le_bytes(raw)))
            }
            TypedArrayKind::BigInt64 | TypedArrayKind::BigUint64 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(slot);
                let digits = if view.kind == TypedArrayKind::BigInt64 {
                    i64::from_le_bytes(raw).to_string()
                } else {
                    u64::from_le_bytes(raw).to_string()
                };
                Ok(Value::BigInt(Arc::from(digits.as_str())))
            }
        }
    }

    pub(super) fn write_typed_array_element_bytes_at_offset(
        kind: TypedArrayKind,
        byte_offset: usize,
        bytes: &mut [u8],
        index: usize,
        value: &Value,
    ) -> Result<(), InterpreterError> {
        let (start, end) = Self::typed_array_element_range(kind, byte_offset, index)?;
        let Some(slot) = bytes.get_mut(start..end) else {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "{} element index {index} is out of bounds",
                    kind.type_name()
                ),
            });
        };
        match kind {
            TypedArrayKind::Uint8 => {
                slot[0] = Self::typed_array_u8_value(value);
            }
            TypedArrayKind::Int32 => {
                slot.copy_from_slice(&Self::typed_array_i32_value(value).to_le_bytes());
            }
            TypedArrayKind::Uint32 => {
                slot.copy_from_slice(&Self::typed_array_u32_value(value).to_le_bytes());
            }
            TypedArrayKind::Int8 => {
                slot[0] = Self::typed_array_unsigned_mod(value, 1 << 8) as u8;
            }
            TypedArrayKind::Uint8Clamped => {
                slot[0] = Self::typed_array_u8_clamped_value(value);
            }
            TypedArrayKind::Int16 | TypedArrayKind::Uint16 => {
                let bits = Self::typed_array_unsigned_mod(value, 1 << 16) as u16;
                slot.copy_from_slice(&bits.to_le_bytes());
            }
            TypedArrayKind::Float16 => {
                slot.copy_from_slice(
                    &binary16::encode(Self::typed_array_number(value)).to_le_bytes(),
                );
            }
            TypedArrayKind::Float32 => {
                let number = Self::typed_array_number(value) as f32;
                slot.copy_from_slice(&number.to_le_bytes());
            }
            TypedArrayKind::Float64 => {
                slot.copy_from_slice(&Self::typed_array_number(value).to_le_bytes());
            }
            TypedArrayKind::BigInt64 | TypedArrayKind::BigUint64 => {
                slot.copy_from_slice(&Self::typed_array_bigint_bits(value)?.to_le_bytes());
            }
        }
        Ok(())
    }

    /// The low 64 bits of a BigInt element value (ToBigInt64 and ToBigUint64
    /// store the same bits). Values reach the byte writer already converted
    /// by `typed_array_prepare_value`; anything else is the TypeError ToBigInt
    /// raises for a Number.
    pub(super) fn typed_array_bigint_bits(value: &Value) -> Result<u64, InterpreterError> {
        let Value::BigInt(digits) = value else {
            return Err(InterpreterError::TypeError {
                expected: "BigInt typed-array element".to_string(),
                got: format!("{} (Cannot convert it to a BigInt)", value.type_name()),
            });
        };
        let wrapped = bigint_ops::as_uint_n(64, digits.as_ref()).map_err(|error| {
            InterpreterError::RangeError {
                message: error.message().to_string(),
            }
        })?;
        wrapped
            .parse::<u64>()
            .map_err(|_| InterpreterError::RangeError {
                message: "BigInt typed-array element does not fit 64 bits".to_string(),
            })
    }

    /// ES2020 22.2 IntegerIndexedElementSet: a BigInt array converts the
    /// value with ToBigInt (a TypeError for a Number, a SyntaxError for a
    /// string that is not a BigInt literal) before anything is written; a
    /// Number array converts in the byte writer, after ToNumber's TypeError
    /// for a BigInt or a Symbol (`new Int8Array(1).set([1n])` wrote 1,
    /// bd-9vouw.269).
    pub(super) fn typed_array_prepare_value(
        &mut self,
        kind: TypedArrayKind,
        value: Value,
    ) -> Result<Value, InterpreterError> {
        if kind.is_bigint() && !matches!(value, Value::BigInt(_)) {
            let digits = self.bigint_digits_of(value)?;
            return Ok(Value::BigInt(Arc::from(digits.as_str())));
        }
        if !kind.is_bigint() && matches!(value, Value::BigInt(_) | Value::Symbol(_)) {
            return Err(InterpreterError::TypeError {
                expected: format!("value convertible to a Number for {}", kind.type_name()),
                got: value.type_name().to_string(),
            });
        }
        Ok(value)
    }

    /// The TypeError for copying between a BigInt and a Number typed array
    /// (ES2020 22.2.3.23.2 step 21, 22.2.4.3 step 16).
    pub(super) fn typed_array_content_type_check(
        &self,
        target: TypedArrayKind,
        source: &Value,
    ) -> Result<(), InterpreterError> {
        let Value::Object(source_id) = source else {
            return Ok(());
        };
        let source_kind = self
            .heap
            .get(source_id.0 as usize)
            .and_then(|object| object.typed_array.as_deref())
            .map(|view| view.kind);
        match source_kind {
            Some(kind) if kind.is_bigint() != target.is_bigint() => {
                Err(InterpreterError::TypeError {
                    expected: format!(
                        "{} source for a {}",
                        if target.is_bigint() {
                            "BigInt"
                        } else {
                            "Number"
                        },
                        target.type_name()
                    ),
                    got: "Cannot mix BigInt and other types, use explicit conversions".to_string(),
                })
            }
            _ => Ok(()),
        }
    }

    pub(super) fn write_typed_array_element_bytes(
        kind: TypedArrayKind,
        bytes: &mut [u8],
        index: usize,
        value: &Value,
    ) -> Result<(), InterpreterError> {
        Self::write_typed_array_element_bytes_at_offset(kind, 0, bytes, index, value)
    }

    pub(super) fn typed_array_indexed_get_property(
        &self,
        object_id: ObjectId,
        key: &str,
    ) -> Result<Option<Value>, InterpreterError> {
        // Only a typed array has integer-indexed elements; look at the
        // object before parsing the key, which every property read reaches.
        let Some(object) = self.heap.get(object_id.0 as usize) else {
            return match Self::typed_array_integer_index_key(key) {
                Some(_) => Err(InterpreterError::ObjectNotFound { id: object_id.0 }),
                None => Ok(None),
            };
        };
        let Some(view) = object.typed_array.as_deref().cloned() else {
            return Ok(None);
        };
        let Some(index) = Self::typed_array_integer_index_key(key) else {
            // Any other canonical numeric string ("1.1", "-0", "Infinity")
            // names no element and is not looked up on the prototype
            // (ES2020 9.4.5.2 and 9.4.5.4, integer-indexed [[HasProperty]]
            // and [[Get]]); "01" is an ordinary key.
            if Self::canonical_numeric_index_string(key) {
                return Ok(Some(Value::Undefined));
            }
            return Ok(None);
        };
        if index >= view.length {
            return Ok(Some(Value::Undefined));
        }
        let value = self.with_array_buffer_bytes(view.buffer, |bytes| {
            Self::read_typed_array_element_bytes(&view, bytes, index)
        })??;
        Ok(Some(value))
    }

    pub(super) fn typed_array_indexed_set_property(
        &mut self,
        object_id: ObjectId,
        key: &str,
        value: &Value,
    ) -> Result<Option<bool>, InterpreterError> {
        let Some(index) = Self::typed_array_integer_index_key(key) else {
            return Ok(None);
        };
        let Some(view) = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?
            .typed_array
            .as_deref()
            .cloned()
        else {
            return Ok(None);
        };
        let value = self.typed_array_prepare_value(view.kind, value.clone())?;
        if index >= view.length {
            return Ok(Some(true));
        }
        self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
            Self::write_typed_array_element_bytes_at_offset(
                view.kind,
                view.byte_offset,
                bytes,
                index,
                &value,
            )
        })??;
        Ok(Some(true))
    }

    /// %TypedArray%.prototype.join (ES2024 23.2.3.18): ValidateTypedArray,
    /// the length taken before the separator's ToString (which runs a
    /// separator object's toString or valueOf, may resize the buffer, and
    /// makes a Symbol a TypeError), then each element read again: one past a
    /// shrink is undefined and joins as "". The separator was rendered
    /// without its conversion ("[object Object]").
    pub(super) fn typed_array_join(
        &mut self,
        module: &Ir3Module,
        array_id: ObjectId,
        view: &TypedArrayView,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        Self::reject_out_of_bounds_typed_array(view, "join")?;
        let length = view.length;
        let separator = match self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined) {
            Value::Undefined => JsString::from(","),
            value => {
                // Guest code runs while native locals hold values: no
                // collection until this returns.
                self.gc_nested_request = None;
                match self.object_to_string_primitive(Some(module), value)? {
                    Value::Symbol(_) => return Err(Self::symbol_to_string_error()),
                    Value::Str(text) => text,
                    Value::BigInt(digits) => {
                        self.check_temporary_memory_budget(
                            Self::estimate_string_bytes(&digits).saturating_mul(2),
                        )?;
                        JsString::from(digits.as_ref())
                    }
                    other => JsString::from(self.value_to_string(&other)),
                }
            }
        };
        // A coercion can return fresh storage after its callback frame has
        // unwound. Keep that separator admitted alongside the output.
        let mut join_label = self
            .pending_hostcall_result_label
            .clone()
            .unwrap_or(Label::Public);
        if let Some(storage) = self.binary_storage_label_ref(array_id) {
            join_label = join_label.join(storage);
        }
        let separator_bytes = Self::estimate_js_string_bytes(&separator);
        self.json_reserve_temporary(separator_bytes)?;
        let mut joined = StringOutputBuffer::default();
        let outcome = (|| {
            for index in 0..length {
                // Empty separators and missing elements must still obey the
                // work/cancellation budget after a resize or detachment.
                self.json_charge_work()?;
                if index > 0 {
                    joined.push(self, &separator)?;
                }
                if let Some(element) =
                    self.typed_array_indexed_get_property(array_id, &index.to_string())?
                    && !matches!(element, Value::Undefined)
                {
                    let text = self.value_to_string(&element);
                    joined.push_text(self, &text)?;
                }
            }
            if join_label != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(join_label))?;
            }
            joined.finish(self).map(Value::Str)
        })();
        joined.release(self);
        drop(separator);
        self.json_release_temporary(separator_bytes);
        outcome
    }

    /// TypedArraySetElement steps 1-2 (ES2024 10.4.5.16): ToBigInt for a
    /// BigInt array, ToNumber otherwise, running an object's @@toPrimitive,
    /// valueOf or toString. A BigInt for a Number array and a Symbol are
    /// TypeErrors. The conversion happens even when the index is invalid.
    pub(super) fn typed_array_element_value(
        &mut self,
        module: Option<&Ir3Module>,
        kind: TypedArrayKind,
        value: Value,
    ) -> Result<Value, InterpreterError> {
        let primitive = self.object_to_number_primitive(module, value)?;
        if kind.is_bigint() {
            return self.typed_array_prepare_value(kind, primitive);
        }
        match primitive {
            Value::BigInt(_) | Value::Symbol(_) => Err(InterpreterError::TypeError {
                expected: format!("value convertible to a Number for {}", kind.type_name()),
                got: primitive.type_name().to_string(),
            }),
            primitive => Ok(primitive),
        }
    }

    /// [[Set]] of a typed array (ES2024 10.4.5.5) for a key that is a
    /// CanonicalNumericIndexString ("0", "-0", "1.1", "-1", "Infinity").
    /// On the typed array itself it is TypedArraySetElement: the value is
    /// converted, then written when the index is a valid integer index;
    /// any other numeric key writes nothing and creates no property. Through
    /// another receiver an invalid index does nothing, and a valid one is
    /// OrdinarySet with the element's writable data descriptor, which
    /// defines the property on the receiver. `None` for any other key or
    /// object.
    pub(super) fn typed_array_set_runtime_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &str,
        value: &Value,
        receiver: &Value,
    ) -> Result<Option<TypedArraySetOutcome>, InterpreterError> {
        let Some(view) = self.typed_array_view_for_object(object_id)? else {
            return Ok(None);
        };
        let index = Self::typed_array_integer_index_key(key);
        if index.is_none() && !Self::canonical_numeric_index_string(key) {
            return Ok(None);
        }
        if !matches!(receiver, Value::Object(receiver_id) if *receiver_id == object_id) {
            let valid = index.is_some_and(|index| index < view.length);
            return Ok(Some(if valid {
                TypedArraySetOutcome::DefineOnReceiver
            } else {
                TypedArraySetOutcome::Done(true)
            }));
        }
        let converted = self.typed_array_element_value(module, view.kind, value.clone())?;
        if index.is_some() {
            // The conversion can run guest code that shrank the buffer; the
            // write re-reads the view and skips an index now out of range.
            self.typed_array_indexed_set_property(object_id, key, &converted)?;
        }
        Ok(Some(TypedArraySetOutcome::Done(true)))
    }

    /// For a typed array and a CanonicalNumericIndexString key, whether
    /// the key is a valid integer index (IsValidIntegerIndex); `None` for
    /// any other key or object.
    pub(super) fn typed_array_numeric_key_is_valid(
        &self,
        object_id: ObjectId,
        key: &str,
    ) -> Result<Option<bool>, InterpreterError> {
        let Some(view) = self.typed_array_view_for_object(object_id)? else {
            return Ok(None);
        };
        Ok(match Self::typed_array_integer_index_key(key) {
            Some(index) => Some(index < view.length),
            None => Self::canonical_numeric_index_string(key).then_some(false),
        })
    }

    /// [[GetOwnProperty]] of a typed array (ES2024 10.4.5.1) for a
    /// CanonicalNumericIndexString key: the element as a writable,
    /// enumerable, configurable data property, or undefined when the index
    /// is not valid. `None` for any other key or object.
    pub(super) fn typed_array_own_property_descriptor(
        &mut self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<Option<Value>, InterpreterError> {
        let Some(name) = key.as_str() else {
            return Ok(None);
        };
        match self.typed_array_numeric_key_is_valid(object_id, name)? {
            None => Ok(None),
            Some(false) => Ok(Some(Value::Undefined)),
            Some(true) => {
                let value = self
                    .typed_array_indexed_get_property(object_id, name)?
                    .unwrap_or(Value::Undefined);
                let descriptor = self.alloc_object_with_properties(&[
                    ("value", value),
                    ("writable", Value::Bool(true)),
                    ("enumerable", Value::Bool(true)),
                    ("configurable", Value::Bool(true)),
                ])?;
                if let Some(storage) = self.binary_storage_label_ref(object_id).cloned()
                    && storage != Label::Public
                {
                    let val_key = RuntimePropertyKey::String(JsString::from("value"));
                    self.set_own_runtime_property_label(descriptor, &val_key, &storage)?;
                    self.join_object_mutation_label(descriptor, &storage)?;
                }
                Ok(Some(Value::Object(descriptor)))
            }
        }
    }

    /// [[DefineOwnProperty]] of a typed array (ES2024 10.4.5.3) for a
    /// CanonicalNumericIndexString key: false for an index that is not a
    /// valid integer index, a descriptor that is non-configurable,
    /// non-enumerable, non-writable or an accessor; otherwise a given value
    /// is written with TypedArraySetElement. `None` for any other key or
    /// object.
    pub(super) fn typed_array_define_own_property_with_label(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        fields: &PropertyDescriptorFields,
        label: &Label,
    ) -> Result<Option<bool>, InterpreterError> {
        let Some(key) = key.as_str() else {
            return Ok(None);
        };
        let Some(view) = self.typed_array_view_for_object(object_id)? else {
            return Ok(None);
        };
        let index = Self::typed_array_integer_index_key(key);
        if index.is_none() && !Self::canonical_numeric_index_string(key) {
            return Ok(None);
        }
        if !index.is_some_and(|index| index < view.length)
            || fields.configurable == Some(false)
            || fields.enumerable == Some(false)
            || fields.is_accessor()
            || fields.writable == Some(false)
        {
            return Ok(Some(false));
        }
        if let Some(value) = fields.value.clone() {
            let converted = self.typed_array_element_value(module, view.kind, value)?;
            let mut combined = label.clone();
            if let Some(coercion_label) = self.pending_hostcall_result_label.as_ref() {
                combined = combined.join(coercion_label);
            }
            self.typed_array_indexed_set_property(object_id, key, &converted)?;
            if combined != Label::Public {
                self.join_written_bytes_label(object_id, &combined)?;
                self.join_object_mutation_label(object_id, &combined)?;
            }
        }
        Ok(Some(true))
    }

    pub(super) fn typed_array_view_for_object(
        &self,
        object_id: ObjectId,
    ) -> Result<Option<TypedArrayView>, InterpreterError> {
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        Ok(object.typed_array.as_deref().cloned())
    }

    fn typed_array_receiver_slots(
        &self,
        receiver: Value,
        method_name: &str,
    ) -> Result<(ObjectId, TypedArrayView), InterpreterError> {
        let Value::Object(object_id) = receiver else {
            return Err(InterpreterError::TypeError {
                expected: format!("TypedArray receiver for TypedArray.prototype.{method_name}"),
                got: receiver.type_name().to_string(),
            });
        };
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        let view = object.typed_array.as_deref().cloned().ok_or_else(|| {
            let got = object.brand().unwrap_or("object").to_string();
            InterpreterError::TypeError {
                expected: format!("TypedArray receiver for TypedArray.prototype.{method_name}"),
                got,
            }
        })?;
        Ok((object_id, view))
    }

    pub(super) fn typed_array_receiver_view(
        &self,
        receiver: Value,
        method_name: &str,
    ) -> Result<(ObjectId, TypedArrayView), InterpreterError> {
        let (object_id, view) = self.typed_array_receiver_slots(receiver, method_name)?;
        // ValidateTypedArray (bd-9vouw.256); subarray takes an
        // out-of-bounds receiver as one of length 0.
        if method_name != "subarray" {
            Self::reject_out_of_bounds_typed_array(&view, method_name)?;
        }
        Ok((object_id, view))
    }

    pub(super) fn typed_array_values_in_range(
        &self,
        view: &TypedArrayView,
        start: usize,
        end: usize,
    ) -> Result<Vec<Value>, InterpreterError> {
        if start > end || end > view.length {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "{} value range {start}..{end} exceeds length {}",
                    view.kind.type_name(),
                    view.length,
                ),
            });
        }
        // A byte-backed array can be small while its native Value carrier is
        // much larger. Admit the carrier before allocation, including the
        // decimal payload materialized for each 64-bit BigInt element.
        let element_bytes =
            (std::mem::size_of::<Value>() as u64).saturating_add(if view.kind.is_bigint() {
                Self::estimate_string_bytes("18446744073709551615")
            } else {
                0
            });
        self.check_temporary_memory_budget(((end - start) as u64).saturating_mul(element_bytes))?;
        self.with_array_buffer_bytes(view.buffer, |bytes| {
            let mut values = Vec::new();
            values
                .try_reserve_exact(end - start)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            for index in start..end {
                values.push(Self::read_typed_array_element_bytes(view, bytes, index)?);
            }
            Ok(values)
        })?
    }

    pub(super) fn array_like_values(
        &self,
        obj_id: ObjectId,
    ) -> Result<Vec<Value>, InterpreterError> {
        if let Some(view) = self.typed_array_view_for_object(obj_id)? {
            return self.typed_array_values_in_range(&view, 0, view.length);
        }
        let length = self.array_like_length(obj_id)?;
        let mut values = self.element_buffer(length)?;
        for index in 0..length {
            values.push(
                self.array_index_value(obj_id, index)?
                    .unwrap_or(Value::Undefined),
            );
        }
        Ok(values)
    }

    /// The values of an array-like source as the typed array constructor
    /// (ES2020 22.2.4.4 steps 8-12) and set() (22.2.3.23.1 steps 16-22)
    /// read them: LengthOfArrayLike, which runs a `length` getter and
    /// valueOf and makes a Symbol length a TypeError, then Get for each
    /// index, getters included. A typed array source is read directly. The
    /// non-observable read took a missing or Symbol length as 0.
    pub(super) fn observable_array_like_values(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
    ) -> Result<Vec<Value>, InterpreterError> {
        if let Some(view) = self.typed_array_view_for_object(object_id)? {
            return self.typed_array_values_in_range(&view, 0, view.length);
        }
        let length = self.generic_length(module, object_id)?;
        self.observe_scoped_callback_result()?;
        let length = usize::try_from(length).map_err(|_| InterpreterError::RangeError {
            message: format!("array-like length {length} exceeds host addressable size"),
        })?;
        let mut values = self.element_buffer(length)?;
        let mut retained =
            (values.capacity() as u64).saturating_mul(std::mem::size_of::<Value>() as u64);
        self.json_reserve_temporary(retained)?;
        let outcome = (|| {
            for index in 0..length {
                let value =
                    self.generic_get(module, object_id, &Self::generic_index_key(index as u64))?;
                self.observe_scoped_callback_result()?;
                StringOutputBuffer::reserve(
                    self,
                    &mut retained,
                    Self::estimate_value_bytes(&value),
                )?;
                values.push(value);
            }
            Ok(values)
        })();
        self.json_release_temporary(retained);
        outcome
    }

    pub(super) fn typed_array_relative_index_arg(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        offset: u32,
        len: usize,
        default: usize,
    ) -> Result<usize, InterpreterError> {
        match self.builtin_number_arg(module, args, offset)? {
            Some(Value::Undefined) | None => Ok(default),
            Some(value) => Ok(Self::clamp_relative_index(
                Self::value_as_integer(&value),
                len,
            )),
        }
    }

    pub(super) fn typed_array_method_range(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        start_offset: u32,
        end_offset: u32,
        len: usize,
    ) -> Result<(usize, usize), InterpreterError> {
        let start = self.typed_array_relative_index_arg(module, args, start_offset, len, 0)?;
        let start_label = self.pending_hostcall_result_label.clone();
        let end = self.typed_array_relative_index_arg(module, args, end_offset, len, len)?;
        if let Some(start_label) = start_label
            && start_label != Label::Public
        {
            self.join_into_pending_hostcall_result_label(Some(start_label))?;
        }
        Ok((start, end))
    }

    pub(super) fn typed_array_set(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        receiver_register: Option<u32>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let observation = self.begin_property_observation(args.start..end)?;
        let outcome = self.typed_array_set_observed(module, receiver, receiver_register, args);
        let outcome = self.name_before_sealing(module, outcome);
        self.finish_property_read_observation(observation, outcome)
    }

    fn typed_array_set_observed(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        receiver_register: Option<u32>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if let Some(register) = receiver_register {
            let receiver_label = self.get_register_label(register)?.clone();
            if receiver_label != Label::Public {
                self.json_observe_label(receiver_label)?;
            }
        }
        // RequireInternalSlot precedes offset conversion; buffer bounds do
        // not. An offset hook may regrow a currently out-of-bounds view.
        let (target_id, _) = self.typed_array_receiver_slots(receiver, "set")?;
        self.gc_nested_request = None;
        let offset = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let offset = self.conversion_to_number(Some(module), offset, false)?;
        self.observe_scoped_callback_result()?;
        let offset = if offset.is_nan() { 0.0 } else { offset.trunc() };
        if offset < 0.0 {
            return Err(InterpreterError::RangeError {
                message: "offset is out of bounds".to_string(),
            });
        }
        // Keep +Infinity and large positive offsets until the source length
        // has been observed. ToIndex would throw before a required getter.
        let (_, target_view) = self.typed_array_receiver_view(Value::Object(target_id), "set")?;
        let source = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if let Value::Object(source_id) = &source {
            if self.typed_array_view_for_object(*source_id)?.is_some() {
                return self.typed_array_set_from_typed_array(
                    target_id,
                    &target_view,
                    offset,
                    *source_id,
                );
            }
            self.observe_binary_source_object(*source_id)?;
        }
        self.typed_array_set_from_array_like(module, target_id, &target_view, offset, source)
    }

    fn checked_typed_array_set_offset(
        target_length: usize,
        source_length: u64,
        offset: f64,
    ) -> Result<usize, InterpreterError> {
        if !(0.0..=target_length as f64).contains(&offset)
            || source_length > (target_length - offset as usize) as u64
        {
            return Err(InterpreterError::RangeError {
                message: "offset is out of bounds".to_string(),
            });
        }
        Ok(offset as usize)
    }

    /// SetTypedArrayFromTypedArray (ES2024 23.2.3.26): the caller supplies
    /// the target bounds captured after offset conversion. Source bounds and
    /// the range precede the content-type check, including empty sources.
    /// No guest callback runs while the copy holds native scratch.
    pub(super) fn typed_array_set_from_typed_array(
        &mut self,
        target_id: ObjectId,
        target_view: &TypedArrayView,
        target_offset: f64,
        source_id: ObjectId,
    ) -> Result<Value, InterpreterError> {
        self.observe_binary_source_object(source_id)?;
        let (_, source_view) = self.typed_array_receiver_view(Value::Object(source_id), "set")?;
        let offset = Self::checked_typed_array_set_offset(
            target_view.length,
            source_view.length as u64,
            target_offset,
        )?;
        self.typed_array_content_type_check(target_view.kind, &Value::Object(source_id))?;
        let aliases = source_view.buffer == target_view.buffer;
        let source_start = source_view.byte_offset;
        let target_start = target_view.byte_offset + offset * target_view.kind.element_size();

        // Same-type copies must preserve NaN encodings. BigInt64/BigUint64
        // conversion also preserves all 64 bits (modulo 2^64).
        if source_view.kind == target_view.kind
            || (source_view.kind.is_bigint() && target_view.kind.is_bigint())
        {
            const CHUNK: usize = 64;
            let count = source_view.byte_length;
            // Charge and expose exactly the same 64-byte steps. Only an
            // uninterrupted, fully affordable copy can group writes. With
            // a live cancellation token or a short budget, retain the poll
            // before each block and the exact partially copied prefix (or
            // suffix on a rightward overlap).
            let steps = count.div_ceil(CHUNK) as u64;
            let group = if self.config.cancellation_token.is_none()
                && steps
                    <= self
                        .config
                        .instruction_budget
                        .saturating_sub(self.instructions_executed)
            {
                count
            } else {
                CHUNK
            };
            let backwards =
                aliases && target_start > source_start && target_start < source_start + count;
            let mut copied = 0usize;
            while copied < count {
                self.json_charge_work()?;
                if copied == 0 {
                    // A failed label allocation must precede any byte write.
                    let label = self.json_parse_context_label()?;
                    self.join_written_bytes_label(target_id, &label)?;
                }
                let width = (count - copied).min(group);
                let relative = if backwards {
                    count - copied - width
                } else {
                    copied
                };
                let source = source_start + relative;
                let target = target_start + relative;
                self.copy_buffer_range(
                    source_view.buffer,
                    source..source + width,
                    target_view.buffer,
                    target,
                    OverlappingCopy::Snapshot,
                )?;
                let further_steps = width.div_ceil(CHUNK) as u64 - 1;
                self.instructions_executed += further_steps;
                self.seed_epoch = self.seed_epoch.wrapping_add(further_steps);
                copied += width;
            }
            return Ok(Value::Undefined);
        }

        // Different element widths can overwrite unread source bytes through
        // an alias. Snapshot only that source's byte window, not boxed Values.
        // Disjoint buffers need only one numeric Value at a time.
        let snapshot_bytes = if aliases { source_view.byte_length } else { 0 };
        let mut retained = snapshot_bytes as u64;
        self.json_reserve_temporary(retained)?;
        let outcome = (|| {
            let mut snapshot = Vec::new();
            if aliases {
                snapshot.try_reserve_exact(snapshot_bytes).map_err(|_| {
                    self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
                })?;
                let capacity = snapshot.capacity() as u64;
                self.json_reserve_temporary(capacity.saturating_sub(retained))?;
                retained = capacity;
                let mut copied = 0usize;
                while copied < snapshot_bytes {
                    self.json_charge_work()?;
                    let width = (snapshot_bytes - copied).min(64);
                    self.with_array_buffer_bytes(source_view.buffer, |bytes| {
                        snapshot.extend_from_slice(
                            &bytes[source_start + copied..source_start + copied + width],
                        );
                    })?;
                    copied += width;
                }
            }
            let mut read_view = source_view.clone();
            if aliases {
                read_view.byte_offset = 0;
            }
            for index in 0..source_view.length {
                self.json_charge_work()?;
                let value = if aliases {
                    Self::read_typed_array_element_bytes(&read_view, &snapshot, index)?
                } else {
                    self.with_array_buffer_bytes(source_view.buffer, |bytes| {
                        Self::read_typed_array_element_bytes(&source_view, bytes, index)
                    })??
                };
                if index == 0 {
                    let label = self.json_parse_context_label()?;
                    self.join_written_bytes_label(target_id, &label)?;
                }
                self.with_array_buffer_bytes_mut(target_view.buffer, |bytes| {
                    Self::write_typed_array_element_bytes_at_offset(
                        target_view.kind,
                        target_view.byte_offset,
                        bytes,
                        offset + index,
                        &value,
                    )
                })??;
            }
            Ok(Value::Undefined)
        })();
        self.json_release_temporary(retained);
        outcome
    }

    /// SetTypedArrayFromArrayLike: ToObject and LengthOfArrayLike, then the
    /// range check, then Get/convert/write in order. Even plain primitive
    /// Arrays can throw during conversion; earlier writes must survive.
    pub(super) fn typed_array_set_from_array_like(
        &mut self,
        module: &Ir3Module,
        target_id: ObjectId,
        target_view: &TypedArrayView,
        offset: f64,
        source: Value,
    ) -> Result<Value, InterpreterError> {
        // Guest getters/conversions run while these native locals hold values.
        self.gc_nested_request = None;
        let source = match source {
            Value::Undefined | Value::Null => {
                return Err(InterpreterError::TypeError {
                    expected: "object-coercible source for TypedArray.prototype.set".to_string(),
                    got: source.type_name().to_string(),
                });
            }
            source if source.is_object_like() => source,
            primitive => Value::Object(self.alloc_primitive_wrapper(primitive)?),
        };
        let length = self.get_v(module, &source, &Self::generic_length_key())?;
        self.observe_scoped_callback_result()?;
        let length = self.conversion_to_number(Some(module), length, false)?;
        self.observe_scoped_callback_result()?;
        let source_length = if length.is_nan() {
            0
        } else {
            length.trunc().clamp(0.0, MAX_SAFE_INTEGER as f64) as u64
        };
        let offset =
            Self::checked_typed_array_set_offset(target_view.length, source_length, offset)?;
        for index in 0..source_length {
            self.json_charge_work()?;
            let value = self.get_v(module, &source, &Self::generic_index_key(index))?;
            self.observe_scoped_callback_result()?;
            let converted =
                self.typed_array_element_value(Some(module), target_view.kind, value)?;
            self.observe_scoped_callback_result()?;
            let label = self.json_parse_context_label()?;
            self.join_written_bytes_label(target_id, &label)?;
            // Re-read the view after conversion. A detached/shrunken target
            // skips the write, but later source getters and conversions run.
            self.typed_array_indexed_set_property(
                target_id,
                &(offset + index as usize).to_string(),
                &converted,
            )?;
        }
        Ok(Value::Undefined)
    }

    pub(super) fn typed_array_subarray(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (target_id, view) = self.typed_array_receiver_view(receiver, "subarray")?;
        let (start, end) = self.typed_array_method_range(module, args, 0, 1, view.length)?;
        let range_label = self.pending_hostcall_result_label.clone();
        let length = end.saturating_sub(start);
        let element_size = view.kind.element_size();
        let relative_byte_offset =
            start
                .checked_mul(element_size)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: format!(
                        "{}.prototype.subarray byteOffset overflows",
                        view.kind.type_name()
                    ),
                })?;
        let byte_offset = view
            .byte_offset
            .checked_add(relative_byte_offset)
            .ok_or_else(|| InterpreterError::RangeError {
                message: format!(
                    "{}.prototype.subarray absolute byteOffset overflows",
                    view.kind.type_name()
                ),
            })?;
        // ES2024 23.2.3.29 steps 14-16: TypedArraySpeciesCreate(O, «buffer,
        // beginByteOffset, newLength»), without newLength when O tracks its
        // buffer's length and `end` is undefined, so the result tracks it
        // too (bd-9vouw.256).
        let tracking = view
            .bounds
            .is_some_and(|bounds| bounds.fixed_length.is_none())
            && matches!(self.builtin_arg(args, 1)?, None | Some(Value::Undefined));
        let mut species_args = vec![
            Value::Object(view.buffer),
            Value::Int(i64::try_from(byte_offset).unwrap_or(i64::MAX)),
        ];
        if !tracking {
            species_args.push(Value::Int(i64::try_from(length).unwrap_or(i64::MAX)));
        }
        if let Some(created) =
            self.typed_array_species_result(module, target_id, view.kind, species_args)?
        {
            if let Some(range_label) = range_label
                && range_label != Label::Public
            {
                self.join_into_pending_hostcall_result_label(Some(range_label))?;
            }
            return Ok(Value::Object(created));
        }
        if let Some(range_label) = range_label
            && range_label != Label::Public
        {
            self.join_into_pending_hostcall_result_label(Some(range_label))?;
        }
        let explicit_length = (!tracking).then_some(length);
        let (byte_offset, byte_length, length, bounds) =
            self.typed_array_view_shape_over(view.kind, view.buffer, byte_offset, explicit_length)?;
        let result = self.alloc_typed_array_view_object(
            view.kind,
            view.buffer,
            byte_offset,
            byte_length,
            length,
        )?;
        self.register_buffer_view(result, bounds)?;
        Ok(Value::Object(result))
    }

    /// bd-9vouw.94: ES2020 22.2.4.7 TypedArraySpeciesCreate(exemplar, args).
    /// `None` when the species is the exemplar's own intrinsic constructor
    /// (the caller allocates as before): `constructor` undefined, or its
    /// @@species undefined, null or that intrinsic. Otherwise the species
    /// is constructed with `args` and validated (22.2.4.6
    /// TypedArrayCreate): a TypeError when `constructor` is not an object,
    /// the species is not a constructor, the result is not a typed array,
    /// is shorter than a single numeric argument asks, or holds BigInts
    /// where the exemplar holds Numbers (or the reverse).
    pub(super) fn typed_array_species_result(
        &mut self,
        module: &Ir3Module,
        exemplar: ObjectId,
        kind: TypedArrayKind,
        args: Vec<Value>,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        let constructor_key = RuntimePropertyKey::String(JsString::from("constructor"));
        let constructor = self.proxy_aware_get_runtime_property(
            Some(module),
            exemplar,
            &constructor_key,
            Value::Object(exemplar),
            0,
        )?;
        let is_own_intrinsic = |value: &Value| {
            matches!(value, Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::StandardConstructor
                    && Self::standard_constructor_name(builtin)
                        .is_ok_and(|name| name == kind.type_name()))
        };
        // The intrinsic itself can have an overriding @@species getter, or
        // inherit one from %TypedArray%. Read it before choosing the default.
        if matches!(constructor, Value::Undefined) {
            return Ok(None);
        }
        if !constructor.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object or undefined constructor for TypedArraySpeciesCreate".to_string(),
                got: constructor.type_name().to_string(),
            });
        }
        let species = self.species_of_constructor(module, &constructor)?;
        // Node's `Buffer[Symbol.species]` is its internal FastBuffer, so what
        // map, filter and %TypedArray%'s slice and subarray make from a Buffer
        // is a Buffer.
        if matches!(species, Value::Undefined)
            && matches!(&constructor, Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::StandardConstructor
                    && &*builtin.module_specifier == "Buffer")
        {
            return self.buffer_species_result(&args).map(Some);
        }
        if matches!(species, Value::Undefined | Value::Null) || is_own_intrinsic(&species) {
            return Ok(None);
        }
        if !self.is_constructible_value(&species) {
            return Err(InterpreterError::TypeError {
                expected: "constructor @@species for TypedArraySpeciesCreate".to_string(),
                got: species.type_name().to_string(),
            });
        }
        let requested_length = match args.as_slice() {
            [Value::Int(length)] => usize::try_from(*length).ok(),
            _ => None,
        };
        let (result, label) =
            self.with_gc_nested_request(vec![Value::Object(exemplar)], |core| {
                core.invoke_inline_construct_with_labels(Some(module), species, args, None, None)
            })?;
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        let created_view = match &result {
            Value::Object(object_id) => self
                .heap
                .get(object_id.0 as usize)
                .and_then(|object| object.typed_array.as_deref().cloned()),
            _ => None,
        };
        let (Value::Object(created), Some(created_view)) = (result.clone(), created_view) else {
            return Err(InterpreterError::TypeError {
                expected: "typed array from the @@species constructor".to_string(),
                got: result.type_name().to_string(),
            });
        };
        Self::reject_out_of_bounds_typed_array(&created_view, "species construction")?;
        if requested_length.is_some_and(|length| created_view.length < length) {
            return Err(InterpreterError::TypeError {
                expected: format!(
                    "typed array of length {} or more from the @@species constructor",
                    requested_length.unwrap_or_default()
                ),
                got: format!("length {}", created_view.length),
            });
        }
        if created_view.kind.is_bigint() != kind.is_bigint() {
            return Err(InterpreterError::TypeError {
                expected: format!(
                    "{} content from the @@species constructor",
                    if kind.is_bigint() { "BigInt" } else { "Number" }
                ),
                got: created_view.kind.type_name().to_string(),
            });
        }
        Ok(Some(created))
    }

    /// `new FastBuffer(length)` or `new FastBuffer(buffer, offset[, length])`.
    fn buffer_species_result(&mut self, args: &[Value]) -> Result<ObjectId, InterpreterError> {
        let size = |value: &Value| match value {
            Value::Int(number) => usize::try_from(*number).ok(),
            _ => None,
        };
        let (Some(Value::Object(buffer)), Some(offset)) = (args.first(), args.get(1)) else {
            let length = args.first().and_then(size).unwrap_or(0);
            return self.alloc_fresh_buffer_object(length, None, 0);
        };
        let (byte_offset, byte_length, _, bounds) = self.typed_array_view_shape_over(
            TypedArrayKind::Uint8,
            *buffer,
            size(offset).unwrap_or(usize::MAX),
            args.get(2).and_then(size),
        )?;
        let view = self.alloc_buffer_view_object(*buffer, byte_offset, byte_length)?;
        self.register_buffer_view(view, bounds)?;
        Ok(view)
    }

    /// Set(A, index, value) for each value, in order: the elements of a
    /// typed array a @@species constructor returned. The target's bytes
    /// also take the source bytes' IFC label (conservatively, whatever was
    /// copied).
    pub(super) fn typed_array_write_values(
        &mut self,
        target: ObjectId,
        source: ObjectId,
        values: &[Value],
    ) -> Result<(), InterpreterError> {
        for (index, value) in values.iter().enumerate() {
            self.typed_array_indexed_set_property(target, &index.to_string(), value)?;
        }
        self.join_typed_array_source_label(target, source)
    }

    /// `target`'s storage joins the label of `source`'s backing buffer, whose
    /// elements were written to it.
    pub(super) fn join_typed_array_source_label(
        &mut self,
        target: ObjectId,
        source: ObjectId,
    ) -> Result<(), InterpreterError> {
        let label = self
            .array_buffer_id_for_object(source)
            .and_then(|buffer| self.heap.get(buffer.0 as usize))
            .and_then(|object| object.array_buffer.as_deref())
            .map(|backing| backing.label.clone())
            .unwrap_or(Label::Public);
        self.join_binary_storage_label(target, &label)
    }

    pub(super) fn observe_binary_source_object(
        &mut self,
        object_id: ObjectId,
    ) -> Result<(), InterpreterError> {
        let label = self
            .object_mutation_labels
            .get(&object_id)
            .into_iter()
            .chain(self.binary_storage_label_ref(object_id))
            .max()
            .cloned();
        if let Some(label) = label {
            self.json_observe_label(label)?;
        }
        Ok(())
    }

    /// TypedArray slice reads and writes in increasing byte order. For an overlapping
    /// destination to the right, each written byte can become the next
    /// source. The result repeats the original gap. Copy a prefix and double
    /// the initialized region until it covers the destination.
    fn copy_buffer_range(
        &mut self,
        source: ObjectId,
        range: std::ops::Range<usize>,
        target: ObjectId,
        offset: usize,
        overlap: OverlappingCopy,
    ) -> Result<(), InterpreterError> {
        let invalid = || InterpreterError::RangeError {
            message: "Copy range exceeds backing storage".to_string(),
        };
        let end = offset.checked_add(range.len()).ok_or_else(invalid)?;
        self.mutate_heap(|heap| {
            if source != target {
                let (read, write) = heap
                    .distinct_buffer_bytes(source, target)
                    .ok_or_else(invalid)?;
                let src = read.get(range).ok_or_else(invalid)?;
                let dst = write.get_mut(offset..end).ok_or_else(invalid)?;
                dst.copy_from_slice(src);
                return Ok(());
            }
            let bytes = &mut heap
                .get_mut(target.0 as usize)
                .and_then(|object| object.array_buffer.as_deref_mut())
                .ok_or_else(invalid)?
                .bytes;
            if end > bytes.len() || bytes.get(range.clone()).is_none() {
                return Err(invalid());
            }
            if matches!(overlap, OverlappingCopy::Forward)
                && offset > range.start
                && offset < range.end
            {
                let mut next = offset;
                while next < end {
                    let width = (next - range.start).min(end - next);
                    bytes.copy_within(range.start..range.start + width, next);
                    next += width;
                }
            } else {
                bytes.copy_within(range, offset);
            }
            Ok(())
        })
    }

    pub(super) fn copy_typed_array_slice(
        &mut self,
        source: &TypedArrayView,
        start: usize,
        target: &TypedArrayView,
        count: usize,
        custom: bool,
    ) -> Result<(), InterpreterError> {
        if count == 0 {
            // A fresh result always has a single backing initialization,
            // even for an empty slice. Do not touch the source here.
            if !custom {
                self.with_array_buffer_bytes_mut(target.buffer, |_| ())?;
            }
            return Ok(());
        }
        if source.kind == target.kind || (source.kind.is_bigint() && target.kind.is_bigint()) {
            // Preserve NaN payloads, signed zero and the 64-bit residue
            // shared by BigInt64 and BigUint64. No boxed elements or
            // decimal BigInts are materialized.
            let (from, _) =
                Self::typed_array_element_range(source.kind, source.byte_offset, start)?;
            let (_, to) = Self::typed_array_element_range(
                source.kind,
                source.byte_offset,
                start + count - 1,
            )?;
            self.copy_buffer_range(
                source.buffer,
                from..to,
                target.buffer,
                target.byte_offset,
                OverlappingCopy::Forward,
            )?;
        } else {
            // Different Number kinds may also overlap. Read one primitive
            // from the live source immediately before each conversion.
            self.mutate_heap(|heap| {
                let missing = || InterpreterError::TypeError {
                    expected: "live backing stores for a typed array copy".to_string(),
                    got: "missing backing store".to_string(),
                };
                let (read, write) = if source.buffer == target.buffer {
                    let backing = heap
                        .get_mut(target.buffer.0 as usize)
                        .and_then(|object| object.array_buffer.as_deref_mut())
                        .ok_or_else(missing)?;
                    (None, backing.bytes.as_mut_slice())
                } else {
                    let (src, dst) = heap
                        .distinct_buffer_bytes(source.buffer, target.buffer)
                        .ok_or_else(missing)?;
                    (Some(src), dst)
                };
                for index in 0..count {
                    let value = Self::read_typed_array_element_bytes(
                        source,
                        read.unwrap_or(write),
                        start + index,
                    )?;
                    Self::write_typed_array_element_bytes_at_offset(
                        target.kind,
                        target.byte_offset,
                        write,
                        index,
                        &value,
                    )?;
                }
                Ok::<_, InterpreterError>(())
            })?;
        }
        if custom {
            // The species path logically performs one indexed write
            // per element. The bulk mutation accounted for the first.
            self.seed_epoch = self.seed_epoch.wrapping_add(count as u64 - 1);
        }
        Ok(())
    }

    pub(super) fn typed_array_slice(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (source_id, view) = self.typed_array_receiver_view(receiver, "slice")?;
        let mut label = self.join_arg_range_label(args)?;
        if let Some(storage) = self.binary_storage_label_ref(source_id) {
            label = label.join(storage);
        }
        let (start, end) = self.typed_array_method_range(module, args, 0, 1, view.length)?;
        if let Some(callback) = self.pending_hostcall_result_label.as_ref() {
            label = label.join(callback);
        }
        // The requested length is fixed before species construction. The
        // number of elements still available to copy can change afterward.
        let requested = end.saturating_sub(start);
        let count = Value::Int(i64::try_from(requested).unwrap_or(i64::MAX));
        let species = self.typed_array_species_result(module, source_id, view.kind, vec![count])?;
        if let Some(callback) = self.pending_hostcall_result_label.as_ref() {
            label = label.join(callback);
        }
        let result = match species {
            Some(created) => created,
            None => self.alloc_typed_array_with_fresh_buffer(view.kind, requested)?,
        };
        let (_, target) = self.typed_array_receiver_view(Value::Object(result), "slice")?;
        let source = if requested > 0 {
            self.typed_array_receiver_view(Value::Object(source_id), "slice")?
                .1
        } else {
            view
        };
        let available = end.min(source.length).saturating_sub(start);
        // A species getter can change the bytes and their provenance. Admit
        // all label storage before writing into any externally visible view.
        label = label.join(&self.binary_storage_label(source_id));
        if species.is_some() {
            self.join_typed_array_source_label(result, source_id)?;
        }
        self.join_binary_storage_label(result, &label)?;
        self.join_into_pending_hostcall_result_label(Some(label))?;
        self.copy_typed_array_slice(&source, start, &target, available, species.is_some())?;
        Ok(Value::Object(result))
    }

    /// ES2020 24.1.4.3 ArrayBuffer.prototype.slice(start, end): a new
    /// ArrayBuffer holding a copy of the bytes from `start` to `end`
    /// (relative indices clamped to byteLength, as for typed arrays). The new
    /// buffer is charged like the constructor's, and its bytes keep the
    /// source bytes' IFC label.
    /// bd-9vouw.94: the result buffer of ArrayBuffer.prototype.slice through
    /// SpeciesConstructor(O, %ArrayBuffer%) (ES2020 24.1.4.3 steps 15-22).
    /// `None` for %ArrayBuffer% itself. Another species is constructed with
    /// the new length. A TypeError results when that is not an ArrayBuffer,
    /// is the receiver itself, or is shorter than the new length.
    pub(super) fn array_buffer_species_result(
        &mut self,
        module: &Ir3Module,
        source: ObjectId,
        new_length: usize,
        shared: bool,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        let intrinsic = if shared {
            "SharedArrayBuffer"
        } else {
            "ArrayBuffer"
        };
        let constructor_key = RuntimePropertyKey::String(JsString::from("constructor"));
        let constructor = self.proxy_aware_get_runtime_property(
            Some(module),
            source,
            &constructor_key,
            Value::Object(source),
            0,
        )?;
        let is_intrinsic = |value: &Value| {
            matches!(value, Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::StandardConstructor
                    && Self::standard_constructor_name(builtin)
                        .is_ok_and(|name| name == intrinsic))
        };
        if matches!(constructor, Value::Undefined) {
            return Ok(None);
        }
        if !constructor.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object or undefined constructor for ArrayBuffer.prototype.slice"
                    .to_string(),
                got: constructor.type_name().to_string(),
            });
        }
        let species = self.species_of_constructor(module, &constructor)?;
        if matches!(species, Value::Undefined | Value::Null) || is_intrinsic(&species) {
            return Ok(None);
        }
        if !self.is_constructible_value(&species) {
            return Err(InterpreterError::TypeError {
                expected: "constructor @@species for ArrayBuffer.prototype.slice".to_string(),
                got: species.type_name().to_string(),
            });
        }
        let length = Value::Int(i64::try_from(new_length).unwrap_or(i64::MAX));
        let (result, label) = self.with_gc_nested_request(vec![Value::Object(source)], |core| {
            core.invoke_inline_construct_with_labels(
                Some(module),
                species,
                vec![length],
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
        let created = match result {
            Value::Object(object_id)
                if self
                    .heap
                    .get(object_id.0 as usize)
                    .is_some_and(|object| Self::is_plain_buffer(object, shared)) =>
            {
                object_id
            }
            other => {
                return Err(InterpreterError::TypeError {
                    expected: format!("{intrinsic} from the @@species constructor"),
                    got: other.type_name().to_string(),
                });
            }
        };
        if self.buffer_resizability(created)?.1 {
            return Err(InterpreterError::TypeError {
                expected: "an attached ArrayBuffer from the @@species constructor".to_string(),
                got: "a detached ArrayBuffer".to_string(),
            });
        }
        if created == source {
            return Err(InterpreterError::TypeError {
                expected: "a new ArrayBuffer from the @@species constructor".to_string(),
                got: "the receiver itself".to_string(),
            });
        }
        if self.array_buffer_byte_length(created)? < new_length {
            return Err(InterpreterError::TypeError {
                expected: format!("ArrayBuffer of byteLength {new_length} or more"),
                got: format!("byteLength {}", self.array_buffer_byte_length(created)?),
            });
        }
        Ok(Some(created))
    }

    pub(super) fn array_buffer_slice(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
        shared: bool,
    ) -> Result<Value, InterpreterError> {
        let source = self.plain_buffer_receiver(&receiver, shared, "slice")?;
        // ES2024 25.1.6.7 step 4 (bd-9vouw.256).
        if self.buffer_resizability(source)?.1 {
            return Err(InterpreterError::TypeError {
                expected: "an attached ArrayBuffer for ArrayBuffer.prototype.slice".to_string(),
                got: "a detached ArrayBuffer".to_string(),
            });
        }
        let length = self.with_array_buffer_bytes(source, <[u8]>::len)?;
        let mut slice_label = self.join_arg_range_label(args)?;
        let (first, last) = self.typed_array_method_range(module, args, 0, 1, length)?;
        if let Some(range_label) = self.pending_hostcall_result_label.as_ref() {
            slice_label = slice_label.join(range_label);
        }
        let species =
            self.array_buffer_species_result(module, source, last.saturating_sub(first), shared)?;
        if let Some(species_label) = self.pending_hostcall_result_label.as_ref() {
            slice_label = slice_label.join(species_label);
        }
        // ES2024 25.1.6.7 steps 20-23: the species constructor may have
        // detached or shrunk the source; copy what is still there
        // (bd-9vouw.256).
        if self.buffer_resizability(source)?.1 {
            return Err(InterpreterError::TypeError {
                expected: "an attached ArrayBuffer for ArrayBuffer.prototype.slice".to_string(),
                got: "a detached ArrayBuffer".to_string(),
            });
        }
        let end = last.min(self.array_buffer_byte_length(source)?);
        if let Some(source_label) = self
            .heap
            .get(source.0 as usize)
            .and_then(|object| object.array_buffer.as_deref())
            .map(|backing| &backing.label)
        {
            slice_label = slice_label.join(source_label);
        }
        let created = match species {
            Some(created) => created,
            None => self.alloc_buffer_object(last.saturating_sub(first), shared)?,
        };
        // A species result may be visible through another reference. Admit
        // the labels first and leave its suffix unchanged after a shrink.
        self.join_binary_storage_label(created, &slice_label)?;
        self.join_into_pending_hostcall_result_label(Some(slice_label))?;
        self.copy_buffer_range(
            source,
            first.min(end)..end,
            created,
            0,
            OverlappingCopy::Snapshot,
        )?;
        Ok(Value::Object(created))
    }

    /// The receiver of an ArrayBuffer (`shared` false) or SharedArrayBuffer
    /// (`shared` true) prototype method: a buffer of that kind, not a view.
    /// Each kind's methods refuse the other's buffers (ES2020 24.1.4.3 step
    /// 3, 24.2.4.3 step 3).
    pub(super) fn plain_buffer_receiver(
        &self,
        receiver: &Value,
        shared: bool,
        method: &str,
    ) -> Result<ObjectId, InterpreterError> {
        let constructor = if shared {
            "SharedArrayBuffer"
        } else {
            "ArrayBuffer"
        };
        match receiver {
            Value::Object(object_id)
                if self
                    .heap
                    .get(object_id.0 as usize)
                    .is_some_and(|object| Self::is_plain_buffer(object, shared)) =>
            {
                Ok(*object_id)
            }
            other => Err(InterpreterError::TypeError {
                expected: format!("{constructor} receiver for {constructor}.prototype.{method}"),
                got: other.type_name().to_string(),
            }),
        }
    }

    /// An ArrayBuffer (`shared` false) or a SharedArrayBuffer (`shared`
    /// true), not a typed array or DataView over one.
    pub(super) fn is_plain_buffer(object: &HeapObject, shared: bool) -> bool {
        object.array_buffer.is_some()
            && object.typed_array.is_none()
            && object.data_view.is_none()
            && (object.brand() == Some("SharedArrayBuffer")) == shared
    }

    pub(super) fn typed_array_fill(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (target_id, view) = self.typed_array_receiver_view(receiver, "fill")?;
        let mut observed_label = Label::Public;
        // ES2020 22.2.3.8 step 4: ToBigInt or ToNumber of the value, before
        // start and end convert.
        let value = if view.kind.is_bigint() {
            let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
            self.object_to_number_primitive(Some(module), value)?
        } else {
            self.builtin_number_arg(module, args, 0)?
                .unwrap_or(Value::Undefined)
        };
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        let value = self.typed_array_prepare_value(view.kind, value)?;
        let start = self.typed_array_relative_index_arg(module, args, 1, view.length, 0)?;
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        let end = self.typed_array_relative_index_arg(module, args, 2, view.length, view.length)?;
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        if observed_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(observed_label))?;
        }
        // ES2024 23.2.3.9 steps 15-17: the coercions may have resized or
        // detached the buffer (bd-9vouw.256).
        let view = self.typed_array_view_for_object(target_id)?.unwrap_or(view);
        Self::reject_out_of_bounds_typed_array(&view, "fill")?;
        let end = end.min(view.length);
        if start < end {
            self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
                for index in start..end {
                    Self::write_typed_array_element_bytes_at_offset(
                        view.kind,
                        view.byte_offset,
                        bytes,
                        index,
                        &value,
                    )?;
                }
                Ok::<(), InterpreterError>(())
            })??;
        }
        Ok(Value::Object(target_id))
    }

    /// ES2020 22.2.3.19 map / 22.2.3.9 filter: a new typed array of the
    /// receiver's kind holding the callback results (map) or the elements the
    /// callback accepts (filter); the callback sees (element, index, typed
    /// array). 22.2.3.22 reverse and 22.2.3.26 sort reorder the elements in
    /// place and return the receiver. Without a comparator, sort orders
    /// numerically (BigInts by value, -0 before +0, NaN last), not by the
    /// string order Array.prototype.sort uses; a comparator runs over a copy
    /// that is written back, so an abrupt comparator leaves the array intact.
    pub(super) fn typed_array_method(
        &mut self,
        module: &Ir3Module,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (target_id, view) = self.typed_array_receiver_view(receiver, method)?;
        if matches!(method, "sort" | "toSorted") {
            let comparator = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
            if !matches!(comparator, Value::Undefined) && !comparator.is_callable() {
                return Err(self.refused_comparator(&comparator));
            }
        }
        if method == "reverse" {
            // Reordering the backing bytes uses constant space and preserves
            // the exact representation of floating-point NaNs.
            let width = view.kind.element_size();
            self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
                for index in 0..view.length / 2 {
                    let left = view.byte_offset + index * width;
                    let right = view.byte_offset + (view.length - index - 1) * width;
                    for byte in 0..width {
                        bytes.swap(left + byte, right + byte);
                    }
                }
            })?;
            let reverse_label = self.clone_active_execution_context_label()?;
            if reverse_label != Label::Public {
                self.join_written_bytes_label(target_id, &reverse_label)?;
                self.join_into_pending_hostcall_result_label(Some(reverse_label))?;
            }
            return Ok(Value::Object(target_id));
        }
        if method == "toReversed" {
            let created = self.alloc_typed_array_with_fresh_buffer(view.kind, view.length)?;
            for index in 0..view.length {
                let value = self.with_array_buffer_bytes(view.buffer, |bytes| {
                    Self::read_typed_array_element_bytes(&view, bytes, view.length - index - 1)
                })??;
                self.typed_array_indexed_set_property(created, &index.to_string(), &value)?;
            }
            self.join_typed_array_source_label(created, target_id)?;
            return Ok(Value::Object(created));
        }
        // map/filter read the live source for each callback; with converts its
        // operands before reading elements. None needs an eager source copy.
        let values = if matches!(method, "map" | "filter" | "with") {
            Vec::new()
        } else {
            self.typed_array_values_in_range(&view, 0, view.length)?
        };
        let mut retained = Self::estimate_value_vec_bytes(&values).saturating_add(
            ((values.capacity() - values.len()) as u64)
                .saturating_mul(std::mem::size_of::<Value>() as u64),
        );
        self.json_reserve_temporary(retained)?;
        let outcome = (|| {
            let reordered = match method {
                "map" | "filter" => {
                    let callback = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                    if !callback.is_callable() {
                        return Err(InterpreterError::type_error(format!(
                            "{} is not a function",
                            self.value_in_message(Some(module), &callback)
                        )));
                    }
                    let this_arg = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                    let len = view.length;
                    if method == "map" {
                        let mut mapped_label = self
                            .join_arg_range_label(args)?
                            .join(&self.binary_storage_label(target_id));
                        // ES2024 23.2.3.22: the result exists before the
                        // callbacks run (step 4). Each step reads O[k] when it
                        // runs (undefined once a resize left k out of bounds)
                        // and Sets the result's element, converting the mapped
                        // value then (steps 6.b-6.d).
                        let length = Value::Int(i64::try_from(len).unwrap_or(i64::MAX));
                        let species = self.typed_array_species_result(
                            module,
                            target_id,
                            view.kind,
                            vec![length],
                        )?;
                        if let Some(callback_label) = self.pending_hostcall_result_label.as_ref() {
                            mapped_label = mapped_label.join(callback_label);
                        }
                        let created = match species {
                            Some(created) => created,
                            None => self.alloc_typed_array_with_fresh_buffer(view.kind, len)?,
                        };
                        // A species constructor may return another element type.
                        let created_kind = self
                            .typed_array_view_for_object(created)?
                            .map_or(view.kind, |created_view| created_view.kind);
                        for index in 0..len {
                            let element = self
                                .array_loop_element(Some(module), target_id, index, true)?
                                .unwrap_or(Value::Undefined);
                            if let Some(storage) = self.binary_storage_label_ref(target_id) {
                                mapped_label = mapped_label.join(storage);
                            }
                            // Set converts the mapped value (its valueOf runs)
                            // before the next callback.
                            let converted = self.with_gc_nested_request(
                                vec![Value::Object(created)],
                                |core| {
                                    let mapped = core.invoke_array_callback(
                                        Some(module),
                                        &callback,
                                        this_arg.clone(),
                                        element,
                                        index,
                                        target_id,
                                    )?;
                                    if let Some(callback_label) =
                                        core.pending_hostcall_result_label.as_ref()
                                    {
                                        mapped_label = mapped_label.join(callback_label);
                                    }
                                    core.typed_array_element_value(
                                        Some(module),
                                        created_kind,
                                        mapped,
                                    )
                                },
                            )?;
                            if let Some(callback_label) =
                                self.pending_hostcall_result_label.as_ref()
                            {
                                mapped_label = mapped_label.join(callback_label);
                            }
                            self.typed_array_indexed_set_property(
                                created,
                                &index.to_string(),
                                &converted,
                            )?;
                            if species.is_some() && mapped_label != Label::Public {
                                self.join_binary_storage_label(created, &mapped_label)?;
                            }
                        }
                        self.join_binary_storage_label(created, &mapped_label)?;
                        self.join_into_pending_hostcall_result_label(Some(mapped_label))?;
                        return Ok(Value::Object(created));
                    }
                    // ES2024 23.2.3.10: each step reads O[k] when it runs; the
                    // kept values go to a result created after the callbacks
                    // (step 9).
                    let mut filtered_label = self
                        .join_arg_range_label(args)?
                        .join(&self.binary_storage_label(target_id));
                    let mut kept = Vec::new();
                    for index in 0..len {
                        let element = self
                            .array_loop_element(Some(module), target_id, index, true)?
                            .unwrap_or(Value::Undefined);
                        if let Some(storage) = self.binary_storage_label_ref(target_id) {
                            filtered_label = filtered_label.join(storage);
                        }
                        let selected = self.invoke_array_callback(
                            Some(module),
                            &callback,
                            this_arg.clone(),
                            element.clone(),
                            index,
                            target_id,
                        )?;
                        if let Some(callback_label) = self.pending_hostcall_result_label.as_ref() {
                            filtered_label = filtered_label.join(callback_label);
                        }
                        if selected.is_truthy() {
                            let required = kept.len().saturating_add(1);
                            StringOutputBuffer::grow_vec(
                                self,
                                &mut kept,
                                required,
                                len,
                                &mut retained,
                            )?;
                            StringOutputBuffer::reserve(
                                self,
                                &mut retained,
                                Self::estimate_value_bytes(&element),
                            )?;
                            kept.push(element);
                        }
                    }
                    let length = Value::Int(i64::try_from(kept.len()).unwrap_or(i64::MAX));
                    let created = match self.typed_array_species_result(
                        module,
                        target_id,
                        view.kind,
                        vec![length],
                    )? {
                        Some(created) => {
                            self.typed_array_write_values(created, target_id, &kept)?;
                            created
                        }
                        None => self.alloc_typed_array_from_values(view.kind, &kept)?,
                    };
                    if let Some(callback_label) = self.pending_hostcall_result_label.as_ref() {
                        filtered_label = filtered_label.join(callback_label);
                    }
                    self.join_binary_storage_label(created, &filtered_label)?;
                    self.join_into_pending_hostcall_result_label(Some(filtered_label))?;
                    return Ok(Value::Object(created));
                }
                "sort" => {
                    let mut sort_label = self
                        .join_arg_range_label(args)?
                        .join(&self.binary_storage_label(target_id));
                    let sorted =
                        self.typed_array_sorted_values(module, args, values, &sort_label)?;
                    if let Some(callback_label) = self.pending_hostcall_result_label.as_ref() {
                        sort_label = sort_label.join(callback_label);
                    }
                    (sorted, sort_label)
                }
                // ES2023 23.2.3.32 toReversed and 23.2.3.33 toSorted: the
                // reordered elements in a new array of the receiver's type
                // (TypedArrayCreateSameType, never the species), the receiver
                // unchanged (bd-9vouw.258).
                "toSorted" => {
                    let mut label = self
                        .join_arg_range_label(args)?
                        .join(&self.binary_storage_label(target_id));
                    let values = self.typed_array_sorted_values(module, args, values, &label)?;
                    if let Some(callback_label) = self.pending_hostcall_result_label.as_ref() {
                        label = label.join(callback_label);
                    }
                    let created = self.alloc_typed_array_from_values(view.kind, &values)?;
                    self.join_binary_storage_label(created, &label)?;
                    self.join_into_pending_hostcall_result_label(Some(label))?;
                    return Ok(Value::Object(created));
                }
                "with" => return self.typed_array_with(module, target_id, &view, args),
                other => {
                    return Err(InterpreterError::TypeError {
                        expected: "TypedArray.prototype method".to_string(),
                        got: other.to_string(),
                    });
                }
            };
            let (reordered, sort_label) = reordered;
            // A comparator may have shrunk the buffer: a write past the current
            // length is a no-op Set (bd-9vouw.256).
            let view = self.typed_array_view_for_object(target_id)?.unwrap_or(view);
            let reordered = &reordered[..reordered.len().min(view.length)];
            self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
                for (index, value) in reordered.iter().enumerate() {
                    Self::write_typed_array_element_bytes_at_offset(
                        view.kind,
                        view.byte_offset,
                        bytes,
                        index,
                        value,
                    )?;
                }
                Ok::<(), InterpreterError>(())
            })??;
            if sort_label != Label::Public {
                self.join_written_bytes_label(target_id, &sort_label)?;
                self.join_into_pending_hostcall_result_label(Some(sort_label))?;
            }
            Ok(Value::Object(target_id))
        })();
        self.json_release_temporary(retained);
        outcome
    }

    /// `values` sorted for %TypedArray%.prototype.sort / toSorted: by the
    /// comparator argument, or numerically without one.
    pub(super) fn typed_array_sorted_values(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        mut values: Vec<Value>,
        context_label: &Label,
    ) -> Result<Vec<Value>, InterpreterError> {
        let comparator = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if matches!(comparator, Value::Undefined) {
            // Rust's stable sort may allocate a scratch array. Its capacity
            // remains part of this operation's peak, alongside the admitted
            // input carrier owned by typed_array_method.
            let scratch = (values.len() as u64).saturating_mul(std::mem::size_of::<Value>() as u64);
            self.json_reserve_temporary(scratch)?;
            values.sort_by(Self::typed_array_default_order);
            self.json_release_temporary(scratch);
            Ok(values)
        } else if comparator.is_callable() {
            self.merge_sort_with_comparator(module, &comparator, values, context_label)
        } else {
            Err(self.refused_comparator(&comparator))
        }
    }

    /// ES2023 23.2.3.36 %TypedArray%.prototype.with(index, value): a copy
    /// with one element replaced. The index is relative to the end when
    /// negative, the value converts (ToNumber or ToBigInt) before the
    /// index is checked against the current length (a RangeError past it),
    /// and the other elements are read after that conversion
    /// (bd-9vouw.258).
    pub(super) fn typed_array_with(
        &mut self,
        module: &Ir3Module,
        target_id: ObjectId,
        view: &TypedArrayView,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let len = view.length;
        let mut label = self
            .join_arg_range_label(args)?
            .join(&self.binary_storage_label(target_id));
        let relative = match self.builtin_number_arg(module, args, 0)? {
            Some(index) => Self::value_as_integer(&index) as f64,
            None => 0.0,
        };
        if let Some(callback_label) = self.pending_hostcall_result_label.as_ref() {
            label = label.join(callback_label);
        }
        let actual = if relative < 0.0 {
            len as f64 + relative
        } else {
            relative
        };
        let value = if view.kind.is_bigint() {
            let value = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
            self.object_to_number_primitive(Some(module), value)?
        } else {
            self.builtin_number_arg(module, args, 1)?
                .unwrap_or(Value::Undefined)
        };
        if let Some(callback_label) = self.pending_hostcall_result_label.as_ref() {
            label = label.join(callback_label);
        }
        let value = self.typed_array_prepare_value(view.kind, value)?;
        let current = self
            .typed_array_view_for_object(target_id)?
            .unwrap_or_else(|| view.clone());
        let in_bounds = !current.bounds.is_some_and(|bounds| bounds.out_of_bounds);
        if !in_bounds || actual < 0.0 || actual >= current.length as f64 {
            return Err(InterpreterError::RangeError {
                message: "Invalid typed array index".to_string(),
            });
        }
        if let Some(storage) = self.binary_storage_label_ref(target_id) {
            label = label.join(storage);
        }
        let actual = actual as usize;
        let created = self.alloc_typed_array_with_fresh_buffer(view.kind, len)?;
        for index in 0..len {
            let element = if index == actual {
                value.clone()
            } else if index < current.length {
                self.with_array_buffer_bytes(current.buffer, |bytes| {
                    Self::read_typed_array_element_bytes(&current, bytes, index)
                })??
            } else {
                Value::Undefined
            };
            let element = self.typed_array_prepare_value(view.kind, element)?;
            self.typed_array_indexed_set_property(created, &index.to_string(), &element)?;
        }
        self.join_binary_storage_label(created, &label)?;
        self.join_into_pending_hostcall_result_label(Some(label))?;
        Ok(Value::Object(created))
    }

    /// ES2020 22.2.3.26 step 2 (TypedArray SortCompare without a comparator).
    pub(super) fn typed_array_default_order(left: &Value, right: &Value) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        if let (Value::BigInt(x), Value::BigInt(y)) = (left, right) {
            return bigint_ops::compare(x, y);
        }
        let number = |value: &Value| Self::coerce_to_float(value).unwrap_or(f64::NAN);
        let (x, y) = (number(left), number(right));
        match (x.is_nan(), y.is_nan()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => x.total_cmp(&y),
        }
    }

    pub(super) fn typed_array_copy_within(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (target_id, view) = self.typed_array_receiver_view(receiver, "copyWithin")?;
        let mut observed_label = Label::Public;
        let to = self.typed_array_relative_index_arg(module, args, 0, view.length, 0)?;
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        let from = self.typed_array_relative_index_arg(module, args, 1, view.length, 0)?;
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        let end = self.typed_array_relative_index_arg(module, args, 2, view.length, view.length)?;
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        if observed_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(observed_label))?;
        }
        let mut count = end.saturating_sub(from).min(view.length.saturating_sub(to));
        if count > 0 {
            // ES2024 23.2.3.6 step 17: after the coercions, the current
            // length bounds the copy (bd-9vouw.256).
            let view = self
                .typed_array_view_for_object(target_id)?
                .unwrap_or_else(|| view.clone());
            Self::reject_out_of_bounds_typed_array(&view, "copyWithin")?;
            count = count
                .min(view.length.saturating_sub(from))
                .min(view.length.saturating_sub(to));
        }
        if count > 0 {
            // copyWithin is a memmove of the representation, including
            // overlapping ranges. No boxed Value carrier is needed.
            let width = view.kind.element_size();
            let source = view.byte_offset + from * width;
            let destination = view.byte_offset + to * width;
            let byte_count = count * width;
            self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
                bytes.copy_within(source..source + byte_count, destination);
            })?;
        }
        Ok(Value::Object(target_id))
    }

    pub(super) fn typed_array_iterator_for_receiver(
        &mut self,
        receiver: Value,
        kind: &'static str,
    ) -> Result<Value, InterpreterError> {
        let (object_id, view) = self.typed_array_receiver_view(receiver, kind)?;
        let kind_name = kind;
        let kind = match kind {
            "entries" => RuntimeTypedArrayIteratorKind::Entries,
            "keys" => RuntimeTypedArrayIteratorKind::Keys,
            "values" => RuntimeTypedArrayIteratorKind::Values,
            _ => {
                return Err(InterpreterError::TypeError {
                    expected: "typed-array iterator kind".to_string(),
                    got: kind.to_string(),
                });
            }
        };
        let trace_index = self.start_iteration_trace(IterationKind::ForOf, || {
            format!("typed_array_iterator:{kind_name}|{}", object_id.0)
        });
        if self.iteration_traced(trace_index) {
            let iterable_ref = self.iteration_ref_for_object(object_id);
            self.record_iteration_event(trace_index, |record_id, step_index| {
                make_get_iterator_event(
                    record_id,
                    step_index,
                    IteratorSymbolKind::Iterator,
                    iterable_ref,
                )
            });
        }
        let handle =
            self.alloc_iterator(RuntimeIteratorState::ForOf(Box::new(RuntimeForOfState {
                values: Vec::new(),
                next_index: 0,
                array: None,
                typed_array: Some(RuntimeTypedArrayIterator {
                    view,
                    kind,
                    object: object_id,
                }),
                collection: None,
                is_string: false,
                iterator_receiver: None,
                next_method: None,
                timers_interval: None,
                done: false,
                closed: false,
                return_called: false,
                trace_index,
            })))?;
        Ok(Value::Iterator(handle))
    }

    pub(super) fn is_buffer_object(&self, object_id: ObjectId) -> bool {
        self.heap.get(object_id.0 as usize).is_some_and(|object| {
            object
                .typed_array
                .as_ref()
                .is_some_and(|view| view.kind == TypedArrayKind::Uint8 && view.is_buffer)
        })
    }

    pub(super) fn buffer_receiver_view(
        &self,
        receiver: Value,
        method_name: &str,
    ) -> Result<(ObjectId, TypedArrayView), InterpreterError> {
        let (object_id, view) = self.typed_array_receiver_view(receiver, method_name)?;
        if view.kind != TypedArrayKind::Uint8 || !self.is_buffer_object(object_id) {
            return Err(InterpreterError::TypeError {
                expected: format!("Buffer receiver for Buffer.prototype.{method_name}"),
                got: view.kind.type_name().to_string(),
            });
        }
        Ok((object_id, view))
    }

    pub(super) fn authenticated_buffer_backing_label(
        &self,
        object_id: ObjectId,
        simultaneous_clones: u64,
    ) -> Result<Label, InterpreterError> {
        let label = self.binary_storage_label_ref(object_id).ok_or_else(|| {
            InterpreterError::InternalError {
                details: format!(
                    "private-branded Buffer object {} has no live ArrayBuffer backing",
                    object_id.0
                ),
            }
        })?;
        self.check_temporary_memory_budget(
            Self::estimate_label_bytes(label).saturating_mul(simultaneous_clones),
        )?;
        Ok(label.clone())
    }

    pub(super) fn rollback_buffer_object_error_publication(
        &mut self,
        heap_checkpoint: usize,
        memory_checkpoint: u64,
        error_prototype_existed: bool,
        type_error_prototype_existed: bool,
        range_error_prototype_existed: bool,
    ) {
        self.pending_exception = None;
        self.pending_exception_label = Label::Public;
        self.rollback_heap_to_len(heap_checkpoint);
        let remove_error =
            !error_prototype_existed && self.builtin_prototypes.contains_key("Error");
        let remove_type_error =
            !type_error_prototype_existed && self.builtin_prototypes.contains_key("TypeError");
        let remove_range_error =
            !range_error_prototype_existed && self.builtin_prototypes.contains_key("RangeError");
        if remove_error || remove_type_error || remove_range_error {
            self.mutate_builtin_prototypes(|prototypes| {
                if remove_error {
                    prototypes.remove("Error");
                }
                if remove_type_error {
                    prototypes.remove("TypeError");
                }
                if remove_range_error {
                    prototypes.remove("RangeError");
                }
            });
        }
        self.estimated_memory_bytes = memory_checkpoint;
    }

    /// Dispatch one source-authenticated Buffer instance observation.
    ///
    /// Lowering's finite-use proof is not trusted here: slot zero must still
    /// resolve to the interpreter's private Buffer brand and a live backing
    /// store. The backing label is published separately because ordinary
    /// HostCall execution joins register labels but cannot see hidden binary
    /// storage provenance.
    pub(super) fn buffer_object_hostcall(
        &mut self,
        module: Option<&Ir3Module>,
        capability: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if self.pending_exception.is_some() || self.pending_exception_label != Label::Public {
            return Err(InterpreterError::InternalError {
                details: "Buffer object HostCall entered with a stale pending exception"
                    .to_string(),
            });
        }
        if args.count == 0 {
            return Err(InterpreterError::TypeError {
                expected: "authenticated Buffer receiver in argument slot zero".to_string(),
                got: "missing receiver".to_string(),
            });
        }
        let receiver = self.read_reg(args.start)?;
        let method_name = match capability {
            "builtin:BufferObjectToString" => "toString",
            "builtin:BufferObjectReadUInt32LE" => "readUInt32LE",
            // bd-dign3 follow-up: the runtime equals implementation predates
            // this route; only the static capability string was missing.
            "builtin:BufferObjectEquals" => "equals",
            _ => {
                return Err(InterpreterError::InternalError {
                    details: format!(
                        "unsupported authenticated Buffer object capability {capability}"
                    ),
                });
            }
        };
        let (object_id, _) = self.buffer_receiver_view(receiver.clone(), method_name)?;
        if self.binary_storage_label_ref(object_id).is_none() {
            return Err(InterpreterError::InternalError {
                details: format!(
                    "private-branded Buffer object {} has no live ArrayBuffer backing",
                    object_id.0
                ),
            });
        }
        let method_start =
            args.start
                .checked_add(1)
                .ok_or_else(|| InterpreterError::InternalError {
                    details: "Buffer object method argument range overflows register space"
                        .to_string(),
                })?;
        let method_args = RegRange {
            start: method_start,
            count: args.count - 1,
        };
        let heap_checkpoint = self.heap.len();
        let memory_checkpoint = self.estimated_memory_bytes;
        let error_prototype_existed = self.builtin_prototypes.contains_key("Error");
        let type_error_prototype_existed = self.builtin_prototypes.contains_key("TypeError");
        let range_error_prototype_existed = self.builtin_prototypes.contains_key("RangeError");
        let outcome = match capability {
            "builtin:BufferObjectToString" => self.buffer_to_string(module, receiver, method_args),
            "builtin:BufferObjectReadUInt32LE" => {
                self.buffer_read_integer(receiver, method_args, BufferIntegerKind::UInt32, true)
            }
            "builtin:BufferObjectEquals" => self.buffer_equals(receiver, method_args),
            _ => unreachable!("authenticated Buffer capability matched above"),
        };
        match outcome {
            Ok(value) => {
                let backing_label = match self.authenticated_buffer_backing_label(object_id, 1) {
                    Ok(label) => label,
                    Err(resource_error) => {
                        self.rollback_buffer_object_error_publication(
                            heap_checkpoint,
                            memory_checkpoint,
                            error_prototype_existed,
                            type_error_prototype_existed,
                            range_error_prototype_existed,
                        );
                        return Err(resource_error);
                    }
                };
                if let Err(resource_error) =
                    self.join_into_pending_hostcall_result_label(Some(backing_label))
                {
                    self.rollback_buffer_object_error_publication(
                        heap_checkpoint,
                        memory_checkpoint,
                        error_prototype_existed,
                        type_error_prototype_existed,
                        range_error_prototype_existed,
                    );
                    return Err(resource_error);
                }
                Ok(value)
            }
            Err(error @ InterpreterError::UncaughtException { .. }) => {
                let backing_label = match self.authenticated_buffer_backing_label(object_id, 2) {
                    Ok(label) => label,
                    Err(resource_error) => {
                        self.rollback_buffer_object_error_publication(
                            heap_checkpoint,
                            memory_checkpoint,
                            error_prototype_existed,
                            type_error_prototype_existed,
                            range_error_prototype_existed,
                        );
                        return Err(resource_error);
                    }
                };
                if let Err(resource_error) = self.join_pending_exception_label(&backing_label) {
                    self.rollback_buffer_object_error_publication(
                        heap_checkpoint,
                        memory_checkpoint,
                        error_prototype_existed,
                        type_error_prototype_existed,
                        range_error_prototype_existed,
                    );
                    return Err(resource_error);
                }
                Err(error)
            }
            Err(error) if Self::js_catchable_error_name(&error).is_some() => {
                let backing_label = match self.authenticated_buffer_backing_label(object_id, 1) {
                    Ok(label) => label,
                    Err(resource_error) => {
                        self.rollback_buffer_object_error_publication(
                            heap_checkpoint,
                            memory_checkpoint,
                            error_prototype_existed,
                            type_error_prototype_existed,
                            range_error_prototype_existed,
                        );
                        return Err(resource_error);
                    }
                };
                if let Err(resource_error) =
                    self.join_into_pending_hostcall_result_label(Some(backing_label))
                {
                    self.rollback_buffer_object_error_publication(
                        heap_checkpoint,
                        memory_checkpoint,
                        error_prototype_existed,
                        type_error_prototype_existed,
                        range_error_prototype_existed,
                    );
                    return Err(resource_error);
                }
                Err(error)
            }
            Err(error) => {
                self.rollback_buffer_object_error_publication(
                    heap_checkpoint,
                    memory_checkpoint,
                    error_prototype_existed,
                    type_error_prototype_existed,
                    range_error_prototype_existed,
                );
                Err(error)
            }
        }
    }

    pub(super) fn typed_array_view_bytes<'a>(
        &'a self,
        view: &TypedArrayView,
    ) -> Result<&'a [u8], InterpreterError> {
        if view.kind != TypedArrayKind::Uint8 {
            return Err(InterpreterError::TypeError {
                expected: "Uint8Array-backed byte view".to_string(),
                got: view.kind.type_name().to_string(),
            });
        }
        let end = view
            .byte_offset
            .checked_add(view.byte_length)
            .ok_or_else(|| InterpreterError::RangeError {
                message: "Buffer byte range overflows host address space".to_string(),
            })?;
        let object = self
            .heap
            .get(view.buffer.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: view.buffer.0 })?;
        let backing = object
            .array_buffer
            .as_ref()
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "ArrayBuffer backing".to_string(),
                got: "ordinary object".to_string(),
            })?;
        backing
            .bytes
            .get(view.byte_offset..end)
            .ok_or_else(|| InterpreterError::RangeError {
                message: format!(
                    "Buffer byte range {}..{end} exceeds backing length",
                    view.byte_offset
                ),
            })
    }

    pub(super) fn buffer_like_view(
        &self,
        value: &Value,
    ) -> Result<TypedArrayView, InterpreterError> {
        let Value::Object(object_id) = value else {
            return Err(InterpreterError::TypeError {
                expected: "Buffer or Uint8Array".to_string(),
                got: value.type_name().to_string(),
            });
        };
        let view = self
            .typed_array_view_for_object(*object_id)?
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "Buffer or Uint8Array".to_string(),
                got: "ordinary object".to_string(),
            })?;
        if view.kind != TypedArrayKind::Uint8 {
            return Err(InterpreterError::TypeError {
                expected: "Buffer or Uint8Array".to_string(),
                got: view.kind.type_name().to_string(),
            });
        }
        Ok(view)
    }

    pub(super) fn bytes_for_typed_array_view(
        &self,
        view: &TypedArrayView,
    ) -> Result<Vec<u8>, InterpreterError> {
        let bytes = self.typed_array_view_bytes(view)?;
        let temporary_bytes =
            u64::try_from(bytes.len()).map_err(|_| InterpreterError::RangeError {
                message: "Buffer temporary copy exceeds memory accounting range".to_string(),
            })?;
        self.check_temporary_memory_budget(temporary_bytes)?;
        Ok(bytes.to_vec())
    }

    pub(super) fn bytes_for_buffer_like(&self, value: &Value) -> Result<Vec<u8>, InterpreterError> {
        let view = self.buffer_like_view(value)?;
        self.bytes_for_typed_array_view(&view)
    }

    pub(super) fn crypto_binary_view_range(
        &self,
        value: &Value,
        allow_array_buffer: bool,
    ) -> Result<(ObjectId, usize, usize), InterpreterError> {
        let Value::Object(object_id) = value else {
            return Err(InterpreterError::TypeError {
                expected: "ArrayBuffer or an ArrayBuffer view".to_string(),
                got: value.type_name().to_string(),
            });
        };
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        let (buffer, byte_offset, byte_length) = if let Some(view) = &object.typed_array {
            (view.buffer, view.byte_offset, view.byte_length)
        } else if let Some(view) = &object.data_view {
            (view.buffer, view.byte_offset, view.byte_length)
        } else if allow_array_buffer && let Some(backing) = &object.array_buffer {
            (*object_id, 0, backing.bytes.len())
        } else {
            return Err(InterpreterError::TypeError {
                expected: if allow_array_buffer {
                    "ArrayBuffer or an ArrayBuffer view".to_string()
                } else {
                    "ArrayBuffer view".to_string()
                },
                got: "ordinary object".to_string(),
            });
        };
        let end =
            byte_offset
                .checked_add(byte_length)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "crypto binary view range overflows host address space".to_string(),
                })?;
        self.with_array_buffer_bytes(buffer, |bytes| {
            if end <= bytes.len() {
                Ok(())
            } else {
                Err(InterpreterError::RangeError {
                    message: format!(
                        "crypto binary view range {byte_offset}..{end} exceeds backing length {}",
                        bytes.len()
                    ),
                })
            }
        })??;
        Ok((buffer, byte_offset, byte_length))
    }

    pub(super) fn copy_crypto_binary_view_range(
        &self,
        buffer: ObjectId,
        byte_offset: usize,
        byte_length: usize,
    ) -> Result<Vec<u8>, InterpreterError> {
        let end =
            byte_offset
                .checked_add(byte_length)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "crypto binary view range overflows host address space".to_string(),
                })?;
        self.with_array_buffer_bytes(buffer, |bytes| {
            bytes
                .get(byte_offset..end)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: format!(
                        "crypto binary view range {byte_offset}..{end} exceeds backing length {}",
                        bytes.len()
                    ),
                })
        })?
    }

    pub(super) fn crypto_binary_view_bytes_with_mode(
        &self,
        value: &Value,
        allow_array_buffer: bool,
    ) -> Result<Vec<u8>, InterpreterError> {
        let (buffer, byte_offset, byte_length) =
            self.crypto_binary_view_range(value, allow_array_buffer)?;
        self.check_temporary_memory_budget(u64::try_from(byte_length).unwrap_or(u64::MAX))?;
        self.copy_crypto_binary_view_range(buffer, byte_offset, byte_length)
    }

    /// Build and arm a catchable Node-style Buffer error carrying an own
    /// `code` property. Buffer's public API distinguishes several validation
    /// failures by code even when they share the same JavaScript error class.
    pub(super) fn throw_buffer_node_error(
        &mut self,
        name: &str,
        code: &str,
        message: String,
    ) -> InterpreterError {
        let thrown = match self.construct_buffer_node_error(name, code, message) {
            Ok(value) => value,
            Err(err) => return err,
        };
        self.pending_exception = Some(thrown.clone());
        self.pending_exception_label = Label::Public;
        InterpreterError::UncaughtException {
            value: self.uncaught_exception_description(&thrown),
        }
    }

    /// `EventEmitter.call(object, options)`, as a constructor written without
    /// `class` calls its parent. The listeners of an object are kept from its
    /// first `on`, so there is nothing to prepare. It returns nothing:
    /// `_this = EventEmitter.call(this) || this`, which Babel writes for a
    /// class, goes on with whatever object it gets.
    pub(super) fn initialize_event_emitter(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        receiver: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        match receiver.unwrap_or(Value::Undefined) {
            nullish @ (Value::Undefined | Value::Null) => Err(InterpreterError::type_error(
                format!("Cannot read properties of {nullish} (reading '_events')"),
            )),
            object if object.is_object_like() => {
                self.check_event_emitter_options(Some(module), args)?;
                Ok(Value::Undefined)
            }
            primitive => Err(InterpreterError::type_error(format!(
                "Cannot create property '_events' on {} '{}'",
                primitive.type_name(),
                self.value_to_string(&primitive)
            ))),
        }
    }

    /// `options.captureRejections` of a new emitter may be missing or falsy,
    /// and is a boolean otherwise. Whether this throws depends on the value.
    pub(super) fn check_event_emitter_options(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<(), InterpreterError> {
        let options = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let Some(module) = module.filter(|_| options.is_object_like()) else {
            return Ok(());
        };
        let key = RuntimePropertyKey::String(JsString::from("captureRejections"));
        let observation = self.begin_property_observation([])?;
        let read = self.get_v(module, &options, &key);
        let read = self.finish_property_read_observation(observation, read);
        if let Some(label) = self.take_pending_hostcall_result_label() {
            self.raise_run_label(&label)?;
        }
        let value = read?;
        if matches!(value, Value::Bool(_)) || !value.is_truthy() {
            return Ok(());
        }
        let received = self.node_received_description(&value);
        Err(self.throw_buffer_node_error(
            "TypeError",
            "ERR_INVALID_ARG_TYPE",
            format!(
                "The \"options.captureRejections\" property must be of type boolean. \
                 Received {received}"
            ),
        ))
    }

    /// The listener of `on`, `once`, `off` and the like: Node refuses
    /// anything but a function, before it looks at the event name.
    pub(super) fn event_listener_arg(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let listener = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        if listener.is_callable() {
            return Ok(listener);
        }
        let received = self.node_received_description_in(module, &listener);
        Err(self.throw_buffer_node_error(
            "TypeError",
            "ERR_INVALID_ARG_TYPE",
            format!("The \"listener\" argument must be of type function. Received {received}"),
        ))
    }

    pub(super) fn construct_buffer_node_error(
        &mut self,
        name: &str,
        code: &str,
        message: String,
    ) -> Result<Value, InterpreterError> {
        let prototype = self.ensure_builtin_prototype(name)?;
        let error_id = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(error_id, name, message)?;
        self.set_object_property(error_id, "code".to_string(), Value::str(code))?;
        Ok(Value::Object(error_id))
    }

    /// bd-9vouw.96: `btoa`/`atob` (the HTML Standard's base64 pair, Node
    /// globals) and ES2020 B.2.1 `escape`/`unescape`, over the argument's
    /// UTF-16 code units. The argument converts as a template substitution
    /// does in Node (`${input}`), so a Symbol is a TypeError, and btoa/atob
    /// without one throw Node's ERR_MISSING_ARGS TypeError.
    pub(super) fn string_codec_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        capability: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if args.count == 0 && matches!(capability, "builtin:Btoa" | "builtin:Atob") {
            return Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_MISSING_ARGS",
                "The \"input\" argument must be specified".to_string(),
            ));
        }
        if matches!(self.builtin_arg(args, 0)?, Some(Value::Symbol(_))) {
            return Err(InterpreterError::TypeError {
                expected: "a value convertible to a string".to_string(),
                got: "Symbol".to_string(),
            });
        }
        let units: Vec<u16> = if args.count == 0 {
            "undefined".encode_utf16().collect()
        } else {
            match self.primitive_conversion_builtin(module, args, PrimitiveConversion::String)? {
                Value::Str(text) => text.code_units_vec(),
                other => {
                    return Err(InterpreterError::TypeError {
                        expected: "string conversion result".to_string(),
                        got: other.type_name().to_string(),
                    });
                }
            }
        };
        let result = match capability {
            "builtin:Btoa" => match base64_encode_latin1(&units) {
                Some(encoded) => encoded,
                None => return Err(self.throw_invalid_character_error("Invalid character")),
            },
            "builtin:Atob" => match forgiving_base64_decode(&units) {
                Ok(decoded) => decoded,
                Err(message) => return Err(self.throw_invalid_character_error(message)),
            },
            "builtin:Escape" => escape_code_units(&units),
            _ => unescape_code_units(&units),
        };
        Ok(Value::Str(JsString::from_code_units(&result)))
    }

    /// Node throws a DOMException named InvalidCharacterError (legacy code
    /// 5) from btoa/atob. This engine has no DOMException, so the thrown
    /// value is an Error with that `name`, Node's message and `code` 5.
    pub(super) fn throw_invalid_character_error(&mut self, message: &str) -> InterpreterError {
        let thrown = (|| -> Result<Value, InterpreterError> {
            let prototype = self.ensure_builtin_prototype("Error")?;
            let error_id = self.alloc_object_with_prototype(Some(prototype))?;
            self.initialize_error_like_object(
                error_id,
                "InvalidCharacterError",
                message.to_string(),
            )?;
            self.set_object_property(error_id, "code".to_string(), Value::Int(5))?;
            Ok(Value::Object(error_id))
        })();
        let thrown = match thrown {
            Ok(value) => value,
            Err(err) => return err,
        };
        self.pending_exception = Some(thrown.clone());
        self.pending_exception_label = Label::Public;
        InterpreterError::UncaughtException {
            value: self.uncaught_exception_description(&thrown),
        }
    }

    pub(super) fn check_buffer_temporary_bytes(
        &self,
        bytes: usize,
    ) -> Result<(), InterpreterError> {
        let bytes = u64::try_from(bytes).map_err(|_| InterpreterError::RangeError {
            message: "Buffer temporary allocation exceeds memory accounting range".to_string(),
        })?;
        self.check_temporary_memory_budget(bytes)
    }

    pub(super) fn decode_buffer_string(
        &self,
        text: &JsString,
        encoding: &str,
    ) -> Result<Vec<u8>, InterpreterError> {
        match encoding {
            "utf8" | "utf-8" => {
                self.check_buffer_temporary_bytes(text.len())?;
                Ok(text.as_bytes().to_vec())
            }
            "ascii" | "latin1" | "binary" => {
                let code_units = text.utf16_len();
                self.check_buffer_temporary_bytes(code_units)?;
                Ok(text
                    .encode_utf16()
                    .map(|unit| unit.to_le_bytes()[0])
                    .collect())
            }
            "ucs2" | "ucs-2" | "utf16le" | "utf-16le" => {
                let byte_length = text.utf16_len().checked_mul(2).ok_or_else(|| {
                    InterpreterError::RangeError {
                        message: "UTF-16LE Buffer input size overflows host address space"
                            .to_string(),
                    }
                })?;
                self.check_buffer_temporary_bytes(byte_length)?;
                let mut decoded = Vec::with_capacity(byte_length);
                for unit in text.encode_utf16() {
                    decoded.extend_from_slice(&unit.to_le_bytes());
                }
                Ok(decoded)
            }
            "hex" => {
                self.check_buffer_temporary_bytes(text.utf16_len() / 2)?;
                Ok(uint8_codec::buffer_hex(text, self.config.node_builtins))
            }
            "base64" | "base64url" => {
                // One output vector, including the final partial group.
                let maximum_temporary = text.utf16_len().div_ceil(4) * 3;
                self.check_buffer_temporary_bytes(maximum_temporary)?;
                Ok(uint8_codec::buffer_base64(
                    text,
                    self.config.node_builtins,
                    encoding == "base64url",
                ))
            }
            _ => Err(InterpreterError::TypeError {
                expected: "a recognized Node BufferEncoding".to_string(),
                got: Self::crypto_diagnostic_fragment(encoding),
            }),
        }
    }

    pub(super) fn encode_buffer_bytes(
        &self,
        bytes: &[u8],
        encoding: &str,
    ) -> Result<JsString, InterpreterError> {
        use base64::Engine as _;

        let may_retain_exact_units = matches!(encoding, "ucs2" | "ucs-2" | "utf16le" | "utf-16le");
        let maximum_output = match encoding {
            "utf8" | "utf-8" => bytes.len().checked_mul(3),
            "ascii" => Some(bytes.len()),
            "latin1" | "binary" | "hex" => bytes.len().checked_mul(2),
            "ucs2" | "ucs-2" | "utf16le" | "utf-16le" => {
                // Decoding may briefly retain the u16 scratch vector, its
                // exact-unit copy, and the lossy UTF-8 projection together.
                bytes.len().checked_mul(4)
            }
            "base64" | "base64url" => bytes
                .len()
                .checked_add(2)
                .map(|length| (length / 3).saturating_mul(4)),
            _ => None,
        }
        .ok_or_else(|| InterpreterError::TypeError {
            expected: "a recognized Node BufferEncoding with bounded output".to_string(),
            got: encoding.to_string(),
        })?;
        let maximum_output = u64::try_from(maximum_output)
            .unwrap_or(u64::MAX)
            .saturating_add(MEMORY_ESTIMATE_STRING_BASE_BYTES)
            .saturating_add(if may_retain_exact_units {
                // A malformed JsString owns a second Arc allocation for its
                // exact UTF-16 units in addition to the UTF-8 projection.
                MEMORY_ESTIMATE_STRING_BASE_BYTES
            } else {
                0
            });
        self.check_temporary_memory_budget(maximum_output)?;

        // All of these decoders agree on pure ASCII. The safe UTF-8
        // conversion borrows the input. Preserve the same memory
        // admission even if we only need the final string allocation.
        if matches!(encoding, "utf8" | "utf-8" | "ascii" | "latin1" | "binary")
            && bytes.is_ascii()
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            return Ok(JsString::from_well_formed_ascii(text));
        }
        match encoding {
            "utf8" | "utf-8" => Ok(JsString::from(String::from_utf8_lossy(bytes).as_ref())),
            "ascii" => Ok(bytes
                .iter()
                .map(|byte| char::from(*byte & 0x7f))
                .collect::<String>()
                .into()),
            "latin1" | "binary" => Ok(JsString::from_latin1_bytes(bytes)),
            "ucs2" | "ucs-2" | "utf16le" | "utf-16le" => {
                let units = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes(*pair))
                    .collect::<Vec<_>>();
                Ok(JsString::from_code_units(&units))
            }
            "hex" => uint8_codec::lower_hex(bytes),
            "base64" => Ok(base64::engine::general_purpose::STANDARD
                .encode(bytes)
                .into()),
            "base64url" => Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(bytes)
                .into()),
            _ => Err(InterpreterError::TypeError {
                expected: "a recognized Node BufferEncoding".to_string(),
                got: encoding.to_string(),
            }),
        }
    }

    pub(super) fn alloc_zeroed_buffer(
        &mut self,
        length: usize,
        live_temporary_bytes: usize,
    ) -> Result<ObjectId, InterpreterError> {
        self.alloc_fresh_buffer_object(length, None, live_temporary_bytes)
    }

    pub(super) fn buffer_numeric_length(
        &self,
        value: &Value,
        argument: &str,
        nan_is_zero: bool,
    ) -> Result<usize, InterpreterError> {
        let number = match value {
            Value::Int(value) => *value as f64,
            Value::Float(value) => value.inner(),
            other => {
                return Err(InterpreterError::TypeError {
                    expected: format!("Buffer {argument} argument of type number"),
                    got: other.type_name().to_string(),
                });
            }
        };
        let number = if number.is_nan() && nan_is_zero {
            0.0
        } else {
            number
        };
        if !number.is_finite() || number < 0.0 {
            return Err(InterpreterError::RangeError {
                message: format!("Buffer {argument} must be a finite non-negative number"),
            });
        }
        self.admit_buffer_length(number.trunc() as u64)
    }

    /// The size argument of `Buffer.alloc` and its variants. As in Node, a
    /// fraction is dropped and anything but a number from 0 to 2 ** 53 - 1 is
    /// refused. A legal size that cannot be allocated is a RangeError too.
    fn required_buffer_size_arg(&mut self, args: RegRange) -> Result<usize, InterpreterError> {
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let number = match &value {
            Value::Int(number) => *number as f64,
            Value::Float(number) => number.inner(),
            other => return Err(self.buffer_number_expected("size", other)),
        };
        if !(0.0..=MAX_SAFE_INTEGER as f64).contains(&number) {
            let wanted = format!(">= 0 && <= {MAX_SAFE_INTEGER}");
            return Err(self.number_out_of_range("size", &wanted, number));
        }
        self.buffer_numeric_length(&value, "size", false)
    }

    /// Node's complaint about an argument that has to be a number.
    fn buffer_number_expected(&mut self, name: &str, value: &Value) -> InterpreterError {
        let received = self.node_received_description(value);
        self.throw_buffer_node_error(
            "TypeError",
            "ERR_INVALID_ARG_TYPE",
            format!("The \"{name}\" argument must be of type number. Received {received}"),
        )
    }

    /// What `util` says of the system's errors: `('name' | 'message', err)`
    /// for one of them, and all of them as lines of number, name and text.
    pub(super) fn util_system_error(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let wanted = self.arg_or_undefined(args, 0)?;
        let wanted = match &wanted {
            Value::Str(text) => text.as_str().unwrap_or_default(),
            _ => "",
        };
        if wanted == "all" {
            let rows: Vec<String> = fs_error::SYSTEM_ERRORS
                .iter()
                .map(|(name, number, text)| format!("-{number}\t{name}\t{text}"))
                .collect();
            return Ok(Value::str(rows.join("\n")));
        }
        let value = self.arg_or_undefined(args, 1)?;
        let number = match &value {
            Value::Int(number) => *number as f64,
            Value::Float(number) => number.inner(),
            _ => {
                let received = self.node_received_description_in(module, &value);
                return Err(self.throw_buffer_node_error(
                    "TypeError",
                    "ERR_INVALID_ARG_TYPE",
                    format!("The \"err\" argument must be of type number. Received {received}"),
                ));
            }
        };
        // Also not for NaN, which is not below zero either.
        let error = number < 0.0 && number.fract() == 0.0 && number >= -(MAX_SAFE_INTEGER as f64);
        if !error {
            return Err(self.number_out_of_range("err", "a negative integer", number));
        }
        let known = fs_error::SYSTEM_ERRORS
            .iter()
            .find(|(_, known, _)| -(*known as f64) == number);
        Ok(match known {
            Some((name, _, _)) if wanted == "name" => Value::str(*name),
            Some((_, _, text)) => Value::str(*text),
            None => Value::str(format!("Unknown system error {number}")),
        })
    }

    /// Node's complaint about a number that is not what `wanted` says.
    pub(super) fn number_out_of_range(
        &mut self,
        name: &str,
        wanted: &str,
        number: f64,
    ) -> InterpreterError {
        self.throw_buffer_node_error(
            "RangeError",
            "ERR_OUT_OF_RANGE",
            format!(
                "The value of \"{name}\" is out of range. It must be {wanted}. Received {}",
                node_out_of_range_received(number)
            ),
        )
    }

    pub(super) fn buffer_from(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.observe_buffer_arguments(args, |core| core.buffer_from_observed(module, args))
    }

    /// Run `make` with the labels of `args` and of all that it reads through
    /// them counted for what it returns.
    fn observe_buffer_arguments(
        &mut self,
        args: RegRange,
        make: impl FnOnce(&mut Self) -> Result<Value, InterpreterError>,
    ) -> Result<Value, InterpreterError> {
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let observation = self.begin_property_observation(args.start..end)?;
        let outcome = make(self);
        self.finish_property_read_observation(observation, outcome)
    }

    /// `Buffer.of(...items)`: a byte for each item, converted as if it were
    /// stored in a Uint8Array.
    pub(super) fn buffer_of(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.observe_buffer_arguments(args, |core| {
            // As in buffer_from_observed: collect only while a conversion runs.
            core.gc_nested_request = None;
            let created = core.alloc_zeroed_buffer(args.count as usize, 0)?;
            for index in 0..args.count {
                core.json_charge_work()?;
                let item = core.arg_or_undefined(args, index)?;
                let number = core.with_gc_nested_request(vec![Value::Object(created)], |core| {
                    core.conversion_to_number(module, item, false)
                })?;
                core.observe_scoped_callback_result()?;
                let byte = Self::typed_array_unsigned_mod_f64(number, 256) as u8;
                let label = core.json_parse_context_label()?;
                core.join_binary_storage_label(created, &label)?;
                let view = core.typed_array_view_for_object(created)?.ok_or_else(|| {
                    InterpreterError::InternalError {
                        details: "fresh Buffer has no Uint8Array backing view".to_string(),
                    }
                })?;
                core.with_array_buffer_bytes_mut(view.buffer, |bytes| {
                    bytes[view.byte_offset + index as usize] = byte;
                })?;
            }
            core.buffer_from_result(created)
        })
    }

    /// `Buffer.copyBytesFrom(view, offset, length)`: a copy of the memory
    /// behind `length` elements of a typed array, from element `offset` on.
    pub(super) fn buffer_copy_bytes_from(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let source = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let view = match &source {
            Value::Object(id) => self.typed_array_view_for_object(*id)?,
            _ => None,
        };
        let Some(view) = view else {
            let received = self.node_received_description(&source);
            return Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_INVALID_ARG_TYPE",
                format!(
                    "The \"view\" argument must be an instance of TypedArray. Received {received}"
                ),
            ));
        };
        let label = self.join_arg_range_label(args)?.join(
            self.binary_storage_label_ref(view.buffer)
                .unwrap_or(&Label::Public),
        );
        // It also decides which of the checks below are reached.
        self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
        let mut elements = 0..0;
        if view.length > 0 {
            let start = match self.builtin_arg(args, 1)? {
                None | Some(Value::Undefined) => 0,
                Some(offset) => {
                    self.buffer_fill_bound("offset", &offset, MAX_SAFE_INTEGER as usize)?
                }
            };
            if start < view.length {
                let end = match self.builtin_arg(args, 2)? {
                    None | Some(Value::Undefined) => view.length,
                    Some(length) => self
                        .buffer_fill_bound("length", &length, MAX_SAFE_INTEGER as usize)?
                        .saturating_add(start)
                        .min(view.length),
                };
                elements = start..end;
            }
        }
        let width = view.kind.element_size();
        let copied = TypedArrayView {
            kind: TypedArrayKind::Uint8,
            byte_offset: view.byte_offset + elements.start * width,
            byte_length: elements.len() * width,
            length: elements.len() * width,
            ..view
        };
        self.check_buffer_temporary_bytes(copied.byte_length)?;
        let bytes = self.typed_array_view_bytes(&copied)?.to_vec();
        let copy = self.alloc_buffer_from_bytes(&bytes)?;
        self.join_binary_storage_label(copy, &label)?;
        Ok(Value::Object(copy))
    }

    fn buffer_from_observed(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // Redirected values and JSON data can exist only in native locals.
        // Keep collection disabled unless a callback below explicitly pins
        // every live value with with_gc_nested_request.
        self.gc_nested_request = None;
        let mut source = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let mut redirects = 0;
        loop {
            // valueOf may redirect through arbitrarily many objects, including
            // a cycle. Use charged iteration, never native Rust recursion.
            self.json_charge_work()?;
            if let Value::Str(text) = source {
                return self.buffer_from_string(args, &text);
            }
            if !source.is_object_like() || source.is_callable() {
                return self.buffer_from_invalid_source(module, &source);
            }
            if let Value::Object(object_id) = source {
                self.observe_binary_source_object(object_id)?;
                if self
                    .heap
                    .get(object_id.0 as usize)
                    .is_some_and(|object| object.array_buffer.is_some())
                {
                    // A real ArrayBuffer is a shared view and bypasses
                    // valueOf and @@toPrimitive, as Node's Buffer.from does.
                    // Without a length, a view of a resizable buffer follows its size.
                    let (byte_offset, byte_length, _, bounds) = self
                        .typed_array_buffer_view_shape(
                            module,
                            TypedArrayKind::Uint8,
                            object_id,
                            args,
                        )?;
                    self.observe_scoped_callback_result()?;
                    let view =
                        self.alloc_buffer_view_object(object_id, byte_offset, byte_length)?;
                    self.register_buffer_view(view, bounds)?;
                    // Range observations label this new view's result, not
                    // the unchanged bytes shared with preexisting aliases.
                    return Ok(Value::Object(view));
                }
            }

            // Node intentionally reads valueOf twice: the first result only
            // controls truthiness; the second is the method to invoke.
            let value_of = RuntimePropertyKey::String(JsString::from("valueOf"));
            if self
                .buffer_from_property(module, &source, &value_of)?
                .is_truthy()
            {
                let method = self.buffer_from_property(module, &source, &value_of)?;
                let converted = if matches!(&method, Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::ObjectPrototypeValueOf)
                {
                    // The method that nearly every object inherits answers the
                    // object itself, so nothing depends on what is in it. An
                    // internal caller has no guest bytecode to call it from.
                    self.object_prototype_value_of_value(source.clone())?
                } else {
                    self.invoke_inline_method_call(module, method, source.clone(), Vec::new())?
                };
                self.observe_scoped_callback_result()?;
                if converted != source
                    && (matches!(converted, Value::Str(_))
                        || (converted.is_object_like() && !converted.is_callable()))
                {
                    redirects += 1;
                    if redirects > self.config.max_call_depth {
                        return Err(InterpreterError::StackOverflow {
                            depth: redirects,
                            max: self.config.max_call_depth,
                        });
                    }
                    source = converted;
                    continue;
                }
            }

            let length_key = Self::generic_length_key();
            let length = self.buffer_from_property(module, &source, &length_key)?;
            let array_like = if matches!(length, Value::Undefined) {
                let buffer = self.buffer_from_property(
                    module,
                    &source,
                    &RuntimePropertyKey::String(JsString::from("buffer")),
                )?;
                matches!(buffer, Value::Object(id) if self.heap.get(id.0 as usize)
                    .is_some_and(|object| object.array_buffer.is_some()))
            } else {
                true
            };
            if array_like {
                // Buffer.from does not apply ToLength to a stable nonnumeric
                // length: strings, booleans, BigInts and objects mean empty.
                let length = self.buffer_from_property(module, &source, &length_key)?;
                if !matches!(length, Value::Int(_) | Value::Float(_)) {
                    let view = self.alloc_zeroed_buffer(0, 0)?;
                    return self.buffer_from_result(view);
                }
                return self.buffer_from_array_like(module, source);
            }

            let kind = self.buffer_from_property(
                module,
                &source,
                &RuntimePropertyKey::String(JsString::from("type")),
            )?;
            if matches!(kind, Value::Str(ref text) if text == "Buffer") {
                let data_key = RuntimePropertyKey::String(JsString::from("data"));
                let data = self.buffer_from_property(module, &source, &data_key)?;
                if let Value::Object(data_id) = data
                    && self.generic_is_array(data_id)?
                {
                    // IsArray authenticates the first read. The argument to
                    // fromArrayLike is a second observable Get, as in Node.
                    let data = self.buffer_from_property(module, &source, &data_key)?;
                    return self.buffer_from_array_like(module, data);
                }
            }

            let exotic_key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToPrimitive.id());
            let exotic = self.buffer_from_property(module, &source, &exotic_key)?;
            if exotic.is_callable() {
                let method = self.buffer_from_property(module, &source, &exotic_key)?;
                let converted = self.invoke_inline_method_call(
                    module,
                    method,
                    source.clone(),
                    vec![Value::str("string")],
                )?;
                self.observe_scoped_callback_result()?;
                if let Value::Str(text) = converted {
                    return self.buffer_from_string(args, &text);
                }
            }
            return self.buffer_from_invalid_source(module, &source);
        }
    }

    fn buffer_from_property(
        &mut self,
        module: Option<&Ir3Module>,
        source: &Value,
        key: &RuntimePropertyKey,
    ) -> Result<Value, InterpreterError> {
        if matches!(source, Value::Undefined | Value::Null) {
            return Err(InterpreterError::TypeError {
                expected: "object-coercible Buffer source".to_string(),
                got: source.type_name().to_string(),
            });
        }
        let value = self.iterator_protocol_value_property(module, source.clone(), key)?;
        self.observe_scoped_callback_result()?;
        Ok(value)
    }

    fn buffer_from_string(
        &mut self,
        args: RegRange,
        text: &JsString,
    ) -> Result<Value, InterpreterError> {
        // Node treats an omitted, empty, or non-string encoding as UTF-8.
        let encoding = match self.builtin_arg(args, 1)? {
            Some(Value::Str(encoding)) if !encoding.is_empty() => encoding.to_ascii_lowercase(),
            _ => "utf8".to_string(),
        };
        let bytes = self.decode_buffer_string(text, &encoding)?;
        let view = self.alloc_buffer_from_bytes(&bytes)?;
        self.buffer_from_result(view)
    }

    fn buffer_from_result(&mut self, view: ObjectId) -> Result<Value, InterpreterError> {
        let label = self.json_parse_context_label()?;
        self.join_binary_storage_label(view, &label)?;
        Ok(Value::Object(view))
    }

    fn buffer_from_invalid_source(
        &mut self,
        module: Option<&Ir3Module>,
        source: &Value,
    ) -> Result<Value, InterpreterError> {
        let received = self.node_received_description_in(module, source);
        let error = self.construct_buffer_node_error(
            "TypeError",
            "ERR_INVALID_ARG_TYPE",
            format!(
                "The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object. Received {received}"
            ),
        )?;
        let description = self.uncaught_exception_description(&error);
        let label = self.json_parse_context_label()?;
        self.replace_pending_abrupt_slots(Some((error, label)), None)?;
        Err(InterpreterError::UncaughtException { value: description })
    }

    fn buffer_from_array_like(
        &mut self,
        module: Option<&Ir3Module>,
        source: Value,
    ) -> Result<Value, InterpreterError> {
        // The documented array-like contract uses observable lengths and
        // indexed reads. Allocation is private to this engine; no Node slab
        // pool thresholds or pool-dependent accessor counts are fabricated.
        let source = if source.is_object_like() {
            source
        } else if matches!(source, Value::Null | Value::Undefined) {
            return self.buffer_from_invalid_source(module, &source);
        } else {
            Value::Object(self.alloc_primitive_wrapper(source)?)
        };
        let length_value =
            self.buffer_from_property(module, &source, &Self::generic_length_key())?;
        let number = self.conversion_to_number(module, length_value, false)?;
        if number.is_nan() || number <= 0.0 {
            let view = self.alloc_zeroed_buffer(0, 0)?;
            return self.buffer_from_result(view);
        }
        let length = self.admit_buffer_length(number.trunc() as u64)?;
        let created = self.alloc_zeroed_buffer(length, 0)?;
        let target = self.typed_array_view_for_object(created)?.ok_or_else(|| {
            InterpreterError::InternalError {
                details: "fresh Buffer has no Uint8Array backing view".to_string(),
            }
        })?;
        if let Value::Object(source_id) = source
            && self.typed_array_view_for_object(source_id)?.is_some()
        {
            // The Buffer-specific empty case precedes content-type checks.
            // Nonempty typed sources copy elements, not their raw byte extent.
            self.typed_array_set_from_typed_array(created, &target, 0.0, source_id)?;
            return self.buffer_from_result(created);
        }

        let held = vec![source.clone(), Value::Object(created)];
        let outcome = self.with_gc_nested_request(held.clone(), |core| {
            let copy_length =
                core.buffer_from_property(module, &source, &Self::generic_length_key())?;
            core.conversion_to_number(module, copy_length, false)
        });
        let copy_length = Self::to_length_index(outcome?);
        if copy_length > length {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Buffer source length {copy_length} exceeds allocated length {length}"
                ),
            });
        }
        for index in 0..copy_length {
            self.json_charge_work()?;
            let value = self.with_gc_nested_request(held.clone(), |core| {
                core.buffer_from_property(module, &source, &Self::generic_index_key(index as u64))
            })?;
            let number = self.with_gc_nested_request(held.clone(), |core| {
                core.conversion_to_number(module, value, false)
            })?;
            self.observe_scoped_callback_result()?;
            let byte = Self::typed_array_unsigned_mod_f64(number, 256) as u8;
            // Admit and publish provenance before committing a byte, so a
            // refusal cannot leave a completed write with a weaker label.
            let label = self.json_parse_context_label()?;
            self.join_binary_storage_label(created, &label)?;
            self.with_array_buffer_bytes_mut(target.buffer, |bytes| {
                bytes[target.byte_offset + index] = byte;
            })?;
        }
        self.buffer_from_result(created)
    }

    /// `Buffer.alloc(size, fill, encoding)`. The fill has the forms
    /// `buf.fill` takes ([`Self::buffer_fill_pattern`]).
    pub(super) fn buffer_alloc(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let mut label = self.join_arg_range_label(args)?;
        let length = self.required_buffer_size_arg(args)?;
        let fill = self.builtin_arg(args, 1)?;
        if let Some(Value::Object(fill_id)) = fill {
            if let Some(storage) = self.binary_storage_label_ref(fill_id) {
                label = label.join(storage);
            }
            if let Some(mutation) = self.object_mutation_labels.get(&fill_id) {
                label = label.join(mutation);
            }
        }
        let pattern = if length == 0 || matches!(fill, None | Some(Value::Undefined)) {
            None
        } else {
            let encoding = match fill {
                Some(Value::Str(_)) => {
                    let encoding = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
                    self.buffer_fill_encoding(encoding)?
                }
                _ => "utf8".to_string(),
            };
            let pattern = self.buffer_fill_pattern(module, args, 1, &encoding)?;
            if let Some(observed) = self.pending_hostcall_result_label.as_ref() {
                label = label.join(observed);
            }
            Some(pattern)
        };
        let temporary_bytes = pattern.as_ref().map_or(0, Vec::len);
        let view_id = self.alloc_zeroed_buffer(length, temporary_bytes)?;
        let Some(pattern) = pattern.filter(|pattern| !pattern.is_empty()) else {
            self.join_binary_storage_label(view_id, &label)?;
            self.join_into_pending_hostcall_result_label(Some(label))?;
            return Ok(Value::Object(view_id));
        };
        let view = self.typed_array_view_for_object(view_id)?.ok_or_else(|| {
            InterpreterError::TypeError {
                expected: "newly allocated Buffer".to_string(),
                got: "ordinary object".to_string(),
            }
        })?;
        self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = pattern[index % pattern.len()];
            }
        })?;
        self.join_binary_storage_label(view_id, &label)?;
        self.join_into_pending_hostcall_result_label(Some(label))?;
        Ok(Value::Object(view_id))
    }

    /// Node's complaint about an argument of a Buffer function that has to be
    /// `wanted`.
    fn buffer_argument_error(
        &mut self,
        module: Option<&Ir3Module>,
        name: &str,
        wanted: &str,
        value: &Value,
    ) -> InterpreterError {
        let received = self.node_received_description_in(module, value);
        self.throw_buffer_node_error(
            "TypeError",
            "ERR_INVALID_ARG_TYPE",
            format!("The \"{name}\" argument must be {wanted}. Received {received}"),
        )
    }

    pub(super) fn buffer_byte_length(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.observe_buffer_arguments(args, |core| core.buffer_byte_length_observed(module, args))
    }

    fn buffer_byte_length_observed(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        const WANTED: &str = "of type string or an instance of Buffer or ArrayBuffer";
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let length = match &value {
            Value::Str(text) => {
                let encoding = match self.builtin_arg(args, 1)? {
                    Some(Value::Str(encoding)) => encoding.to_ascii_lowercase(),
                    _ => "utf8".to_string(),
                };
                match encoding.as_str() {
                    "utf8" | "utf-8" => text.len(),
                    "ascii" | "latin1" | "binary" => text.utf16_len(),
                    "ucs2" | "ucs-2" | "utf16le" | "utf-16le" => text
                        .utf16_len()
                        .checked_mul(2)
                        .ok_or_else(|| InterpreterError::RangeError {
                            message: "UTF-16LE Buffer byte length overflows host address space"
                                .to_string(),
                        })?,
                    "hex" => text.utf16_len() / 2,
                    "base64" | "base64url" => {
                        // Node intentionally returns an encoded-length estimate
                        // here instead of fully decoding/validating the input.
                        // Strip only terminal padding; embedded padding and
                        // ignored characters still contribute to the estimate.
                        let mut encoded_len = text.utf16_len();
                        for _ in 0..2 {
                            if encoded_len == 0
                                || text.code_unit_at(encoded_len - 1) != Some(u16::from(b'='))
                            {
                                break;
                            }
                            encoded_len -= 1;
                        }
                        encoded_len.saturating_mul(3) / 4
                    }
                    _ => text.len(),
                }
            }
            &Value::Object(object_id) => {
                if let Some(storage) = self.binary_storage_label_ref(object_id).cloned()
                    && storage != Label::Public
                {
                    self.join_into_pending_hostcall_result_label(Some(storage))?;
                }
                let object = self
                    .heap
                    .get(object_id.0 as usize)
                    .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
                if let Some(backing) = &object.array_buffer {
                    backing.byte_length()
                } else if let Some(view) = &object.typed_array {
                    view.byte_length
                } else if let Some(view) = &object.data_view {
                    view.byte_length
                } else {
                    return Err(self.buffer_argument_error(module, "string", WANTED, &value));
                }
            }
            other => return Err(self.buffer_argument_error(module, "string", WANTED, other)),
        };
        Ok(Value::Int(i64::try_from(length).unwrap_or(i64::MAX)))
    }

    /// `Buffer.concat(list, length)`: the bytes of a list of byte arrays, one
    /// after the other, cut off or filled with zeros to be `length` long.
    pub(super) fn buffer_concat(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.observe_buffer_arguments(args, |core| core.buffer_concat_observed(module, args))
    }

    fn buffer_concat_observed(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // As in buffer_from_observed: a getter of the list keeps nothing
        // alive that only this function holds.
        self.gc_nested_request = None;
        let list = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let list_id = match &list {
            Value::Object(id) if self.generic_is_array(*id)? => *id,
            _ => {
                return Err(self.buffer_argument_error(
                    module,
                    "list",
                    "an instance of Array",
                    &list,
                ));
            }
        };
        if let Some(mutation) = self.object_mutation_labels.get(&list_id).cloned() {
            self.json_observe_label(mutation)?;
        }
        let list_length = if self.proxy_record(list_id)?.is_some() {
            match self.buffer_from_property(module, &list, &Self::generic_length_key())? {
                Value::Int(length) => usize::try_from(length).unwrap_or(0),
                _ => 0,
            }
        } else {
            self.array_like_length(list_id)?
        };
        if list_length == 0 {
            let view = self.alloc_buffer_from_bytes(&[])?;
            return self.buffer_from_result(view);
        }
        let given_length = self
            .builtin_arg(args, 1)?
            .filter(|length| !matches!(length, Value::Undefined));
        let output_length = match given_length {
            Some(length) => self.buffer_concat_length(&length)?,
            None => {
                let mut total = 0usize;
                for index in 0..list_length {
                    let element = self.buffer_concat_element(module, &list, list_id, index)?;
                    // What is no byte array is refused below, in its turn.
                    let Ok(view) = self.buffer_like_view(&element) else {
                        continue;
                    };
                    total = total.checked_add(view.byte_length).ok_or_else(|| {
                        InterpreterError::RangeError {
                            message: "Array buffer allocation failed".to_string(),
                        }
                    })?;
                }
                total
            }
        };
        self.checked_typed_array_byte_length(TypedArrayKind::Uint8, output_length)?;
        self.check_buffer_temporary_bytes(output_length)?;
        let mut output = Vec::with_capacity(output_length);
        for index in 0..list_length {
            // Every element is checked, also one there is no room left for.
            let element = self.buffer_concat_element(module, &list, list_id, index)?;
            let Ok(view) = self.buffer_like_view(&element) else {
                return Err(self.buffer_argument_error(
                    module,
                    &format!("list[{index}]"),
                    "an instance of Buffer or Uint8Array",
                    &element,
                ));
            };
            if let Some(storage) = self.binary_storage_label_ref(view.buffer).cloned() {
                self.json_observe_label(storage)?;
            }
            let chunk = self.typed_array_view_bytes(&view)?;
            let remaining = output_length.saturating_sub(output.len());
            output.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        }
        output.resize(output_length, 0);
        let view = self.alloc_buffer_from_bytes(&output)?;
        self.buffer_from_result(view)
    }

    /// An element of the list `Buffer.concat` was given. One that the array
    /// holds itself is taken from it; for a hole, a getter or a Proxy it is
    /// an ordinary read, which can run the program's code.
    fn buffer_concat_element(
        &mut self,
        module: Option<&Ir3Module>,
        list: &Value,
        list_id: ObjectId,
        index: usize,
    ) -> Result<Value, InterpreterError> {
        match self.array_index_value(list_id, index)? {
            Some(element) if !matches!(element, Value::Accessor { .. }) => Ok(element),
            _ => {
                let key = RuntimePropertyKey::String(JsString::from(index.to_string()));
                self.buffer_from_property(module, list, &key)
            }
        }
    }

    /// The second argument of `Buffer.concat`.
    fn buffer_concat_length(&mut self, value: &Value) -> Result<usize, InterpreterError> {
        let number = match value {
            Value::Int(number) => *number as f64,
            Value::Float(number) => number.inner(),
            other => return Err(self.buffer_number_expected("length", other)),
        };
        let wanted = if number.fract() != 0.0 {
            "an integer".to_string()
        } else if !(0.0..=MAX_SAFE_INTEGER as f64).contains(&number) {
            format!(">= 0 && <= {MAX_SAFE_INTEGER}")
        } else {
            return self.admit_buffer_length(number as u64);
        };
        Err(self.number_out_of_range("length", &wanted, number))
    }

    pub(super) fn compare_buffer_bytes(left: &[u8], right: &[u8]) -> i64 {
        match left.cmp(right) {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        }
    }

    pub(super) fn buffer_static_compare(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let left = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let right = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let left_view = self.buffer_like_view(&left)?;
        let right_view = self.buffer_like_view(&right)?;
        let label = self
            .binary_storage_label_ref(left_view.buffer)
            .cloned()
            .unwrap_or(Label::Public)
            .join(
                self.binary_storage_label_ref(right_view.buffer)
                    .unwrap_or(&Label::Public),
            );
        if label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        let left = self.typed_array_view_bytes(&left_view)?;
        let right = self.typed_array_view_bytes(&right_view)?;
        Ok(Value::Int(Self::compare_buffer_bytes(left, right)))
    }

    pub(super) fn buffer_is_buffer_builtin(
        &self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        Ok(Value::Bool(
            matches!(value, Value::Object(id) if self.is_buffer_object(id)),
        ))
    }

    /// Node's `Buffer.isEncoding(encoding)` (bd-9vouw.308): whether
    /// `encoding` is a string naming one of Buffer's encodings, ignoring case.
    pub(super) fn buffer_is_encoding_builtin(
        &self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let Value::Str(name) = value else {
            return Ok(Value::Bool(false));
        };
        let known = name.as_str().is_some_and(|name| {
            [
                "utf8",
                "utf-8",
                "ucs2",
                "ucs-2",
                "utf16le",
                "utf-16le",
                "latin1",
                "binary",
                "base64",
                "base64url",
                "hex",
                "ascii",
            ]
            .iter()
            .any(|encoding| encoding.eq_ignore_ascii_case(name))
        });
        Ok(Value::Bool(known))
    }

    pub(super) fn buffer_to_string(
        &mut self,
        module: Option<&Ir3Module>,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (_, view) = self.buffer_receiver_view(receiver.clone(), "toString")?;
        let start = self.buffer_clamped_bound_arg(args, 1, view.length, 0)?;
        let end = self.buffer_clamped_bound_arg(args, 2, view.length, view.length)?;
        if start >= end {
            return Ok(Value::str(""));
        }
        let encoding = match self.builtin_arg(args, 0)? {
            None | Some(Value::Undefined) => "utf8".to_string(),
            Some(value) => self.text_of(module, value)?.to_string(),
        };
        // Converting the encoding may have resized or detached the buffer.
        let (_, view) = self.buffer_receiver_view(receiver, "toString")?;
        let bytes = self.typed_array_view_bytes(&view)?;
        let end = end.min(bytes.len());
        let known = encoding.to_ascii_lowercase();
        let text = match self.encode_buffer_bytes(&bytes[start.min(end)..end], &known) {
            Ok(text) => text,
            Err(InterpreterError::TypeError { .. }) => {
                return Err(self.throw_buffer_node_error(
                    "TypeError",
                    "ERR_UNKNOWN_ENCODING",
                    format!("Unknown encoding: {encoding}"),
                ));
            }
            Err(err) => return Err(err),
        };
        Ok(Value::str(text))
    }

    pub(super) fn buffer_clamped_bound_arg(
        &self,
        args: RegRange,
        offset: u32,
        length: usize,
        default: usize,
    ) -> Result<usize, InterpreterError> {
        let Some(value) = self.builtin_arg(args, offset)? else {
            return Ok(default);
        };
        if matches!(value, Value::Undefined) {
            return Ok(default);
        }
        let bound = Self::value_as_integer(&value);
        if bound <= 0 {
            return Ok(0);
        }
        Ok(usize::try_from(bound).unwrap_or(usize::MAX).min(length))
    }

    pub(super) fn buffer_shared_slice(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        receiver_register: Option<u32>,
        args: RegRange,
        delegate: bool,
    ) -> Result<Value, InterpreterError> {
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let saved =
            self.begin_property_observation(receiver_register.into_iter().chain(args.start..end))?;
        // Getters and bound conversions can run while the receiver or
        // backing store exists only in native locals.
        self.gc_nested_request = None;
        let result = if delegate {
            self.buffer_slice(module, receiver, args)
        } else {
            self.buffer_subarray(module, receiver, args)
        };
        self.finish_property_read_observation(saved, result)
    }

    /// Buffer.prototype.slice is generic. Resolve the method before
    /// converting either bound and forward exactly two arguments, even
    /// when a caller omitted one or both.
    fn buffer_slice(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let method = self.get_v(
            module,
            &receiver,
            &RuntimePropertyKey::String(JsString::from("subarray")),
        )?;
        self.observe_scoped_callback_result()?;
        if matches!(&method, Value::BuiltinFunction(f)
            if f.kind == BuiltinFunctionKind::BufferSubarray && f.bound_object.is_none())
        {
            // The live lookup found the intrinsic. It reads only the two
            // bounds, so it can use the current registers directly.
            return self.buffer_subarray(module, receiver, args);
        }
        if !method.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable subarray for Buffer.prototype.slice".to_owned(),
                got: method.type_name().to_owned(),
            });
        }
        let label = self
            .join_arg_range_with_object_mutation_label(args)?
            .join(&self.json_parse_context_label()?);
        let bounds = [
            self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined),
            self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined),
        ];
        let (result, observed) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            method,
            receiver,
            bounds,
            Some(label.clone()),
        )?;
        self.join_into_pending_hostcall_result_label(Some(label.join(&observed)))?;
        Ok(result)
    }

    fn buffer_bound_primitive(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        hint: &'static str,
    ) -> Result<Value, InterpreterError> {
        let value = self.coerce_runtime_primitive_with_hint(Some(module), value.clone(), hint)?;
        self.observe_scoped_callback_result()?;
        Ok(value)
    }

    // On Node 22 a borrowed subarray can see *any* length value. A bound
    // clamped to that length carries the original JS value into subsequent
    // comparisons and addition. In particular, even an empty view can have
    // a different byte offset if the length is missing.
    fn buffer_visible_bound(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        index: u32,
        length: &Value,
    ) -> Result<Value, InterpreterError> {
        let bound = self.builtin_number_arg(module, args, index)?;
        self.observe_scoped_callback_result()?;
        if index == 1 && matches!(bound, None | Some(Value::Undefined)) {
            return Ok(length.clone());
        }
        let number = bound
            .as_ref()
            .and_then(Self::coerce_to_float)
            .unwrap_or(f64::NAN)
            .trunc();
        if number == 0.0 {
            return Ok(Value::Int(0));
        }
        let offset = js_number_to_value(number);
        if number < 0.0 {
            let len = self.buffer_bound_primitive(module, length, "default")?;
            let sum = self.eval_add_values(Some(module), &offset, &len)?;
            return Ok(
                if self.eval_relational_operands(&sum, &Value::Int(0), ">")? == Value::Bool(true) {
                    sum
                } else {
                    Value::Int(0)
                },
            );
        }
        // The comparison coerces length even when the bound is NaN.
        let len = self.buffer_bound_primitive(module, length, "number")?;
        Ok(
            if self.eval_relational_operands(&offset, &len, "<")? == Value::Bool(true) {
                offset
            } else if number.is_nan() {
                Value::Int(0)
            } else {
                length.clone()
            },
        )
    }

    #[inline(never)]
    fn buffer_visible_range(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        length: Value,
    ) -> Result<(Value, Value), InterpreterError> {
        let start = self.buffer_visible_bound(module, args, 0, &length)?;
        let end = self.buffer_visible_bound(module, args, 1, &length)?;
        let left = self.buffer_bound_primitive(module, &end, "number")?;
        let right = self.buffer_bound_primitive(module, &start, "number")?;
        let size = if self.eval_relational_operands(&left, &right, ">")? == Value::Bool(true) {
            // Subtraction is a second, observable pair of conversions.
            let left = self.buffer_bound_primitive(module, &end, "number")?;
            let right = self.buffer_bound_primitive(module, &start, "number")?;
            Self::eval_arith_values(&left, &right, "sub")?
        } else {
            Value::Int(0)
        };
        Ok((start, size))
    }

    fn buffer_subarray(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // Node 22 reads the visible length. The newer targets use the
        // typed array length getter, which rejects a borrowed plain object
        // and ignores an own override. Offsets are bytes even on wider views.
        let length = if self
            .config
            .node_builtins
            .buffer_subarray_uses_typed_length()
        {
            let (id, view) = self.typed_array_receiver_view(receiver.clone(), "subarray")?;
            self.observe_binary_source_object(id)?;
            Value::Int(view.length as i64)
        } else {
            self.buffer_from_property(
                Some(module),
                &receiver,
                &RuntimePropertyKey::String(JsString::from("length")),
            )?
        };
        let (start, size) = if let Value::Int(len) = length
            && let Ok(len) = usize::try_from(len)
            && len <= MAX_SAFE_INTEGER as usize
        {
            let (start, end) = self.typed_array_method_range(module, args, 0, 1, len)?;
            self.observe_scoped_callback_result()?;
            (
                Value::Int(start as i64),
                Value::Int(end.saturating_sub(start) as i64),
            )
        } else {
            self.buffer_visible_range(module, args, length)?
        };
        // Read both properties after coercion. Either bound can resize or
        // detach the source, or replace a property with a getter.
        let backing = self.buffer_from_property(
            Some(module),
            &receiver,
            &RuntimePropertyKey::String(JsString::from("buffer")),
        )?;
        let base = self.buffer_from_property(
            Some(module),
            &receiver,
            &RuntimePropertyKey::String(JsString::from("byteOffset")),
        )?;
        let base = self.coerce_runtime_primitive_with_hint(Some(module), base, "default")?;
        self.observe_scoped_callback_result()?;
        let start = if start.is_object_like() {
            self.buffer_bound_primitive(module, &start, "default")?
        } else {
            start
        };
        let offset = self.eval_add_values(Some(module), &base, &start)?;
        let buffer = match &backing {
            Value::Object(id)
                if self
                    .heap
                    .get(id.0 as usize)
                    .is_some_and(|object| object.array_buffer.is_some()) =>
            {
                *id
            }
            _ => {
                // A getter can supply a typed array, iterable, array-like
                // object or primitive. FastBuffer then takes the copying
                // constructor path, after the observable offset addition.
                return self
                    .construct_fresh_typed_array(
                        Some(module),
                        super::core_math_and_registers::TypedArrayClass::Buffer,
                        backing,
                    )
                    .map(Value::Object);
            }
        };
        self.observe_binary_source_object(buffer)?;
        let byte_offset =
            self.typed_array_index_from_value(TypedArrayKind::Uint8, "byteOffset", &offset)?;
        let length = self.typed_array_index_from_value(TypedArrayKind::Uint8, "length", &size)?;
        let (_, _, _, bounds) = self.typed_array_view_shape_over(
            TypedArrayKind::Uint8,
            buffer,
            byte_offset,
            Some(length),
        )?;
        let result = self.alloc_buffer_view_object(buffer, byte_offset, length)?;
        self.register_buffer_view(result, bounds)?;
        Ok(Value::Object(result))
    }

    /// The bytes a Buffer search looks for, and whether they are UTF-16
    /// units. Node takes a string, a byte (`value >>> 0`) or a Uint8Array.
    fn buffer_search_needle(
        &mut self,
        module: &Ir3Module,
        value: Value,
        encoding: Option<Value>,
    ) -> Result<(Vec<u8>, bool), InterpreterError> {
        match &value {
            Value::Str(text) => {
                let encoding = match encoding {
                    None | Some(Value::Undefined) => "utf8".to_string(),
                    Some(encoding) => {
                        let name = self.text_of(Some(module), encoding)?;
                        self.known_buffer_encoding(name.to_string())?
                    }
                };
                let units = matches!(encoding.as_str(), "ucs2" | "ucs-2" | "utf16le" | "utf-16le");
                Ok((self.decode_buffer_string(text, &encoding)?, units))
            }
            Value::Int(_) | Value::Float(_) => {
                self.check_buffer_temporary_bytes(1)?;
                Ok((vec![Self::typed_array_u8_value(&value)], false))
            }
            Value::Object(id) if self.buffer_like_view(&value).is_ok() => {
                if let Some(storage) = self.binary_storage_label_ref(*id).cloned()
                    && storage != Label::Public
                {
                    self.join_into_pending_hostcall_result_label(Some(storage))?;
                }
                // An unknown encoding means bytes here, and is refused only
                // where it has to turn a string into bytes.
                let units = matches!(&encoding, Some(Value::Str(name))
                    if ["ucs2", "ucs-2", "utf16le", "utf-16le"]
                        .iter()
                        .any(|encoding| name.eq_ignore_ascii_case(encoding)));
                Ok((self.bytes_for_buffer_like(&value)?, units))
            }
            other => {
                let received = self.node_received_description(other);
                Err(self.throw_buffer_node_error(
                    "TypeError",
                    "ERR_INVALID_ARG_TYPE",
                    format!(
                        "The \"value\" argument must be one of type number or string or an \
                         instance of Buffer or Uint8Array. Received {received}"
                    ),
                ))
            }
        }
    }

    /// Where a search for `needle` bytes in `length` starts: a negative
    /// offset counts from the end. `None` when nothing can match.
    fn buffer_search_start(
        length: usize,
        needle: usize,
        offset: i64,
        forward: bool,
    ) -> Option<usize> {
        let length = i64::try_from(length).ok()?;
        let needle = i64::try_from(needle).ok()?;
        let start = if offset < 0 {
            if offset.saturating_add(length) >= 0 {
                length + offset
            } else if forward || needle == 0 {
                0
            } else {
                return None;
            }
        } else if offset.saturating_add(needle) <= length {
            offset
        } else if needle == 0 {
            length
        } else if forward {
            return None;
        } else {
            length - 1
        };
        usize::try_from(start).ok()
    }

    /// The first place of `needle` at or after `start`, or the last one at
    /// or before it. A single byte holds no UTF-16 unit and is nowhere.
    fn buffer_find<T: PartialEq>(
        haystack: &[T],
        needle: &[T],
        start: usize,
        forward: bool,
    ) -> Option<usize> {
        if needle.is_empty() {
            return None;
        }
        let last = haystack.len().checked_sub(needle.len())?;
        if forward {
            haystack
                .get(start..)?
                .windows(needle.len())
                .position(|window| window == needle)
                .map(|found| start + found)
        } else {
            haystack[..start.min(last) + needle.len()]
                .windows(needle.len())
                .rposition(|window| window == needle)
        }
    }

    /// Buffer.prototype.indexOf, and lastIndexOf when not `forward`.
    pub(super) fn buffer_index_of(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
        forward: bool,
    ) -> Result<Value, InterpreterError> {
        let method = if forward { "indexOf" } else { "lastIndexOf" };
        let (target_id, view) = self.typed_array_receiver_view(receiver, method)?;
        if view.kind != TypedArrayKind::Uint8 {
            return Err(InterpreterError::TypeError {
                expected: format!("Buffer or Uint8Array receiver for Buffer.prototype.{method}"),
                got: view.kind.type_name().to_string(),
            });
        }
        // `indexOf(value, encoding)`: a string in second place is not an
        // offset. NaN (from undefined, "x" or {}) means the whole buffer.
        let second = self.builtin_arg(args, 1)?;
        let (offset, encoding) = if matches!(second, Some(Value::Str(_))) {
            (None, second)
        } else {
            let offset = self
                .builtin_number_arg_in(Some(module), args, 1)?
                .as_ref()
                .and_then(Self::coerce_to_float)
                .filter(|offset| !offset.is_nan())
                .map(Self::f64_as_integer);
            (offset, self.builtin_arg(args, 2)?)
        };
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let (needle, units) = self.buffer_search_needle(module, value, encoding)?;
        // The conversions may have resized or detached the buffer.
        let (_, view) = self.typed_array_receiver_view(Value::Object(target_id), method)?;
        // Node drops the odd last byte before it looks for UTF-16 units, and
        // an odd offset starts in the unit that holds it.
        let length = if units { view.length & !1 } else { view.length };
        let whole = if forward {
            0
        } else {
            i64::try_from(view.length).unwrap_or(i64::MAX)
        };
        let found =
            match Self::buffer_search_start(length, needle.len(), offset.unwrap_or(whole), forward)
            {
                Some(start) if needle.is_empty() => Some(start),
                Some(start) if units => {
                    let bytes = self.typed_array_view_bytes(&view)?;
                    Self::buffer_find(
                        bytes[..length].as_chunks::<2>().0,
                        needle.as_chunks::<2>().0,
                        start / 2,
                        forward,
                    )
                    .map(|unit| unit * 2)
                }
                Some(start) => {
                    let bytes = self.typed_array_view_bytes(&view)?;
                    Self::buffer_find(bytes, &needle, start, forward)
                }
                None => None,
            };
        Ok(Value::Int(
            found
                .and_then(|index| i64::try_from(index).ok())
                .unwrap_or(-1),
        ))
    }

    pub(super) fn buffer_includes(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let result = self.buffer_index_of(module, receiver, args, true)?;
        Ok(Value::Bool(
            matches!(result, Value::Int(index) if index >= 0),
        ))
    }

    pub(super) fn buffer_equals(
        &mut self,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (_, view) = self.buffer_receiver_view(receiver, "equals")?;
        let target = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let target_view = self.buffer_like_view(&target)?;
        if let Some(storage) = self.binary_storage_label_ref(target_view.buffer).cloned()
            && storage != Label::Public
        {
            self.join_into_pending_hostcall_result_label(Some(storage))?;
        }
        let left = self.typed_array_view_bytes(&view)?;
        let right = self.typed_array_view_bytes(&target_view)?;
        Ok(Value::Bool(left == right))
    }

    pub(super) fn buffer_compare_method(
        &mut self,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (_, view) = self.buffer_receiver_view(receiver, "compare")?;
        let target = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let target_view = self.buffer_like_view(&target)?;
        if let Some(storage) = self.binary_storage_label_ref(target_view.buffer).cloned()
            && storage != Label::Public
        {
            self.join_into_pending_hostcall_result_label(Some(storage))?;
        }
        let target_start =
            self.buffer_compare_bound_arg(args, 1, target_view.length, 0, "targetStart")?;
        let target_end = self.buffer_compare_bound_arg(
            args,
            2,
            target_view.length,
            target_view.length,
            "targetEnd",
        )?;
        let source_start = self.buffer_compare_bound_arg(args, 3, view.length, 0, "sourceStart")?;
        let source_end =
            self.buffer_compare_bound_arg(args, 4, view.length, view.length, "sourceEnd")?;
        let source = self.typed_array_view_bytes(&view)?;
        let target = self.typed_array_view_bytes(&target_view)?;
        Ok(Value::Int(Self::compare_buffer_bytes(
            &source[source_start..source_end.max(source_start)],
            &target[target_start..target_end.max(target_start)],
        )))
    }

    pub(super) fn buffer_compare_bound_arg(
        &self,
        args: RegRange,
        offset: u32,
        length: usize,
        default: usize,
        field: &str,
    ) -> Result<usize, InterpreterError> {
        let Some(value) = self.builtin_arg(args, offset)? else {
            return Ok(default);
        };
        if matches!(value, Value::Undefined) {
            return Ok(default);
        }
        let bound = self.buffer_numeric_length(&value, field, true)?;
        if bound > length {
            return Err(InterpreterError::RangeError {
                message: format!("Buffer.compare {field} {bound} exceeds length {length}"),
            });
        }
        Ok(bound)
    }

    pub(super) fn buffer_integer_offset(
        &self,
        args: RegRange,
        offset: u32,
    ) -> Result<usize, InterpreterError> {
        let value = match self.builtin_arg(args, offset)? {
            None | Some(Value::Undefined) => Value::Int(0),
            Some(value) => value,
        };
        self.typed_array_index_from_value(TypedArrayKind::Uint8, "offset", &value)
    }

    pub(super) fn buffer_read_integer_offset(
        &mut self,
        args: RegRange,
        view: &TypedArrayView,
        width: usize,
    ) -> Result<usize, InterpreterError> {
        self.buffer_offset_arg(args, 0, view, width)
    }

    /// Node's `offset` argument at `index` of a `width`-byte access: an
    /// integer from 0 to the view's length minus `width` (undefined is 0).
    pub(super) fn buffer_offset_arg(
        &mut self,
        args: RegRange,
        index: u32,
        view: &TypedArrayView,
        width: usize,
    ) -> Result<usize, InterpreterError> {
        let value = match self.builtin_arg(args, index)? {
            None | Some(Value::Undefined) => Value::Int(0),
            Some(value) => value,
        };
        let number = match &value {
            Value::Int(value) => *value as f64,
            Value::Float(value) => value.inner(),
            other => {
                return Err(self.throw_buffer_node_error(
                    "TypeError",
                    "ERR_INVALID_ARG_TYPE",
                    format!(
                        "The \"offset\" argument must be of type number. Received type {}",
                        other.type_name()
                    ),
                ));
            }
        };
        if number.is_nan() || (number.is_finite() && number.fract() != 0.0) {
            return Err(self.throw_buffer_node_error(
                "RangeError",
                "ERR_OUT_OF_RANGE",
                format!("The value of \"offset\" is out of range. Received {number}"),
            ));
        }
        if view.byte_length < width {
            return Err(self.throw_buffer_node_error(
                "RangeError",
                "ERR_BUFFER_OUT_OF_BOUNDS",
                "Attempt to access memory outside buffer bounds".to_string(),
            ));
        }
        let maximum = view.byte_length - width;
        if !number.is_finite() || number < 0.0 || number > maximum as f64 {
            return Err(self.throw_buffer_node_error(
                "RangeError",
                "ERR_OUT_OF_RANGE",
                format!(
                    "The value of \"offset\" is out of range. It must be >= 0 and <= {maximum}. Received {number}"
                ),
            ));
        }
        Ok(number as usize)
    }

    pub(super) fn buffer_integer_range(
        &self,
        view: &TypedArrayView,
        offset: usize,
        width: usize,
    ) -> Result<std::ops::Range<usize>, InterpreterError> {
        let relative_end =
            offset
                .checked_add(width)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "Buffer integer access range overflows host address space".to_string(),
                })?;
        if relative_end > view.byte_length {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Buffer integer access at offset {offset} with width {width} exceeds length {}",
                    view.byte_length
                ),
            });
        }
        let start =
            view.byte_offset
                .checked_add(offset)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "Buffer integer access absolute offset overflows host address space"
                        .to_string(),
                })?;
        let end = start
            .checked_add(width)
            .ok_or_else(|| InterpreterError::RangeError {
                message: "Buffer integer access absolute range overflows host address space"
                    .to_string(),
            })?;
        Ok(start..end)
    }

    pub(super) fn buffer_read_integer(
        &mut self,
        receiver: Value,
        args: RegRange,
        kind: BufferIntegerKind,
        little_endian: bool,
    ) -> Result<Value, InterpreterError> {
        let (_, view) = self.buffer_receiver_view(receiver, "read integer")?;
        let width = kind.byte_width();
        let offset = self.buffer_read_integer_offset(args, &view, width)?;
        let range = self.buffer_integer_range(&view, offset, width)?;
        self.with_array_buffer_bytes(view.buffer, |bytes| {
            let slot = bytes
                .get(range)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "Buffer integer read exceeds backing storage".to_string(),
                })?;
            let value = match kind {
                BufferIntegerKind::UInt8 => i64::from(slot[0]),
                BufferIntegerKind::UInt16 => {
                    let raw = [slot[0], slot[1]];
                    i64::from(if little_endian {
                        u16::from_le_bytes(raw)
                    } else {
                        u16::from_be_bytes(raw)
                    })
                }
                BufferIntegerKind::Int32 => {
                    let raw = [slot[0], slot[1], slot[2], slot[3]];
                    i64::from(if little_endian {
                        i32::from_le_bytes(raw)
                    } else {
                        i32::from_be_bytes(raw)
                    })
                }
                BufferIntegerKind::UInt32 => {
                    let raw = [slot[0], slot[1], slot[2], slot[3]];
                    i64::from(if little_endian {
                        u32::from_le_bytes(raw)
                    } else {
                        u32::from_be_bytes(raw)
                    })
                }
            };
            Ok(Value::Int(value))
        })?
    }

    pub(super) fn buffer_write_integer(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
        kind: BufferIntegerKind,
        little_endian: bool,
    ) -> Result<Value, InterpreterError> {
        let (target_id, _) = self.buffer_receiver_view(receiver, "write integer")?;
        self.buffer_write_numeric(
            module,
            target_id,
            args,
            BufferNumberFormat::Int {
                width: kind.byte_width(),
                signed: matches!(kind, BufferIntegerKind::Int32),
            },
            little_endian,
        )
    }

    /// Shared numeric write path. Conversion may execute guest code, so keep
    /// its observations scoped, reload the current view afterwards, and admit
    /// the backing-store label before publishing any bytes.
    fn buffer_write_numeric(
        &mut self,
        module: &Ir3Module,
        target_id: ObjectId,
        args: RegRange,
        format: BufferNumberFormat,
        little_endian: bool,
    ) -> Result<Value, InterpreterError> {
        // Node validates a variable byteLength before converting the value.
        let width = match format {
            BufferNumberFormat::Int { width, .. } => width,
            BufferNumberFormat::Variable { .. } => self.buffer_byte_length_arg(args, 2)?,
            BufferNumberFormat::Float32 => 4,
            BufferNumberFormat::Float64 | BufferNumberFormat::BigInt64 { .. } => 8,
        };
        let argument_end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let saved = self.begin_property_observation(args.start..argument_end)?;
        let outcome = (|| {
            self.json_observe_label(self.binary_storage_label(target_id))?;
            let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
            let mut bytes = self
                .with_gc_nested_request(vec![Value::Object(target_id)], |core| {
                    core.buffer_numeric_bytes(module, format, width, value)
                })?;
            if !little_endian {
                bytes[..width].reverse();
            }
            // ToNumber can resize or detach the buffer. Its view metadata is
            // refreshed by those operations; the pre-conversion copy is stale.
            // An out-of-bounds view has length zero and uses Node's Buffer
            // range error, not TypedArray's initial receiver validation.
            let view = self
                .typed_array_view_for_object(target_id)?
                .ok_or_else(|| InterpreterError::InternalError {
                    details: "validated Buffer lost its typed-array view".to_string(),
                })?;
            let offset = self.buffer_offset_arg(args, 1, &view, width)?;
            let range = self.buffer_integer_range(&view, offset, width)?;
            let label = self.json_parse_context_label()?;
            self.join_written_bytes_label(target_id, &label)?;
            self.with_array_buffer_bytes_mut(view.buffer, |storage| {
                let slot = storage
                    .get_mut(range)
                    .ok_or_else(|| InterpreterError::RangeError {
                        message: "Buffer write exceeds backing storage".to_string(),
                    })?;
                slot.copy_from_slice(&bytes[..width]);
                Ok::<(), InterpreterError>(())
            })??;
            Ok(Value::Int(
                i64::try_from(offset.saturating_add(width)).unwrap_or(i64::MAX),
            ))
        })();
        self.finish_property_read_observation(saved, outcome)
    }

    /// Node's `Buffer.prototype` numeric accessors that the dedicated kinds
    /// do not serve, and `write(string)` (bd-9vouw.437). A read takes
    /// `(offset)` (`(offset, byteLength)` for the variable-width family) and
    /// returns the value; a write takes `(value, offset)` (`(value, offset,
    /// byteLength)`) and returns the offset after the bytes it wrote.
    pub(super) fn buffer_numeric_method(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
        name: &str,
    ) -> Result<Value, InterpreterError> {
        if name == "write" {
            return self.buffer_write_string(receiver, args);
        }
        if name == "fill" {
            return self.buffer_fill(module, receiver, args);
        }
        if name == "lastIndexOf" {
            return self.buffer_index_of(module, receiver, args, false);
        }
        if let Some(encoding) = name.strip_suffix("Slice") {
            return self.buffer_encoded_slice(module, &receiver, args, encoding);
        }
        if let Some(encoding) = name.strip_suffix("Write") {
            return self.buffer_encoded_write(module, &receiver, args, encoding);
        }
        let Some((write, format, little_endian)) = BufferNumberFormat::parse(name) else {
            return Err(InterpreterError::TypeError {
                expected: "Buffer numeric accessor".to_string(),
                got: name.to_string(),
            });
        };
        let (target_id, view) = self.buffer_receiver_view(receiver, name)?;
        if write {
            return self.buffer_write_numeric(module, target_id, args, format, little_endian);
        }
        let width = match format {
            BufferNumberFormat::Int { width, .. } => width,
            BufferNumberFormat::Variable { .. } => self.buffer_byte_length_arg(args, 1)?,
            BufferNumberFormat::Float32 => 4,
            BufferNumberFormat::Float64 | BufferNumberFormat::BigInt64 { .. } => 8,
        };
        let offset = self.buffer_offset_arg(args, 0, &view, width)?;
        let range = self.buffer_integer_range(&view, offset, width)?;
        let mut bytes = self.with_array_buffer_bytes(view.buffer, |storage| {
            let slot = storage
                .get(range)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "Buffer read exceeds backing storage".to_string(),
                })?;
            let mut bytes = [0u8; 8];
            bytes[..width].copy_from_slice(slot);
            Ok::<[u8; 8], InterpreterError>(bytes)
        })??;
        if !little_endian {
            bytes[..width].reverse();
        }
        Ok(format.decode(bytes, width))
    }

    /// The `byteLength` argument of the variable-width accessors: an integer
    /// from 1 to 6.
    pub(super) fn buffer_byte_length_arg(
        &mut self,
        args: RegRange,
        index: u32,
    ) -> Result<usize, InterpreterError> {
        let value = self.builtin_arg(args, index)?.unwrap_or(Value::Undefined);
        let number = match &value {
            Value::Int(value) => *value as f64,
            Value::Float(value) => value.inner(),
            other => {
                return Err(self.throw_buffer_node_error(
                    "TypeError",
                    "ERR_INVALID_ARG_TYPE",
                    format!(
                        "The \"byteLength\" argument must be of type number. Received {}",
                        if matches!(other, Value::Undefined) {
                            "undefined".to_string()
                        } else {
                            format!("type {}", other.type_name())
                        }
                    ),
                ));
            }
        };
        if number.fract() != 0.0 || !(1.0..=6.0).contains(&number) {
            return Err(self.throw_buffer_node_error(
                "RangeError",
                "ERR_OUT_OF_RANGE",
                format!(
                    "The value of \"byteLength\" is out of range. It must be >= 1 and <= 6. Received {}",
                    node_out_of_range_received(number)
                ),
            ));
        }
        Ok(number as usize)
    }

    /// The `width` little-endian bytes a numeric write stores for `value`,
    /// after Node's range check (an integer format takes a Number, a
    /// BigInt64 format a BigInt).
    pub(super) fn buffer_numeric_bytes(
        &mut self,
        module: &Ir3Module,
        format: BufferNumberFormat,
        width: usize,
        value: Value,
    ) -> Result<[u8; 8], InterpreterError> {
        match format {
            BufferNumberFormat::Int { signed, .. } | BufferNumberFormat::Variable { signed } => {
                let number = self.conversion_to_number(Some(module), value, false)?;
                let bits = (width * 8) as i32;
                let (minimum, maximum) = if signed {
                    (-(2f64.powi(bits - 1)), 2f64.powi(bits - 1) - 1.0)
                } else {
                    (0.0, 2f64.powi(bits) - 1.0)
                };
                if number < minimum || number > maximum {
                    let bounds = if width > 4 {
                        if signed {
                            format!(">= -(2 ** {}) and < 2 ** {}", bits - 1, bits - 1)
                        } else {
                            format!(">= 0 and < 2 ** {bits}")
                        }
                    } else {
                        format!(">= {minimum} and <= {maximum}")
                    };
                    return Err(self.throw_buffer_node_error(
                        "RangeError",
                        "ERR_OUT_OF_RANGE",
                        format!(
                            "The value of \"value\" is out of range. It must be {bounds}. Received {}",
                            node_out_of_range_received(number)
                        ),
                    ));
                }
                let integer = if number.is_nan() {
                    0
                } else {
                    number.trunc() as i64
                };
                Ok((integer as u64).to_le_bytes())
            }
            BufferNumberFormat::Float32 => {
                let number = self.conversion_to_number(Some(module), value, false)?;
                Ok(u64::from((number as f32).to_bits()).to_le_bytes())
            }
            BufferNumberFormat::Float64 => {
                let number = self.conversion_to_number(Some(module), value, false)?;
                Ok(number.to_bits().to_le_bytes())
            }
            BufferNumberFormat::BigInt64 { signed } => {
                // Node mixes the value into BigInt arithmetic.
                let Value::BigInt(digits) = &value else {
                    return Err(self.throw_js_error(
                        "TypeError",
                        "Cannot mix BigInt and other types, use explicit conversions".to_string(),
                    ));
                };
                let parsed = digits.parse::<i128>().ok();
                let in_range = parsed.is_some_and(|parsed| {
                    if signed {
                        i64::try_from(parsed).is_ok()
                    } else {
                        u64::try_from(parsed).is_ok()
                    }
                });
                let Some(parsed) = parsed.filter(|_| in_range) else {
                    let bounds = if signed {
                        ">= -(2n ** 63n) and < 2n ** 63n"
                    } else {
                        ">= 0n and < 2n ** 64n"
                    };
                    let large = parsed.is_none_or(|parsed| parsed.unsigned_abs() > 1u128 << 32);
                    let received = if large {
                        group_decimal_digits(digits)
                    } else {
                        digits.to_string()
                    };
                    return Err(self.throw_buffer_node_error(
                        "RangeError",
                        "ERR_OUT_OF_RANGE",
                        format!(
                            "The value of \"value\" is out of range. It must be {bounds}. Received {received}n"
                        ),
                    ));
                };
                Ok((parsed as u64).to_le_bytes())
            }
        }
    }

    /// `buf.write(string[, offset[, length]][, encoding])`: the string's
    /// bytes in `encoding` (utf8 by default) copied in at `offset`, at most
    /// `length` of them and never a partial character; returns the count.
    pub(super) fn buffer_write_string(
        &mut self,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (_, view) = self.buffer_receiver_view(receiver, "write")?;
        let Some(Value::Str(text)) = self.builtin_arg(args, 0)? else {
            return Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_INVALID_ARG_TYPE",
                "The \"string\" argument must be of type string".to_string(),
            ));
        };
        let length = view.byte_length;
        let mut encoding = "utf8".to_string();
        let mut offset = 0usize;
        let mut count = length;
        match self.builtin_arg(args, 1)? {
            None | Some(Value::Undefined) => {}
            Some(Value::Str(name)) => encoding = name.to_string(),
            Some(_) => {
                offset = self.buffer_integer_offset(args, 1)?;
                if offset > length {
                    return Err(self.throw_buffer_node_error(
                        "RangeError",
                        "ERR_OUT_OF_RANGE",
                        format!(
                            "The value of \"offset\" is out of range. It must be >= 0 && <= {length}. Received {offset}"
                        ),
                    ));
                }
                count = length - offset;
                match self.builtin_arg(args, 2)? {
                    None | Some(Value::Undefined) => {}
                    Some(Value::Str(name)) => encoding = name.to_string(),
                    Some(_) => {
                        count = count.min(self.buffer_integer_offset(args, 2)?);
                        if let Some(Value::Str(name)) = self.builtin_arg(args, 3)? {
                            encoding = name.to_string();
                        }
                    }
                }
            }
        }
        let encoding = encoding.to_ascii_lowercase();
        let start =
            view.byte_offset
                .checked_add(offset)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "Buffer write offset overflows host address space".to_string(),
                })?;
        self.store_buffer_text(view.buffer, start, count, &text, &encoding)
    }

    /// Store at most `count` bytes of `text` in `encoding` at `start` of
    /// `buffer`, and return their number.
    fn store_buffer_text(
        &mut self,
        buffer: ObjectId,
        start: usize,
        count: usize,
        text: &JsString,
        encoding: &str,
    ) -> Result<Value, InterpreterError> {
        let bytes = self.decode_buffer_string(text, encoding)?;
        let mut written = bytes.len().min(count);
        // Node writes whole characters only.
        if written < bytes.len() {
            match encoding {
                "utf8" | "utf-8" => {
                    while written > 0 && bytes[written] & 0xc0 == 0x80 {
                        written -= 1;
                    }
                }
                "ucs2" | "ucs-2" | "utf16le" | "utf-16le" => written -= written % 2,
                _ => {}
            }
        }
        self.with_array_buffer_bytes_mut(buffer, |storage| {
            let slot = storage.get_mut(start..start + written).ok_or_else(|| {
                InterpreterError::RangeError {
                    message: "Buffer write exceeds backing storage".to_string(),
                }
            })?;
            slot.copy_from_slice(&bytes[..written]);
            Ok::<(), InterpreterError>(())
        })??;
        Ok(Value::Int(i64::try_from(written).unwrap_or(i64::MAX)))
    }

    /// The bytes that a method named after an encoding works on: any view of
    /// an ArrayBuffer, not only a Buffer.
    fn buffer_encoded_receiver(
        &mut self,
        receiver: &Value,
    ) -> Result<(ObjectId, usize, usize), InterpreterError> {
        match self.crypto_binary_view_range(receiver, false) {
            Err(InterpreterError::TypeError { .. }) => Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_INVALID_ARG_TYPE",
                "argument must be a buffer".to_string(),
            )),
            range => range,
        }
    }

    fn buffer_encoded_number(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        index: u32,
    ) -> Result<Option<f64>, InterpreterError> {
        match self.builtin_arg(args, index)? {
            None | Some(Value::Undefined) => Ok(None),
            Some(value) => self
                .conversion_to_number(Some(module), value, false)
                .map(Some),
        }
    }

    /// An index as Node's native Buffer code reads it: anything that turns
    /// into a number, cut to an integer that must not be negative.
    fn buffer_encoded_index(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        index: u32,
        default: usize,
    ) -> Result<usize, InterpreterError> {
        let Some(number) = self.buffer_encoded_number(module, args, index)? else {
            return Ok(default);
        };
        usize::try_from(Self::f64_as_integer(number)).map_err(|_| self.buffer_index_out_of_range())
    }

    fn buffer_index_out_of_range(&mut self) -> InterpreterError {
        self.throw_buffer_node_error(
            "RangeError",
            "ERR_OUT_OF_RANGE",
            "Index out of range".to_string(),
        )
    }

    fn buffer_argument_out_of_bounds(&mut self, name: &str) -> InterpreterError {
        self.throw_buffer_node_error(
            "RangeError",
            "ERR_BUFFER_OUT_OF_BOUNDS",
            format!("\"{name}\" is outside of buffer bounds"),
        )
    }

    /// `buf.latin1Slice([start[, end]])` and its relatives: the text of the
    /// bytes in the encoding that the name says (bd-yniu8).
    fn buffer_encoded_slice(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        args: RegRange,
        encoding: &str,
    ) -> Result<Value, InterpreterError> {
        let (_, _, length) = self.buffer_encoded_receiver(receiver)?;
        let start = self.buffer_encoded_index(module, args, 0, 0)?;
        let end = self.buffer_encoded_index(module, args, 1, length)?;
        // Converting a bound may have resized or detached the buffer.
        let (buffer, offset, length) = self.buffer_encoded_receiver(receiver)?;
        if end > length {
            return Err(self.buffer_index_out_of_range());
        }
        if start >= end {
            return Ok(Value::str(""));
        }
        // Admits the copy to the memory budget.
        let bytes = self.copy_crypto_binary_view_range(buffer, offset + start, end - start)?;
        Ok(Value::str(self.encode_buffer_bytes(&bytes, encoding)?))
    }

    /// `buf.latin1Write(string[, offset[, length]])` and its relatives. In
    /// Node `ascii`, `latin1` and `utf8` check both bounds before anything
    /// else and take no length beyond the end; the others cut it.
    fn buffer_encoded_write(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        args: RegRange,
        encoding: &str,
    ) -> Result<Value, InterpreterError> {
        let (_, _, size) = self.buffer_encoded_receiver(receiver)?;
        let strict = matches!(encoding, "ascii" | "latin1" | "utf8");
        let text = self.builtin_arg(args, 0)?;
        if !strict && !matches!(text, Some(Value::Str(_))) {
            return Err(self.buffer_text_expected());
        }
        let (offset, count) = if strict {
            // NaN passes both checks, as in Node, and counts as 0.
            let offset = self.buffer_encoded_number(module, args, 1)?.unwrap_or(0.0);
            if offset < 0.0 || offset > size as f64 {
                return Err(self.buffer_argument_out_of_bounds("offset"));
            }
            let left = size as f64 - offset;
            let count = self.buffer_encoded_number(module, args, 2)?.unwrap_or(left);
            if count < 0.0 || count > left {
                return Err(self.buffer_argument_out_of_bounds("length"));
            }
            (offset as usize, count as usize)
        } else {
            let offset = self.buffer_encoded_index(module, args, 1, 0)?;
            if offset > size {
                return Err(self.buffer_argument_out_of_bounds("offset"));
            }
            (offset, self.buffer_encoded_index(module, args, 2, size)?)
        };
        let Some(Value::Str(text)) = text else {
            return Err(self.buffer_text_expected());
        };
        // Converting a bound may have resized or detached the buffer.
        let (buffer, start, size) = self.buffer_encoded_receiver(receiver)?;
        let Some(left) = size.checked_sub(offset) else {
            return Err(self.buffer_argument_out_of_bounds("offset"));
        };
        self.store_buffer_text(buffer, start + offset, count.min(left), &text, encoding)
    }

    fn buffer_text_expected(&mut self) -> InterpreterError {
        self.throw_buffer_node_error(
            "TypeError",
            "ERR_INVALID_ARG_TYPE",
            "argument must be a string".to_string(),
        )
    }

    /// `buf.fill(value[, offset[, end]][, encoding])`: a string, a Buffer
    /// or another view repeats its bytes over the range; any other value
    /// stores the one byte it converts to. %TypedArray%.prototype.fill, which
    /// a Buffer had before, stored NaN (0) for each of the first three.
    fn buffer_fill(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (target_id, view) = self.typed_array_receiver_view(receiver, "fill")?;
        if view.kind != TypedArrayKind::Uint8 {
            return Err(InterpreterError::TypeError {
                expected: "Buffer or Uint8Array receiver for Buffer.prototype.fill".to_string(),
                got: view.kind.type_name().to_string(),
            });
        }
        let mut offset = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let mut end = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
        let mut encoding = "utf8".to_string();
        if matches!(self.builtin_arg(args, 0)?, Some(Value::Str(_))) {
            let name = if matches!(offset, Value::Undefined | Value::Str(_)) {
                std::mem::replace(&mut offset, Value::Undefined)
            } else if matches!(end, Value::Str(_)) {
                std::mem::replace(&mut end, Value::Undefined)
            } else {
                self.builtin_arg(args, 3)?.unwrap_or(Value::Undefined)
            };
            encoding = self.buffer_fill_encoding(name)?;
        }
        let (offset, end) = if matches!(offset, Value::Undefined) {
            (0, view.byte_length)
        } else {
            let offset = self.buffer_fill_bound("offset", &offset, 9_007_199_254_740_991)?;
            let end = if matches!(end, Value::Undefined) {
                view.byte_length
            } else {
                self.buffer_fill_bound("end", &end, view.byte_length)?
            };
            (offset, end)
        };
        if offset >= end {
            return Ok(Value::Object(target_id));
        }
        let pattern = self.buffer_fill_pattern(Some(module), args, 0, &encoding)?;
        // Converting the value may have resized or detached the buffer.
        let view = self.typed_array_view_for_object(target_id)?.unwrap_or(view);
        Self::reject_out_of_bounds_typed_array(&view, "fill")?;
        let end = end.min(view.byte_length);
        if offset < end {
            self.with_array_buffer_bytes_mut(view.buffer, |storage| {
                let range = view.byte_offset + offset..view.byte_offset + end;
                let slot = storage
                    .get_mut(range)
                    .ok_or_else(|| InterpreterError::RangeError {
                        message: "Buffer fill exceeds backing storage".to_string(),
                    })?;
                for (byte, value) in slot.iter_mut().zip(pattern.iter().cycle()) {
                    *byte = *value;
                }
                Ok::<(), InterpreterError>(())
            })??;
        }
        Ok(Value::Object(target_id))
    }

    /// The bytes a fill repeats, from the argument at `index`: a string's
    /// in `encoding` (a zero for an empty one), those a view covers, or the
    /// one byte any other value converts to. A string or a view without a
    /// byte to repeat is refused, as in Node.
    fn buffer_fill_pattern(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        index: u32,
        encoding: &str,
    ) -> Result<Vec<u8>, InterpreterError> {
        let value = self.builtin_arg(args, index)?.unwrap_or(Value::Undefined);
        let source_view = match &value {
            Value::Object(id) => self
                .heap
                .get(id.0 as usize)
                .filter(|object| object.typed_array.is_some() || object.data_view.is_some())
                .map(|_| *id),
            _ => None,
        };
        let bytes = if let Value::Str(text) = &value {
            if text.utf16_len() == 0 {
                vec![0]
            } else {
                self.decode_buffer_string(text, encoding)?
            }
        } else if let Some(source) = source_view {
            // The bytes keep the source's label in whatever they fill.
            let contents = self
                .object_mutation_labels
                .get(&source)
                .cloned()
                .unwrap_or(Label::Public)
                .join(&self.binary_storage_label(source));
            if contents != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(contents))?;
            }
            self.crypto_binary_view_bytes_with_mode(&value, false)?
        } else {
            let number = self
                .builtin_number_arg_in(module, args, index)?
                .unwrap_or(Value::Undefined);
            self.check_buffer_temporary_bytes(1)?;
            vec![Self::typed_array_u8_value(&number)]
        };
        if bytes.is_empty() {
            let inspected = self.inspect_with_depth(None, &value, 0)?;
            let received = if inspected.chars().count() > 128 {
                format!("{}...", inspected.chars().take(128).collect::<String>())
            } else {
                inspected
            };
            return Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_INVALID_ARG_VALUE",
                format!("The argument 'value' is invalid. Received {received}"),
            ));
        }
        Ok(bytes)
    }

    /// The lowercase name of a fill's encoding argument; undefined, null
    /// and an empty name are utf8. Checked before the range and the value.
    fn buffer_fill_encoding(&mut self, encoding: Value) -> Result<String, InterpreterError> {
        let name = match encoding {
            Value::Undefined | Value::Null => String::new(),
            Value::Str(name) => name.to_string(),
            other => {
                let received = self.node_received_description(&other);
                return Err(self.throw_buffer_node_error(
                    "TypeError",
                    "ERR_INVALID_ARG_TYPE",
                    format!(
                        "The \"encoding\" argument must be of type string. Received {received}"
                    ),
                ));
            }
        };
        if name.is_empty() {
            return Ok("utf8".to_string());
        }
        self.known_buffer_encoding(name)
    }

    /// `name` in lowercase, or Node's ERR_UNKNOWN_ENCODING.
    fn known_buffer_encoding(&mut self, name: String) -> Result<String, InterpreterError> {
        let encoding = name.to_ascii_lowercase();
        match self.decode_buffer_string(&JsString::from(""), &encoding) {
            Ok(_) => Ok(encoding),
            Err(InterpreterError::TypeError { .. }) => Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_UNKNOWN_ENCODING",
                format!("Unknown encoding: {name}"),
            )),
            Err(error) => Err(error),
        }
    }

    /// The `offset` or `end` of a fill, or a bound of
    /// `Buffer.copyBytesFrom`: an integer from 0 to `maximum`.
    fn buffer_fill_bound(
        &mut self,
        name: &str,
        value: &Value,
        maximum: usize,
    ) -> Result<usize, InterpreterError> {
        let number = match value {
            Value::Int(number) => *number as f64,
            Value::Float(number) => number.inner(),
            other => return Err(self.buffer_number_expected(name, other)),
        };
        let wanted = if !number.is_finite() || number.fract() != 0.0 {
            "an integer".to_string()
        } else if number < 0.0 || number > maximum as f64 {
            format!(">= 0 && <= {maximum}")
        } else {
            return Ok(number as usize);
        };
        Err(self.number_out_of_range(name, &wanted, number))
    }

    pub(super) fn buffer_copy(
        &mut self,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (source_id, source_view) = self.buffer_receiver_view(receiver, "copy")?;
        let target = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let Value::Object(target_id) = target else {
            return Err(InterpreterError::TypeError {
                expected: "Buffer or Uint8Array copy target".to_string(),
                got: target.type_name().to_string(),
            });
        };
        let target_view = self
            .typed_array_view_for_object(target_id)?
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "Buffer or Uint8Array copy target".to_string(),
                got: "ordinary object".to_string(),
            })?;
        if target_view.kind != TypedArrayKind::Uint8 {
            return Err(InterpreterError::TypeError {
                expected: "Buffer or Uint8Array copy target".to_string(),
                got: target_view.kind.type_name().to_string(),
            });
        }
        let target_start = self.buffer_copy_bound_arg(args, 1, target_view.length, 0)?;
        let source_start = self.buffer_copy_source_start_arg(args, 2, source_view.length)?;
        let source_end =
            self.buffer_copy_bound_arg(args, 3, source_view.length, source_view.length)?;
        let count = source_end
            .saturating_sub(source_start)
            .min(target_view.length.saturating_sub(target_start));
        let source_offset = source_view
            .byte_offset
            .checked_add(source_start)
            .ok_or_else(|| InterpreterError::RangeError {
                message: "Buffer copy source offset overflows host address space".to_string(),
            })?;
        let source_limit =
            source_offset
                .checked_add(count)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "Buffer copy source range overflows host address space".to_string(),
                })?;
        let target_offset = target_view
            .byte_offset
            .checked_add(target_start)
            .ok_or_else(|| InterpreterError::RangeError {
                message: "Buffer copy target offset overflows host address space".to_string(),
            })?;
        if count != 0
            && source_view.buffer != target_view.buffer
            && self.binary_storage_label_ref(source_id) > self.binary_storage_label_ref(target_id)
        {
            let label = self.authenticated_buffer_backing_label(source_id, 2)?;
            self.join_written_bytes_label(target_id, &label)?;
        }
        self.copy_buffer_range(
            source_view.buffer,
            source_offset..source_limit,
            target_view.buffer,
            target_offset,
            OverlappingCopy::Snapshot,
        )?;
        Ok(Value::Int(i64::try_from(count).unwrap_or(i64::MAX)))
    }

    pub(super) fn buffer_copy_bound_arg(
        &self,
        args: RegRange,
        offset: u32,
        length: usize,
        default: usize,
    ) -> Result<usize, InterpreterError> {
        let Some(value) = self.builtin_arg(args, offset)? else {
            return Ok(default);
        };
        if matches!(value, Value::Undefined) {
            return Ok(default);
        }
        if Self::coerce_to_float(&value).is_some_and(f64::is_infinite) {
            return Ok(0);
        }
        let bound = Self::value_as_integer(&value);
        if bound < 0 {
            return Err(InterpreterError::RangeError {
                message: "Buffer.copy bounds must be non-negative".to_string(),
            });
        }
        Ok(usize::try_from(bound).unwrap_or(usize::MAX).min(length))
    }

    pub(super) fn buffer_copy_source_start_arg(
        &self,
        args: RegRange,
        offset: u32,
        length: usize,
    ) -> Result<usize, InterpreterError> {
        let Some(value) = self.builtin_arg(args, offset)? else {
            return Ok(0);
        };
        if matches!(value, Value::Undefined) {
            return Ok(0);
        }
        if Self::coerce_to_float(&value).is_some_and(f64::is_infinite) {
            return Ok(0);
        }
        let bound = Self::value_as_integer(&value);
        if bound < 0 || usize::try_from(bound).map_or(true, |bound| bound > length) {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Buffer.copy sourceStart must be between 0 and {length}, received {bound}"
                ),
            });
        }
        Ok(bound as usize)
    }

    pub(super) fn buffer_to_json(&mut self, receiver: Value) -> Result<Value, InterpreterError> {
        let (_, view) = self.buffer_receiver_view(receiver, "toJSON")?;
        let bytes = self.typed_array_view_bytes(&view)?;
        let values_temporary = bytes
            .len()
            .checked_mul(std::mem::size_of::<Value>())
            .ok_or_else(|| InterpreterError::RangeError {
                message: "Buffer.toJSON temporary size overflows".to_string(),
            })?;
        let mut data_object_bytes = MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES.saturating_add(
            Self::estimate_property_entry_bytes(
                "length",
                &Value::Int(i64::try_from(bytes.len()).unwrap_or(i64::MAX)),
            ),
        );
        for index in 0..bytes.len() {
            data_object_bytes = data_object_bytes.saturating_add(
                Self::estimate_property_entry_bytes(&index.to_string(), &Value::Int(0)),
            );
        }
        let wrapper_object_bytes = MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES
            .saturating_add(Self::estimate_property_entry_bytes(
                "type",
                &Value::str("Buffer"),
            ))
            .saturating_add(Self::estimate_property_entry_bytes(
                "data",
                &Value::Object(ObjectId(0)),
            ));
        let temporary_and_heap = u64::try_from(values_temporary)
            .unwrap_or(u64::MAX)
            .saturating_add(data_object_bytes)
            .saturating_add(wrapper_object_bytes);
        self.check_temporary_memory_budget(temporary_and_heap)?;
        let requested_heap_objects = self.heap_object_count_u32().saturating_add(2);
        if requested_heap_objects > self.config.max_heap_objects {
            return Err(
                self.memory_budget_error(self.estimated_memory_bytes, requested_heap_objects)
            );
        }
        let values = bytes
            .iter()
            .copied()
            .map(|byte| Value::Int(i64::from(byte)))
            .collect::<Vec<_>>();
        let data = self.alloc_array_from_values(&values)?;
        let object = self.alloc_object_with_properties(&[
            ("type", Value::str("Buffer")),
            ("data", Value::Object(data)),
        ])?;
        if let Some(storage_label) = self.binary_storage_label_ref(view.buffer).cloned()
            && storage_label != Label::Public
        {
            self.join_object_mutation_label(data, &storage_label)?;
            self.join_object_mutation_label(object, &storage_label)?;
        }
        Ok(Value::Object(object))
    }

    pub(super) fn buffer_swap(
        &mut self,
        receiver: Value,
        width: usize,
    ) -> Result<Value, InterpreterError> {
        let (object_id, view) = self.buffer_receiver_view(receiver, "swap")?;
        if view.byte_length % width != 0 {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Buffer size {} must be a multiple of {width} bytes",
                    view.byte_length
                ),
            });
        }
        let start = view.byte_offset;
        let end =
            start
                .checked_add(view.byte_length)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "Buffer swap range overflows host address space".to_string(),
                })?;
        self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
            let range = bytes
                .get_mut(start..end)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "Buffer swap range exceeds backing storage".to_string(),
                })?;
            for chunk in range.chunks_exact_mut(width) {
                chunk.reverse();
            }
            Ok::<(), InterpreterError>(())
        })??;
        Ok(Value::Object(object_id))
    }

    pub(super) fn data_view_index_from_value(
        &self,
        field: &str,
        value: &Value,
    ) -> Result<usize, InterpreterError> {
        let Some(index) = Self::to_index_value(value)? else {
            return Err(error_text::refused_view(
                field,
                "DataView",
                &self.value_to_string(value),
            ));
        };
        usize::try_from(index).map_err(|_| InterpreterError::RangeError {
            message: format!("DataView {field} {index} exceeds host addressable size"),
        })
    }

    pub(super) fn data_view_optional_index_arg(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        offset: u32,
        field: &str,
    ) -> Result<Option<usize>, InterpreterError> {
        if offset >= args.count {
            return Ok(None);
        }
        let value = self.read_reg(args.start + offset)?;
        if matches!(value, Value::Undefined) {
            return Ok(None);
        }
        let value = self.object_to_number_primitive(module, value)?;
        self.data_view_index_from_value(field, &value).map(Some)
    }

    pub(super) fn data_view_buffer_view_shape(
        &mut self,
        module: Option<&Ir3Module>,
        buffer_id: ObjectId,
        args: RegRange,
    ) -> Result<(usize, usize, Option<ViewBounds>), InterpreterError> {
        // ES2024 25.3.2.1 steps 3-9: byteOffset, a detached buffer, the
        // offset against the buffer's length, then byteLength. Over a
        // resizable buffer a view without byteLength tracks the buffer
        // (bd-9vouw.256).
        let byte_offset = self
            .data_view_optional_index_arg(module, args, 1, "byteOffset")?
            .unwrap_or(0);
        let offset_label = self.pending_hostcall_result_label.clone();
        let (_, detached) = self.buffer_resizability(buffer_id)?;
        if detached {
            return Err(InterpreterError::TypeError {
                expected: "an attached ArrayBuffer for DataView".to_string(),
                got: "a detached ArrayBuffer".to_string(),
            });
        }
        let buffer_len = self.array_buffer_byte_length(buffer_id)?;
        if byte_offset > buffer_len {
            return Err(error_text::refused_view(
                "byteOffset",
                "DataView",
                &byte_offset.to_string(),
            ));
        }

        let remaining = buffer_len - byte_offset;
        let explicit_length = self.data_view_optional_index_arg(module, args, 2, "byteLength")?;
        if let Some(offset_label) = offset_label
            && offset_label != Label::Public
        {
            self.join_into_pending_hostcall_result_label(Some(offset_label))?;
        }
        let bounds = self.new_view_bounds(buffer_id, explicit_length)?;
        let byte_length = explicit_length.unwrap_or(remaining);
        let end =
            byte_offset
                .checked_add(byte_length)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: format!(
                        "DataView byteOffset {byte_offset} plus byteLength {byte_length} overflows"
                    ),
                })?;
        if end > buffer_len {
            return Err(InterpreterError::RangeError {
                message: format!("Invalid DataView length {byte_length}"),
            });
        }

        Ok((byte_offset, byte_length, bounds))
    }

    pub(super) fn data_view_byte_offset_arg(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        method_name: &str,
    ) -> Result<usize, InterpreterError> {
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Int(0));
        let value = self.object_to_number_primitive(Some(module), value)?;
        self.data_view_index_from_value(
            &format!("byteOffset for DataView.prototype.{method_name}"),
            &value,
        )
    }

    pub(super) fn data_view_little_endian_arg(
        &self,
        args: RegRange,
        offset: u32,
    ) -> Result<bool, InterpreterError> {
        Ok(self
            .builtin_arg(args, offset)?
            .map(|value| value.is_truthy())
            .unwrap_or(false))
    }

    pub(super) fn data_view_receiver_view(
        &self,
        receiver: Value,
        method_name: &str,
    ) -> Result<DataViewView, InterpreterError> {
        let Value::Object(object_id) = receiver else {
            return Err(InterpreterError::TypeError {
                expected: format!("DataView receiver for DataView.prototype.{method_name}"),
                got: receiver.type_name().to_string(),
            });
        };
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        object.data_view.as_deref().cloned().ok_or_else(|| {
            let got = object.brand().unwrap_or("object").to_string();
            InterpreterError::TypeError {
                expected: format!("DataView receiver for DataView.prototype.{method_name}"),
                got,
            }
        })
    }

    pub(super) fn data_view_absolute_range(
        view: &DataViewView,
        method_name: &str,
        byte_offset: usize,
        byte_width: usize,
    ) -> Result<(usize, usize), InterpreterError> {
        let relative_end =
            byte_offset
                .checked_add(byte_width)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: format!(
                        "DataView.prototype.{method_name} byteOffset {byte_offset} plus {byte_width} bytes overflows"
                    ),
                })?;
        if relative_end > view.byte_length {
            return Err(InterpreterError::RangeError {
                message: "Offset is outside the bounds of the DataView".to_string(),
            });
        }
        let start = view.byte_offset.checked_add(byte_offset).ok_or_else(|| {
            InterpreterError::RangeError {
                message: format!("DataView.prototype.{method_name} absolute byteOffset overflows"),
            }
        })?;
        let end = start
            .checked_add(byte_width)
            .ok_or_else(|| InterpreterError::RangeError {
                message: format!("DataView.prototype.{method_name} byte range overflows"),
            })?;
        Ok((start, end))
    }

    pub(super) fn data_view_get_integer(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
        kind: DataViewIntegerKind,
    ) -> Result<Value, InterpreterError> {
        let method_name = kind.method_name(false);
        // RequireInternalSlot before the arguments are coerced.
        self.data_view_receiver_view(receiver.clone(), method_name)?;
        let byte_offset = self.data_view_byte_offset_arg(module, args, method_name)?;
        let little_endian = if kind.byte_width() == 1 {
            false
        } else {
            self.data_view_little_endian_arg(args, 1)?
        };
        // ES2024 25.3.1.5-6 steps 7-8: the view's bounds after the coercions,
        // which may have resized or detached its buffer (bd-9vouw.256).
        let view = self.data_view_receiver_view(receiver, method_name)?;
        Self::reject_out_of_bounds_data_view(&view, method_name)?;
        let (start, end) =
            Self::data_view_absolute_range(&view, method_name, byte_offset, kind.byte_width())?;
        self.with_array_buffer_bytes(view.buffer, |bytes| {
            let slot = bytes
                .get(start..end)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: format!(
                        "DataView.prototype.{method_name} absolute byte range is out of bounds"
                    ),
                })?;
            let mut raw = [0u8; 8];
            raw[..slot.len()].copy_from_slice(slot);
            let ordered = |width: usize| -> [u8; 8] {
                let mut bytes = [0u8; 8];
                bytes[..width].copy_from_slice(&raw[..width]);
                if !little_endian {
                    bytes[..width].reverse();
                }
                bytes
            };
            // `ordered` yields little-endian bytes for every width.
            Ok(match kind {
                DataViewIntegerKind::Uint8 => Value::Int(i64::from(raw[0])),
                DataViewIntegerKind::Int8 => Value::Int(i64::from(raw[0] as i8)),
                DataViewIntegerKind::Int16 => {
                    let bytes = ordered(2);
                    Value::Int(i64::from(i16::from_le_bytes([bytes[0], bytes[1]])))
                }
                DataViewIntegerKind::Uint16 => {
                    let bytes = ordered(2);
                    Value::Int(i64::from(u16::from_le_bytes([bytes[0], bytes[1]])))
                }
                DataViewIntegerKind::Int32 => {
                    let bytes = ordered(4);
                    Value::Int(i64::from(i32::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3],
                    ])))
                }
                DataViewIntegerKind::Uint32 => {
                    let bytes = ordered(4);
                    Value::Int(i64::from(u32::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3],
                    ])))
                }
                DataViewIntegerKind::Float16 => {
                    let bytes = ordered(2);
                    js_number_to_value(binary16::decode(u16::from_le_bytes([bytes[0], bytes[1]])))
                }
                DataViewIntegerKind::Float32 => {
                    let bytes = ordered(4);
                    js_number_to_value(f64::from(f32::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3],
                    ])))
                }
                DataViewIntegerKind::Float64 => js_number_to_value(f64::from_le_bytes(ordered(8))),
                DataViewIntegerKind::BigInt64 => Value::BigInt(Arc::from(
                    i64::from_le_bytes(ordered(8)).to_string().as_str(),
                )),
                DataViewIntegerKind::BigUint64 => Value::BigInt(Arc::from(
                    u64::from_le_bytes(ordered(8)).to_string().as_str(),
                )),
            })
        })?
    }

    pub(super) fn data_view_set_integer(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
        kind: DataViewIntegerKind,
    ) -> Result<Value, InterpreterError> {
        let method_name = kind.method_name(true);
        // RequireInternalSlot before the arguments are coerced.
        self.data_view_receiver_view(receiver.clone(), method_name)?;
        let mut observed_label = Label::Public;
        let byte_offset = self.data_view_byte_offset_arg(module, args, method_name)?;
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        let value = match kind {
            DataViewIntegerKind::BigInt64 | DataViewIntegerKind::BigUint64 => {
                let value = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                self.object_to_number_primitive(Some(module), value)?
            }
            _ => self
                .builtin_number_arg(module, args, 1)?
                .unwrap_or(Value::Undefined),
        };
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        if observed_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(observed_label))?;
        }
        let little_endian = if kind.byte_width() == 1 {
            false
        } else {
            self.data_view_little_endian_arg(args, 2)?
        };
        // ES2020 24.3.1.2 SetViewValue converts the value (ToNumber, or
        // ToBigInt for the BigInt kinds) before the range check.
        let mut bytes: [u8; 8] = match kind {
            DataViewIntegerKind::Uint8 => {
                u64::from(Self::typed_array_u8_value(&value)).to_le_bytes()
            }
            DataViewIntegerKind::Int8 => {
                Self::typed_array_unsigned_mod(&value, 1 << 8).to_le_bytes()
            }
            DataViewIntegerKind::Int16 | DataViewIntegerKind::Uint16 => {
                Self::typed_array_unsigned_mod(&value, 1 << 16).to_le_bytes()
            }
            DataViewIntegerKind::Int32 => {
                u64::from(Self::typed_array_i32_value(&value) as u32).to_le_bytes()
            }
            DataViewIntegerKind::Uint32 => {
                u64::from(Self::typed_array_u32_value(&value)).to_le_bytes()
            }
            DataViewIntegerKind::Float16 => {
                u64::from(binary16::encode(Self::typed_array_number(&value))).to_le_bytes()
            }
            DataViewIntegerKind::Float32 => {
                u64::from((Self::typed_array_number(&value) as f32).to_bits()).to_le_bytes()
            }
            DataViewIntegerKind::Float64 => {
                Self::typed_array_number(&value).to_bits().to_le_bytes()
            }
            DataViewIntegerKind::BigInt64 | DataViewIntegerKind::BigUint64 => {
                let digits = self.bigint_digits_of(value)?;
                let wrapped = bigint_ops::as_uint_n(64, &digits).map_err(|error| {
                    InterpreterError::RangeError {
                        message: error.message().to_string(),
                    }
                })?;
                wrapped
                    .parse::<u64>()
                    .map_err(|_| InterpreterError::RangeError {
                        message: format!("DataView.prototype.{method_name} value out of range"),
                    })?
                    .to_le_bytes()
            }
        };
        let width = kind.byte_width();
        if !little_endian {
            bytes[..width].reverse();
        }
        // ES2024 25.3.1.5-6 steps 7-8: the view's bounds after the coercions,
        // which may have resized or detached its buffer (bd-9vouw.256).
        let view = self.data_view_receiver_view(receiver, method_name)?;
        Self::reject_out_of_bounds_data_view(&view, method_name)?;
        let (start, end) = Self::data_view_absolute_range(&view, method_name, byte_offset, width)?;
        self.with_array_buffer_bytes_mut(view.buffer, |buffer| {
            let slot = buffer
                .get_mut(start..end)
                .ok_or_else(|| InterpreterError::RangeError {
                    message: format!(
                        "DataView.prototype.{method_name} absolute byte range is out of bounds"
                    ),
                })?;
            slot.copy_from_slice(&bytes[..width]);
            Ok::<(), InterpreterError>(())
        })??;
        Ok(Value::Undefined)
    }

    /// ES2020 7.1.13 ToBigInt as decimal digits: a BigInt, a boolean (0n/1n)
    /// or a string that parses as one; a Number, undefined, null or Symbol is
    /// a TypeError and an unparsable string a SyntaxError.
    pub(super) fn bigint_digits_of(&mut self, value: Value) -> Result<String, InterpreterError> {
        match value {
            Value::BigInt(digits) => Ok(digits.to_string()),
            Value::Bool(flag) => Ok(i64::from(flag).to_string()),
            Value::Str(text) => {
                let text = text.to_string();
                bigint_ops::from_string(&text).ok_or_else(|| {
                    self.throw_js_error("SyntaxError", format!("Cannot convert {text} to a BigInt"))
                })
            }
            other => Err(self.not_a_bigint(&other)),
        }
    }

    /// Coerce a value to f64 for floating-point operations.
    /// ES2020 ToNumber for a `Math.*` argument (bd-9vouw.63). Numbers pass
    /// through unchanged (so integer fast paths keep their `Int`); other
    /// primitives convert (`'5'` -> 5, `true` -> 1, `null` -> 0, `undefined`
    /// -> NaN); objects convert through ToPrimitive with hint "number" when a
    /// module is available for the reentrant call (NaN otherwise); Symbol and
    /// BigInt throw TypeError. Arms read their arguments through this in
    /// argument order, so observable `valueOf` calls happen left to right.
    pub(super) fn math_argument_value(
        &mut self,
        register: u32,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        let value = self.read_reg(register)?;
        if matches!(value, Value::Int(_) | Value::Float(_)) {
            return Ok(value);
        }
        let primitive = if value.is_object_like() && module.is_some() {
            self.coerce_runtime_primitive_with_hint(module, value, "number")?
        } else {
            value
        };
        match primitive {
            Value::Int(_) | Value::Float(_) => Ok(primitive),
            Value::Symbol(_) => Err(InterpreterError::TypeError {
                expected: "value convertible to a number".to_string(),
                got: "Symbol (Cannot convert a Symbol value to a number)".to_string(),
            }),
            Value::BigInt(_) => Err(InterpreterError::TypeError {
                expected: "value convertible to a number".to_string(),
                got: "BigInt (Cannot convert a BigInt value to a number)".to_string(),
            }),
            other => Ok(Value::Float(Float64::new(
                Self::coerce_to_float(&other).unwrap_or(f64::NAN),
            ))),
        }
    }

    pub(super) fn coerce_to_float(value: &Value) -> Option<f64> {
        match value {
            Value::Int(n) => Some(*n as f64),
            Value::BigInt(_) | Value::Symbol(_) => None,
            Value::Float(f) => Some(f.inner()),
            Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Value::Null => Some(0.0),
            // ES2020 7.1.4.1.1 StringToNumber: JS whitespace, 0x/0o/0b
            // literals, and NaN (not a refusal) for anything else.
            Value::Str(s) => Some(primitive_conversion::string_number(s)),
            Value::Undefined => Some(f64::NAN),
            Value::Object(_)
            | Value::Function(_)
            | Value::Closure(_)
            | Value::Iterator(_)
            | Value::GeneratorFunction(_)
            | Value::Generator(_)
            | Value::Promise(_)
            | Value::BuiltinFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncFunctionObject(_)
            | Value::AsyncGeneratorFunction(_)
            | Value::AsyncGeneratorObject(_)
            | Value::Accessor { .. } => Some(f64::NAN),
        }
    }

    /// Convert a Value to its string representation using JavaScript toString semantics.
    /// This unified implementation ensures all string case-conversion builtin paths
    /// have consistent behavior across all Value enum variants.
    pub(super) fn value_to_primitive_string(value: &Value) -> String {
        match value {
            Value::Str(s) => s.to_string(),
            Value::Null => "null".to_string(),
            Value::Undefined => "undefined".to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Int(n) => n.to_string(),
            Value::BigInt(n) => n.to_string(),
            Value::Float(f) => f.to_string(),
            Value::Object(_) => "[object Object]".to_string(),
            Value::Accessor { .. } => "[object Object]".to_string(),
            Value::Function(_) => "[object Function]".to_string(),
            Value::Closure(_) => "[object Function]".to_string(),
            Value::Iterator(_) => "[object Array Iterator]".to_string(),
            Value::GeneratorFunction(_) => "[object GeneratorFunction]".to_string(),
            Value::Generator(_) => "[object Generator]".to_string(),
            Value::AsyncFunction(_) => "[object AsyncFunction]".to_string(),
            Value::AsyncFunctionObject(_) => "[object AsyncFunction]".to_string(),
            Value::AsyncGeneratorFunction(_) => "[object AsyncGeneratorFunction]".to_string(),
            Value::AsyncGeneratorObject(_) => "[object AsyncGenerator]".to_string(),
            Value::Promise(_) => "[object Promise]".to_string(),
            Value::BuiltinFunction(_) => "[object Function]".to_string(),
            Value::Symbol(symbol) => format!("Symbol({})", symbol.0),
        }
    }

    pub(super) fn value_to_object_to_string_tag(value: &Value) -> String {
        match value {
            Value::Undefined => "[object Undefined]".to_string(),
            Value::Null => "[object Null]".to_string(),
            Value::Bool(_) => "[object Boolean]".to_string(),
            Value::Int(_) | Value::Float(_) => "[object Number]".to_string(),
            Value::BigInt(_) => "[object BigInt]".to_string(),
            Value::Symbol(_) => "[object Symbol]".to_string(),
            Value::Str(_) => "[object String]".to_string(),
            Value::Object(_) => "[object Object]".to_string(),
            Value::Accessor { .. } => "[object Object]".to_string(),
            Value::Function(_) | Value::Closure(_) | Value::BuiltinFunction(_) => {
                "[object Function]".to_string()
            }
            Value::GeneratorFunction(_) => "[object GeneratorFunction]".to_string(),
            Value::Generator(_) => "[object Generator]".to_string(),
            Value::AsyncFunction(_) => "[object AsyncFunction]".to_string(),
            Value::AsyncFunctionObject(_) => "[object AsyncFunction]".to_string(),
            Value::AsyncGeneratorFunction(_) => "[object AsyncGeneratorFunction]".to_string(),
            Value::AsyncGeneratorObject(_) => "[object AsyncGenerator]".to_string(),
            Value::Iterator(_) => "[object Array Iterator]".to_string(),
            Value::Promise(_) => "[object Promise]".to_string(),
        }
    }

    /// String.prototype receiver coercion with RequireObjectCoercible semantics.
    /// Throws TypeError for null/undefined as per ECMAScript specification.
    /// All String.prototype methods should use this for consistent behavior.
    /// Shared padStart/padEnd core (bd-9a8cz.1, bd-3kvat). Pads `value` to
    /// `target_length` UTF-16 code units using the optional pad string
    /// (default `" "`), prepending when `pad_start` else appending. Returns
    /// `value` unchanged when it is already at least `target_length` long or
    /// the pad string is empty (per ES2020 21.1.3.13/21.1.3.14).
    pub(super) fn string_pad_value(
        &mut self,
        module: &Ir3Module,
        value: &JsString,
        args: RegRange,
        pad_start: bool,
    ) -> Result<JsString, InterpreterError> {
        // ES2020 21.1.3.13/14: `targetLength` and the fill are measured in
        // UTF-16 code units over exact units; a fill truncated inside a
        // surrogate pair keeps the lone half losslessly (bd-3kvat;
        // previously scalar-counted over the projection).
        let cur_len = value.utf16_len();
        let target = match self.builtin_number_arg(module, args, 0)? {
            Some(arg) => {
                usize::try_from(Self::value_as_integer(&arg).clamp(0, 9_007_199_254_740_991))
                    .unwrap_or(usize::MAX)
            }
            None => 0,
        };
        // ToLength precedes the early return; unused fill must not convert.
        if target <= cur_len {
            return Ok(value.clone());
        }
        let pad = match self.builtin_string_arg(module, args, 1)? {
            Some(Value::Undefined) | None => JsString::from(" "),
            Some(Value::Str(s)) => s,
            Some(Value::Symbol(_)) => return Err(Self::symbol_to_string_error()),
            Some(arg) => JsString::from(self.value_to_string(&arg)),
        };
        if pad.is_empty() {
            return Ok(value.clone());
        }
        if target > error_text::MAX_JS_STRING_LENGTH {
            return Err(InterpreterError::RangeError {
                message: "Invalid string length".to_string(),
            });
        }
        // Every UTF-16 unit contributes at least one projected UTF-8 byte.
        // This lower bound rejects huge targets without falsely refusing
        // ASCII output that fits the configured string limit.
        self.check_string_limit(target)?;
        let fill_needed = target - cur_len;
        let copies = fill_needed / pad.utf16_len();
        let remainder = fill_needed % pad.utf16_len();
        let mut output = StringOutputBuffer::default();
        let outcome = (|| {
            if !pad_start {
                output.push(self, value)?;
            }
            output.push_repeated(self, &pad, copies)?;
            output.push_prefix(self, &pad, remainder)?;
            if pad_start {
                output.push(self, value)?;
            }
            output.finish(self)
        })();
        output.release(self);
        outcome
    }

    /// RequireObjectCoercible for primitive String.prototype receiver paths.
    /// String receivers keep their real UTF-16 code units (including lone
    /// surrogates, bd-neika); non-string receivers coerce through the
    /// primitive-string path, which is always well-formed.
    pub(super) fn require_object_coercible_to_js_string(
        value: &Value,
    ) -> Result<JsString, InterpreterError> {
        match value {
            Value::Null => Err(InterpreterError::TypeError {
                expected: "object-coercible String.prototype receiver".to_string(),
                got: "null".to_string(),
            }),
            Value::Undefined => Err(InterpreterError::TypeError {
                expected: "object-coercible String.prototype receiver".to_string(),
                got: "undefined".to_string(),
            }),
            Value::Str(s) => Ok(s.clone()),
            _ => Ok(JsString::from(Self::value_to_primitive_string(value))),
        }
    }

    /// Annex B CreateHTML (B.2.2.2.1): `<tag attribute="value">S</tag>`, the
    /// value's `"` written as `&quot;`. The receiver converts before the
    /// value, each with ToString.
    pub(super) fn string_html_method(
        &mut self,
        module: &Ir3Module,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let Some(&(_, tag, attribute)) = STRING_HTML_METHODS
            .iter()
            .find(|(name, _, _)| *name == method)
        else {
            return Err(InterpreterError::InternalError {
                details: format!("unknown String HTML method {method}"),
            });
        };
        if matches!(receiver, Value::Undefined | Value::Null) {
            return Err(self.throw_js_error(
                "TypeError",
                format!(
                    "String.prototype.{method} called on {}",
                    if matches!(receiver, Value::Null) {
                        "null"
                    } else {
                        "undefined"
                    }
                ),
            ));
        }
        let text =
            self.scoped_conversion(|this| this.conversion_to_string(Some(module), receiver))?;
        let mut units: Vec<u16> = format!("<{tag}").encode_utf16().collect();
        if let Some(attribute) = attribute {
            let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
            let value =
                self.scoped_conversion(|this| this.conversion_to_string(Some(module), value))?;
            units.extend(format!(" {attribute}=\"").encode_utf16());
            for unit in value.encode_utf16() {
                if unit == u16::from(b'"') {
                    units.extend("&quot;".encode_utf16());
                } else {
                    units.push(unit);
                }
            }
            units.push(u16::from(b'"'));
        }
        units.push(u16::from(b'>'));
        text.append_code_units_to(&mut units);
        units.extend(format!("</{tag}>").encode_utf16());
        self.check_string_limit(units.len())?;
        Ok(Value::Str(JsString::from_code_units(&units)))
    }

    pub(super) fn string_prototype_char_at_value(
        receiver: Value,
        index: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        let string_val = Self::require_object_coercible_to_js_string(&receiver)?;
        let index = index.as_ref().map(Self::value_as_integer).unwrap_or(0);
        Ok(Self::string_char_at_position(&string_val, index))
    }

    /// String indexing returns one UTF-16 unit, including a lone surrogate.
    /// The caller decides how a missing or negative position is treated.
    fn string_unit_at_position(text: &JsString, index: i64) -> Option<JsString> {
        let unit = text.code_unit_at(usize::try_from(index).ok()?)?;
        Some(JsString::from_code_units(&[unit]))
    }

    pub(super) fn string_char_at_position(text: &JsString, index: i64) -> Value {
        Value::Str(Self::string_unit_at_position(text, index).unwrap_or_else(JsString::empty))
    }

    pub(super) fn string_prototype_char_code_at_value(
        receiver: Value,
        index: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        let string_val = Self::require_object_coercible_to_js_string(&receiver)?;
        let index = index.as_ref().map(Self::value_as_integer).unwrap_or(0);
        if index < 0 {
            return Ok(Value::Float(Float64::new(f64::NAN)));
        }

        match string_val.code_unit_at(index as usize) {
            Some(unit) => Ok(Value::Int(i64::from(unit))),
            None => Ok(Value::Float(Float64::new(f64::NAN))),
        }
    }

    pub(super) fn string_prototype_at_value(
        receiver: Value,
        index: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        let string_val = Self::require_object_coercible_to_js_string(&receiver)?;
        let raw = index.as_ref().map(Self::value_as_integer).unwrap_or(0);
        Ok(Self::string_at_position(&string_val, raw))
    }

    pub(super) fn string_at_position(text: &JsString, raw: i64) -> Value {
        let idx = if raw < 0 {
            raw + text.utf16_len() as i64
        } else {
            raw
        };
        Self::string_unit_at_position(text, idx).map_or(Value::Undefined, Value::Str)
    }

    /// Validates Array method callback arguments for fail-closed implementations.
    /// Hostcall-based tests pass the receiver as the first argument, while
    /// lowered method wrappers keep the receiver in the active frame's `this`
    /// value and pass only user arguments.
    pub(super) fn validate_array_callback_args(
        &self,
        args: RegRange,
        method_name: &str,
    ) -> Result<(), InterpreterError> {
        self.validate_array_callback_structure(args, method_name)
            .map(|_| ())
    }

    pub(super) fn validate_array_callback_structure(
        &self,
        args: RegRange,
        method_name: &str,
    ) -> Result<(ObjectId, Value, Value, usize), InterpreterError> {
        if args.count == 0 {
            return Err(InterpreterError::TypeError {
                expected: "callback function".to_string(),
                got: "missing callback argument".to_string(),
            });
        }

        let first = self.read_reg(args.start)?;
        let frame_this = self
            .call_stack
            .last()
            .map_or(Value::Undefined, |frame| frame.this_value.clone());

        let use_frame_receiver = matches!(frame_this, Value::Object(_))
            && (args.count == 1 || !matches!(first, Value::Object(_)));
        let (this_val, callback, this_arg) = if use_frame_receiver {
            (
                frame_this,
                first,
                if args.count > 1 {
                    self.read_reg(args.start + 1)?
                } else {
                    Value::Undefined
                },
            )
        } else if args.count >= 2 {
            (
                first,
                self.read_reg(args.start + 1)?,
                if args.count > 2 {
                    self.read_reg(args.start + 2)?
                } else {
                    Value::Undefined
                },
            )
        } else {
            return Err(InterpreterError::TypeError {
                expected: "callback function".to_string(),
                got: "missing callback argument".to_string(),
            });
        };

        let array_id = match this_val {
            Value::Object(object_id) => object_id,
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "array object".to_string(),
                    got: format!("{} receiver for {method_name}", other.type_name()),
                });
            }
        };

        if !callback.is_callable() {
            return Err(InterpreterError::not_a_function(&callback));
        }

        let array_length = self.array_like_length(array_id)?;
        Ok((array_id, callback, this_arg, array_length))
    }

    /// Call an array builtin's callback with `(element, index, array)`. The
    /// callback may collect (bd-9vouw.77): the call pins the callback, its
    /// `this` and its arguments, which include the array being iterated. A
    /// builtin that also holds an array it fills across calls sets a request
    /// holding it first; that request carries over. The builtin holds nothing
    /// else across the call.
    pub(super) fn invoke_array_callback(
        &mut self,
        module: Option<&Ir3Module>,
        callback: &Value,
        this_arg: Value,
        element: Value,
        element_index: usize,
        array_id: ObjectId,
    ) -> Result<Value, InterpreterError> {
        self.invoke_labeled_array_callback(
            module,
            callback,
            this_arg,
            element,
            element_index,
            array_id,
        )
        .map(|(value, _label)| value)
    }

    /// Preserve callback return provenance both for the enclosing builtin's
    /// result and for callers that copy the value into a new array. Predicates
    /// also contribute: their result decides which value/index/length escapes.
    pub(super) fn invoke_labeled_array_callback(
        &mut self,
        module: Option<&Ir3Module>,
        callback: &Value,
        this_arg: Value,
        element: Value,
        element_index: usize,
        array_id: ObjectId,
    ) -> Result<(Value, Label), InterpreterError> {
        let index = i64::try_from(element_index).map_err(|_| InterpreterError::TypeError {
            expected: "array callback index within i64".to_string(),
            got: element_index.to_string(),
        })?;
        // The element's stored label labels the callback's first argument.
        let element_label = self.array_element_label(array_id, element_index).join(
            self.binary_storage_label_ref(array_id)
                .unwrap_or(&Label::Public),
        );
        let element_label = match self.element_getter_label.take() {
            Some(returned) => element_label.join(&returned),
            None => element_label,
        };
        let result = self.call_with_labeled_element(
            module,
            callback,
            this_arg,
            [element, Value::Int(index), Value::Object(array_id)],
            element_label,
        )?;
        // Join instead of replacing, so a later Public callback cannot erase an
        // earlier Secret return.
        self.join_pending_array_result_label(&result.1)?;
        Ok(result)
    }

    /// Call `callback` with an element, which keeps its label, and what comes
    /// after it. The label of the returned value is not pending.
    pub(super) fn call_with_labeled_element<const N: usize>(
        &mut self,
        module: Option<&Ir3Module>,
        callback: &Value,
        this_arg: Value,
        arguments: [Value; N],
        element_label: Label,
    ) -> Result<(Value, Label), InterpreterError> {
        // Getters' and earlier callbacks' results, for the final result.
        let observed = self.take_pending_hostcall_result_label();
        let held = self.gc_nested_request.take().unwrap_or_default();
        let result = self.with_gc_nested_request(held, |core| {
            if element_label == Label::Public {
                return core.invoke_inline_method_call_with_argument_label(
                    module,
                    callback.clone(),
                    this_arg,
                    arguments,
                    None,
                );
            }
            // How often this runs, and which array and `this` it gets, are
            // counted by `raise_for_guest_entry`. The array's elements keep
            // their own labels.
            let mut labels = vec![Label::Public; N];
            labels[0] = element_label;
            core.invoke_callback_with_labels(
                module,
                callback.clone(),
                this_arg,
                arguments.into(),
                IsolatedCallLabels {
                    receiver: Label::Public,
                    arguments: IsolatedArgumentLabels::Exact(labels),
                },
                CallbackResult::ByInstruction,
            )
        });
        if let Some(observed) = observed {
            self.join_into_pending_hostcall_result_label(Some(observed))?;
        }
        result
    }

    pub(super) fn join_pending_array_result_label(
        &mut self,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        if label == &Label::Public {
            return Ok(());
        }
        let joined = self.clone_dominant_label_with_temporary_budget(
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
            label,
            Self::estimate_label_bytes(label),
        )?;
        self.replace_pending_hostcall_result_label(Some(joined))
    }

    pub(super) fn array_prototype_reduce(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        self.with_array_reduction_observation(args, None, |core| {
            core.array_prototype_reduce_inner(args, module)
        })
    }

    pub(super) fn array_prototype_reduce_inner(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        self.validate_array_callback_args(args, "Array.prototype.reduce")?;

        let array_id = match self.read_reg(args.start)? {
            Value::Object(object_id) => object_id,
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "array object".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };
        let callback = self.read_reg(args.start + 1)?;
        self.observe_array_reduction_length(array_id, false)?;
        let length = self.array_like_length(array_id)?;
        let mut next_index = 0usize;
        // The observation that is open includes the label of the initial value.
        let mut accumulator = if args.count > 2 {
            (self.read_reg(args.start + 2)?, Label::Public)
        } else {
            let mut first_present = None;
            for element_index in 0..length {
                if let Some(value) =
                    self.array_reduction_element(module, array_id, element_index, false)?
                {
                    first_present = Some((element_index, value));
                    break;
                }
            }
            let Some((element_index, value)) = first_present else {
                return Err(InterpreterError::TypeError {
                    expected: "non-empty array or initialValue".to_string(),
                    got: "empty Array.prototype.reduce without initialValue".to_string(),
                });
            };
            next_index = element_index.saturating_add(1);
            value
        };

        for element_index in next_index..length {
            let Some(current_value) =
                self.array_reduction_element(module, array_id, element_index, false)?
            else {
                continue;
            };
            accumulator = self.invoke_simple_reduce_callback(
                module,
                &callback,
                accumulator,
                current_value,
                element_index,
                array_id,
            )?;
        }

        self.finish_reduction(accumulator)
    }

    pub(super) fn array_prototype_reduce_right(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        self.with_array_reduction_observation(args, None, |core| {
            core.array_prototype_reduce_right_inner(args, module)
        })
    }

    pub(super) fn array_prototype_reduce_right_inner(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        self.validate_array_callback_args(args, "Array.prototype.reduceRight")?;

        let array_id = match self.read_reg(args.start)? {
            Value::Object(object_id) => object_id,
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "array object".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };
        let callback = self.read_reg(args.start + 1)?;
        self.observe_array_reduction_length(array_id, false)?;
        let length = self.array_like_length(array_id)?;
        let mut next_index_exclusive = length;
        // The observation that is open includes the label of the initial value.
        let mut accumulator = if args.count > 2 {
            (self.read_reg(args.start + 2)?, Label::Public)
        } else {
            let mut first_present = None;
            for element_index in (0..length).rev() {
                if let Some(value) =
                    self.array_reduction_element(module, array_id, element_index, false)?
                {
                    first_present = Some((element_index, value));
                    break;
                }
            }
            let Some((element_index, value)) = first_present else {
                return Err(InterpreterError::TypeError {
                    expected: "non-empty array or initialValue".to_string(),
                    got: "empty Array.prototype.reduceRight without initialValue".to_string(),
                });
            };
            next_index_exclusive = element_index;
            value
        };

        for element_index in (0..next_index_exclusive).rev() {
            let Some(current_value) =
                self.array_reduction_element(module, array_id, element_index, false)?
            else {
                continue;
            };
            accumulator = self.invoke_simple_reduce_callback(
                module,
                &callback,
                accumulator,
                current_value,
                element_index,
                array_id,
            )?;
        }

        self.finish_reduction(accumulator)
    }

    /// `length` of an array-like receiver, read through its prototype chain
    /// like [[Get]] (`Object.create(['x', 'y'])` has no own `length`).
    /// An empty buffer for `len` elements of an array-like, charged to the
    /// temporary budget first: the length is guest-chosen (up to 2^53 - 1,
    /// `{ length: 2 ** 53 - 1 }`), and an unchecked `with_capacity` of it
    /// aborted the process ("memory allocation of ... bytes failed").
    pub(super) fn element_buffer<T>(&self, len: usize) -> Result<Vec<T>, InterpreterError> {
        self.check_temporary_memory_budget(
            (len as u64).saturating_mul(std::mem::size_of::<T>() as u64),
        )?;
        Ok(Vec::with_capacity(len))
    }

    /// The length an Array-kind method iterates. A %TypedArray%.prototype
    /// method reads the view's [[ArrayLength]] (ES2024 23.2.4.4
    /// TypedArrayLength), never a `length` property: a typed array whose
    /// own or inherited `length` the program redefined still iterates every
    /// element, and that getter is not called (bd-9vouw.287). An
    /// Array.prototype method reads LengthOfArrayLike.
    pub(super) fn array_method_length(
        &self,
        array_id: ObjectId,
        typed_array_method: bool,
    ) -> Result<usize, InterpreterError> {
        if typed_array_method
            && let Some(view) = self
                .heap
                .get(array_id.0 as usize)
                .and_then(|object| object.typed_array.as_deref())
        {
            return Ok(view.length);
        }
        self.array_like_length(array_id)
    }

    pub(super) fn array_like_length(&self, array_id: ObjectId) -> Result<usize, InterpreterError> {
        let object = self
            .heap
            .get(array_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: array_id.0 })?;
        // Reading an array's own integer length must not expand the
        // packed elements into an ordered map before the first callback.
        if let Some(length) = object.properties.get_ordinary_int("length") {
            return Ok(usize::try_from(length.max(0)).unwrap_or(usize::MAX));
        }
        // ToLength(Get(O, "length")) (ES2020 7.1.20) of a primitive length:
        // a string is StringToNumber (`"2.3E2"`, `"0x0002"`), a boolean 0 or
        // 1, and the number is truncated into [0, 2^53 - 1]. A string length
        // counted as 0, so `Array.prototype.map.call({ length: '2' }, f)`
        // saw no elements.
        Ok(match self.chain_data_property(array_id, "length") {
            Some(Value::Int(length)) if *length > 0 => {
                usize::try_from(*length).unwrap_or(usize::MAX)
            }
            Some(length) => {
                let number = Self::coerce_to_float(length).unwrap_or(0.0);
                if number > 0.0 {
                    number.trunc().min(9_007_199_254_740_991.0) as usize
                } else {
                    0
                }
            }
            None => 0,
        })
    }

    /// Validate the receiver and canonical index before probing storage.
    /// A typed array may have shrunk and a proxy may interpose. Leave those,
    /// holes and non-index keys (including 2^32 - 1) to ordinary lookup.
    #[inline]
    fn array_index_receiver(&self, array_id: ObjectId, index: usize) -> Option<(&HeapObject, u32)> {
        let index = u32::try_from(index).ok()?;
        let object = self.heap.get(array_id.0 as usize)?;
        if index == u32::MAX
            || object.typed_array.is_some()
            || object.brand() == Some(PROXY_TYPE_TAG)
        {
            return None;
        }
        Some((object, index))
    }

    /// Test presence without decoding a payload or building a borrowed
    /// view. An own undefined still shadows a labeled inherited value.
    #[inline]
    pub(super) fn own_array_element_label(
        &self,
        array_id: ObjectId,
        index: usize,
    ) -> Option<&Label> {
        let (object, index) = self.array_index_receiver(array_id, index)?;
        // array_index_receiver excludes u32::MAX.
        object
            .properties
            .probe_index_key(index..index + 1, false)
            .0?;
        Some(
            object
                .property_labels()
                .and_then(|labels| labels.get_index(index))
                .unwrap_or(&Label::Public),
        )
    }

    /// Re-select after [[Get]]. A getter can delete its own descriptor,
    /// expose a prototype value or change the label in the meantime.
    #[inline]
    pub(super) fn array_element_label(&self, array_id: ObjectId, index: usize) -> Label {
        if let Some(label) = self.own_array_element_label(array_id, index) {
            return label.clone();
        }
        let key = RuntimePropertyKey::String(JsString::from(index.to_string()));
        self.runtime_property_label(array_id, &key)
    }

    pub(super) fn array_index_value(
        &self,
        array_id: ObjectId,
        element_index: usize,
    ) -> Result<Option<Value>, InterpreterError> {
        if let Some((object, index)) = self.array_index_receiver(array_id, element_index)
            && let Some(value) = object.properties.get_index_value(index)
        {
            return Ok(Some(value));
        }
        let key = element_index.to_string();
        if let Some(value) = self.typed_array_indexed_get_property(array_id, &key)? {
            // A typed array element is never undefined: undefined is an index
            // past its current length (its resizable buffer shrank, or was
            // detached, while the loop ran). HasProperty is false there, so
            // the loop skips it (bd-9vouw.256).
            return Ok((!matches!(value, Value::Undefined)).then_some(value));
        }
        if self.heap.get(array_id.0 as usize).is_none() {
            return Err(InterpreterError::ObjectNotFound { id: array_id.0 });
        }
        // Inherited elements count, as for [[Get]]/HasProperty: an object
        // whose prototype is an array sees that array's elements.
        let value = self.chain_data_property(array_id, &key).cloned();
        if value.is_none() {
            self.charge_native_hole_read()?;
        }
        Ok(value)
    }

    /// [[Get]] of an element a native Array.prototype loop visits: its
    /// value, the result of its getter when it is an accessor (the
    /// accessor itself leaked as the element), or `None` for a hole.
    pub(super) fn array_index_get(
        &mut self,
        module: Option<&Ir3Module>,
        array_id: ObjectId,
        element_index: usize,
    ) -> Result<Option<Value>, InterpreterError> {
        self.array_index_get_as(
            module,
            array_id,
            element_index,
            CallbackResult::ByInstruction,
        )
    }

    /// The same for a loop that says what it does with the element.
    pub(super) fn array_index_get_as(
        &mut self,
        module: Option<&Ir3Module>,
        array_id: ObjectId,
        element_index: usize,
        result: CallbackResult,
    ) -> Result<Option<Value>, InterpreterError> {
        match self.array_index_value(array_id, element_index)? {
            Some(accessor @ Value::Accessor { .. }) => {
                let earlier = self.take_pending_hostcall_result_label();
                let chosen = self.array_element_label(array_id, element_index);
                if chosen != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(chosen))?;
                }
                let value =
                    self.resolve_accessor_get_as(module, accessor, Value::Object(array_id), result);
                self.element_getter_label = self.pending_hostcall_result_label.clone();
                self.join_into_pending_hostcall_result_label(earlier)?;
                value.map(Some)
            }
            element => {
                self.element_getter_label = None;
                Ok(element)
            }
        }
    }

    /// Write `element` at `index` of an in-place Array method's receiver, or
    /// delete that index when `element` is `None` (a hole moved there): the
    /// Set / DeletePropertyOrThrow pair the in-place methods' moves make.
    pub(super) fn array_store_or_delete(
        &mut self,
        array_id: ObjectId,
        index: usize,
        element: Option<Value>,
    ) -> Result<(), InterpreterError> {
        match element {
            Some(element) => self.set_object_property(array_id, index.to_string(), element),
            None => self
                .array_delete_or_throw(array_id, &index.to_string())
                .map(|_| ()),
        }
    }

    /// Move the element at `from` to `to` as shift and unshift do: a present
    /// element is read with [[Get]] and written; a hole deletes `to` and sets
    /// `moved_hole`.
    pub(super) fn array_move_element(
        &mut self,
        module: &Ir3Module,
        array_id: ObjectId,
        from: usize,
        to: usize,
        moved_hole: &mut bool,
    ) -> Result<(), InterpreterError> {
        let element = self.array_index_get(Some(module), array_id, from)?;
        *moved_hole |= element.is_none();
        self.array_store_or_delete(array_id, to, element)
    }

    /// The element a native callback loop visits at `index`, or `None` to
    /// skip a hole. A %TypedArray%.prototype method sharing the Array loop
    /// reads with Get alone (ES2024 23.2.3.12 every, .15 forEach, .23
    /// reduce, .24 reduceRight, .28 some: no HasProperty), so an index a
    /// buffer shrink removed during the loop is visited as undefined, where
    /// the Array.prototype method skips it (bd-9vouw.256 made both skip).
    pub(super) fn array_loop_element(
        &mut self,
        module: Option<&Ir3Module>,
        array_id: ObjectId,
        index: usize,
        typed_array_method: bool,
    ) -> Result<Option<Value>, InterpreterError> {
        let element = self.array_index_get(module, array_id, index)?;
        Ok(if typed_array_method {
            Some(element.unwrap_or(Value::Undefined))
        } else {
            element
        })
    }

    /// Whether `builtin` is a %TypedArray%.prototype method that shares an
    /// Array.prototype algorithm (`typed_array_prototype_method`).
    pub(super) fn is_typed_array_prototype_builtin(builtin: &BuiltinFunction) -> bool {
        &*builtin.module_specifier == TYPED_ARRAY_PROTOTYPE_SPECIFIER
    }

    /// One hole visited by a native element loop (bd-9vouw.112).
    pub(super) fn charge_native_hole_read(&self) -> Result<(), InterpreterError> {
        let reads = self.native_hole_reads.get().saturating_add(1);
        self.native_hole_reads.set(reads);
        if self.instructions_executed.saturating_add(reads) > self.config.instruction_budget {
            return Err(InterpreterError::BudgetExhausted {
                executed: self.instructions_executed,
                budget: self.config.instruction_budget,
            });
        }
        Ok(())
    }

    /// One step of AddEntriesFromIterable (ES2020 19.1.2.7 / 23.1.1.2): an
    /// entry that is not an object is a TypeError; its key and value are
    /// Get(entry, "0") and Get(entry, "1") (getters run; a String object is
    /// an entry), then the key goes through ToPropertyKey (its toString
    /// runs). They were read as array elements, so a String object entry or
    /// an accessor entry gave undefined, and an object key read
    /// "[object Object]".
    ///
    /// The new property has the label of its value. That of the key, which
    /// says which properties there are, joins `chosen`, the label of the entry
    /// itself. All of them are pending if this fails.
    fn set_object_from_entry_pair(
        &mut self,
        module: Option<&Ir3Module>,
        target_id: ObjectId,
        entry: Value,
        chosen: &mut Label,
    ) -> Result<(), InterpreterError> {
        let mut value_label = Label::Public;
        let outcome =
            self.define_from_entry_pair(module, target_id, entry, chosen, &mut value_label);
        if outcome.is_err() {
            let observed = chosen.join(&value_label);
            if observed != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(observed))?;
            }
        }
        outcome
    }

    /// Make `label` the pending one, unless it says nothing.
    fn replace_pending_with_labelled(&mut self, label: &Label) -> Result<(), InterpreterError> {
        self.clear_pending_hostcall_result_label();
        if *label != Label::Public {
            self.replace_pending_hostcall_result_label(Some(label.clone()))?;
        }
        Ok(())
    }

    fn define_from_entry_pair(
        &mut self,
        module: Option<&Ir3Module>,
        target_id: ObjectId,
        entry: Value,
        chosen: &mut Label,
        value_label: &mut Label,
    ) -> Result<(), InterpreterError> {
        if !entry.is_object_like() {
            return Err(self.not_an_entry(module, &entry));
        }
        if let Value::Object(entry_id) = &entry
            && let Some(bytes) = self.binary_storage_label_ref(*entry_id)
        {
            *chosen = chosen.join(bytes);
        }
        // What chose the entry and its key stays pending while they are read:
        // a getter or a conversion may run only because of it.
        self.replace_pending_with_labelled(chosen)?;
        let key_value = self.iterator_protocol_value_property(
            module,
            entry.clone(),
            &RuntimePropertyKey::String(JsString::from("0")),
        )?;
        self.observe_collection_seed_label(chosen);
        self.replace_pending_with_labelled(chosen)?;
        let value = self.iterator_protocol_value_property(
            module,
            entry,
            &RuntimePropertyKey::String(JsString::from("1")),
        )?;
        self.observe_collection_seed_label(value_label);
        self.replace_pending_with_labelled(chosen)?;
        let key_value = match module {
            Some(module) => self.property_key_primitive(module, key_value)?,
            None => key_value,
        };
        self.observe_collection_seed_label(chosen);
        let key = self.executable_property_key_from_value(&key_value);
        self.set_object_runtime_property(target_id, key.clone(), value)?;
        // An earlier entry may have had the same key.
        self.set_own_runtime_property_label(target_id, &key, value_label)?;
        if *value_label != Label::Public {
            self.join_object_mutation_label(target_id, value_label)?;
        }
        Ok(())
    }

    pub(super) fn object_from_entries_value(
        &mut self,
        module: Option<&Ir3Module>,
        source: Value,
    ) -> Result<Value, InterpreterError> {
        self.observe_collection_seed(|core| core.object_from_entries_observed(module, source))
    }

    fn object_from_entries_observed(
        &mut self,
        module: Option<&Ir3Module>,
        source: Value,
    ) -> Result<Value, InterpreterError> {
        // ES2020 19.1.2.7: `iterable` goes through the iteration protocol
        // (arrays, Map, Set, generators, user iterables). An object used to be
        // read as array-like, so `Object.fromEntries(new Map(...))` gave `{}`
        // (a Map has no `length`).
        let mut observed_label = match &source {
            Value::Object(source_id) => self
                .binary_storage_label_ref(*source_id)
                .cloned()
                .unwrap_or(Label::Public),
            _ => Label::Public,
        };
        let type_name = source.type_name();
        let iterator = match source {
            Value::Iterator(_) => {
                self.raise_for_drained_iterator(module)?;
                source
            }
            Value::Undefined | Value::Null => {
                return Err(InterpreterError::type_error(format!(
                    "{type_name} is not iterable"
                )));
            }
            other => {
                let iterator = self.init_for_of_iterator(module, other)?;
                if let Some(label) = self.pending_hostcall_result_label.as_ref() {
                    observed_label = observed_label.join(label);
                }
                iterator
            }
        };
        self.observe_scoped_callback_result()?;
        let target_id = self.alloc_object_with_prototype(None)?;
        loop {
            // A preallocated iterable with repeated keys can do arbitrarily
            // much native work without growing the output or executing guest
            // instructions. Meter each step, including cancellation checks.
            self.json_charge_work()?;
            let step = self
                .outside_observation(|core| core.advance_for_of_iterator(module, iterator.clone()));
            self.observe_collection_seed_label(&mut observed_label);
            let entry = match step {
                Ok(Some(entry)) => entry,
                Ok(None) => break,
                Err(error) => {
                    self.join_into_pending_hostcall_result_label(Some(observed_label))?;
                    return Err(error);
                }
            };
            // IfAbruptCloseIterator: a bad entry, a throwing getter or key
            // conversion closes the iterator (its error wins over return's).
            let added = self.outside_observation(|core| {
                core.set_object_from_entry_pair(module, target_id, entry, &mut observed_label)
            });
            if let Err(error) = added {
                return self.array_from_close_after_error(module, iterator, error);
            }
        }
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            observed_label = observed_label.join(label);
        }
        if observed_label != Label::Public {
            self.join_object_mutation_label(target_id, &observed_label)?;
            self.join_into_pending_hostcall_result_label(Some(observed_label))?;
        }
        Ok(Value::Object(target_id))
    }

    /// Append the elements of `src_id` into `result` (an already-allocated
    /// array), recursively flattening any element that is itself an array up to
    /// `depth` further levels (ES2019 `FlattenIntoArray`). `out` tracks the next
    /// write index. Mirrors `Array.prototype.concat`'s one-level spread but
    /// recurses while `depth > 0`.
    /// ES2020 7.3.6 CreateDataPropertyOrThrow for the result objects the
    /// Array methods fill (bd-9vouw.94): the property becomes a writable,
    /// enumerable, configurable data property, replacing a configurable one
    /// whatever its attributes (an @@species constructor may have defined
    /// it non-writable); a non-configurable one, or a new key on a
    /// non-extensible object, is a TypeError. A fresh key takes the plain
    /// store, as before.
    pub(super) fn create_data_property_or_throw(
        &mut self,
        object_id: ObjectId,
        key: String,
        value: Value,
    ) -> Result<(), InterpreterError> {
        let runtime_key = RuntimePropertyKey::String(JsString::from(key.as_str()));
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        let Some(property) = object.own_runtime_property_descriptor(&runtime_key) else {
            if !object.extensible() {
                return Err(self.refused_definition(object_id, &runtime_key));
            }
            return self.set_object_property(object_id, key, value);
        };
        let attributes = object.own_property_attributes(&runtime_key);
        let plain_data = matches!(property, BaselineSymbolProperty::Data(_))
            && attributes.writable
            && attributes.enumerable
            && attributes.configurable;
        if plain_data {
            return self.set_object_property(object_id, key, value);
        }
        if !attributes.configurable {
            return Err(self.refused_definition(object_id, &runtime_key));
        }
        self.set_object_property(object_id, key, value)?;
        self.set_own_property_attributes(
            object_id,
            &runtime_key,
            PropertyAttributes {
                writable: true,
                enumerable: true,
                configurable: true,
            },
        )
    }

    /// Prepare and reserve the label map before writing an indexed array
    /// result. The value writer invokes no guest code and its trailing
    /// descriptor reset only releases memory, so success can publish the
    /// preallocated labels without another fallible operation. On refusal the
    /// original labels remain intact; rollback never allocates.
    pub(super) fn create_labeled_data_property_or_throw(
        &mut self,
        object_id: ObjectId,
        key: String,
        value: Value,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        let heap_index = object_id.0 as usize;
        let object = self
            .heap
            .get(heap_index)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        if label == &Label::Public && object.property_labels_is_empty() {
            return self.create_data_property_or_throw(object_id, key, value);
        }
        // Far from the memory limit only this one entry changes. Copying and
        // measuring the whole map made each result of a labeled `map` cost as
        // much as all results before it.
        let exact = object
            .property_labels()
            .is_some_and(|map| map.exact_len() != map.len());
        let added = if label == &Label::Public {
            0
        } else {
            Self::estimate_ordered_label_entry_bytes(&key, label, exact)
        };
        let bound = self
            .estimated_memory_bytes
            .saturating_mul(2)
            .saturating_add(added);
        if !self.memory_request_exceeds_budget(bound, self.config.max_total_memory_bytes) {
            // Reserve the entry first: after the value is written, nothing
            // that can fail is left.
            self.apply_memory_component_delta(0, added)?;
            if let Err(error) = self.create_data_property_or_throw(object_id, key.clone(), value) {
                self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(added);
                return Err(error);
            }
            let released = self.heap[heap_index]
                .property_labels()
                .and_then(|map| map.get(&key))
                .map(|old| Self::estimate_ordered_label_entry_bytes(&key, old, exact));
            if released.is_some() || label != &Label::Public {
                self.mutate_heap(|heap| {
                    let labels = heap[heap_index].property_labels_mut();
                    if label == &Label::Public {
                        labels.remove(&key);
                    } else {
                        labels.insert(key, label.clone());
                    }
                });
            }
            self.estimated_memory_bytes = self
                .estimated_memory_bytes
                .saturating_sub(released.unwrap_or(0));
            return Ok(());
        }
        let previous_label_bytes = object
            .property_labels()
            .map_or(0, Self::estimate_execution_seed_ordered_label_map_bytes);
        self.check_temporary_memory_budget(previous_label_bytes)?;
        let mut projected_labels = object.property_labels().cloned().unwrap_or_default();
        let property_key = JsString::from(key.as_str());
        if label == &Label::Public {
            projected_labels.remove_exact(&property_key);
        } else {
            projected_labels.insert_exact(property_key, label.clone());
        }
        let projected_label_bytes =
            Self::estimate_execution_seed_ordered_label_map_bytes(&projected_labels);
        // Both maps stay live until the value write either commits or refuses.
        // Include the staged map in every budget check made by that writer.
        self.apply_memory_component_delta(0, projected_label_bytes)?;
        match self.create_data_property_or_throw(object_id, key, value) {
            Ok(()) => {
                self.mutate_heap(|heap| heap[heap_index].set_property_labels(projected_labels));
                self.estimated_memory_bytes = self
                    .estimated_memory_bytes
                    .saturating_sub(previous_label_bytes);
                Ok(())
            }
            Err(error) => {
                drop(projected_labels);
                self.estimated_memory_bytes = self
                    .estimated_memory_bytes
                    .saturating_sub(projected_label_bytes);
                Err(error)
            }
        }
    }

    /// Define the next property of a *fresh intrinsic* map/filter result.
    /// Append proves absence and the ordinary CreateDataProperty descriptor.
    /// The caller can keep a public callback window only across a true return.
    /// Custom species may alias visible objects and must always use Define.
    pub(super) fn define_array_callback_result(
        &mut self,
        id: ObjectId,
        index: usize,
        value: Value,
        label: &Label,
    ) -> Result<bool, InterpreterError> {
        if let Some(value) = self.try_append_packed_data_property(id, index, value, label)? {
            self.create_labeled_data_property_or_throw(id, index.to_string(), value, label)?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Append one ordinary data property without formatting an index. The
    /// caller owns the length update, any iteration effects and the register
    /// label. Return the original value untouched for the caller's slow path.
    #[inline]
    pub(super) fn try_append_packed_data_property(
        &mut self,
        id: ObjectId,
        index: usize,
        value: Value,
        label: &Label,
    ) -> Result<Option<Value>, InterpreterError> {
        let slot = id.0 as usize;
        if label == &Label::Public
            && Self::static_register_value(&value)
            && !matches!(value, Value::Symbol(_))
            && let Ok(n) = u32::try_from(index)
            && n != u32::MAX
            && let Some(object) = self.heap.get(slot)
            && object.is_array
            && object.typed_array.is_none()
            && object.brand().is_none()
            && object.extensible()
            && !object.is_frozen
            && object.property_labels_exact_empty()
            && object.property_attributes_is_empty()
            && !object.properties.has_exact_only_keys()
            && !self.mapped_argument_bindings.contains_key(&id)
            && !self.object_mutation_labels.contains_key(&id)
            && object.properties.dense_elems_len() == n
            && let Some(delta) = object.properties.predict_dense_push_delta(&value, false)
        {
            // Same preflight as set_object_property_generic. A packed append
            // has no previous property to release and cannot delete any keys.
            self.apply_memory_component_delta(0, delta)?;
            self.mutate_heap(|heap| {
                let object = &mut heap[slot];
                if object.cached_dense_length.is_some_and(|len| n > len) {
                    object.cached_dense_length = None;
                }
                let previous = object.properties.insert_index(n, value);
                debug_assert!(previous.is_none());
            });
            self.gc_write_barrier(id);
            return Ok(None);
        }
        Ok(Some(value))
    }

    /// Borrow the first owning string property's label with the same shadowing
    /// and traversal bounds as runtime_property_label, without cloning its name.
    pub(super) fn array_string_property_label_ref(
        &self,
        object_id: ObjectId,
        key: &JsString,
    ) -> Option<&Label> {
        let runtime_key = RuntimePropertyKey::String(key.clone());
        let mut current = Some(object_id);
        let mut depth = 0u32;
        let mut visited = ChainGuard::default();
        while let Some(id) = current {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH || !visited.insert(id) {
                break;
            }
            let object = self.heap.get(id.0 as usize)?;
            if object.contains_own_runtime_property(&runtime_key) {
                return object
                    .property_labels()
                    .and_then(|labels| labels.get_exact(key));
            }
            current = self.observable_prototype_link(object, id);
            depth += 1;
        }
        None
    }

    /// Join provenance already observed while compacting an array result.
    /// The source length matters even when it has no elements.
    pub(super) fn array_result_prefix_label(
        &self,
        source: ObjectId,
        result: ObjectId,
        input_label: &Label,
    ) -> Result<Label, InterpreterError> {
        let length_key = JsString::from("length");
        let mut winner = input_label;
        for candidate in [
            self.array_string_property_label_ref(source, &length_key),
            self.array_string_property_label_ref(result, &length_key),
            self.pending_hostcall_result_label.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if candidate > winner {
                winner = candidate;
            }
        }
        // A Custom name can be large. Scan borrowed labels, then preflight
        // both the caller's input temporary and the single winning clone.
        self.clone_dominant_label_with_temporary_budget(
            winner,
            &Label::Public,
            Self::estimate_label_bytes(input_label),
        )
    }

    /// Preserve length provenance on an ordinary Array species result before
    /// writing an element. Its reference may already be held by a Public alias.
    /// Missing-index and HasProperty observations need separate shape tracking.
    pub(super) fn record_array_result_prefix_label(
        &mut self,
        result: ObjectId,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        if label == &Label::Public {
            return Ok(());
        }
        self.join_pending_array_result_label(label)?;
        self.join_object_mutation_label(result, label)?;
        if let Some(object) = self.heap.get(result.0 as usize)
            && object.is_array
        {
            let length_key = JsString::from("length");
            let previous_label = object
                .property_labels()
                .and_then(|labels| labels.get_exact(&length_key))
                .unwrap_or(&Label::Public);
            // The labels form a total order. Keep an already dominant stored
            // label without cloning its name; otherwise the input is the join.
            if previous_label < label {
                self.set_own_runtime_property_label(
                    result,
                    &RuntimePropertyKey::String(length_key),
                    label,
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn array_flatten_into(
        &mut self,
        module: &Ir3Module,
        src_id: ObjectId,
        depth: i64,
        result: ObjectId,
        out: &mut usize,
        source_label: &Label,
    ) -> Result<(), InterpreterError> {
        let mut prefix_label = self.array_result_prefix_label(src_id, result, source_label)?;
        self.record_array_result_prefix_label(result, &prefix_label)?;
        let len = self.array_like_length(src_id)?;
        for i in 0..len {
            // FlattenIntoArray (ES2020 23.1.3.10.1): a hole is skipped and
            // takes no target index, and an element is read with [[Get]], so
            // an accessor element's getter runs (its accessor leaked before).
            let Some(element) = self.array_index_get(Some(module), src_id, i)? else {
                continue;
            };
            let element_key = JsString::from(i.to_string());
            if let Some(element_label) = self.array_string_property_label_ref(src_id, &element_key)
            {
                prefix_label =
                    self.join_owned_label_with_temporary_budget(prefix_label, element_label)?;
            }
            // A recursive empty array may have contributed a length label.
            // Getter returns and earlier callback results also join this prefix.
            prefix_label = self.array_result_prefix_label(src_id, result, &prefix_label)?;
            self.record_array_result_prefix_label(result, &prefix_label)?;
            let nested = if let Value::Object(eid) = &element {
                self.heap
                    .get(eid.0 as usize)
                    .map(|object| object.is_array)
                    .unwrap_or(false)
            } else {
                false
            };
            if depth > 0 && nested {
                if let Value::Object(eid) = element {
                    self.array_flatten_into(module, eid, depth - 1, result, out, &prefix_label)?;
                }
            } else {
                self.create_labeled_data_property_or_throw(
                    result,
                    out.to_string(),
                    element,
                    &prefix_label,
                )?;
                *out += 1;
            }
        }
        Ok(())
    }

    /// Whether the array's dense-length fast-path cache is currently populated.
    /// Captured *before* an in-place mutation so the cache can be re-established
    /// afterwards (the property set/remove helpers conservatively clear it).
    pub(super) fn array_cache_is_dense(&self, array_id: ObjectId) -> bool {
        self.heap
            .get(array_id.0 as usize)
            .map(|object| object.cached_dense_length.is_some())
            .unwrap_or(false)
    }

    /// Whether the runtime-maintained dense cache agrees with the visible
    /// integral Array length. A populated but stale low-level cache is not
    /// authority for a mutation shortcut.
    pub(super) fn array_cache_matches_visible_length(
        &self,
        array_id: ObjectId,
        length: usize,
    ) -> bool {
        let Ok(cached_length) = u32::try_from(length) else {
            return false;
        };
        self.heap.get(array_id.0 as usize).is_some_and(|object| {
            object.is_array
                && object.cached_dense_length == Some(cached_length)
                && object.properties.get_ordinary_int("length") == Some(i64::from(cached_length))
        })
    }

    /// Finish receiver-aware `Array.prototype.pop` after a trusted dense tail
    /// was removed. The general Array `length` setter must enumerate every own
    /// property on shrink because arbitrary sparse indices may need deletion.
    /// Here the dense cache matched `old_length`, the exact tail removal
    /// succeeded, and this helper rechecks that the visible state still has the
    /// expected shape. Updating the remaining `length` entry therefore cannot
    /// truncate another index and needs no carrier scan. Any failed recheck
    /// returns `false` so the caller preserves the conservative setter path.
    pub(super) fn set_array_length_after_dense_tail_removal(
        &mut self,
        array_id: ObjectId,
        old_length: usize,
        new_length: usize,
        removed_tail_key: &str,
    ) -> Result<bool, InterpreterError> {
        let heap_index = array_id.0 as usize;
        let Some(object) = self.heap.get(heap_index) else {
            return Err(InterpreterError::ObjectNotFound { id: array_id.0 });
        };
        // A low-level write at exactly the visible length does not invalidate
        // the cache, yet a subsequent shrink must delete that boundary index.
        // Larger out-of-bounds writes do invalidate the cache, so this single
        // lookup closes the only trusted-cache escape without restoring a scan.
        let boundary_present = u32::try_from(old_length).is_ok_and(|index| {
            index != u32::MAX
                && object
                    .properties
                    .probe_index_key(index..index + 1, false)
                    .0
                    .is_some()
        });
        if !object.is_array
            || object.is_frozen
            || old_length.checked_sub(1) != Some(new_length)
            || object.properties.exact_len() != object.properties.len()
            || object.properties.contains_key(removed_tail_key)
            || boundary_present
        {
            return Ok(false);
        }

        let Some(length_slot) = object.properties.ordinary_slot_of("length") else {
            return Ok(false);
        };
        let Some(visible_length) = object.properties.get_ordinary_slot_int(length_slot) else {
            return Ok(false);
        };
        if usize::try_from(visible_length) != Ok(old_length) {
            return Ok(false);
        }
        let Ok(cached_length) = u32::try_from(new_length) else {
            return Ok(false);
        };
        // A shaped length occupies one tag. Subtracting and adding a
        // dictionary entry can inflate the estimate when the whole live
        // heap is smaller than that entry and subtraction saturates.
        let Some((previous_bytes, new_bytes)) = object
            .properties
            .ordinary_overwrite_delta(length_slot, &Value::Int(i64::from(cached_length)))
        else {
            return Ok(false);
        };
        self.apply_memory_component_delta(previous_bytes, new_bytes)?;
        // A mutable map reference would first convert a shaped length to
        // a dictionary. A u32 length always fits the existing tagged slot.
        let updated = self.mutate_heap(|heap| {
            let object = &mut heap[heap_index];
            if !object
                .properties
                .set_ordinary_slot_int(length_slot, i64::from(cached_length))
            {
                return false;
            }
            object.cached_dense_length = Some(cached_length);
            true
        });
        if !updated {
            return Ok(false);
        }
        self.gc_write_barrier(array_id);
        Ok(true)
    }

    /// Whether shift and unshift may move this array's elements inside its
    /// property carrier: the generic algorithm's per-element steps observe
    /// nothing. No hole (the dense cache matches the visible length, so no
    /// lookup reaches the prototype chain), no accessor element, no attribute
    /// on an index or on `length`, no IFC label on an index, not frozen, not
    /// a typed array, no exact-only key. Then each [[Get]] is a plain own
    /// data read and each [[Set]] replaces a data value whose label and
    /// attributes stay with the position (bd-9vouw.472).
    pub(super) fn dense_array_moves_are_plain(
        &self,
        array_id: ObjectId,
        len: usize,
    ) -> Result<bool, InterpreterError> {
        if !self.array_cache_matches_visible_length(array_id, len) {
            return Ok(false);
        }
        let Some(slot) = self.heap.slot(array_id.0 as usize) else {
            return Err(InterpreterError::ObjectNotFound { id: array_id.0 });
        };
        if let Some(plain) = slot.dense_moves_plain.get() {
            return Ok(plain);
        }
        let object = &slot.object;
        let attributed = object.property_attributes().is_some_and(|attrs| {
            attrs.keys().any(|key| match key {
                RuntimePropertyKey::String(name) => name.as_str().is_some_and(|name| {
                    name == "length" || Self::canonical_array_index_key(name).is_some()
                }),
                RuntimePropertyKey::Symbol(_) => false,
            })
        });
        let plain = !(attributed
            || object.is_frozen
            || object.typed_array.is_some()
            || object.properties.exact_len() != object.properties.len()
            || object
                .property_labels()
                .is_some_and(OrderedStringMap::has_index_keys)
            || (object.properties.is_dense_sparse()
                && object
                    .properties
                    .index_values()
                    .any(|value| matches!(value, Value::Accessor { .. }))));
        slot.dense_moves_plain.set(Some(plain));
        Ok(plain)
    }

    /// `Array.prototype.shift` on an array `dense_array_moves_are_plain`
    /// admits: the values move down one index inside the property carrier,
    /// the last index entry goes with its exact estimate and `length` is
    /// written without the shrink scan. Returns the shifted value, or `None`
    /// with nothing changed when the array does not qualify (bd-9vouw.472).
    pub(super) fn shift_dense_array_in_place(
        &mut self,
        array_id: ObjectId,
        len: usize,
    ) -> Result<Option<Value>, InterpreterError> {
        let (Ok(len_u32), Some(last)) = (u32::try_from(len), len.checked_sub(1)) else {
            return Ok(None);
        };
        if !self.dense_array_moves_are_plain(array_id, len)? {
            return Ok(None);
        }
        let heap_index = array_id.0 as usize;
        let properties = &self.heap[heap_index].properties;
        let packed_before =
            (!properties.is_dense_sparse()).then(|| properties.dense_elems_estimated_bytes());
        let shifted = self.mutate_heap(|heap| {
            heap[heap_index]
                .properties
                .shift_dense_index_values(len_u32)
        });
        let Some(shifted) = shifted else {
            return Ok(None);
        };
        let last_key = last.to_string();
        if self.for_in_iterators.contains_key(&array_id) {
            self.mark_deleted_for_in_iterators(array_id, &JsString::from(last_key.as_str()));
        }
        // A queued dictionary loses the last key and first value. Packed
        // storage instead loses one slot and any released overflow bytes.
        let removed_bytes = match packed_before {
            Some(before) => before.saturating_sub(
                self.heap[heap_index]
                    .properties
                    .dense_elems_estimated_bytes(),
            ),
            None => Self::estimate_property_entry_bytes(&last_key, &shifted),
        };
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(removed_bytes);
        if !self.set_array_length_after_dense_tail_removal(array_id, len, last, &last_key)? {
            let new_len = i64::try_from(last).unwrap_or(i64::MAX);
            self.set_object_property(array_id, "length".to_string(), Value::Int(new_len))?;
            self.refresh_dense_length_cache(array_id, last, true);
        }
        // The guarded move only removes a plain own element. All mutable
        // borrows above invalidated the cache; re-establish its proof after
        // the final length write, without rescanning every surviving value.
        self.heap
            .slot(heap_index)
            .expect("shifted array remains live")
            .dense_moves_plain
            .set(Some(true));
        Ok(Some(shifted))
    }

    /// `Array.prototype.unshift` of `items` onto an extensible array that
    /// `dense_array_moves_are_plain` admits: the items take the first indices
    /// and the existing values move up inside the property carrier. Check
    /// the new width and retained storage against the memory budget before
    /// anything changes. Returns the new length, or the
    /// items back with nothing changed when the array does not qualify
    /// (bd-9vouw.472).
    pub(super) fn unshift_dense_array_in_place(
        &mut self,
        array_id: ObjectId,
        len: usize,
        items: Vec<Value>,
    ) -> Result<Result<usize, Vec<Value>>, InterpreterError> {
        let fits = |length: usize| u32::try_from(length).is_ok();
        let Some(new_len) = len
            .checked_add(items.len())
            .filter(|new_len| fits(*new_len))
        else {
            return Ok(Err(items));
        };
        let Ok(len_u32) = u32::try_from(len) else {
            return Ok(Err(items));
        };
        if !self.dense_array_moves_are_plain(array_id, len)?
            || !self.heap[array_id.0 as usize].extensible()
        {
            return Ok(Err(items));
        }
        let inserted_are_plain = items
            .iter()
            .all(|item| !matches!(item, Value::Accessor { .. }));
        for item in &items {
            validate_symbol_value(&self.symbol_state, item).map_err(|got| {
                InterpreterError::TypeError {
                    expected: "resolved Symbol value".to_string(),
                    got,
                }
            })?;
        }
        let heap_index = array_id.0 as usize;
        let properties = &self.heap[heap_index].properties;
        let Some(length_slot) = properties.ordinary_slot_of("length") else {
            return Ok(Err(items));
        };
        let Some((released, added)) = properties.dense_splice_delta(len_u32, 0, 0, &items) else {
            return Ok(Err(items));
        };
        let requested_bytes = self
            .estimated_memory_bytes
            .saturating_sub(released)
            .saturating_add(added);
        if self.memory_request_exceeds_budget(requested_bytes, self.config.max_total_memory_bytes) {
            return Err(self.memory_budget_error(requested_bytes, self.heap_object_count_u32()));
        }
        let refused = self.mutate_heap(|heap| {
            heap[heap_index]
                .properties
                .unshift_dense_index_values(len_u32, items)
                .err()
        });
        if let Some(items) = refused {
            return Ok(Err(items));
        }
        self.estimated_memory_bytes = requested_bytes;
        // The checked move only touches indices. The same writable Int
        // length slot survives and the new u32 length is also inline.
        let written = self.mutate_heap(|heap| {
            heap[heap_index]
                .properties
                .set_ordinary_slot_int(length_slot, new_len as i64)
        });
        debug_assert!(written);
        self.refresh_dense_length_cache(array_id, new_len, true);
        self.gc_write_barrier(array_id);
        self.heap
            .slot(heap_index)
            .expect("unshifted array remains live")
            .dense_moves_plain
            .set(Some(inserted_are_plain));
        Ok(Ok(new_len))
    }

    /// `Array.prototype.splice` on an array `dense_array_moves_are_plain`
    /// admits (and that is extensible when it grows): the deleted values
    /// leave, the items take their place and the values after them move
    /// inside the property carrier. The estimate includes a possible width
    /// change, overflow retention and any dictionary keys gained or lost,
    /// checked against the memory budget before anything
    /// changes. Returns the deleted values in order, or the items back with
    /// nothing changed when the array does not qualify (bd-9vouw.472).
    pub(super) fn splice_dense_array_in_place(
        &mut self,
        array_id: ObjectId,
        len: usize,
        start: usize,
        delete_count: usize,
        items: Vec<Value>,
    ) -> Result<Result<Vec<Value>, Vec<Value>>, InterpreterError> {
        let as_u32 = |count: usize| u32::try_from(count).ok();
        let (Some(len_u32), Some(start_u32), Some(delete_u32)) =
            (as_u32(len), as_u32(start), as_u32(delete_count))
        else {
            return Ok(Err(items));
        };
        let Some(new_len) = len
            .checked_sub(delete_count)
            .and_then(|kept| kept.checked_add(items.len()))
            .filter(|new_len| as_u32(*new_len).is_some())
        else {
            return Ok(Err(items));
        };
        if start.checked_add(delete_count).is_none_or(|end| end > len)
            || !self.dense_array_moves_are_plain(array_id, len)?
            || (new_len > len && !self.heap[array_id.0 as usize].extensible())
        {
            return Ok(Err(items));
        }
        let inserted_are_plain = items
            .iter()
            .all(|item| !matches!(item, Value::Accessor { .. }));
        for item in &items {
            validate_symbol_value(&self.symbol_state, item).map_err(|got| {
                InterpreterError::TypeError {
                    expected: "resolved Symbol value".to_string(),
                    got,
                }
            })?;
        }
        let heap_index = array_id.0 as usize;
        let properties = &self.heap[heap_index].properties;
        let Some(length_slot) = properties.ordinary_slot_of("length") else {
            return Ok(Err(items));
        };
        let Some((removed_bytes, added_bytes)) =
            properties.dense_splice_delta(len_u32, start_u32, delete_u32, &items)
        else {
            return Ok(Err(items));
        };
        let requested_bytes = self
            .estimated_memory_bytes
            .saturating_sub(removed_bytes)
            .saturating_add(added_bytes);
        if self.memory_request_exceeds_budget(requested_bytes, self.config.max_total_memory_bytes) {
            return Err(self.memory_budget_error(requested_bytes, self.heap_object_count_u32()));
        }
        let outcome = self.mutate_heap(|heap| {
            heap[heap_index]
                .properties
                .splice_dense_index_values(len_u32, start_u32, delete_u32, items)
        });
        let removed = match outcome {
            Ok(removed) => removed,
            Err(items) => return Ok(Err(items)),
        };
        self.estimated_memory_bytes = requested_bytes;
        if new_len != len {
            // Admission proved a writable own Int length, and successful
            // carrier mutation proves exactly the new dense prefix. No guest
            // callback occurs between those steps, so no further index can
            // need truncation. Preserve the length's label/attributes while
            // avoiding the generic setter's full scan on a batch shrink.
            let new_len_u32 = as_u32(new_len).expect("new array length was checked");
            self.mutate_heap(|heap| {
                let object = &mut heap[heap_index];
                let written = object
                    .properties
                    .set_ordinary_slot_int(length_slot, i64::from(new_len_u32));
                debug_assert!(written);
                object.cached_dense_length = Some(new_len_u32);
            });
        }
        self.gc_write_barrier(array_id);
        // The admission guard proved every surviving element plain. Only
        // inserted values can change that fact; retain it after the length
        // write so repeated prefix splices do not rescan the whole suffix.
        self.heap
            .slot(heap_index)
            .expect("spliced array remains live")
            .dense_moves_plain
            .set(Some(inserted_are_plain));
        Ok(Ok(removed))
    }

    /// Re-establish the dense-length cache after a contiguous in-place array
    /// mutation (pop/shift/unshift keep the array dense). `set_object_property`
    /// and `remove_object_property` clear the cache defensively; this restores
    /// it to `new_len` only when the array was dense beforehand, mirroring the
    /// coherence the IR `ArrayPush` fast path expects (see `ArrayPush` dispatch).
    pub(super) fn refresh_dense_length_cache(
        &mut self,
        array_id: ObjectId,
        new_len: usize,
        was_dense: bool,
    ) {
        if !was_dense {
            return;
        }
        let arr_index = array_id.0 as usize;
        let cached_len = u32::try_from(new_len).ok();
        self.mutate_heap(|heap| {
            if let Some(object) = heap.get_mut(arr_index)
                && object.is_array
            {
                object.cached_dense_length = cached_len;
            }
        });
    }

    /// Maintain the array invariants after a user-level `arr[i] = x` index
    /// assignment (the IR3 `SetProperty` path). The array builtins manage
    /// these themselves around their `set_object_property` calls; plain index
    /// assignment is the one path that previously left both stale, so
    /// `a[a.length] = x; a.push(y)` overwrote `x` and lost a slot (a sibling
    /// of the splice dense-length-cache bug):
    ///
    /// 1. **ES2020 array length** (23.1 array exotic `[[Set]]`): when `index`
    ///    is at or past the current `length`, grow `length` to `index + 1`.
    /// 2. **Dense-length cache** that the `ArrayPush` fast path trusts as the
    ///    next write index: grow by one on a dense append (`index == dense`),
    ///    invalidate on a sparse gap (`index > dense`), and leave it untouched
    ///    on an in-bounds overwrite (`index < dense`). `set_object_property`
    ///    has already invalidated on the gap case before this runs, so the
    ///    `Some` branch here only needs the dense-append growth.
    pub(super) fn maintain_array_index_assignment(
        &mut self,
        array_id: ObjectId,
        index: u32,
    ) -> Result<(), InterpreterError> {
        let arr_index = array_id.0 as usize;

        // Compute the grown length before mutating the heap. The first index
        // assignment on an array without a `length` entry creates one here.
        // Route that insertion through the ordinary property setter so an
        // exact-active carrier accounts both hidden order sidecars as well as
        // the visible entry (bd-b12xs.5).
        let grown_length = match self.heap.get(arr_index) {
            Some(object) if object.is_array => {
                // The preceding store invalidated the borrowed property
                // view. Rebuilding it here copies every array element for
                // each index written by sort, fill or a guest loop.
                let current_len = object
                    .properties
                    .get_ordinary_int("length")
                    .unwrap_or(0)
                    .max(0) as u64;
                if u64::from(index) >= current_len {
                    let grown =
                        i64::try_from(u64::from(index).saturating_add(1)).unwrap_or(i64::MAX);
                    Some(grown)
                } else {
                    None
                }
            }
            _ => return Ok(()),
        };

        if let Some(grown) = grown_length {
            // Setting `length` normally refreshes the dense cache. Preserve
            // the state established by the preceding index write so a sparse
            // gap stays sparse; the update below then advances a dense append.
            let cached_dense_length = self.heap[arr_index].cached_dense_length;
            self.set_object_property(array_id, "length".to_string(), Value::Int(grown))?;
            self.mutate_heap(|heap| {
                heap[arr_index].cached_dense_length = cached_dense_length;
            });
        }

        self.mutate_heap(|heap| {
            if let Some(object) = heap.get_mut(arr_index)
                && object.is_array
                && let Some(dense_len) = object.cached_dense_length
            {
                if index == dense_len {
                    object.cached_dense_length = Some(dense_len.saturating_add(1));
                } else if index > dense_len {
                    object.cached_dense_length = None;
                }
            }
        });
        Ok(())
    }

    /// Read the `index`th positional argument of a builtin call, or `None` when
    /// fewer arguments were supplied. Shared by the non-callback
    /// `Array.prototype` methods (bd-962ev.1) for their optional parameters.
    /// Every argument of a register-staged builtin call, in order.
    pub(super) fn builtin_argument_values(
        &self,
        args: RegRange,
    ) -> Result<Vec<Value>, InterpreterError> {
        (0..args.count)
            .map(|offset| {
                let register = args.start.checked_add(offset).ok_or(
                    InterpreterError::RegisterOutOfBounds {
                        register: args.start,
                        max: self.config.max_registers,
                    },
                )?;
                self.read_reg(register)
            })
            .collect()
    }

    /// ES2020 7.1.4 ToNumber for a numeric builtin argument. Objects go
    /// through ToPrimitive (hint Number), which may run guest
    /// valueOf/toString; strings use StringToNumber; BigInt and Symbol are
    /// TypeErrors. A coercion's result label joins `label`.
    pub(super) fn builtin_argument_to_number(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        label: &mut Option<Label>,
    ) -> Result<f64, InterpreterError> {
        let primitive = if value.is_object_like() {
            let primitive = self.coerce_runtime_primitive(module, value, false)?;
            if let Some(pending) = self.take_pending_hostcall_result_label() {
                *label = Some(match label.take() {
                    Some(existing) => {
                        self.join_owned_label_with_temporary_budget(existing, &pending)?
                    }
                    None => pending,
                });
            }
            primitive
        } else {
            value
        };
        match &primitive {
            Value::Str(text) => Ok(primitive_conversion::string_number(text)),
            Value::BigInt(_) | Value::Symbol(_) => Err(InterpreterError::TypeError {
                expected: "Number-convertible builtin argument".to_string(),
                got: primitive.type_name().to_string(),
            }),
            other => Ok(Self::coerce_to_float(other).unwrap_or(f64::NAN)),
        }
    }

    /// Join a label collected while converting builtin arguments into the
    /// pending hostcall result label.
    pub(super) fn join_into_pending_hostcall_result_label(
        &mut self,
        label: Option<Label>,
    ) -> Result<(), InterpreterError> {
        let Some(label) = label else {
            return Ok(());
        };
        let merged = match self.take_pending_hostcall_result_label() {
            Some(pending) => self.join_owned_label_with_temporary_budget(pending, &label)?,
            None => label,
        };
        self.replace_pending_hostcall_result_label(Some(merged))
    }

    /// Read numeric calls straight from the active frame. Falling back after
    /// a numeric prefix has no observable effects, including for a NaN.
    pub(super) fn numeric_extremum(values: &[Value], is_max: bool) -> Option<Value> {
        let mut result = MathExtremum::Empty;
        for value in values {
            if !result.push_numeric(value, is_max) {
                return None;
            }
        }
        Some(result.finish(is_max))
    }

    pub(super) fn math_extremum_from_registers(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        is_max: bool,
    ) -> Result<Value, InterpreterError> {
        if let Some(end) = args.start.checked_add(args.count)
            && end <= self.config.max_registers
            && let Some(start) = self.register_base.checked_add(args.start as usize)
            && let Some(stop) = self.register_base.checked_add(end as usize)
            && let Some(values) = self.registers.get(start..stop)
            && let Some(result) = Self::numeric_extremum(values, is_max)
        {
            return Ok(result);
        }
        // Capture every argument before the first reentrant conversion.
        // Overflow arguments and unmaterialized slots go through read_reg.
        let values = self.builtin_argument_values(args)?;
        self.math_extremum(module, values, is_max)
    }

    /// `Math.max` / `Math.min`, ES2020 20.2.2.24/.25. Fold the captured
    /// inputs as ToNumber completes in order, even after a NaN or infinity.
    pub(super) fn math_extremum(
        &mut self,
        module: Option<&Ir3Module>,
        values: Vec<Value>,
        is_max: bool,
    ) -> Result<Value, InterpreterError> {
        let mut label = None;
        let mut result = MathExtremum::Empty;
        for value in values {
            if !result.push_numeric(&value, is_max) {
                let number = self.builtin_argument_to_number(module, value, &mut label)?;
                result.push_number(number, is_max);
            }
        }
        self.join_into_pending_hostcall_result_label(label)?;
        Ok(result.finish(is_max))
    }

    /// `String.fromCharCode`, ES2020 21.1.2.1: ToUint16(ToNumber(code)) per
    /// argument. Surrogate units stay lone units (bd-neika) and heal into a
    /// supplementary code point when a pair is adjacent.
    pub(super) fn string_from_char_code(
        &mut self,
        module: Option<&Ir3Module>,
        values: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        self.check_string_limit(values.len())?;
        let mut label = None;
        let mut units: Vec<u16> = Vec::with_capacity(values.len());
        for value in values {
            let code = match value {
                // Modular ToUint32 then ToUint16, as `js_to_uint32` does for
                // floats (`fromCharCode(-1.5)` is 0xFFFF).
                Value::Int(integer) => integer as u32,
                other => {
                    Self::js_to_uint32(self.builtin_argument_to_number(module, other, &mut label)?)
                }
            };
            units.push((code & 0xFFFF) as u16);
        }
        self.join_into_pending_hostcall_result_label(label)?;
        Ok(Value::Str(JsString::from_code_units(&units)))
    }

    /// `String.fromCodePoint`, ES2020 21.1.2.2: each ToNumber(argument) must
    /// be an integral code point in 0..=0x10FFFF (surrogates included), else
    /// RangeError.
    pub(super) fn string_from_code_point(
        &mut self,
        module: Option<&Ir3Module>,
        values: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        self.check_string_limit(values.len())?;
        let mut label = None;
        let mut units: Vec<u16> = Vec::with_capacity(values.len());
        for value in values {
            let number = match value {
                Value::Int(integer) => integer as f64,
                other => self.builtin_argument_to_number(module, other, &mut label)?,
            };
            if !number.is_finite()
                || number.fract() != 0.0
                || !(0.0..=0x10FFFF as f64).contains(&number)
            {
                return Err(InterpreterError::RangeError {
                    message: format!("Invalid code point {}", Float64::new(number)),
                });
            }
            let code_point = number as u32;
            if code_point < 0x10000 {
                units.push(code_point as u16);
            } else {
                let offset = code_point - 0x10000;
                units.push(0xD800 + (offset >> 10) as u16);
                units.push(0xDC00 + (offset & 0x3FF) as u16);
            }
        }
        self.check_string_limit(units.len())?;
        self.join_into_pending_hostcall_result_label(label)?;
        Ok(Value::Str(JsString::from_code_units(&units)))
    }

    /// Hostcall tags of the variadic builtins that can consume an argument
    /// list longer than a register frame (bd-9vouw.50).
    pub(super) fn is_vector_variadic_tag(tag: &str) -> bool {
        matches!(
            tag,
            "builtin:MathMax"
                | "builtin:MathMin"
                | "builtin:StringFromCharCode"
                | "builtin:StringFromCodePoint"
        )
    }

    /// The vector-variadic hostcall tag a callable builtin value runs, and
    /// whether calling it checks the capability gate (static hostcall
    /// values do).
    pub(super) fn vector_variadic_builtin_tag(value: &Value) -> Option<(&'static str, bool)> {
        let Value::BuiltinFunction(builtin) = value else {
            return None;
        };
        match builtin.kind {
            BuiltinFunctionKind::MathMax => Some(("builtin:MathMax", false)),
            BuiltinFunctionKind::MathMin => Some(("builtin:MathMin", false)),
            BuiltinFunctionKind::StaticHostcall => match &*builtin.module_specifier {
                "builtin:StringFromCharCode" => Some(("builtin:StringFromCharCode", true)),
                "builtin:StringFromCodePoint" => Some(("builtin:StringFromCodePoint", true)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Run a vector-variadic builtin over an argument vector.
    pub(super) fn dispatch_vector_variadic_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        tag: &str,
        values: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        match tag {
            "builtin:MathMax" => self.math_extremum(module, values, true),
            "builtin:MathMin" => self.math_extremum(module, values, false),
            "builtin:StringFromCharCode" => self.string_from_char_code(module, values),
            "builtin:StringFromCodePoint" => self.string_from_code_point(module, values),
            other => Err(InterpreterError::InternalError {
                details: format!("{other} is not a vector-variadic builtin"),
            }),
        }
    }

    /// An `apply` of a vector-variadic builtin whose list does not fit a
    /// register frame. The result label joins `context` and every argument
    /// label.
    pub(super) fn apply_vector_variadic_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        (tag, gated): (&'static str, bool),
        values: Vec<Value>,
        argument_labels: &IsolatedArgumentLabels,
        context: Label,
    ) -> Result<(Value, Label), InterpreterError> {
        if gated {
            let instruction_index = u32::try_from(self.ip).unwrap_or(u32::MAX);
            check_hostcall_capability_gate(self, tag, instruction_index)?;
        }
        let mut label = context;
        match argument_labels {
            IsolatedArgumentLabels::Public => {}
            IsolatedArgumentLabels::Exact(labels) => {
                for argument_label in labels {
                    label = self.join_owned_label_with_temporary_budget(label, argument_label)?;
                }
            }
            IsolatedArgumentLabels::Uniform(argument_label) => {
                label = self.join_owned_label_with_temporary_budget(label, argument_label)?;
            }
        }
        self.clear_pending_hostcall_result_label();
        let value = self.dispatch_vector_variadic_builtin(module, tag, values)?;
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            label = self.join_owned_label_with_temporary_budget(label, &pending)?;
        }
        Ok((value, label))
    }

    pub(super) fn builtin_arg(
        &self,
        args: RegRange,
        index: u32,
    ) -> Result<Option<Value>, InterpreterError> {
        if index >= args.count {
            return Ok(None);
        }
        let reg = args
            .start
            .checked_add(index)
            .ok_or(InterpreterError::RegisterOutOfBounds {
                register: args.start,
                max: self.config.max_registers,
            })?;
        Ok(Some(self.read_reg(reg)?))
    }

    pub(super) fn f64_as_integer(value: f64) -> i64 {
        if value.is_nan() {
            0
        } else {
            value.trunc() as i64
        }
    }

    /// `ToIntegerOrInfinity`-style coercion for integer index/count arguments:
    /// numbers and numeric strings truncate toward zero, `NaN` contributes 0,
    /// and non-numeric values fall back to the existing primitive defaults.
    pub(super) fn value_as_integer(value: &Value) -> i64 {
        match value {
            Value::Int(n) => *n,
            Value::Float(f) => Self::f64_as_integer(f.inner()),
            Value::Bool(true) => 1,
            // StringToNumber (ES2020 7.1.4.1.1): "0x0003" is 3, "Infinity"
            // saturates, "inf" is NaN (0). Rust's float parser read "0x0003"
            // as 0 and accepted spellings JavaScript does not.
            Value::Str(s) => Self::f64_as_integer(primitive_conversion::string_number(s)),
            _ => 0,
        }
    }

    /// ToIntegerOrInfinity's ToNumber step (ES2020 7.1.5, 7.1.4) for a
    /// `fromIndex` argument: a Symbol or BigInt throws a TypeError. They were
    /// read as 0, so `[1].indexOf(7, Symbol())` searched instead of throwing.
    pub(super) fn require_number_coercible_index(
        value: &Value,
        method: &str,
    ) -> Result<(), InterpreterError> {
        if matches!(value, Value::Symbol(_) | Value::BigInt(_)) {
            return Err(InterpreterError::TypeError {
                expected: format!("a fromIndex convertible to a Number for {method}"),
                got: value.type_name().to_string(),
            });
        }
        Ok(())
    }

    /// Clamp a possibly-negative relative array index into `[0, len]`, per the
    /// `Array.prototype` convention where a negative index counts from the end.
    pub(super) fn clamp_relative_index(raw: i64, len: usize) -> usize {
        let len_i = len as i64;
        let idx = if raw < 0 {
            (len_i + raw).max(0)
        } else {
            raw.min(len_i)
        };
        idx as usize
    }

    /// `SameValueZero` only differs from strict equality (`values_equal`) in
    /// treating `NaN` as equal to `NaN`; `Array.prototype.includes` needs that.
    pub(super) fn both_nan(a: &Value, b: &Value) -> bool {
        matches!(
            (a, b),
            (Value::Float(x), Value::Float(y)) if x.inner().is_nan() && y.inner().is_nan()
        )
    }

    /// Extract `(array, callback, thisArg, length)` for a receiver-aware
    /// `Array.prototype` callback method (`arr.map(fn, thisArg)`): the array is
    /// the `this` receiver, the callback is the first argument, the optional
    /// `thisArg` is the second (bd-962ev.2). A non-array receiver is a TypeError.
    pub(super) fn array_callback_receiver(
        &self,
        receiver: Option<Value>,
        args: RegRange,
        typed_array_method: bool,
        method: &str,
    ) -> Result<(ObjectId, Value, Value, usize), InterpreterError> {
        let receiver = receiver.unwrap_or(Value::Undefined);
        let Value::Object(arr_id) = receiver else {
            return Err(InterpreterError::TypeError {
                expected: format!("array receiver for {method}"),
                got: receiver.type_name().to_string(),
            });
        };
        let callback = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let this_arg = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let len = self.array_method_length(arr_id, typed_array_method)?;
        // IsCallable(callbackfn) before the first element, so an empty or
        // all-holes array still throws.
        if !callback.is_callable() {
            return Err(InterpreterError::not_a_function(&callback));
        }
        Ok((arr_id, callback, this_arg, len))
    }

    /// Receiver-aware `Array.prototype.reduce`/`reduceRight` (bd-962ev.2): the
    /// array is the `this` receiver, the callback is arg0, and the optional
    /// initial value is arg1. `reverse` selects the fold direction. Reuses the
    /// existing `invoke_simple_reduce_callback` accumulator machinery.
    pub(super) fn array_reduce_receiver(
        &mut self,
        module: &Ir3Module,
        receiver: Option<Value>,
        args: RegRange,
        reverse: bool,
        typed_array_method: bool,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let method = if reverse {
            "Array.prototype.reduceRight"
        } else {
            "Array.prototype.reduce"
        };
        self.with_array_reduction_observation(args, receiver_register, |core| {
            core.array_reduce_receiver_inner(
                module,
                receiver,
                args,
                reverse,
                typed_array_method,
                method,
            )
        })
    }

    pub(super) fn array_reduce_receiver_inner(
        &mut self,
        module: &Ir3Module,
        receiver: Option<Value>,
        args: RegRange,
        reverse: bool,
        typed_array_method: bool,
        method: &str,
    ) -> Result<Value, InterpreterError> {
        let receiver = receiver.unwrap_or(Value::Undefined);
        let Value::Object(arr_id) = receiver else {
            return Err(InterpreterError::TypeError {
                expected: format!("array receiver for {method}"),
                got: receiver.type_name().to_string(),
            });
        };
        let callback = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        self.observe_array_reduction_length(arr_id, typed_array_method)?;
        let length = self.array_method_length(arr_id, typed_array_method)?;
        if !callback.is_callable() {
            return Err(InterpreterError::not_a_function(&callback));
        }
        let has_initial = args.count > 1;
        // Guest-selected sparse lengths must not allocate an index vector
        // before the first bounded property observation.
        let mut iter = (0..length).map(|offset| if reverse { length - 1 - offset } else { offset });
        // The observation that is open includes the label of the initial value.
        let mut accumulator = if has_initial {
            let initial = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
            (initial, Label::Public)
        } else {
            let mut seed = None;
            for idx in iter.by_ref() {
                if let Some(value) =
                    self.array_reduction_element(Some(module), arr_id, idx, typed_array_method)?
                {
                    seed = Some(value);
                    break;
                }
            }
            match seed {
                Some(value) => value,
                None => {
                    return Err(InterpreterError::TypeError {
                        expected: "non-empty array or initialValue".to_string(),
                        got: format!("empty {method} without initialValue"),
                    });
                }
            }
        };
        for idx in iter {
            let Some(current) =
                self.array_reduction_element(Some(module), arr_id, idx, typed_array_method)?
            else {
                continue;
            };
            accumulator = self.invoke_simple_reduce_callback(
                Some(module),
                &callback,
                accumulator,
                current,
                idx,
                arr_id,
            )?;
        }
        self.finish_reduction(accumulator)
    }

    /// The value of a reduction. What the last reducer returned labels it.
    fn finish_reduction(
        &mut self,
        (value, label): (Value, Label),
    ) -> Result<Value, InterpreterError> {
        self.join_pending_array_result_label(&label)?;
        Ok(value)
    }

    /// Default `Array.prototype.sort` ordering key: the element's string form
    /// (ES sorts by `ToString` when no comparator is given).
    /// The UTF-16 code units of a primitive's ToString, which SortCompare
    /// orders (ES2020 22.1.3.27.1); code point order differs once a string
    /// holds both astral and U+E000..U+FFFF characters.
    pub(super) fn sort_utf16_key(value: &Value) -> Vec<u16> {
        match value {
            Value::Str(text) => text.encode_utf16().collect(),
            other => Self::sort_string_key(other).encode_utf16().collect(),
        }
    }

    pub(super) fn sort_string_key(value: &Value) -> String {
        match value {
            Value::Str(s) => s.to_string(),
            Value::BigInt(digits) => digits.to_string(),
            Value::Int(n) => n.to_string(),
            Value::Float(f) => f.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null => "null".to_string(),
            Value::Undefined => "undefined".to_string(),
            _ => String::new(),
        }
    }

    /// Stable bottom-up merge sort by a comparator (ES2019+ requires a stable
    /// sort): O(n log n) comparator calls, where the insertion sort this
    /// replaces made O(n^2) (5,000 elements took minutes). The comparator
    /// re-enters the interpreter, so no closure borrows `self`; an abrupt
    /// comparator leaves the caller's array untouched.
    pub(super) fn merge_sort_with_comparator(
        &mut self,
        module: &Ir3Module,
        comparator: &Value,
        elements: Vec<Value>,
        context_label: &Label,
    ) -> Result<Vec<Value>, InterpreterError> {
        let len = elements.len();
        if len < 2 {
            return Ok(elements);
        }
        let scratch_bytes = Self::estimate_value_vec_bytes(&elements);
        self.json_reserve_temporary(scratch_bytes)?;
        let outcome = (|| {
            let mut sort_label = context_label.clone();
            let mut source = elements;
            let mut merged: Vec<Value> = Vec::new();
            merged
                .try_reserve_exact(len)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            let mut width = 1usize;
            while width < len {
                merged.clear();
                let mut start = 0usize;
                while start < len {
                    let middle = start.saturating_add(width).min(len);
                    let end = start.saturating_add(width.saturating_mul(2)).min(len);
                    let (mut left, mut right) = (start, middle);
                    while left < middle && right < end {
                        // Take the right run's element only when it orders strictly
                        // before the left one, which keeps equal elements stable.
                        let ordering = self.sort_compare(
                            module,
                            comparator,
                            &source[left],
                            &source[right],
                            &sort_label,
                        )?;
                        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
                            sort_label = sort_label.join(label);
                        }
                        if ordering == std::cmp::Ordering::Greater {
                            merged.push(source[right].clone());
                            right += 1;
                        } else {
                            merged.push(source[left].clone());
                            left += 1;
                        }
                    }
                    merged.extend_from_slice(&source[left..middle]);
                    merged.extend_from_slice(&source[right..end]);
                    start = end;
                }
                std::mem::swap(&mut source, &mut merged);
                width = width.saturating_mul(2);
            }
            if sort_label != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(sort_label))?;
            }
            Ok(source)
        })();
        self.json_release_temporary(scratch_bytes);
        outcome
    }

    /// Compare two elements via a user `Array.prototype.sort` comparator: the
    /// sign of `ToNumber(comparator(a, b))` gives the order (negative → a
    /// first); NaN is treated as equal.
    pub(super) fn sort_compare(
        &mut self,
        module: &Ir3Module,
        comparator: &Value,
        a: &Value,
        b: &Value,
        context_label: &Label,
    ) -> Result<std::cmp::Ordering, InterpreterError> {
        let (result, callback_label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            comparator.clone(),
            Value::Undefined,
            vec![a.clone(), b.clone()],
            (context_label != &Label::Public).then(|| context_label.clone()),
        )?;
        // ToNumber of the result: a boolean comparator (`(a, b) => a > b`)
        // orders by 1 / 0, and NaN is +0.
        let mut coercion_label = None;
        let n = self.builtin_argument_to_number(Some(module), result, &mut coercion_label)?;
        let merged = match coercion_label {
            Some(label) => callback_label.join(&label),
            None => callback_label,
        };
        if merged != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(merged))?;
        }
        Ok(if n < 0.0 {
            std::cmp::Ordering::Less
        } else if n > 0.0 {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        })
    }

    /// One invocation path for property-resolved and intrinsic call/apply.
    /// `args` starts at thisArg; the target itself is never an argument.
    /// `Map.prototype.forEach` / `Set.prototype.forEach` (ES2020 23.1.3.5,
    /// 23.2.3.6) over the live entry list (bd-9vouw.131): an entry added by
    /// a callback is visited, a deleted one is not (it was a snapshot, so
    /// additions were missed).
    pub(super) fn collection_for_each(
        &mut self,
        module: &Ir3Module,
        is_map: bool,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let tag = if is_map { "Map" } else { "Set" };
        let (collection_id, storage_id) = match &receiver {
            Value::Object(id) => match self.collection_storage_id(*id, tag) {
                Some(storage_id) => (*id, storage_id),
                None => {
                    return Err(InterpreterError::TypeError {
                        expected: format!("{tag} receiver for forEach"),
                        got: receiver.type_name().to_string(),
                    });
                }
            },
            other => {
                return Err(InterpreterError::TypeError {
                    expected: format!("{tag} receiver for forEach"),
                    got: other.type_name().to_string(),
                });
            }
        };
        let callback = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if !callback.is_callable() {
            return Err(InterpreterError::not_a_function(&callback));
        }
        let this_arg = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let mut label = self.join_arg_range_label(args)?;
        if let Some(collection_label) = self.object_mutation_labels.get(&collection_id) {
            label = label.join(collection_label);
        }
        // The cursor is popped on every exit, a throwing callback included.
        let depth = self.collection_for_each_cursors.len();
        self.collection_for_each_cursors.push((storage_id, 0));
        let walked = loop {
            let index = self.collection_for_each_cursors[depth].1;
            let Some((repr, stored)) = self.collection_entry_at(storage_id, index) else {
                break Ok(());
            };
            self.collection_for_each_cursors[depth].1 = index.saturating_add(1);
            if let Some(collection_label) = self.object_mutation_labels.get(&collection_id) {
                label = label.join(collection_label);
            }
            let (value, key) = if is_map {
                (stored, Self::collection_key_from_repr(&repr))
            } else {
                (stored.clone(), stored)
            };
            if let Err(error) = self.preflight_inline_method_call_with_argument_label(
                Some(module),
                &callback,
                3,
                Some(&label),
            ) {
                break Err(error);
            }
            // The live cursor keeps its storage in this Rust frame. Pin it
            // and its owner while the callback allocates or changes entries;
            // the inline call also pins the current value, key and thisArg.
            if let Err(error) = self.with_gc_nested_request(
                vec![receiver.clone(), Value::Object(storage_id)],
                |core| {
                    core.invoke_inline_method_call_with_argument_label_preflighted(
                        Some(module),
                        callback.clone(),
                        this_arg.clone(),
                        vec![value, key, receiver.clone()],
                        Some(label.clone()),
                    )
                },
            ) {
                break Err(error);
            }
        };
        self.collection_for_each_cursors.truncate(depth);
        walked?;
        self.replace_pending_hostcall_result_label(Some(label))?;
        Ok(Value::Undefined)
    }

    /// URLSearchParams.prototype.keys/values/entries (bd-9vouw.126): an
    /// iterator over the pairs present at the call, `[name, value]` arrays
    /// for entries. The values carry the params' lifecycle label.
    pub(super) fn url_search_params_iterator(
        &mut self,
        kind: BuiltinFunctionKind,
        receiver: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        let method = match kind {
            BuiltinFunctionKind::UrlSearchParamsKeys => "keys",
            BuiltinFunctionKind::UrlSearchParamsValues => "values",
            _ => "entries",
        };
        let object_id = self.url_search_params_receiver_id(receiver, method)?;
        let state = &self.url_search_params[&object_id];
        self.check_temporary_memory_budget(
            Self::estimate_url_search_params_state_bytes(state).saturating_mul(2),
        )?;
        let (pairs, label) = (state.pairs.clone(), state.lifecycle_label.clone());
        let mut projected = Vec::with_capacity(pairs.len());
        for (name, value) in pairs {
            projected.push(match kind {
                BuiltinFunctionKind::UrlSearchParamsKeys => Value::str(name),
                BuiltinFunctionKind::UrlSearchParamsValues => Value::str(value),
                _ => Value::Object(
                    self.alloc_array_from_values(&[Value::str(name), Value::str(value)])?,
                ),
            });
        }
        let array = self.alloc_array_from_values(&projected)?;
        self.join_object_mutation_label(array, &label)?;
        self.replace_pending_hostcall_result_label(Some(label))?;
        self.array_prototype_iterator_for_receiver(Value::Object(array), "values")
    }

    /// URLSearchParams.prototype.forEach(callback, thisArg): calls
    /// `callback(value, name, params)` for each pair, reading the list live
    /// by index as Node does, so pairs a callback appends are visited.
    pub(super) fn url_search_params_for_each(
        &mut self,
        module: &Ir3Module,
        receiver: Option<Value>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let params = receiver.clone().unwrap_or(Value::Undefined);
        let object_id = self.url_search_params_receiver_id(receiver, "forEach")?;
        let callback = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if !callback.is_callable() {
            let received = self.node_received_description(&callback);
            return Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_INVALID_ARG_TYPE",
                format!("The \"callback\" argument must be of type function. Received {received}"),
            ));
        }
        let this_arg = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let mut index = 0;
        while let Some((name, value, params_label)) =
            self.url_search_params.get(&object_id).and_then(|state| {
                let (name, value) = state.pairs.get(index)?.clone();
                Some((name, value, state.lifecycle_label.clone()))
            })
        {
            let label = self.join_arg_range_label(args)?.join(&params_label);
            self.preflight_inline_method_call_with_argument_label(
                Some(module),
                &callback,
                3,
                Some(&label),
            )?;
            // Keep the live params state (and its linked URL, if any) rooted
            // while a callback allocates. Its argument strings and thisArg
            // are pinned by the inline call itself.
            self.with_gc_nested_request(vec![params.clone()], |core| {
                core.invoke_inline_method_call_with_argument_label_preflighted(
                    Some(module),
                    callback.clone(),
                    this_arg.clone(),
                    vec![Value::str(value), Value::str(name), params.clone()],
                    Some(label),
                )
            })?;
            index += 1;
        }
        Ok(Value::Undefined)
    }

    /// `Map.prototype.keys/values/entries` and `Set.prototype.values/entries`
    /// (ES2020 23.1.3.8, 23.1.3.11, 23.1.3.4, 23.2.3.10, 23.2.3.5): an
    /// iterator over the live entry list (bd-9vouw.131). It was an array
    /// iterator over the entries present at the call, so entries added while
    /// iterating (`for (x of set) set.add(...)` worklists) were never visited
    /// and deleted ones still were. Each `next` reads the entry at its
    /// position in the storage's insertion order; `collection_delete` and
    /// `collection_clear` move registered iterators back.
    pub(super) fn collection_iterator(
        &mut self,
        kind: BuiltinFunctionKind,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        let is_map = matches!(
            kind,
            BuiltinFunctionKind::MapKeys
                | BuiltinFunctionKind::MapValues
                | BuiltinFunctionKind::MapEntries
        );
        let tag = if is_map { "Map" } else { "Set" };
        let (collection_id, storage_id) = match &receiver {
            Value::Object(id) => match self.collection_storage_id(*id, tag) {
                Some(storage_id) => (*id, storage_id),
                None => {
                    return Err(InterpreterError::TypeError {
                        expected: format!("{tag} receiver"),
                        got: receiver.type_name().to_string(),
                    });
                }
            },
            other => {
                return Err(InterpreterError::TypeError {
                    expected: format!("{tag} receiver"),
                    got: other.type_name().to_string(),
                });
            }
        };
        let projection = match kind {
            BuiltinFunctionKind::MapKeys => RuntimeTypedArrayIteratorKind::Keys,
            BuiltinFunctionKind::MapEntries | BuiltinFunctionKind::SetEntries => {
                RuntimeTypedArrayIteratorKind::Entries
            }
            _ => RuntimeTypedArrayIteratorKind::Values,
        };
        let trace_index = self.start_iteration_trace(IterationKind::ForOf, || {
            format!("collection_iterator:{tag}|{}", collection_id.0)
        });
        if self.iteration_traced(trace_index) {
            let iterable_ref = self.iteration_ref_for_object(collection_id);
            self.record_iteration_event(trace_index, |record_id, step_index| {
                make_get_iterator_event(
                    record_id,
                    step_index,
                    IteratorSymbolKind::Iterator,
                    iterable_ref,
                )
            });
        }
        let handle =
            self.alloc_iterator(RuntimeIteratorState::ForOf(Box::new(RuntimeForOfState {
                values: Vec::new(),
                next_index: 0,
                array: None,
                typed_array: None,
                collection: Some(RuntimeCollectionIterator {
                    collection: collection_id,
                    storage: storage_id,
                    is_map,
                    kind: projection,
                }),
                is_string: false,
                iterator_receiver: None,
                next_method: None,
                timers_interval: None,
                done: false,
                closed: false,
                return_called: false,
                trace_index,
            })))?;
        if let Some(collection_label) = self.object_mutation_labels.get(&collection_id).cloned() {
            self.replace_pending_hostcall_result_label(Some(collection_label))?;
        }
        Ok(Value::Iterator(handle))
    }

    /// The key representation and stored value of the entry at `position` in
    /// the collection storage's insertion order (bd-9vouw.131).
    pub(super) fn collection_entry_at(
        &self,
        storage: ObjectId,
        position: usize,
    ) -> Option<(String, Value)> {
        let storage = self.heap.get(storage.0 as usize)?;
        let repr = storage.properties.insertion_key_at(position)?;
        let stored = storage
            .properties
            .get(repr)
            .cloned()
            .unwrap_or(Value::Undefined);
        Some((repr.clone(), stored))
    }

    /// Apply a deletion or clear to each cursor in place. A cursor at
    /// zero cannot move back any further. Its next successful step will
    /// register it again, even if the collection has since been refilled.
    fn adjust_collection_cursors(&mut self, storage: ObjectId, adjust: impl Fn(&mut usize)) {
        for (cursor_storage, next) in &mut self.collection_for_each_cursors {
            if *cursor_storage == storage {
                adjust(next);
            }
        }
        let Some(handles) = self.collection_iterators.get_mut(&storage) else {
            return;
        };
        handles.retain(|handle| {
            // Reclaimed handles can be reused by an unrelated iterator.
            let Some(RuntimeIteratorState::ForOf(state)) = self.iterators.get_mut(*handle as usize)
            else {
                return false;
            };
            if state.done
                || state.closed
                || state
                    .collection
                    .as_ref()
                    .is_none_or(|iterator| iterator.storage != storage)
            {
                return false;
            }
            adjust(&mut state.next_index);
            state.next_index != 0
        });
        if handles.is_empty() {
            self.collection_iterators.remove(&storage);
        }
    }

    /// The entry at `position` of the collection storage was removed: every
    /// live iterator past it moves back one, so it neither skips the next
    /// entry nor revisits one (bd-9vouw.131).
    pub(super) fn collection_entry_removed(&mut self, storage: ObjectId, position: usize) {
        self.adjust_collection_cursors(storage, |next| {
            if *next > position {
                *next -= 1;
            }
        });
    }

    /// The collection storage was emptied: its live iterators continue with
    /// the entries added from now on (ES2020 23.1.3.1 keeps the list and
    /// its iterators' positions; entries added later follow them).
    pub(super) fn collection_storage_cleared(&mut self, storage: ObjectId) {
        self.adjust_collection_cursors(storage, |next| *next = 0);
    }

    /// ES2020 20.1.3 thisNumberValue: a Number or a Number wrapper object.
    pub(super) fn number_primitive_value(
        &mut self,
        receiver: &Value,
    ) -> Result<Value, InterpreterError> {
        match receiver {
            value @ (Value::Int(_) | Value::Float(_)) => Ok(value.clone()),
            Value::Object(id) => {
                if let Some(number @ (Value::Int(_) | Value::Float(_))) =
                    self.primitive_wrapper_value(*id).cloned()
                {
                    if let Some(label) = self.object_mutation_labels.get(id).cloned()
                        && label != Label::Public
                    {
                        self.join_into_pending_hostcall_result_label(Some(label))?;
                    }
                    return Ok(number);
                }
                Err(InterpreterError::TypeError {
                    expected: "Number receiver".to_string(),
                    got: "object".to_string(),
                })
            }
            other => Err(InterpreterError::TypeError {
                expected: "Number receiver".to_string(),
                got: other.type_name().to_string(),
            }),
        }
    }

    pub(super) fn this_number_value(&mut self, receiver: &Value) -> Result<f64, InterpreterError> {
        match self.number_primitive_value(receiver)? {
            Value::Int(number) => Ok(number as f64),
            Value::Float(number) => Ok(number.inner()),
            _ => unreachable!("number_primitive_value checked the Number brand"),
        }
    }

    /// Date.prototype getters, setters and formatters (ES2020 20.4.4) over the
    /// receiver's [[DateValue]]. Local time is UTC in this hermetic engine.
    /// Date.prototype.toJSON (ES2020 20.4.4.37) is generic: ToObject(this),
    /// ToPrimitive with hint "number" (null for a non-finite Number), then
    /// Invoke(O, "toISOString"). It demanded a Date receiver and formatted
    /// it directly, so a user `toISOString`, a throwing valueOf and a
    /// primitive `this` were never seen.
    pub(super) fn date_prototype_to_json(
        &mut self,
        module: Option<&Ir3Module>,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        let object = match receiver {
            Value::Undefined | Value::Null => {
                return Err(InterpreterError::TypeError {
                    expected: "object-coercible this for Date.prototype.toJSON".to_string(),
                    got: receiver.type_name().to_string(),
                });
            }
            Value::Bool(_)
            | Value::Int(_)
            | Value::Float(_)
            | Value::Str(_)
            | Value::Symbol(_)
            | Value::BigInt(_) => Value::Object(self.alloc_primitive_wrapper(receiver)?),
            other => other,
        };
        let Some(module) = module else {
            return Err(InterpreterError::TypeError {
                expected: "module-backed Date.prototype.toJSON".to_string(),
                got: "missing module context".to_string(),
            });
        };
        // Guest code runs while native locals hold values: no collection
        // until this returns.
        self.gc_nested_request = None;
        match self.coerce_runtime_primitive_with_hint(Some(module), object.clone(), "number")? {
            Value::Float(number) if !number.inner().is_finite() => return Ok(Value::Null),
            _ => {}
        }
        let to_iso_string = self.get_v(
            module,
            &object,
            &RuntimePropertyKey::String(JsString::from("toISOString")),
        )?;
        if !to_iso_string.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable toISOString for Date.prototype.toJSON".to_string(),
                got: to_iso_string.type_name().to_string(),
            });
        }
        self.invoke_inline_method_call(Some(module), to_iso_string, object, Vec::new())
    }

    /// Store [[DateValue]] without invoking a guest property, setter, Proxy
    /// trap, or the receiver's integrity checks. The Number has no heap
    /// references to trace; its allocation is charged before publication.
    pub(super) fn set_date_value(
        &mut self,
        date_id: ObjectId,
        time: f64,
    ) -> Result<(), InterpreterError> {
        let index = date_id.0 as usize;
        let object = self
            .heap
            .get(index)
            .ok_or(InterpreterError::ObjectNotFound { id: date_id.0 })?;
        let previous_bytes = if object.has_date_value() {
            std::mem::size_of::<Float64>() as u64
        } else {
            0
        };
        self.apply_memory_component_delta(previous_bytes, std::mem::size_of::<Float64>() as u64)?;
        let time = Float64::new(time);
        self.mutate_heap(|heap| heap[index].set_date_value(time));
        Ok(())
    }

    pub(super) fn observe_date_value_label(
        &mut self,
        value: &Value,
    ) -> Result<(), InterpreterError> {
        let Value::Object(date_id) = value else {
            return Ok(());
        };
        if self
            .heap
            .get(date_id.0 as usize)
            .and_then(HeapObject::date_time)
            .is_none()
        {
            return Ok(());
        }
        let Some(label) = self.object_mutation_labels.get(date_id) else {
            return Ok(());
        };
        self.check_temporary_memory_budget(Self::estimate_label_bytes(label))?;
        let label = label.clone();
        self.join_into_pending_hostcall_result_label(Some(label))?;
        self.observe_scoped_callback_result()
    }

    pub(super) fn date_prototype_method(
        &mut self,
        module: Option<&Ir3Module>,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        use date_math::*;
        if method == "toJSON" {
            return self.date_prototype_to_json(module, receiver);
        }
        let date_id = match &receiver {
            Value::Object(id)
                if self
                    .heap
                    .get(id.0 as usize)
                    .is_some_and(HeapObject::has_date_value) =>
            {
                *id
            }
            other => {
                return Err(InterpreterError::TypeError {
                    expected: format!("Date receiver for Date.prototype.{method}"),
                    got: other.type_name().to_string(),
                });
            }
        };
        let t = self
            .heap
            .get(date_id.0 as usize)
            .and_then(HeapObject::date_time)
            .expect("Date receiver was validated above");
        let number = js_number_to_value;
        let getter = |part: fn(f64) -> f64| {
            if t.is_nan() { f64::NAN } else { part(t) }
        };
        let result = match method {
            "valueOf" => return Ok(number(t)),
            "getFullYear" | "getUTCFullYear" => return Ok(number(getter(year_from_time))),
            // Annex B B.2.4.1: the year minus 1900.
            "getYear" => return Ok(number(getter(year_from_time) - 1900.0)),
            "getMonth" | "getUTCMonth" => return Ok(number(getter(month_from_time))),
            "getDate" | "getUTCDate" => return Ok(number(getter(date_from_time))),
            "getDay" | "getUTCDay" => return Ok(number(getter(week_day))),
            "getHours" | "getUTCHours" => return Ok(number(getter(hour))),
            "getMinutes" | "getUTCMinutes" => return Ok(number(getter(minute))),
            "getSeconds" | "getUTCSeconds" => return Ok(number(getter(second))),
            "getMilliseconds" | "getUTCMilliseconds" => {
                return Ok(number(getter(millisecond)));
            }
            "getTimezoneOffset" => return Ok(number(if t.is_nan() { f64::NAN } else { 0.0 })),
            "toISOString" | "toJSON" => {
                if !t.is_finite() {
                    if method == "toJSON" {
                        return Ok(Value::Null);
                    }
                    return Err(InterpreterError::RangeError {
                        message: "Invalid time value".to_string(),
                    });
                }
                let year = year_from_time(t);
                let year_text = if (0.0..=9999.0).contains(&year) {
                    format!("{:04}", year as i64)
                } else {
                    format!(
                        "{}{:06}",
                        if year < 0.0 { '-' } else { '+' },
                        year.abs() as i64
                    )
                };
                return Ok(Value::str(format!(
                    "{year_text}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                    month_from_time(t) as i64 + 1,
                    date_from_time(t) as i64,
                    hour(t) as i64,
                    minute(t) as i64,
                    second(t) as i64,
                    millisecond(t) as i64
                )));
            }
            "toString" => return Ok(Value::str(to_date_string(t))),
            "toLocaleString" | "toLocaleDateString" | "toLocaleTimeString" => {
                let kind = match method {
                    "toLocaleDateString" => date_locale::DateLocaleKind::Date,
                    "toLocaleTimeString" => date_locale::DateLocaleKind::Time,
                    _ => date_locale::DateLocaleKind::DateTime,
                };
                if !t.is_finite() {
                    return Ok(Value::str("Invalid Date"));
                }
                // A call with arguments is a DateTimeFormat and does not get
                // here.
                let fields = date_locale::DateFields {
                    year: year_from_time(t) as i64,
                    month: month_from_time(t) as u32,
                    day: date_from_time(t) as u32,
                    hour: hour(t) as u32,
                    minute: minute(t) as u32,
                    second: second(t) as u32,
                };
                return date_locale::format_date_locale(fields, None, kind)
                    .map(Value::str)
                    .map_err(|what| InterpreterError::TypeError {
                        expected: format!("a locale Date.prototype.{method} formats"),
                        got: what,
                    });
            }
            "toDateString" | "toTimeString" => {
                if t.is_nan() {
                    return Ok(Value::str("Invalid Date"));
                }
                return Ok(Value::str(if method == "toDateString" {
                    date_string(t)
                } else {
                    time_zone_string(t)
                }));
            }
            "toUTCString" | "toGMTString" => {
                if !t.is_finite() {
                    return Ok(Value::str("Invalid Date"));
                }
                let year = year_from_time(t) as i64;
                let year_text = if year < 0 {
                    format!("-{:04}", -year)
                } else {
                    format!("{year:04}")
                };
                return Ok(Value::str(format!(
                    "{}, {:02} {} {year_text} {:02}:{:02}:{:02} GMT",
                    WEEK_DAY_NAMES[week_day(t) as usize],
                    date_from_time(t) as i64,
                    MONTH_NAMES[month_from_time(t) as usize],
                    hour(t) as i64,
                    minute(t) as i64,
                    second(t) as i64
                )));
            }
            _ => {
                // Each argument the setter takes is ToNumber'd, in order,
                // after the time value is read and even when it is NaN
                // (ES2020 20.4.4.20-28): an object's valueOf runs exactly
                // once, a Symbol or BigInt throws. Arguments were read as
                // primitives only, so `setHours(0, { valueOf })` saw NaN.
                let (arity, needs_valid_time) = match method {
                    "setHours" | "setUTCHours" => (4, true),
                    "setMinutes" | "setUTCMinutes" => (3, true),
                    "setSeconds" | "setUTCSeconds" | "setMonth" | "setUTCMonth" => (2, true),
                    "setDate" | "setUTCDate" | "setMilliseconds" | "setUTCMilliseconds" => {
                        (1, true)
                    }
                    "setFullYear" | "setUTCFullYear" => (3, false),
                    _ => (1, false),
                };
                // Guest valueOf may run; no collection while native locals
                // hold the receiver.
                self.gc_nested_request = None;
                let mut storage = [f64::NAN; 4];
                let values = &mut storage[..args.count.min(arity) as usize];
                for (index, number) in values.iter_mut().enumerate() {
                    let value = self
                        .builtin_arg(args, index as u32)?
                        .unwrap_or(Value::Undefined);
                    let value = if value.is_object_like() {
                        self.coerce_runtime_primitive(module, value, false)?
                    } else {
                        value
                    };
                    if matches!(value, Value::Symbol(_) | Value::BigInt(_)) {
                        return Err(InterpreterError::TypeError {
                            expected: format!("number argument for Date.prototype.{method}"),
                            got: value.type_name().to_string(),
                        });
                    }
                    *number = Self::coerce_to_float(&value).unwrap_or(f64::NAN);
                }
                // Component setters return without storing if the captured
                // time was invalid. All supplied arguments through the
                // method's arity still run first. A nested setTime in a
                // conversion must survive (ECMA-262 21.4.4.32, step 7).
                if needs_valid_time && t.is_nan() {
                    return Ok(Value::Float(Float64::new(f64::NAN)));
                }
                let arg =
                    |index: usize, fallback: f64| values.get(index).copied().unwrap_or(fallback);
                let first = arg(0, f64::NAN);
                let time_part = |t: f64| t.rem_euclid(MS_PER_DAY);
                match method {
                    "setTime" => time_clip(first),
                    "setMilliseconds" | "setUTCMilliseconds" => time_clip(make_date(
                        day(t),
                        make_time(hour(t), minute(t), second(t), first),
                    )),
                    "setSeconds" | "setUTCSeconds" => time_clip(make_date(
                        day(t),
                        make_time(hour(t), minute(t), first, arg(1, millisecond(t))),
                    )),
                    "setMinutes" | "setUTCMinutes" => time_clip(make_date(
                        day(t),
                        make_time(hour(t), first, arg(1, second(t)), arg(2, millisecond(t))),
                    )),
                    "setHours" | "setUTCHours" => time_clip(make_date(
                        day(t),
                        make_time(
                            first,
                            arg(1, minute(t)),
                            arg(2, second(t)),
                            arg(3, millisecond(t)),
                        ),
                    )),
                    "setDate" | "setUTCDate" => time_clip(make_date(
                        make_day(year_from_time(t), month_from_time(t), first),
                        time_part(t),
                    )),
                    "setMonth" | "setUTCMonth" => time_clip(make_date(
                        make_day(year_from_time(t), first, arg(1, date_from_time(t))),
                        time_part(t),
                    )),
                    // Annex B B.2.4.2: MakeFullYear (a NaN year makes the
                    // date NaN, 0..=99 is 1900 plus it) over the local date,
                    // a NaN date starting from +0; local time is UTC here.
                    "setYear" if first.is_nan() => f64::NAN,
                    "setYear" => {
                        let year = first.trunc();
                        let full_year = if (0.0..=99.0).contains(&year) {
                            1900.0 + year
                        } else {
                            year
                        };
                        let base = if t.is_nan() { 0.0 } else { t };
                        time_clip(make_date(
                            make_day(full_year, month_from_time(base), date_from_time(base)),
                            time_part(base),
                        ))
                    }
                    "setFullYear" | "setUTCFullYear" => {
                        // A NaN date starts from +0 (20.4.4.21 step 1).
                        let base = if t.is_nan() { 0.0 } else { t };
                        time_clip(make_date(
                            make_day(
                                first,
                                arg(1, month_from_time(base)),
                                arg(2, date_from_time(base)),
                            ),
                            time_part(base),
                        ))
                    }
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "Date.prototype method".to_string(),
                            got: method.to_string(),
                        });
                    }
                }
            }
        };
        let stored = if result.is_nan() {
            Value::Float(Float64::new(f64::NAN))
        } else {
            js_number_to_value(result)
        };
        // Admit the persistent provenance before publishing a new time. A
        // failing label allocation must not leave an unlabelled classified
        // value available through another reference to this Date.
        let label = self.json_parse_context_label()?;
        self.join_object_mutation_label(date_id, &label)?;
        self.set_date_value(date_id, result)?;
        Ok(stored)
    }

    /// ES2020 20.4.2.2 `new Date(value)`: another Date's time value; else
    /// ToPrimitive(value), and a string is parsed like Date.parse (it used to
    /// give NaN for every string, `new Date('2020-03-04')` included) while
    /// anything else goes through ToNumber (Symbol and BigInt throw); then
    /// TimeClip.
    pub(super) fn date_single_argument_time_value(
        &mut self,
        register: u32,
        module: Option<&Ir3Module>,
    ) -> Result<f64, InterpreterError> {
        let value = self.read_reg(register)?;
        if let Value::Object(date_id) = &value
            && let Some(time) = self
                .heap
                .get(date_id.0 as usize)
                .and_then(HeapObject::date_time)
        {
            self.observe_date_value_label(&value)?;
            return Ok(date_math::time_clip(time));
        }
        let primitive = if value.is_object_like() && module.is_some() {
            self.coerce_runtime_primitive_with_hint(module, value, "default")?
        } else {
            value
        };
        let type_name = primitive.type_name();
        let time = match primitive {
            Value::Str(text) => return Ok(Self::parse_date_string(text.as_utf8_projection())),
            Value::Int(millis) => millis as f64,
            Value::Float(millis) => millis.inner(),
            Value::Bool(flag) => f64::from(u8::from(flag)),
            Value::Null => 0.0,
            Value::Symbol(_) | Value::BigInt(_) => {
                return Err(InterpreterError::TypeError {
                    expected: "value convertible to a number".to_string(),
                    got: format!("{type_name} (Date time value)"),
                });
            }
            _ => f64::NAN,
        };
        Ok(date_math::time_clip(time))
    }

    /// ES2020 20.4.2.1 `new Date(year, month[, date[, hours[, minutes[,
    /// seconds[, ms]]]]])`: each component through ToNumber (left to right),
    /// years 0-99 mean 1900-1999, local time is UTC here; then TimeClip. The
    /// components used to be ignored (NaN).
    pub(super) fn date_components_time_value(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<f64, InterpreterError> {
        let mut parts = [f64::NAN, f64::NAN, 1.0, 0.0, 0.0, 0.0, 0.0];
        for (index, part) in parts.iter_mut().enumerate().take(args.count as usize) {
            let register = args.start.checked_add(index as u32).ok_or(
                InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                },
            )?;
            *part = match self.math_argument_value(register, module)? {
                Value::Int(value) => value as f64,
                Value::Float(value) => value.inner(),
                _ => f64::NAN,
            };
        }
        let [year, month, date, hours, minutes, seconds, millis] = parts;
        let year = if !year.is_nan() && (0.0..=99.0).contains(&year.trunc()) {
            1900.0 + year.trunc()
        } else {
            year
        };
        Ok(date_math::time_clip(date_math::make_date(
            date_math::make_day(year, month, date),
            date_math::make_time(hours, minutes, seconds, millis),
        )))
    }

    /// Date.parse (ES2020 20.4.3.2): the date-time string format and the
    /// toUTCString form, then V8's legacy formats (bd-9vouw.443), as Node
    /// parses them.
    pub(super) fn parse_date_string(text: &str) -> f64 {
        let iso = Self::parse_iso_date_string(text);
        if iso.is_nan() {
            Self::parse_legacy_date_string(text)
        } else {
            iso
        }
    }

    /// The date-time string format (ES2020 20.4.1.15):
    /// `YYYY[-MM[-DD]][THH:mm[:ss[.sss]]][Z|±HH:mm]` with extended
    /// `±YYYYYY` years, plus the `toUTCString` form
    /// `Www, DD Mmm YYYY HH:mm:ss GMT`. Date-only forms are UTC; date-time
    /// forms without an offset are local time, which is UTC here. Anything
    /// else is NaN.
    pub(super) fn parse_iso_date_string(text: &str) -> f64 {
        use date_math::{make_date, make_day, make_time, time_clip};
        let text = text.trim();
        let digits = |slice: &str, count: usize| -> Option<f64> {
            (slice.len() == count && slice.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| slice.parse::<f64>().ok())
                .flatten()
        };
        // `Thu, 01 Jan 1970 00:00:00 GMT`
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let words: Vec<&str> = text.split_whitespace().collect();
        if words.len() == 6 && words[5] == "GMT" && words[0].ends_with(',') {
            let day = digits(words[1], 2).or_else(|| digits(words[1], 1));
            let month = MONTHS.iter().position(|name| *name == words[2]);
            let year = words[3].parse::<f64>().ok();
            let clock: Vec<&str> = words[4].split(':').collect();
            if let (Some(day), Some(month), Some(year), [h, m, sec]) =
                (day, month, year, clock.as_slice())
                && let (Some(h), Some(m), Some(sec)) = (digits(h, 2), digits(m, 2), digits(sec, 2))
            {
                return time_clip(make_date(
                    make_day(year, month as f64, day),
                    make_time(h, m, sec, 0.0),
                ));
            }
            return f64::NAN;
        }
        let (date_part, time_part) = match text.split_once('T') {
            Some((date, time)) => (date, Some(time)),
            None => (text, None),
        };
        let (year, rest) = if let Some(extended) = date_part.strip_prefix(['+', '-']) {
            let Some(year) = extended.get(..6).and_then(|year| digits(year, 6)) else {
                return f64::NAN;
            };
            let year = if date_part.starts_with('-') {
                if year == 0.0 {
                    return f64::NAN;
                }
                -year
            } else {
                year
            };
            (year, &extended[6..])
        } else {
            let Some(year) = date_part.get(..4).and_then(|year| digits(year, 4)) else {
                return f64::NAN;
            };
            (year, &date_part[4..])
        };
        let mut fields = rest.split('-').skip(1);
        let month = match rest {
            "" => 1.0,
            _ => match fields.next().and_then(|month| digits(month, 2)) {
                Some(month) if (1.0..=12.0).contains(&month) => month,
                _ => return f64::NAN,
            },
        };
        let day = match fields.next() {
            None => 1.0,
            Some(day) => match digits(day, 2) {
                Some(day) if (1.0..=31.0).contains(&day) => day,
                _ => return f64::NAN,
            },
        };
        if fields.next().is_some() {
            return f64::NAN;
        }
        let mut offset_minutes = 0.0;
        let (mut hours, mut minutes, mut seconds, mut millis) = (0.0, 0.0, 0.0, 0.0);
        if let Some(time) = time_part {
            let (clock, offset) = if let Some(clock) = time.strip_suffix('Z') {
                (clock, None)
            } else if let Some(index) = time.rfind(['+', '-']) {
                (&time[..index], Some(&time[index..]))
            } else {
                (time, None)
            };
            if let Some(offset) = offset {
                let sign = if offset.starts_with('-') { -1.0 } else { 1.0 };
                let Some((oh, om)) = offset[1..].split_once(':') else {
                    return f64::NAN;
                };
                let (Some(oh), Some(om)) = (digits(oh, 2), digits(om, 2)) else {
                    return f64::NAN;
                };
                offset_minutes = sign * (oh * 60.0 + om);
            }
            let (clock, fraction) = match clock.split_once('.') {
                Some((clock, fraction)) => (clock, Some(fraction)),
                None => (clock, None),
            };
            let pieces: Vec<&str> = clock.split(':').collect();
            let parsed: Option<Vec<f64>> = pieces.iter().map(|piece| digits(piece, 2)).collect();
            let Some(parsed) = parsed else {
                return f64::NAN;
            };
            match parsed.as_slice() {
                [h, m] => {
                    (hours, minutes) = (*h, *m);
                }
                [h, m, sec] => {
                    (hours, minutes, seconds) = (*h, *m, *sec);
                }
                _ => return f64::NAN,
            }
            if let Some(fraction) = fraction {
                if fraction.is_empty() || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
                    return f64::NAN;
                }
                let padded = format!("{fraction:0<3}");
                millis = padded[..3].parse::<f64>().unwrap_or(0.0);
            }
            if hours > 24.0 || minutes > 59.0 || seconds > 59.0 {
                return f64::NAN;
            }
        }
        time_clip(
            make_date(
                make_day(year, month - 1.0, day),
                make_time(hours, minutes, seconds, millis),
            ) - offset_minutes * 60_000.0,
        )
    }

    /// V8's legacy Date.parse fallback (dateparser-inl.h), for a string that
    /// is neither the ES date-time format nor the toUTCString form
    /// (bd-9vouw.443): month names (`Feb 29, 2024`, `29 February 2024`),
    /// `M/D/Y` and `Y/M/D` numbers, `h:m[:s[.ms]]` times with AM/PM, the
    /// toString form (`Thu Feb 29 2024 13:05:09 GMT+0000 (...)`), and the
    /// zones UT/UTC/GMT/Z, the US abbreviations and a `±hh[mm]` / `±hh:mm`
    /// offset after a zone or a time. Parenthesized text is skipped. A
    /// string without a zone is local time, which is UTC here. V8's rules
    /// are kept, quirks included: a missing year is 2001 and a two-digit
    /// year is 19xx/20xx. Anything else is NaN.
    pub(super) fn parse_legacy_date_string(text: &str) -> f64 {
        use date_math::{make_date, make_day, make_time, time_clip};

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Token<'a> {
            Number { value: i64, length: usize },
            Word(&'a str),
            Symbol(char),
            Space,
        }
        enum Keyword {
            Month(i64),
            AmPm(i64),
            Zone(i64),
        }
        static KEYWORDS: [(&str, Keyword); 27] = [
            ("jan", Keyword::Month(1)),
            ("feb", Keyword::Month(2)),
            ("mar", Keyword::Month(3)),
            ("apr", Keyword::Month(4)),
            ("may", Keyword::Month(5)),
            ("jun", Keyword::Month(6)),
            ("jul", Keyword::Month(7)),
            ("aug", Keyword::Month(8)),
            ("sep", Keyword::Month(9)),
            ("oct", Keyword::Month(10)),
            ("nov", Keyword::Month(11)),
            ("dec", Keyword::Month(12)),
            ("am", Keyword::AmPm(0)),
            ("pm", Keyword::AmPm(12)),
            ("ut", Keyword::Zone(0)),
            ("utc", Keyword::Zone(0)),
            ("z", Keyword::Zone(0)),
            ("gmt", Keyword::Zone(0)),
            ("cdt", Keyword::Zone(-5)),
            ("cst", Keyword::Zone(-6)),
            ("edt", Keyword::Zone(-4)),
            ("est", Keyword::Zone(-5)),
            ("mdt", Keyword::Zone(-6)),
            ("mst", Keyword::Zone(-7)),
            ("pdt", Keyword::Zone(-7)),
            ("pst", Keyword::Zone(-8)),
            // V8's time separator keyword: a garbage word in this parser.
            ("t", Keyword::AmPm(-1)),
        ];
        // V8 compares a word's first three letters with each keyword; only a
        // month name may be longer than its keyword.
        fn keyword(word: &str) -> Option<&'static Keyword> {
            let lower = word.to_lowercase();
            let prefix: String = lower.chars().take(3).collect();
            KEYWORDS
                .iter()
                .find(|(name, kind)| {
                    *name == prefix
                        && (lower.chars().count() <= 3 || matches!(kind, Keyword::Month(_)))
                })
                .map(|(_, kind)| kind)
                .filter(|kind| !matches!(kind, Keyword::AmPm(-1)))
        }

        let mut tokens = Vec::new();
        let mut chars = text.char_indices().peekable();
        while let Some((start, ch)) = chars.next() {
            if ch.is_ascii_digit() {
                let mut value: i64 = i64::from(ch as u8 - b'0');
                let mut length = 1;
                while let Some(&(_, next)) = chars.peek() {
                    if !next.is_ascii_digit() {
                        break;
                    }
                    chars.next();
                    length += 1;
                    if value < i64::from(i32::MAX) / 10 - 10 {
                        value = value * 10 + i64::from(next as u8 - b'0');
                    }
                }
                tokens.push(Token::Number { value, length });
            } else if ch.is_alphabetic() || !ch.is_ascii() {
                let mut end = start + ch.len_utf8();
                while let Some(&(index, next)) = chars.peek() {
                    if !(next.is_alphabetic() || (!next.is_ascii() && !next.is_whitespace())) {
                        break;
                    }
                    chars.next();
                    end = index + next.len_utf8();
                }
                tokens.push(Token::Word(&text[start..end]));
            } else if ch.is_whitespace() {
                while chars.peek().is_some_and(|&(_, next)| next.is_whitespace()) {
                    chars.next();
                }
                tokens.push(Token::Space);
            } else if ch == '(' {
                let mut depth = 1;
                for (_, next) in chars.by_ref() {
                    match next {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            } else {
                tokens.push(Token::Symbol(ch));
            }
        }

        let is_day = |n: i64| (1..=31).contains(&n);
        let is_minute = |n: i64| (0..=59).contains(&n);
        let is_millisecond = |n: i64| (0..=999).contains(&n);
        let mut day = ([0i64; 3], 0usize);
        let mut named_month: Option<i64> = None;
        let mut time = ([0i64; 4], 0usize);
        let mut hour_offset: Option<i64> = None;
        let (mut tz_sign, mut tz_hour, mut tz_minute): (Option<i64>, Option<i64>, Option<i64>) =
            (None, None, None);
        let time_expecting = |time: &([i64; 4], usize), n: i64| {
            (time.1 == 1 && is_minute(n))
                || (time.1 == 2 && is_minute(n))
                || (time.1 == 3 && is_millisecond(n))
        };
        let mut has_read_number = false;
        let mut index = 0;
        while index < tokens.len() {
            let token = tokens[index];
            index += 1;
            let peek = tokens.get(index).copied();
            match token {
                Token::Number { value: n, .. } => {
                    has_read_number = true;
                    // V8 skips a dot after a number before asking whether a
                    // time component is expected.
                    let dot = peek == Some(Token::Symbol('.'));
                    if dot {
                        index += 1;
                    }
                    if peek == Some(Token::Symbol(':')) {
                        index += 1;
                        if tokens.get(index) == Some(&Token::Symbol(':')) {
                            index += 1;
                            if time.1 != 0 {
                                return f64::NAN;
                            }
                            time.0[0] = n;
                            time.0[1] = 0;
                            time.1 = 2;
                        } else {
                            if time.1 >= 4 {
                                return f64::NAN;
                            }
                            time.0[time.1] = n;
                            time.1 += 1;
                            if tokens.get(index) == Some(&Token::Symbol('.')) {
                                index += 1;
                            }
                        }
                    } else if dot && time_expecting(&time, n) {
                        time.0[time.1] = n;
                        time.1 += 1;
                        let Some(Token::Number { value, length }) = tokens.get(index).copied()
                        else {
                            return f64::NAN;
                        };
                        index += 1;
                        // The first three significant digits (ReadMilliseconds).
                        let millis = match length {
                            1 => value * 100,
                            2 => value * 10,
                            3 => value,
                            _ => value / 10i64.pow((length.min(9) - 3) as u32),
                        };
                        if time.1 >= 4 {
                            return f64::NAN;
                        }
                        time.0[time.1] = millis;
                        time.1 = 4;
                    } else if tz_hour.is_some() && tz_minute.is_none() && is_minute(n) {
                        tz_minute = Some(n);
                    } else if time_expecting(&time, n) {
                        time.0[time.1] = n;
                        time.1 = 4;
                        let peek = tokens.get(index).copied();
                        if !matches!(
                            peek,
                            None | Some(Token::Space) | Some(Token::Symbol('+' | '-'))
                        ) && !matches!(peek, Some(Token::Word(word)) if word.eq_ignore_ascii_case("z"))
                        {
                            return f64::NAN;
                        }
                    } else {
                        if day.1 >= 3 {
                            return f64::NAN;
                        }
                        day.0[day.1] = n;
                        day.1 += 1;
                        if tokens.get(index) == Some(&Token::Symbol('-')) {
                            index += 1;
                        }
                    }
                }
                Token::Word(word) => match keyword(word) {
                    Some(Keyword::AmPm(offset)) if time.1 != 0 => hour_offset = Some(*offset),
                    Some(Keyword::Month(month)) => {
                        named_month = Some(*month);
                        if peek == Some(Token::Symbol('-')) {
                            index += 1;
                        }
                    }
                    Some(Keyword::Zone(hours)) if has_read_number => {
                        tz_sign = Some(if *hours < 0 { -1 } else { 1 });
                        tz_hour = Some(hours.abs());
                        tz_minute = Some(0);
                    }
                    _ => {
                        // A word that is not a keyword (a weekday name) may
                        // only come before the first number, apart from it.
                        if has_read_number || matches!(peek, Some(Token::Number { .. })) {
                            return f64::NAN;
                        }
                    }
                },
                Token::Symbol(sign @ ('+' | '-'))
                    if (tz_hour == Some(0) && tz_minute == Some(0)) || time.1 != 0 =>
                {
                    tz_sign = Some(if sign == '-' { -1 } else { 1 });
                    let (mut n, mut length) = (0, 0);
                    if let Some(Token::Number {
                        value,
                        length: digits,
                    }) = tokens.get(index).copied()
                    {
                        index += 1;
                        (n, length) = (value, digits);
                    }
                    has_read_number = true;
                    if tokens.get(index) == Some(&Token::Symbol(':')) {
                        tz_hour = Some(n);
                        tz_minute = None;
                    } else if length == 1 || length == 2 {
                        tz_hour = Some(n);
                        tz_minute = Some(0);
                    } else if length == 3 || length == 4 {
                        tz_hour = Some(n / 100);
                        tz_minute = Some(n % 100);
                    } else {
                        return f64::NAN;
                    }
                }
                Token::Symbol('+' | '-' | ')') if has_read_number => return f64::NAN,
                _ => {}
            }
        }

        // DayComposer::Write: empty slots are 1 (so a missing year is 2001).
        if day.1 == 0 {
            return f64::NAN;
        }
        let comps = [
            day.0[0],
            if day.1 > 1 { day.0[1] } else { 1 },
            if day.1 > 2 { day.0[2] } else { 1 },
        ];
        let (mut year, month, date) = match named_month {
            None if !is_day(comps[0]) => (comps[0], comps[1], comps[2]),
            None => (comps[2], comps[0], comps[1]),
            Some(month) if !is_day(comps[0]) => (comps[0], month, comps[1]),
            Some(month) => (comps[1], month, comps[0]),
        };
        if (0..=49).contains(&year) {
            year += 2000;
        } else if (50..=99).contains(&year) {
            year += 1900;
        }
        if !(1..=12).contains(&month) || !is_day(date) {
            return f64::NAN;
        }
        // TimeComposer::Write.
        // Unfilled time slots are 0.
        let [mut hour, minute, second, millisecond] = time.0;
        if let Some(offset) = hour_offset {
            if !(0..=12).contains(&hour) {
                return f64::NAN;
            }
            hour = hour % 12 + offset;
        }
        if !((0..=23).contains(&hour)
            && is_minute(minute)
            && is_minute(second)
            && is_millisecond(millisecond))
            && !(hour == 24 && minute == 0 && second == 0 && millisecond == 0)
        {
            return f64::NAN;
        }
        // TimeZoneComposer::Write: no zone is local time (UTC here).
        let offset_ms = tz_sign.map_or(0, |sign| {
            sign * (tz_hour.unwrap_or(0) * 3600 + tz_minute.unwrap_or(0) * 60) * 1000
        });
        time_clip(
            make_date(
                make_day(year as f64, (month - 1) as f64, date as f64),
                make_time(
                    hour as f64,
                    minute as f64,
                    second as f64,
                    millisecond as f64,
                ),
            ) - offset_ms as f64,
        )
    }

    /// RegExpBuiltinExec's result (ES2020 21.2.5.2.2) for the first match at
    /// or after UTF-16 offset `start` (exactly at `start` when `sticky`): the
    /// match array with every capture, `index` (UTF-16), `input` and
    /// `groups`, and with the `d` flag `indices` (ES2022 MakeIndicesArray:
    /// each capture's UTF-16 `[start, end]` or undefined, and `groups`),
    /// plus the match's end UTF-16 offset.
    /// An ASCII subject's byte
    /// offsets are its UTF-16 offsets, and the subject is the result's
    /// `input` and the legacy statics' input as it is, shared, not copied:
    /// an exec loop over a long string decoded and copied the whole string
    /// per match (bd-9vouw.475).
    pub(super) fn regexp_exec_at(
        &mut self,
        regex: &CompiledRegExp,
        subject: &JsString,
        start: usize,
        sticky: bool,
        has_indices: bool,
        full_unicode: bool,
    ) -> Result<Option<(Value, usize)>, InterpreterError> {
        let input = self.prepare_regexp_exec_input(regex, subject, start, full_unicode)?;
        let Some(spans) =
            regex.captures_at_input(subject, &input, input.byte_index(start), sticky)?
        else {
            return Ok(None);
        };
        let Some((whole_start, whole_end)) = spans[0] else {
            return Ok(None);
        };
        self.record_legacy_regexp_input_match(subject, &input, &spans);
        let values: Vec<Value> = spans
            .iter()
            .map(|span| {
                Ok(match span {
                    Some((from, to)) => {
                        Value::Str(self.decode_regexp_span(subject, &input, *from, *to)?)
                    }
                    None => Value::Undefined,
                })
            })
            .collect::<Result<_, InterpreterError>>()?;
        let result = self.alloc_array_from_values(&values)?;
        let utf16_offset = |offset: usize| input.unit_index(offset);
        let index = utf16_offset(whole_start);
        self.set_object_property(
            result,
            "index".to_string(),
            Value::Int(i64::try_from(index).unwrap_or(i64::MAX)),
        )?;
        // `input` is the subject itself (ES2020 21.2.5.2.2 step 22), lone
        // surrogates included; it was the U+FFFD projection.
        self.set_object_property(result, "input".to_string(), Value::Str(subject.clone()))?;
        let names = regex.group_names();
        let groups = self.regexp_named_groups(&names, &values)?;
        self.set_object_property(result, "groups".to_string(), groups)?;
        if has_indices {
            let utf16 =
                |offset: usize| Value::Int(i64::try_from(utf16_offset(offset)).unwrap_or(i64::MAX));
            let mut pairs = Vec::with_capacity(spans.len());
            for span in &spans {
                pairs.push(match span {
                    Some((from, to)) => {
                        Value::Object(self.alloc_array_from_values(&[utf16(*from), utf16(*to)])?)
                    }
                    None => Value::Undefined,
                });
            }
            let indices = self.alloc_array_from_values(&pairs)?;
            let index_groups = self.regexp_named_groups(&names, &pairs)?;
            self.set_object_property(indices, "groups".to_string(), index_groups)?;
            self.set_object_property(result, "indices".to_string(), Value::Object(indices))?;
        }
        Ok(Some((Value::Object(result), utf16_offset(whole_end))))
    }

    /// RegExpBuiltinExec and MakeMatchIndicesIndexPairArray share the same
    /// projection with a replacement callback. Create the key at its first
    /// declaration even when that branch lost, then keep the participating
    /// capture. Cloning a pair's Value preserves its object identity.
    pub(super) fn regexp_named_groups(
        &mut self,
        names: &[Option<String>],
        values: &[Value],
    ) -> Result<Value, InterpreterError> {
        if !names.iter().any(Option::is_some) {
            return Ok(Value::Undefined);
        }
        // OrdinaryObjectCreate(null) makes `__proto__` an ordinary own key
        // and excludes inherited properties (bd-9vouw.365).
        let groups = self.alloc_object_with_prototype(None)?;
        self.store_prototype_link(groups, None);
        for (name, value) in names.iter().zip(values) {
            let Some(name) = name else { continue };
            if matches!(value, Value::Undefined)
                && self.heap[groups.0 as usize]
                    .properties
                    .contains_key(name.as_str())
            {
                continue;
            }
            self.set_object_property(groups, name.clone(), value.clone())?;
        }
        Ok(Value::Object(groups))
    }

    /// The matcher assumes argument conversion cannot change the receiver's
    /// exec, flags, or lastIndex. Object subjects and non-callable object
    /// replacements can run guest code before matching; split limits need
    /// observable ToUint32, including Symbol/BigInt rejection. Callable
    /// replacements run after matching and can keep the matcher path.
    fn regexp_symbol_method_can_use_matcher(
        &self,
        module: &Ir3Module,
        method: &str,
        receiver: &Value,
        string: &Value,
        extra: &Value,
    ) -> bool {
        self.regexp_is_pristine(receiver)
            && !string.is_object_like()
            && (!matches!(method, "@@split" | "@@matchAll")
                || self.regexp_has_intrinsic_species(module))
            && match method {
                "@@replace" => !extra.is_object_like() || extra.is_callable(),
                "@@split" => {
                    !extra.is_object_like() && !matches!(extra, Value::Symbol(_) | Value::BigInt(_))
                }
                // The direct symbol method accepts a non-global RegExp.
                // String.matchAll can reach it when IsRegExp was overridden
                // to false; the native helper assumes a global matcher.
                "@@matchAll" => self
                    .regexp_source_flags_from_value(receiver)
                    .is_some_and(|(_, flags)| flags.contains('g')),
                _ => true,
            }
    }

    /// RegExp.prototype[@@match], [@@matchAll], [@@replace], [@@search] and
    /// [@@split] (ES2020 21.2.5.6-11) on a RegExp receiver: the algorithms
    /// String.prototype.match and its siblings run for a RegExp argument, so
    /// `re[Symbol.split](s, n)` and `s.split(re, n)` agree.
    pub(super) fn regexp_symbol_method_call(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let method = builtin.display_name();
        let mut base_label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            base_label = base_label.join(exec_ctx);
        }
        if let Value::Object(rx_id) = &receiver
            && let Some(mutation_label) = self.object_mutation_labels.get(rx_id)
        {
            base_label = base_label.join(mutation_label);
        }
        let string = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let extra = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        if let Some(arg_label) = self.take_pending_hostcall_result_label() {
            base_label = base_label.join(&arg_label);
        }
        // bd-9vouw.257: a receiver whose reads are observable (a user exec,
        // an overridden flags getter, a subclass, a plain object) runs the
        // ES2024 22.2.6 algorithms instead of the matcher.
        if !self.regexp_symbol_method_can_use_matcher(module, method, &receiver, &string, &extra) {
            if let Some(result) = self.regexp_symbol_method_generic(
                module,
                method,
                &receiver,
                string,
                extra,
                &base_label,
            )? {
                return Ok(result);
            }
        }
        let Some((source, flags)) = self.regexp_source_flags_from_value(&receiver) else {
            return Err(InterpreterError::TypeError {
                expected: format!(
                    "RegExp receiver for RegExp.prototype.{}",
                    builtin.spec_name()
                ),
                got: receiver.type_name().to_string(),
            });
        };
        // ToString(string) (21.2.5.6-11 step 3): an object argument's
        // toString runs (it read "[object Object]"), a Symbol throws. Guest
        // code may run: no collection while native locals hold the receiver.
        let input = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let input = if input.is_object_like() {
            self.gc_nested_request = None;
            self.clear_pending_hostcall_result_label();
            let coerced = self.coerce_runtime_primitive(Some(module), input, true)?;
            if let Some(coercion_label) = self.take_pending_hostcall_result_label() {
                base_label = base_label.join(&coercion_label);
            }
            coerced
        } else {
            input
        };
        if matches!(input, Value::Symbol(_)) {
            return Err(InterpreterError::TypeError {
                expected: format!(
                    "string argument for RegExp.prototype.{}",
                    builtin.spec_name()
                ),
                got: "symbol".to_string(),
            });
        }
        let input = match input {
            Value::Str(text) => text,
            other => JsString::from(self.value_to_string(&other)),
        };
        match method {
            "@@match" => {
                if base_label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(base_label))?;
                }
                self.string_match_value(&input, &receiver)
            }
            "@@matchAll" => self.string_match_all_value(&input, &receiver, &base_label),
            "@@search" => {
                if base_label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(base_label))?;
                }
                self.string_search_value(&input, &receiver)
            }
            "@@split" => {
                let limit =
                    Self::split_limit(self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined));
                let mut pieces = if limit == 0 {
                    Vec::new()
                } else {
                    self.regexp_split_pieces(&input, &source, &flags)?
                };
                pieces.truncate(limit);
                let array_id = self.alloc_array_from_values(&pieces)?;
                if base_label != Label::Public {
                    self.join_object_mutation_label(array_id, &base_label)?;
                    let length_key = RuntimePropertyKey::String(JsString::from("length"));
                    self.set_own_runtime_property_label(array_id, &length_key, &base_label)?;
                    for index in 0..pieces.len() {
                        let key = RuntimePropertyKey::String(JsString::from(index.to_string()));
                        self.set_own_runtime_property_label(array_id, &key, &base_label)?;
                    }
                    self.replace_pending_hostcall_result_label(Some(base_label))?;
                }
                Ok(Value::Object(array_id))
            }
            "@@replace" => {
                let replacement = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                self.string_replace_js(
                    Some(module),
                    &input,
                    &receiver,
                    &replacement,
                    false,
                    base_label,
                )
            }
            _ => Err(InterpreterError::TypeError {
                expected: "RegExp.prototype symbol method".to_string(),
                got: method.to_string(),
            }),
        }
    }

    /// `%TypedArray%.from(source[, mapFn[, thisArg]])` and
    /// `%TypedArray%.of(...items)` (ES2020 22.2.2.1-2). `this` is the
    /// constructor: an intrinsic typed array constructor (`Uint8Array.from`)
    /// allocates directly; any other constructor (a subclass, or a function
    /// returning a typed array) goes through TypedArrayCreate (bd-9vouw.344).
    /// A non-constructor `this`, an unbound call included, is a TypeError.
    /// `from` collects an iterable before constructing its destination. An
    /// array-like supplies its length first, then each indexed Get is
    /// interleaved with mapping, conversion, and the destination write. The
    /// distinction is observable when a constructor, getter, or mapper mutates
    /// later source elements, and avoids retaining an array-like-sized list.
    pub(super) fn typed_array_static_call(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        enum Input {
            Collected(std::vec::IntoIter<Value>),
            ArrayLike { receiver: Value, length: usize },
        }

        let intrinsic_kind = match &receiver {
            Value::BuiltinFunction(constructor)
                if constructor.kind == BuiltinFunctionKind::StandardConstructor =>
            {
                Self::standard_constructor_name(constructor)
                    .ok()
                    .and_then(TypedArrayKind::from_type_name)
            }
            _ => None,
        };
        if intrinsic_kind.is_none() && !self.is_constructible_value(&receiver) {
            return Err(InterpreterError::TypeError {
                expected: format!(
                    "typed array constructor as this of %TypedArray%.{}",
                    builtin.display_name()
                ),
                got: receiver.type_name().to_string(),
            });
        }
        let mut retained = 0;
        let outcome = (|| {
            let mut label = self.join_arg_range_label(args)?;
            if let Some(context) = self.active_execution_context_label() {
                label = label.join(context);
            }
            if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
                label = label.join(pending);
            }
            let (mut input, mapper, this_arg) = if builtin.display_name() == "of" {
                let length = args.count as usize;
                let mut items = Vec::new();
                StringOutputBuffer::grow_vec(self, &mut items, length, length, &mut retained)?;
                for index in 0..args.count {
                    let value = self.builtin_arg(args, index)?.unwrap_or(Value::Undefined);
                    StringOutputBuffer::reserve(
                        self,
                        &mut retained,
                        Self::estimate_value_bytes(&value),
                    )?;
                    items.push(value);
                }
                (
                    Input::Collected(items.into_iter()),
                    Value::Undefined,
                    Value::Undefined,
                )
            } else {
                let mapper = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                if !matches!(mapper, Value::Undefined) && !mapper.is_callable() {
                    return Err(InterpreterError::not_a_function(&mapper));
                }
                let this_arg = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
                let source = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                if matches!(source, Value::Undefined | Value::Null) {
                    return Err(InterpreterError::TypeError {
                        expected: "object-coercible %TypedArray%.from source".to_string(),
                        got: source.type_name().to_string(),
                    });
                }
                if let Value::Object(source_id) = source {
                    if let Some(storage) = self.binary_storage_label_ref(source_id) {
                        label = label.join(storage);
                    }
                    if let Some(mutation) = self.object_mutation_labels.get(&source_id) {
                        label = label.join(mutation);
                    }
                }
                // GetMethod happens exactly once, even for an accessor that
                // returns nullish. Capture the chosen method: calling the
                // general for-of initializer here would read it again.
                // Native locals stay live across these guest observations.
                self.gc_nested_request = None;
                let method = self.iterator_protocol_method(
                    module,
                    source.clone(),
                    &RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id()),
                )?;
                self.observe_scoped_callback_result()?;
                if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
                    label = label.join(pending);
                }
                let input = if let Some(method) = method {
                    let values = self.typed_array_from_collect_iterable(
                        module,
                        source,
                        method,
                        &mut label,
                        &mut retained,
                    )?;
                    Input::Collected(values.into_iter())
                } else {
                    // ToObject preserves callable and exotic object identity;
                    // a primitive wrapper supplies own String indices/length.
                    let source = if source.is_object_like() {
                        source
                    } else {
                        Value::Object(self.alloc_primitive_wrapper(source)?)
                    };
                    let length = self.typed_array_source_length(Some(module), &source)?;
                    if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
                        label = label.join(pending);
                    }
                    Input::ArrayLike {
                        receiver: source,
                        length,
                    }
                };
                (input, mapper, this_arg)
            };
            if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
                label = label.join(pending);
            }
            // Keep the collected source admitted across constructor, mapper,
            // and valueOf calls. Native locals also keep the target alive.
            self.gc_nested_request = None;
            let length = match &input {
                Input::Collected(values) => values.len(),
                Input::ArrayLike { length, .. } => *length,
            };
            let target = match intrinsic_kind {
                Some(kind) => self.alloc_typed_array_with_fresh_buffer(kind, length)?,
                None => {
                    let created = self.typed_array_create(module, receiver, length, &label)?;
                    if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
                        label = label.join(pending);
                    }
                    created
                }
            };
            let kind = match intrinsic_kind {
                Some(kind) => kind,
                None => self
                    .typed_array_view_for_object(target)?
                    .map(|view| view.kind)
                    .ok_or_else(|| InterpreterError::TypeError {
                        expected: "typed array from the %TypedArray%.from constructor".to_string(),
                        got: "object".to_string(),
                    })?,
            };
            if label != Label::Public {
                self.join_binary_storage_label(target, &label)?;
            }
            for index in 0..length {
                self.json_charge_work()?;
                let value = match &mut input {
                    Input::Collected(values) => values
                        .next()
                        .expect("the collected source retains its captured length"),
                    Input::ArrayLike { receiver, .. } => self.iterator_protocol_value_property(
                        Some(module),
                        receiver.clone(),
                        &Self::generic_index_key(index as u64),
                    )?,
                };
                self.observe_scoped_callback_result()?;
                if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
                    label = label.join(pending);
                }
                // A live indexed value and a mapper's result remain admitted
                // while their callbacks/conversions allocate. Neither payload
                // survives this element; array-likes need no source-sized list.
                let value_bytes = if matches!(&input, Input::ArrayLike { .. }) {
                    Self::estimate_value_bytes(&value)
                } else {
                    // Moving an item out of the list does not release its
                    // existing reservation until the entire operation ends.
                    0
                };
                self.json_reserve_temporary(value_bytes)?;
                let stored = (|| {
                    let mapped = if matches!(mapper, Value::Undefined) {
                        value
                    } else {
                        let (mapped, callback_label) = self
                            .invoke_inline_method_call_with_argument_label(
                                Some(module),
                                mapper.clone(),
                                this_arg.clone(),
                                vec![value, Value::Int(index as i64)],
                                Some(label.clone()),
                            )?;
                        label = label.join(&callback_label);
                        mapped
                    };
                    let mapped_bytes = if matches!(mapper, Value::Undefined) {
                        // The value merely moved; its existing owner already
                        // admits this payload throughout numeric conversion.
                        0
                    } else {
                        Self::estimate_value_bytes(&mapped)
                    };
                    self.json_reserve_temporary(mapped_bytes)?;
                    let written = (|| {
                        let element = self.typed_array_element_value(Some(module), kind, mapped)?;
                        if let Some(coercion) = self.pending_hostcall_result_label.as_ref() {
                            label = label.join(coercion);
                        }
                        // Admit provenance before mutating a constructor's
                        // externally reachable result, including partial writes.
                        if label != Label::Public {
                            self.join_binary_storage_label(target, &label)?;
                        }
                        self.typed_array_indexed_set_property(
                            target,
                            &index.to_string(),
                            &element,
                        )?;
                        Ok::<(), InterpreterError>(())
                    })();
                    self.json_release_temporary(mapped_bytes);
                    written
                })();
                self.json_release_temporary(value_bytes);
                stored?;
            }
            if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
                label = label.join(pending);
                if label != Label::Public {
                    self.join_binary_storage_label(target, &label)?;
                }
            }
            self.join_into_pending_hostcall_result_label(Some(label))?;
            Ok(Value::Object(target))
        })();
        self.json_release_temporary(retained);
        outcome
    }

    /// LengthOfArrayLike with the original receiver, including a callable
    /// that has a virtual length and no backing object yet.
    pub(super) fn typed_array_source_length(
        &mut self,
        module: Option<&Ir3Module>,
        source: &Value,
    ) -> Result<usize, InterpreterError> {
        let length = self.iterator_protocol_value_property(
            module,
            source.clone(),
            &Self::generic_length_key(),
        )?;
        self.observe_scoped_callback_result()?;
        let number =
            self.scoped_conversion(|core| core.conversion_to_number(module, length, false))?;
        let length = if number.is_nan() || number <= 0.0 {
            0
        } else {
            number.min(9_007_199_254_740_991.0).trunc() as u64
        };
        usize::try_from(length).map_err(|_| InterpreterError::RangeError {
            message: format!("array-like length {length} exceeds host addressable size"),
        })
    }

    /// IterableToList for typed array construction and from. The method and `next` are each
    /// acquired once, and iteration finishes before construction or mapping.
    /// An intrinsic next on a native iterator can step its canonical state
    /// directly: no intermediate iterator-result object is visible to guests.
    pub(super) fn typed_array_from_collect_iterable(
        &mut self,
        module: &Ir3Module,
        source: Value,
        method: Value,
        label: &mut Label,
        retained: &mut u64,
    ) -> Result<Vec<Value>, InterpreterError> {
        let (iterator, method_label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            method,
            source.clone(),
            Vec::new(),
            Some(label.clone()),
        )?;
        *label = label.join(&method_label);
        self.join_into_pending_hostcall_result_label(Some(method_label))?;
        let init = self.prepare_custom_iterator_result(module, iterator)?;
        self.observe_scoped_callback_result()?;
        if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
            *label = label.join(pending);
        }
        let native = match (&init.iterator_receiver, &init.next_method) {
            (Some(Value::Iterator(handle)), Some(Value::BuiltinFunction(next)))
                if *next
                    == BuiltinFunction::iterator_prototype_next(
                        self.iterator_intrinsic_prototype_name(*handle),
                    )
                    || *next == BuiltinFunction::iterator_next(*handle) =>
            {
                Some(Value::Iterator(*handle))
            }
            _ => None,
        };
        let iterator = match native {
            Some(iterator) => iterator,
            None => self.init_iterator_from_state(source, init, IterationKind::ForOf)?,
        };
        let mut values = Vec::new();
        loop {
            self.json_charge_work()?;
            let next = self.advance_for_of_iterator(Some(module), iterator.clone())?;
            self.observe_scoped_callback_result()?;
            if let Some(pending) = self.pending_hostcall_result_label.as_ref() {
                *label = label.join(pending);
            }
            let Some(value) = next else {
                return Ok(values);
            };
            let required = values.len().saturating_add(1);
            StringOutputBuffer::grow_vec(self, &mut values, required, usize::MAX, retained)?;
            StringOutputBuffer::reserve(self, retained, Self::estimate_value_bytes(&value))?;
            values.push(value);
        }
    }

    /// ES2020 22.2.4.6 TypedArrayCreate(constructor, «length»): construct
    /// it with the length and require a typed array of at least that length
    /// (22.2.3.5.1 ValidateTypedArray), whatever its element type.
    pub(super) fn typed_array_create(
        &mut self,
        module: &Ir3Module,
        constructor: Value,
        length: usize,
        length_label: &Label,
    ) -> Result<ObjectId, InterpreterError> {
        let call_labels = (length_label != &Label::Public).then(|| IsolatedCallLabels {
            receiver: Label::Public,
            arguments: IsolatedArgumentLabels::Uniform(length_label.clone()),
        });
        let (result, label) = self.invoke_inline_construct_with_labels(
            Some(module),
            constructor,
            vec![Value::Int(i64::try_from(length).unwrap_or(i64::MAX))],
            call_labels,
            None,
        )?;
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        let created_view = match &result {
            Value::Object(object_id) => self
                .heap
                .get(object_id.0 as usize)
                .and_then(|object| object.typed_array.as_deref())
                .cloned(),
            _ => None,
        };
        let (Value::Object(created), Some(created_view)) = (&result, created_view) else {
            return Err(InterpreterError::TypeError {
                expected: "typed array from the %TypedArray% constructor".to_string(),
                got: result.type_name().to_string(),
            });
        };
        // ValidateTypedArray precedes the length check, including when zero
        // elements were requested. A detached or out-of-bounds view may also
        // report length zero, but it is never a valid constructor result.
        if created_view
            .bounds
            .is_some_and(|bounds| bounds.out_of_bounds)
            || self.buffer_resizability(created_view.buffer)?.1
        {
            return Err(InterpreterError::TypeError {
                expected: "attached, in-bounds typed array from the %TypedArray% constructor"
                    .to_string(),
                got: "a detached or out-of-bounds typed array".to_string(),
            });
        }
        if created_view.length < length {
            return Err(InterpreterError::TypeError {
                expected: format!("typed array of length {length} or more from the constructor"),
                got: format!("length {}", created_view.length),
            });
        }
        Ok(*created)
    }

    /// ToString(this) for a String.prototype method that takes a pattern
    /// (replace, replaceAll, split, match, matchAll, search; ES2020
    /// 21.1.3.11, 21.1.3.19, 21.1.3.10 ...): RequireObjectCoercible, then
    /// ToString running an object's @@toPrimitive/toString, after the
    /// pattern's own method was looked up and the replaceAll/matchAll
    /// flags check ran. An object `this` was converted before both, so
    /// `''.replaceAll.call(obj, /./, x)` ran obj.toString before the flags
    /// TypeError (bd-9vouw.275).
    pub(super) fn string_pattern_this(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
    ) -> Result<JsString, InterpreterError> {
        // RequireObjectCoercible applies to the original receiver. An
        // object's conversion may legitimately return null or undefined,
        // whose ToString results are "null" and "undefined".
        if matches!(receiver, Value::Null | Value::Undefined) {
            return Self::require_object_coercible_to_js_string(receiver);
        }
        if receiver.is_object_like() {
            // Guest code runs while native locals hold values: no
            // collection until this returns.
            self.gc_nested_request = None;
            let primitive = self.coerce_runtime_primitive(Some(module), receiver.clone(), true)?;
            return match primitive {
                Value::Symbol(_) => Err(Self::symbol_to_string_error()),
                Value::Str(text) => Ok(text),
                other => Ok(JsString::from(self.value_to_string(&other))),
            };
        }
        if matches!(receiver, Value::Symbol(_)) {
            return Err(Self::symbol_to_string_error());
        }
        Self::require_object_coercible_to_js_string(receiver)
    }

    /// ES2020 21.1.3.11/.12/.17/.18/.19 step 2: a String method whose pattern
    /// argument is an object calls that object's `@@match` / `@@matchAll` /
    /// `@@replace` / `@@search` / `@@split` method with the receiver and the
    /// remaining arguments. `None` means the ordinary algorithm runs: the
    /// argument is not an object, has no such method, or its method is this
    /// realm's RegExp.prototype builtin (whose algorithm the caller runs
    /// directly). The method's result carries the join of its inputs' labels
    /// and its own.
    pub(super) fn string_pattern_protocol_call(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        args: RegRange,
        symbol: WellKnownSymbol,
    ) -> Result<Option<Value>, InterpreterError> {
        if matches!(receiver, Value::Undefined | Value::Null) {
            return Ok(None);
        }
        let Some(pattern @ Value::Object(pattern_id)) = self.builtin_arg(args, 0)? else {
            return Ok(None);
        };
        let key = RuntimePropertyKey::Symbol(symbol.id());
        let mut label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }
        if let Some(mutation_label) = self.object_mutation_labels.get(&pattern_id) {
            label = label.join(mutation_label);
        }
        label = label.join(&self.runtime_property_label(pattern_id, &key));
        if self.regexp_uses_builtin_symbol_method(pattern_id, &key) {
            if label != Label::Public {
                self.replace_pending_hostcall_result_label(Some(label))?;
            }
            return self
                .string_pattern_builtin_symbol_call(module, receiver, args, symbol, &pattern);
        }
        self.clear_pending_hostcall_result_label();
        let method = self.prototype_chain_get_with_receiver_runtime(
            Some(module),
            pattern_id,
            &key,
            pattern.clone(),
        )?;
        if let Some(getter_label) = self.take_pending_hostcall_result_label() {
            label = label.join(&getter_label);
        }
        match &method {
            Value::Undefined | Value::Null => {
                if label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(label))?;
                }
                return Ok(None);
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::RegExpSymbolMethod
                    && regexp_symbol_method_key(symbol.id()) == Some(builtin.display_name()) =>
            {
                if label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(label))?;
                }
                return self
                    .string_pattern_builtin_symbol_call(module, receiver, args, symbol, &pattern);
            }
            callable if callable.is_callable() => {}
            other => {
                // The message quotes what the property held.
                self.replace_pending_hostcall_result_label(Some(label))?;
                return Err(
                    if matches!(symbol, WellKnownSymbol::Match | WellKnownSymbol::Search) {
                        let name = self.key_in_message(&key);
                        self.refused_trap(Some(module), &pattern, &name, other)
                    } else {
                        InterpreterError::not_a_function(other)
                    },
                );
            }
        }
        let mut arguments = vec![receiver.clone()];
        for index in 1..args.count {
            arguments.push(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined));
        }
        let (result, result_label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            method,
            pattern,
            arguments,
            Some(label.clone()),
        )?;
        self.replace_pending_hostcall_result_label(Some(label.join(&result_label)))?;
        Ok(Some(result))
    }

    /// A String method's pattern whose `symbol` method is this realm's
    /// RegExp.prototype builtin: `None` (the caller's matcher algorithm)
    /// for a pristine RegExp with no observable argument conversion,
    /// otherwise the builtin's specification algorithm with `this` the
    /// pattern (bd-9vouw.257).
    pub(super) fn string_pattern_builtin_symbol_call(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        args: RegRange,
        symbol: WellKnownSymbol,
        pattern: &Value,
    ) -> Result<Option<Value>, InterpreterError> {
        let Some(method) = regexp_symbol_method_key(symbol.id()) else {
            return Ok(None);
        };
        let extra = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        if self.regexp_symbol_method_can_use_matcher(module, method, pattern, receiver, &extra) {
            return Ok(None);
        }
        let mut label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }
        self.regexp_symbol_method_generic(module, method, pattern, receiver.clone(), extra, &label)
    }

    /// Whether `object_id` is a RegExp whose `key` method is certainly the
    /// builtin: no own property shadows it, its prototype is
    /// %RegExp.prototype% (or none), and %RegExp.prototype% neither stores
    /// its own `key` property nor had the intrinsic one deleted. The common
    /// `s.split(/,/)` then skips the property walk.
    pub(super) fn regexp_uses_builtin_symbol_method(
        &self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> bool {
        if self.regexp_source_flags_from_object(object_id).is_none() {
            return false;
        }
        let Some(object) = self.heap.get(object_id.0 as usize) else {
            return false;
        };
        if object.own_runtime_property_value(key).is_some() {
            return false;
        }
        let regexp_prototype = self.builtin_prototypes.get("RegExp").copied();
        match object.prototype {
            None => true,
            // A deleted intrinsic method is absent too (bd-9vouw.498).
            Some(prototype) if Some(prototype) == regexp_prototype => self
                .heap
                .get(prototype.0 as usize)
                .is_some_and(|prototype| {
                    prototype.own_runtime_property_value(key).is_none()
                        && !prototype.has_deleted_virtual_key(key)
                }),
            Some(_) => false,
        }
    }

    /// ES2020 21.2.5.2 RegExp.prototype.exec: a global or sticky RegExp
    /// starts at and updates `lastIndex` (UTF-16); others search from 0.
    pub(super) fn regexp_prototype_exec(
        &mut self,
        receiver: Value,
        input: &Value,
    ) -> Result<Value, InterpreterError> {
        self.regexp_prototype_exec_from(receiver, input, None)
    }

    /// RegExpBuiltinExec (ES2020 21.2.5.2.2), with `last_index` the
    /// already-coerced ToNumber(lastIndex) when it was an object
    /// (`regexp_coerced_last_index`); `None` reads the stored number.
    pub(super) fn regexp_prototype_exec_from(
        &mut self,
        receiver: Value,
        input: &Value,
        last_index: Option<f64>,
    ) -> Result<Value, InterpreterError> {
        let Some((source, flags)) = self.regexp_source_flags_from_value(&receiver) else {
            return Err(InterpreterError::TypeError {
                expected: "RegExp receiver for RegExp.prototype.exec".to_string(),
                got: receiver.type_name().to_string(),
            });
        };
        let Value::Object(regexp_id) = receiver else {
            return Err(InterpreterError::TypeError {
                expected: "RegExp receiver for RegExp.prototype.exec".to_string(),
                got: receiver.type_name().to_string(),
            });
        };
        let last_index_key = RuntimePropertyKey::String(JsString::from("lastIndex"));
        let mut exec_label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            exec_label = exec_label.join(exec_ctx);
        }
        if let Some(mutation_label) = self.object_mutation_labels.get(&regexp_id) {
            exec_label = exec_label.join(mutation_label);
        }
        exec_label = exec_label.join(&self.runtime_property_label(regexp_id, &last_index_key));
        // A string subject is used as it is (shared); copying it, counting
        // its units and mapping lastIndex from its start made each exec of
        // a loop over a long string cost the whole string (bd-9vouw.475).
        let subject = match input {
            Value::Str(text) => text.clone(),
            other => JsString::from(self.value_to_string(other)),
        };
        let regex = self.compile_regexp_pattern(&source, &flags)?;
        let sticky = flags.contains('y');
        let tracks_last_index = sticky || flags.contains('g');
        let last_index = match (tracks_last_index, last_index) {
            (false, _) => 0,
            (true, Some(number)) => Self::to_length_index(number),
            (true, None) => self.regexp_last_index_start(regexp_id),
        };
        let found = if last_index > subject.utf16_len() {
            None
        } else {
            self.regexp_exec_at(
                &regex,
                &subject,
                last_index,
                sticky,
                flags.contains('d'),
                flags.contains('u') || flags.contains('v'),
            )?
        };
        match found {
            None => {
                if tracks_last_index {
                    self.set_regexp_last_index(regexp_id, 0)?;
                    if exec_label != Label::Public {
                        self.join_object_mutation_label(regexp_id, &exec_label)?;
                        self.set_own_runtime_property_label(
                            regexp_id,
                            &last_index_key,
                            &exec_label,
                        )?;
                    }
                }
                if exec_label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(exec_label))?;
                }
                Ok(Value::Null)
            }
            Some((result, end)) => {
                if tracks_last_index {
                    self.set_regexp_last_index(regexp_id, end)?;
                    if exec_label != Label::Public {
                        self.join_object_mutation_label(regexp_id, &exec_label)?;
                        self.set_own_runtime_property_label(
                            regexp_id,
                            &last_index_key,
                            &exec_label,
                        )?;
                    }
                }
                if exec_label != Label::Public {
                    if let Value::Object(result_id) = result {
                        self.taint_regexp_exec_result(result_id, &exec_label)?;
                    }
                    self.replace_pending_hostcall_result_label(Some(exec_label))?;
                }
                Ok(result)
            }
        }
    }

    pub(super) fn taint_regexp_exec_result(
        &mut self,
        result_id: ObjectId,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        if *label == Label::Public {
            return Ok(());
        }
        self.join_object_mutation_label(result_id, label)?;
        let (own_keys, groups_id, indices_id) = {
            let Some(object) = self.heap.get(result_id.0 as usize) else {
                return Ok(());
            };
            let own_keys: Vec<RuntimePropertyKey> = object
                .properties
                .keys()
                .map(|key| RuntimePropertyKey::String(JsString::from(key.as_str())))
                .collect();
            let groups_id = match object.properties.get("groups") {
                Some(Value::Object(id)) => Some(*id),
                _ => None,
            };
            let indices_id = match object.properties.get("indices") {
                Some(Value::Object(id)) => Some(*id),
                _ => None,
            };
            (own_keys, groups_id, indices_id)
        };
        for key in own_keys {
            self.set_own_runtime_property_label(result_id, &key, label)?;
        }
        if let Some(groups_id) = groups_id {
            self.join_object_mutation_label(groups_id, label)?;
            let group_keys: Vec<RuntimePropertyKey> = self
                .heap
                .get(groups_id.0 as usize)
                .map(|object| {
                    object
                        .properties
                        .keys()
                        .map(|key| RuntimePropertyKey::String(JsString::from(key.as_str())))
                        .collect()
                })
                .unwrap_or_default();
            for key in group_keys {
                self.set_own_runtime_property_label(groups_id, &key, label)?;
            }
        }
        if let Some(indices_id) = indices_id {
            self.join_object_mutation_label(indices_id, label)?;
            let (index_keys, child_ids): (Vec<RuntimePropertyKey>, Vec<ObjectId>) = self
                .heap
                .get(indices_id.0 as usize)
                .map(|object| {
                    let keys = object
                        .properties
                        .keys()
                        .map(|key| RuntimePropertyKey::String(JsString::from(key.as_str())))
                        .collect();
                    let children = object
                        .properties
                        .values()
                        .filter_map(|value| match value {
                            Value::Object(id) => Some(*id),
                            _ => None,
                        })
                        .collect();
                    (keys, children)
                })
                .unwrap_or_default();
            for key in index_keys {
                self.set_own_runtime_property_label(indices_id, &key, label)?;
            }
            for child_id in child_ids {
                self.join_object_mutation_label(child_id, label)?;
                let child_keys: Vec<RuntimePropertyKey> = self
                    .heap
                    .get(child_id.0 as usize)
                    .map(|object| {
                        object
                            .properties
                            .keys()
                            .map(|key| RuntimePropertyKey::String(JsString::from(key.as_str())))
                            .collect()
                    })
                    .unwrap_or_default();
                for key in child_keys {
                    self.set_own_runtime_property_label(child_id, &key, label)?;
                }
            }
        }
        Ok(())
    }

    /// ToLength(R.lastIndex) (ES2020 21.2.5.2.2 step 4) as a UTF-16 index:
    /// NaN and negatives are 0, and a huge value (Infinity) is past any
    /// input, so the match fails.
    pub(super) fn regexp_last_index_start(&self, regexp_id: ObjectId) -> usize {
        let value = self
            .heap
            .get(regexp_id.0 as usize)
            .and_then(|object| object.properties.get("lastIndex").cloned())
            .unwrap_or(Value::Int(0));
        Self::to_length_index(Self::coerce_to_float(&value).unwrap_or(0.0))
    }

    /// ToLength of an already-numeric lastIndex, as a UTF-16 index.
    pub(super) fn to_length_index(number: f64) -> usize {
        if number > 0.0 {
            number.trunc() as usize
        } else {
            0
        }
    }

    /// ES2020 21.2.5.2.2 step 4: ToLength(? Get(R, "lastIndex")) runs for
    /// every RegExpBuiltinExec, global or not. Symbol and BigInt are errors
    /// even when the matcher would otherwise ignore the index. An object's
    /// valueOf runs exactly once and leaves the property unchanged. `None`
    /// keeps primitives needing neither conversion hooks nor rejection on
    /// the matcher path. Incompatible receivers must not run conversion
    /// hooks before the caller reports their TypeError.
    pub(super) fn regexp_coerced_last_index(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
    ) -> Result<Option<f64>, InterpreterError> {
        let Value::Object(regexp_id) = receiver else {
            return Ok(None);
        };
        let stored = self
            .heap
            .get(regexp_id.0 as usize)
            .filter(|object| object.brand() == Some("RegExp"))
            .and_then(|object| object.properties.get("lastIndex").cloned());
        if let Some(value @ (Value::Symbol(_) | Value::BigInt(_))) = stored.as_ref() {
            return Err(InterpreterError::TypeError {
                expected: "lastIndex convertible to a number".to_string(),
                got: value.type_name().to_string(),
            });
        }
        let Some(value) = stored.filter(|value| {
            value.is_object_like() || matches!(value, Value::Symbol(_) | Value::BigInt(_))
        }) else {
            return Ok(None);
        };
        let number = self.object_to_number_primitive(Some(module), value)?;
        if matches!(number, Value::Symbol(_) | Value::BigInt(_)) {
            return Err(InterpreterError::TypeError {
                expected: "lastIndex convertible to a number".to_string(),
                got: number.type_name().to_string(),
            });
        }
        Ok(Some(Self::coerce_to_float(&number).unwrap_or(f64::NAN)))
    }

    /// RegExpExec's `exec` (ES2020 21.2.5.2.1 steps 3-4): a callable
    /// `exec` other than the intrinsic RegExp.prototype.exec, which runs
    /// instead of the matcher; `None` when the intrinsic (or no callable)
    /// `exec` leaves the builtin path (bd-9vouw.257).
    pub(super) fn regexp_user_exec(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
    ) -> Result<Option<Value>, InterpreterError> {
        let exec = self.get_v(
            module,
            receiver,
            &RuntimePropertyKey::String(JsString::from("exec")),
        )?;
        let intrinsic = matches!(&exec, Value::BuiltinFunction(builtin)
            if builtin.kind == BuiltinFunctionKind::RegExpPrototypeExec);
        Ok((!intrinsic && exec.is_callable()).then_some(exec))
    }

    /// Call a user `exec` with `receiver` as `this` and `input` (carrying
    /// `argument_label`); its result must be an object or null (ES2020
    /// 21.2.5.2.1 step 4.b).
    pub(super) fn regexp_call_user_exec(
        &mut self,
        module: &Ir3Module,
        exec: Value,
        receiver: &Value,
        input: &Value,
        argument_label: Option<Label>,
    ) -> Result<Value, InterpreterError> {
        let (result, label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            exec,
            receiver.clone(),
            vec![input.clone()],
            argument_label,
        )?;
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        self.observe_scoped_callback_result()?;
        if !matches!(result, Value::Null) && !result.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object or null from a RegExp exec method".to_string(),
                got: result.type_name().to_string(),
            });
        }
        Ok(result)
    }

    /// `Set(R, "lastIndex", index, true)` (ES2020 21.2.5.2.2): a RegExp
    /// whose `lastIndex` was made read-only turns the write into a
    /// TypeError instead of ignoring it.
    pub(super) fn set_regexp_last_index(
        &mut self,
        regexp_id: ObjectId,
        index: usize,
    ) -> Result<(), InterpreterError> {
        let key = RuntimePropertyKey::String(JsString::from("lastIndex"));
        let read_only = self.heap.get(regexp_id.0 as usize).is_some_and(|regexp| {
            regexp.own_runtime_property_value(&key).is_some()
                && !regexp.own_property_attributes(&key).writable
        });
        if read_only {
            return Err(InterpreterError::TypeError {
                expected: "writable RegExp lastIndex".to_string(),
                got: "read-only lastIndex".to_string(),
            });
        }
        self.set_object_property(
            regexp_id,
            "lastIndex".to_string(),
            Value::Int(i64::try_from(index).unwrap_or(i64::MAX)),
        )
    }

    /// RegExpBuiltinExec for a sticky, non-global pattern: it matches only
    /// at `lastIndex`, which then holds the match end (or 0 on failure).
    pub(super) fn sticky_regexp_captures(
        &mut self,
        regexp_id: ObjectId,
        regex: &CompiledRegExp,
        subject: &JsString,
        input: &RegExpInput<'_>,
    ) -> Result<Option<Captures>, InterpreterError> {
        let start = self.regexp_last_index_start(regexp_id);
        let found = if start > input.unit_index(input.byte_len()) {
            None
        } else {
            regex.captures_at_input(subject, input, input.byte_index(start), true)?
        };
        let next = found
            .as_ref()
            .and_then(|spans| spans[0])
            .map_or(0, |(_, end)| input.unit_index(end));
        self.set_regexp_last_index(regexp_id, next)?;
        Ok(found)
    }

    /// `WeakMap.prototype.get/set/has/delete` over the WeakMap side storage
    /// (object keys only; entries are charged like the constructor's seeding).
    /// `WeakSet.prototype.add/has/delete` (ES2020 23.4.3) over the
    /// constructor's `__values` storage, keyed by object identity. A
    /// non-object value cannot be a member: `add` throws, `has` and `delete`
    /// report false.
    /// HasOwnProperty(O, P) for `hasOwnProperty` and `Object.hasOwn`. A
    /// function's own properties live on its backing object; once that
    /// exists it decides, so a deleted `name` is gone (bd-9vouw.17).
    pub(super) fn value_has_own_property(
        &mut self,
        module: Option<&Ir3Module>,
        receiver: &Value,
        property: &Value,
    ) -> Result<bool, InterpreterError> {
        if let Value::Object(object_id) = receiver {
            self.join_pending_hostcall_stream_label(*object_id)?;
            // A typed array owns exactly its valid integer indices among
            // the numeric keys (ES2024 10.4.5.1).
            let key = self.executable_property_key_from_value(property);
            self.check_namespace_descriptor(*object_id, &key)?;
            if let Some(name) = key.as_str()
                && let Some(valid) = self.typed_array_numeric_key_is_valid(*object_id, name)?
            {
                return Ok(valid);
            }
            // A Proxy answers through [[GetOwnProperty]]: its
            // getOwnPropertyDescriptor trap, else its target's (ES2020
            // 9.5.5). Its own record has none of the target's keys, so every
            // key read false; mobx's `hasOwnProperty.call(proxy, $mobx)`
            // then made a second administration and recursed (bd-9vouw.236).
            if self
                .active_proxy_record(*object_id, "getOwnPropertyDescriptor")?
                .is_some()
            {
                let key = self.executable_property_key_from_value(property);
                let descriptor =
                    self.proxy_aware_own_property_descriptor(module, *object_id, &key, 0)?;
                return Ok(!matches!(descriptor, Value::Undefined));
            }
        }
        let Some(module) = module else {
            return Ok(self.object_own_property_contains(receiver, property));
        };
        let key = self.executable_property_key_from_value(property);
        // A callable proxy answers through its getOwnPropertyDescriptor
        // trap or its target, as an object proxy does (bd-9vouw.263:
        // Function.prototype.bind's HasOwnProperty(Target, "length")).
        if let Value::BuiltinFunction(builtin) = receiver
            && builtin.kind == BuiltinFunctionKind::CallableProxy
        {
            let proxy = Self::callable_proxy_record_id(builtin)?;
            let descriptor =
                self.proxy_aware_own_property_descriptor(Some(module), proxy, &key, 0)?;
            return Ok(!matches!(descriptor, Value::Undefined));
        }
        if let Value::BuiltinFunction(builtin) = receiver
            && builtin.kind == BuiltinFunctionKind::StandardConstructor
            && let Some(name) = key.as_str()
            && self
                .function_own_property_object(module, receiver)?
                .is_none()
            && self
                .standard_constructor_own_static(builtin, name)?
                .is_some()
        {
            return Ok(true);
        }
        if let Some(own) = self.function_own_property_exists(module, receiver, &key)? {
            if let Some(backing) = self.own_property_holder(Some(module), receiver, false)? {
                self.join_pending_hostcall_stream_label(backing)?;
            }
            return Ok(own);
        }
        if self.object_own_property_contains(receiver, property) {
            return Ok(true);
        }
        let backing = self.own_property_holder(Some(module), receiver, false)?;
        if let Some(backing) = backing {
            self.join_pending_hostcall_stream_label(backing)?;
            return Ok(self.object_own_property_contains(&Value::Object(backing), property));
        }
        Ok(false)
    }

    /// WeakSet membership is private and weak, including objects represented
    /// by function, promise, generator and iterator carriers.
    pub(super) fn weakset_method(
        &mut self,
        module: Option<&Ir3Module>,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let set_id = self.validate_weak_collection_receiver(&receiver, "WeakSet")?;
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let key = self.weak_collection_key(module, &value, method == "add")?;
        let label = self.join_arg_range_label(args)?;
        let label = self.join_owned_label_with_temporary_budget(
            label,
            self.object_mutation_labels
                .get(&set_id)
                .unwrap_or(&Label::Public),
        )?;
        let label = self.join_owned_label_with_temporary_budget(
            label,
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
        )?;
        match method {
            "add" => {
                let Some(key) = key else {
                    return Err(InterpreterError::TypeError {
                        expected: "object WeakSet value".to_string(),
                        got: value.type_name().to_string(),
                    });
                };
                self.update_weakset_membership(set_id, key, true, label)?;
                Ok(receiver)
            }
            "has" => {
                let storage = &self.weakmap_storage[&set_id];
                let present = match key {
                    Some(WeakMapKey::Object(id)) => storage.has(id),
                    Some(WeakMapKey::Symbol(id)) => storage.get_symbol(id).is_some(),
                    None => false,
                };
                self.replace_pending_hostcall_result_label(Some(label))?;
                Ok(Value::Bool(present))
            }
            "delete" => {
                let Some(key) = key else {
                    self.replace_pending_hostcall_result_label(Some(label))?;
                    return Ok(Value::Bool(false));
                };
                let present = self.update_weakset_membership(set_id, key, false, label)?;
                Ok(Value::Bool(present))
            }
            other => Err(InterpreterError::TypeError {
                expected: "WeakSet method".to_string(),
                got: other.to_string(),
            }),
        }
    }

    /// Publish membership and its control provenance together. Reserve all
    /// retained bytes before changing either the private table or its label;
    /// a memory refusal must not add/delete a key or expose a public result.
    pub(super) fn update_weakset_membership(
        &mut self,
        set_id: ObjectId,
        key: WeakMapKey,
        insert: bool,
        label: Label,
    ) -> Result<bool, InterpreterError> {
        let storage = &self.weakmap_storage[&set_id];
        let present = match key {
            WeakMapKey::Object(id) => storage.has(id),
            WeakMapKey::Symbol(id) => storage.get_symbol(id).is_some(),
        };
        let entry_bytes = MEMORY_ESTIMATE_MAP_ENTRY_BYTES
            .saturating_mul(2)
            .saturating_add(Self::estimate_value_bytes(&Value::Bool(true)));
        let label = self.join_owned_label_with_temporary_budget(
            label,
            self.object_mutation_labels
                .get(&set_id)
                .unwrap_or(&Label::Public),
        )?;
        let label = self.join_owned_label_with_temporary_budget(
            label,
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
        )?;
        let previous_label_bytes = self
            .object_mutation_labels
            .get(&set_id)
            .map_or(0, Self::estimate_object_mutation_label_entry_bytes);
        let next_label_bytes = if label == Label::Public {
            0
        } else {
            Self::estimate_object_mutation_label_entry_bytes(&label)
        };
        let previous_result_bytes = self
            .pending_hostcall_result_label
            .as_ref()
            .map_or(0, Self::estimate_label_bytes);
        let requested_bytes = self
            .estimated_memory_bytes
            .saturating_sub(if present { entry_bytes } else { 0 })
            .saturating_add(if insert { entry_bytes } else { 0 })
            .saturating_sub(previous_label_bytes)
            .saturating_add(next_label_bytes)
            .saturating_sub(previous_result_bytes)
            .saturating_add(Self::estimate_label_bytes(&label));
        if self.memory_request_exceeds_budget(requested_bytes, self.config.max_total_memory_bytes) {
            return Err(self.memory_budget_error(requested_bytes, self.heap_object_count_u32()));
        }
        // Keep the incoming owned label for the owner, and clone only the
        // result label after both retained and temporary bytes are admitted.
        self.check_temporary_memory_budget(Self::estimate_label_bytes(&label).saturating_mul(2))?;
        let result_label = label.clone();
        self.before_seed_surface_write();
        let storage = self
            .weakmap_storage
            .get_mut(&set_id)
            .expect("validated WeakSet");
        match (key, insert) {
            (WeakMapKey::Object(id), true) => storage.set(id, Value::Bool(true)),
            (WeakMapKey::Symbol(id), true) => storage.set_symbol(id, Value::Bool(true)),
            (WeakMapKey::Object(id), false) => {
                storage.delete(id);
            }
            (WeakMapKey::Symbol(id), false) => {
                storage.delete_symbol(id);
            }
        }
        if label == Label::Public {
            self.object_mutation_labels.remove(&set_id);
        } else {
            self.object_mutation_labels.insert(set_id, label);
        }
        self.pending_hostcall_result_label = Some(result_label);
        self.estimated_memory_bytes = requested_bytes;
        Ok(present)
    }

    /// ES2021 CanBeHeldWeakly: an object, or a Symbol outside the global
    /// registry (`Symbol.for`).
    pub(super) fn can_be_held_weakly(&self, value: &Value) -> bool {
        match value {
            Value::Symbol(symbol) => self.symbol_state.key_for(*symbol).is_none(),
            other => other.is_object_like(),
        }
    }

    /// `new WeakRef(target)` (ES2021 26.1.1.1). The target is held strongly:
    /// when a target is collected is not observable, and holding it keeps
    /// replay deterministic, so `deref()` always returns it. The slot keeps
    /// the target register's IFC label.
    pub(super) fn construct_weak_ref(&mut self, args: RegRange) -> Result<Value, InterpreterError> {
        let target = if args.count > 0 {
            self.read_reg(args.start)?
        } else {
            Value::Undefined
        };
        if !self.can_be_held_weakly(&target) {
            return Err(InterpreterError::TypeError {
                expected: "WeakRef target that is an object or a non-registered symbol".to_string(),
                got: target.type_name().to_string(),
            });
        }
        let label = self.join_arg_range_label(args)?;
        let label = self.join_value_intrinsic_ifc_label(label, &target)?;
        let prototype = self.ensure_builtin_prototype("WeakRef")?;
        let weak_ref = self.alloc_object_with_prototype(Some(prototype))?;
        self.set_object_brand(weak_ref, "WeakRef")?;
        self.set_weak_ref_target(weak_ref, target, label.clone())?;
        if label != Label::Public {
            self.join_object_mutation_label(weak_ref, &label)?;
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        Ok(Value::Object(weak_ref))
    }

    /// Install [[WeakRefTarget]] only after its full value/label ownership
    /// fits the memory budget. Ordinary properties and integrity levels do
    /// not participate in this engine-private edge.
    pub(super) fn set_weak_ref_target(
        &mut self,
        weak_ref: ObjectId,
        value: Value,
        label: Label,
    ) -> Result<(), InterpreterError> {
        let object = self
            .heap
            .get(weak_ref.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: weak_ref.0 })?;
        if object.brand() != Some("WeakRef") || !self.can_be_held_weakly(&value) {
            return Err(InterpreterError::TypeError {
                expected: "WeakRef receiver and weakly holdable target".to_string(),
                got: value.type_name().to_string(),
            });
        }
        let previous_bytes = object
            .weak_ref_target()
            .map_or(0, Self::estimate_weak_ref_target_bytes);
        let target = WeakRefTarget { value, label };
        self.apply_memory_component_delta(
            previous_bytes,
            Self::estimate_weak_ref_target_bytes(&target),
        )?;
        self.mutate_heap(|heap| {
            heap[weak_ref.0 as usize].set_weak_ref_target(target);
        });
        self.gc_write_barrier(weak_ref);
        Ok(())
    }

    /// Install engine-private built-in/host internal slots after checking the
    /// exact memory delta (bd-9vouw.150). Ordinary properties, reflection, and
    /// object integrity levels never see or alter these slots.
    pub(super) fn set_host_slots(
        &mut self,
        object_id: ObjectId,
        slots: HostObjectSlots,
    ) -> Result<(), InterpreterError> {
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        let previous_bytes = object
            .host_slots()
            .map_or(0, Self::estimate_host_object_slots_bytes);
        let next_bytes = Self::estimate_host_object_slots_bytes(&slots);
        self.apply_memory_component_delta(previous_bytes, next_bytes)?;
        self.mutate_heap(|heap| {
            heap[object_id.0 as usize].set_host_slots(slots);
        });
        self.gc_write_barrier(object_id);
        Ok(())
    }

    /// Atomically mutate engine-private `HostObjectSlots` after checking the
    /// exact memory delta and maintaining the GC write barrier (bd-9vouw.150).
    pub(super) fn mutate_host_slots<R>(
        &mut self,
        object_id: ObjectId,
        mutate: impl FnOnce(&mut HostObjectSlots) -> R,
    ) -> Result<R, InterpreterError> {
        let mut updated = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?
            .host_slots()
            .cloned()
            .ok_or_else(|| InterpreterError::InternalError {
                details: format!("object#{} has no host slots", object_id.0),
            })?;
        let previous_bytes = Self::estimate_host_object_slots_bytes(&updated);
        let result = mutate(&mut updated);
        let next_bytes = Self::estimate_host_object_slots_bytes(&updated);
        self.apply_memory_component_delta(previous_bytes, next_bytes)?;
        self.mutate_heap(|heap| {
            if let Some(slot) = heap[object_id.0 as usize].host_slots_mut() {
                *slot = updated;
            }
        });
        self.gc_write_barrier(object_id);
        Ok(result)
    }

    /// `WeakRef.prototype.deref()` (ES2021 26.1.3.2).
    pub(super) fn weak_ref_deref(&mut self, receiver: &Value) -> Result<Value, InterpreterError> {
        let (weak_ref_id, target) = match receiver {
            Value::Object(weak_ref) => self
                .heap
                .get(weak_ref.0 as usize)
                .filter(|object| object.brand() == Some("WeakRef"))
                .and_then(HeapObject::weak_ref_target)
                .map(|target| (*weak_ref, target)),
            _ => None,
        }
        .ok_or_else(|| InterpreterError::TypeError {
            expected: "WeakRef receiver for WeakRef.prototype.deref".to_string(),
            got: receiver.type_name().to_string(),
        })?;
        self.check_temporary_memory_budget(
            Self::estimate_value_bytes(&target.value)
                .saturating_add(Self::estimate_label_bytes(&target.label)),
        )?;
        let value = target.value.clone();
        let mut label = target.label.clone();
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = self.join_owned_label_with_temporary_budget(label, exec_ctx)?;
        }
        if let Some(weak_ref_label) = self.object_mutation_labels.get(&weak_ref_id) {
            label = self.join_owned_label_with_temporary_budget(label, weak_ref_label)?;
        }
        label = self.join_value_intrinsic_ifc_label(label, &value)?;
        self.join_into_pending_hostcall_result_label(Some(label))?;
        self.observe_scoped_callback_result()?;
        Ok(value)
    }

    /// `new FinalizationRegistry(cleanup)` (ES2021 26.2.1.1). Cleanup
    /// callbacks never run: collection is not observable, and a registry that
    /// never calls back is conformant and replay-deterministic. It keeps only
    /// the unregister tokens, for `unregister`'s result.
    pub(super) fn construct_finalization_registry(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let cleanup = if args.count > 0 {
            self.read_reg(args.start)?
        } else {
            Value::Undefined
        };
        if !cleanup.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable FinalizationRegistry cleanup".to_string(),
                got: cleanup.type_name().to_string(),
            });
        }
        let label = self.join_arg_range_label(args)?;
        let label = self.join_value_intrinsic_ifc_label(label, &cleanup)?;
        let prototype = self.ensure_builtin_prototype("FinalizationRegistry")?;
        let registry = self.alloc_object_with_prototype(Some(prototype))?;
        let tokens = self.alloc_object_with_prototype(None)?;
        self.set_object_brand(registry, "FinalizationRegistry")?;
        self.set_collection_storage(registry, tokens)?;
        if label != Label::Public {
            self.join_object_mutation_label(registry, &label)?;
            self.join_object_mutation_label(tokens, &label)?;
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        Ok(Value::Object(registry))
    }

    /// `register(target, holdings[, token])` and `unregister(token)` (ES2021
    /// 26.2.3.2-3).
    pub(super) fn finalization_registry_method(
        &mut self,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (registry_id, tokens) = match &receiver {
            Value::Object(registry) => self
                .collection_storage_id(*registry, "FinalizationRegistry")
                .map(|tokens| (*registry, tokens)),
            _ => None,
        }
        .ok_or_else(|| InterpreterError::TypeError {
            expected: format!(
                "FinalizationRegistry receiver for FinalizationRegistry.prototype.{method}"
            ),
            got: receiver.type_name().to_string(),
        })?;
        let call_label = self.join_arg_range_label(args)?;
        match method {
            "register" => {
                let target = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let holdings = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                let token = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
                if !self.can_be_held_weakly(&target) {
                    return Err(InterpreterError::TypeError {
                        expected: "FinalizationRegistry target that is an object or a \
                                   non-registered symbol"
                            .to_string(),
                        got: target.type_name().to_string(),
                    });
                }
                if Self::collection_key_repr(&target) == Self::collection_key_repr(&holdings) {
                    return Err(InterpreterError::TypeError {
                        expected: "FinalizationRegistry holdings that are not the target"
                            .to_string(),
                        got: "the target itself".to_string(),
                    });
                }
                let mutation_label = self.join_value_intrinsic_ifc_label(call_label, &target)?;
                let mutation_label =
                    self.join_value_intrinsic_ifc_label(mutation_label, &holdings)?;
                let mutation_label = self.join_value_intrinsic_ifc_label(mutation_label, &token)?;
                match &token {
                    Value::Undefined => {}
                    token if self.can_be_held_weakly(token) => {
                        self.set_object_property(
                            tokens,
                            Self::collection_key_repr(token),
                            token.clone(),
                        )?;
                    }
                    token => return Err(self.invalid_token(token)),
                }
                if mutation_label != Label::Public {
                    self.join_object_mutation_label(registry_id, &mutation_label)?;
                    self.join_object_mutation_label(tokens, &mutation_label)?;
                }
                Ok(Value::Undefined)
            }
            "unregister" => {
                let token = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                if !self.can_be_held_weakly(&token) {
                    return Err(self.invalid_token(&token));
                }
                let mut result_label = self.join_value_intrinsic_ifc_label(call_label, &token)?;
                if let Some(registry_label) = self.object_mutation_labels.get(&registry_id) {
                    result_label =
                        self.join_owned_label_with_temporary_budget(result_label, registry_label)?;
                }
                if let Some(tokens_label) = self.object_mutation_labels.get(&tokens) {
                    result_label =
                        self.join_owned_label_with_temporary_budget(result_label, tokens_label)?;
                }
                let key =
                    RuntimePropertyKey::String(JsString::from(Self::collection_key_repr(&token)));
                let removed = self.remove_object_runtime_property(tokens, &key)?;
                if result_label != Label::Public {
                    self.join_object_mutation_label(registry_id, &result_label)?;
                    self.join_object_mutation_label(tokens, &result_label)?;
                    self.join_into_pending_hostcall_result_label(Some(result_label))?;
                }
                Ok(Value::Bool(removed))
            }
            other => Err(InterpreterError::TypeError {
                expected: "FinalizationRegistry method".to_string(),
                got: other.to_string(),
            }),
        }
    }

    pub(super) fn weakmap_method(
        &mut self,
        module: &Ir3Module,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let weakmap_id = self.validate_weak_collection_receiver(&receiver, "WeakMap")?;
        self.observe_collection_state_label(weakmap_id)?;
        let key = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let identity = self.weak_collection_key(Some(module), &key, method == "set")?;
        if method == "delete" || (method == "set" && identity.is_some()) {
            self.record_collection_mutation_label(weakmap_id, None, args)?;
        }
        if matches!(method, "get" | "has" | "delete" | "set") {
            self.publish_collection_read_label(weakmap_id)?;
        }
        let Some(storage) = self.weakmap_storage.get(&weakmap_id) else {
            return Err(InterpreterError::TypeError {
                expected: "live WeakMap storage".to_string(),
                got: "missing storage".to_string(),
            });
        };
        match method {
            "get" => Ok(identity
                .and_then(|key| storage.get_key(key).cloned())
                .unwrap_or(Value::Undefined)),
            "has" => Ok(Value::Bool(
                identity.is_some_and(|key| storage.get_key(key).is_some()),
            )),
            "delete" => {
                let Some(key) = identity else {
                    return Ok(Value::Bool(false));
                };
                let released = storage.get_key(key).map_or(0, WeakMapStorage::entry_bytes);
                self.before_seed_surface_write();
                let storage = self
                    .weakmap_storage
                    .get_mut(&weakmap_id)
                    .expect("WeakMap storage was checked above");
                let deleted = match key {
                    WeakMapKey::Symbol(symbol) => storage.delete_symbol(symbol),
                    WeakMapKey::Object(id) => storage.delete(id),
                };
                if deleted {
                    self.estimated_memory_bytes =
                        self.estimated_memory_bytes.saturating_sub(released);
                }
                Ok(Value::Bool(deleted))
            }
            "set" => {
                let Some(key) = identity else {
                    return Err(InterpreterError::TypeError {
                        expected: "object WeakMap key".to_string(),
                        got: key.type_name().to_string(),
                    });
                };
                let value = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                self.set_weakmap_entry(weakmap_id, key, value)?;
                Ok(receiver)
            }
            _ => Err(InterpreterError::TypeError {
                expected: "WeakMap method".to_string(),
                got: method.to_string(),
            }),
        }
    }

    /// Number.prototype.toPrecision (ES2020 20.1.3.5) and toExponential
    /// (20.1.3.2) for a finite `number`. `significant` counts significant
    /// digits (`None`: as many as needed to round-trip, toExponential only).
    /// Rounding is round-half-up on the exact decimal value of the double,
    /// as the spec's "pick the larger n" tie rule requires.
    pub(super) fn format_number_significant(
        number: f64,
        significant: Option<usize>,
        exponential: bool,
    ) -> String {
        let sign = if number < 0.0 { "-" } else { "" };
        let magnitude = number.abs();
        let (digits, exponent) = if magnitude == 0.0 {
            let count = significant.unwrap_or(1).max(1);
            ("0".repeat(count), 0i32)
        } else {
            match significant {
                None => {
                    // Use the same shortest, ties-to-even significand as
                    // Number::toString. Only the decimal point position changes.
                    let mut buffer = ryu_js::Buffer::new();
                    let shortest = buffer.format(magnitude);
                    let (mantissa, offset) = match shortest.split_once('e') {
                        Some((mantissa, exp)) => (mantissa, exp.parse::<i32>().unwrap_or(0)),
                        None => (shortest, 0),
                    };
                    let point = mantissa.find('.').unwrap_or(mantissa.len());
                    let digits = mantissa.replace('.', "");
                    let significant = digits.trim_start_matches('0');
                    let leading_zeros = digits.len() - significant.len();
                    let exponent = offset + point as i32 - leading_zeros as i32 - 1;
                    (significant.trim_end_matches('0').to_owned(), exponent)
                }
                Some(count) => {
                    // The exact expansion of any finite double has at most
                    // 767 significant digits.
                    let exact = format!("{magnitude:.800e}");
                    let (mantissa, exponent) =
                        exact.split_once('e').unwrap_or((exact.as_str(), "0"));
                    let mut exponent = exponent.parse::<i32>().unwrap_or(0);
                    let all: Vec<u8> = mantissa.bytes().filter(|byte| *byte != b'.').collect();
                    let mut kept: Vec<u8> = all[..count.min(all.len())].to_vec();
                    while kept.len() < count {
                        kept.push(b'0');
                    }
                    if all.get(count).is_some_and(|digit| *digit >= b'5') {
                        let mut index = kept.len();
                        loop {
                            if index == 0 {
                                kept.insert(0, b'1');
                                kept.pop();
                                exponent += 1;
                                break;
                            }
                            index -= 1;
                            if kept[index] == b'9' {
                                kept[index] = b'0';
                            } else {
                                kept[index] += 1;
                                break;
                            }
                        }
                    }
                    (String::from_utf8(kept).unwrap_or_default(), exponent)
                }
            }
        };
        let precision = i32::try_from(digits.len()).unwrap_or(i32::MAX);
        if exponential || exponent < -6 || exponent >= precision {
            let (first, rest) = digits.split_at(1);
            let fraction = if rest.is_empty() {
                String::new()
            } else {
                format!(".{rest}")
            };
            let exponent_sign = if exponent >= 0 { '+' } else { '-' };
            return format!("{sign}{first}{fraction}e{exponent_sign}{}", exponent.abs());
        }
        if exponent >= 0 {
            let split = usize::try_from(exponent).unwrap_or(0) + 1;
            let (integer, fraction) = digits.split_at(split.min(digits.len()));
            if fraction.is_empty() {
                format!("{sign}{integer}")
            } else {
                format!("{sign}{integer}.{fraction}")
            }
        } else {
            let zeros = usize::try_from(-exponent - 1).unwrap_or(0);
            format!("{sign}0.{}{digits}", "0".repeat(zeros))
        }
    }

    /// ES2020 19.2.3.2 Function.prototype.bind. The bound function's private
    /// state object holds the target, the bound `this`, the bound arguments
    /// and the `name` and `length` read from the target at bind time. Its
    /// ordinary backing captures the target's [[Prototype]] before either
    /// metadata property is observed. Every observation contributes to the
    /// retained label used by later calls through the bound function.
    pub(super) fn function_prototype_bind(
        &mut self,
        module: &Ir3Module,
        target: Value,
        target_register: Option<u32>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if !target.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable Function.prototype.bind receiver".to_string(),
                got: target.type_name().to_string(),
            });
        }
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let observation =
            self.begin_property_observation(target_register.into_iter().chain(args.start..end))?;
        let outcome = self.function_prototype_bind_observed(module, target, args);
        self.finish_property_read_observation(observation, outcome)
    }

    fn function_prototype_bind_observed(
        &mut self,
        module: &Ir3Module,
        target: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let bound_this = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let mut bound_arguments = Vec::with_capacity(args.count.saturating_sub(1) as usize);
        for index in 1..args.count {
            bound_arguments.push(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined));
        }
        // BoundFunctionCreate (ES2020 9.4.1.3) first observes
        // target.[[GetPrototypeOf]], including a Proxy trap and its invariants.
        // Guest code runs while native locals hold values: no collection
        // until this returns.
        self.gc_nested_request = None;
        let prototype = match self.integrity_proxy_id(&target, "getPrototypeOf")? {
            Some(proxy) => self.object_get_prototype(Some(module), proxy, 0)?,
            None => self.function_value_prototype(Some(module), &target)?,
        };
        self.observe_scoped_callback_result()?;
        let prototype = self
            .prototype_link_for_value(Some(module), &prototype)?
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "object or null bound function prototype".to_string(),
                got: prototype.type_name().to_string(),
            })?;
        // HasOwnProperty(Target, "length"), then Get(Target, "length") and
        // Get(Target, "name") run after the prototype has been captured.
        // Observe each callback before another can replace its result label.
        let mut length = Value::Int(0);
        let has_length =
            self.value_has_own_property(Some(module), &target, &Value::str("length"))?;
        self.observe_scoped_callback_result()?;
        if has_length {
            let bound_count = i64::try_from(bound_arguments.len()).unwrap_or(i64::MAX);
            let target_length = self.get_v(
                module,
                &target,
                &RuntimePropertyKey::String(JsString::from("length")),
            )?;
            self.observe_scoped_callback_result()?;
            length = match target_length {
                Value::Int(target_length) => {
                    Value::Int(target_length.saturating_sub(bound_count).max(0))
                }
                Value::Float(target_length) if target_length.inner() == f64::INFINITY => {
                    Value::Float(Float64::new(f64::INFINITY))
                }
                Value::Float(target_length) if target_length.inner().is_finite() => {
                    let remaining = target_length.inner().trunc() - bound_count as f64;
                    if remaining > 0.0 {
                        js_number_to_value(remaining)
                    } else {
                        Value::Int(0)
                    }
                }
                _ => Value::Int(0),
            };
        }
        let target_name = self.get_v(
            module,
            &target,
            &RuntimePropertyKey::String(JsString::from("name")),
        )?;
        self.observe_scoped_callback_result()?;
        let name = match target_name {
            Value::Str(target_name) => format!("bound {target_name}"),
            _ => "bound ".to_string(),
        };
        let label = self.json_parse_context_label()?;
        let arguments_id = self.alloc_array_from_values(&bound_arguments)?;
        let state = self.alloc_object_with_prototype(None)?;
        self.set_object_property(state, "target".to_string(), target)?;
        self.set_object_property(state, "this".to_string(), bound_this)?;
        self.set_object_property(state, "arguments".to_string(), Value::Object(arguments_id))?;
        self.set_object_property(state, "name".to_string(), Value::str(name))?;
        self.set_object_property(state, "length".to_string(), length)?;
        self.join_object_mutation_label(state, &label)?;
        self.join_object_mutation_label(arguments_id, &label)?;
        let mut bound = BuiltinFunction::new_kind(BuiltinFunctionKind::BoundFunction);
        bound.bound_object = Some(state.0);
        let bound = Value::BuiltinFunction(bound);
        let backing = self
            .ensure_function_own_property_object(module, &bound)?
            .ok_or_else(|| InterpreterError::InternalError {
                details: "bound function has no own-property storage".to_string(),
            })?;
        self.store_prototype_link(backing, prototype);
        self.join_object_mutation_label(backing, &label)?;
        self.gc_write_barrier(backing);
        self.replace_pending_hostcall_result_label(Some(label))?;
        Ok(bound)
    }

    /// A bound function's [[BoundTargetFunction]], [[BoundThis]] and
    /// [[BoundArguments]] (ES2020 9.4.1), plus the private state object that
    /// carries their label.
    pub(super) fn bound_function_parts(
        &self,
        builtin: &BuiltinFunction,
    ) -> Result<(Value, Value, Vec<Value>, ObjectId), InterpreterError> {
        let state =
            builtin
                .bound_object
                .map(ObjectId)
                .ok_or_else(|| InterpreterError::TypeError {
                    expected: "bound function state".to_string(),
                    got: "bound function without state".to_string(),
                })?;
        let object = self
            .heap
            .get(state.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: state.0 })?;
        let field = |name: &str| {
            object
                .properties
                .get(name)
                .cloned()
                .unwrap_or(Value::Undefined)
        };
        let target = field("target");
        let bound_this = field("this");
        let Value::Object(arguments_id) = field("arguments") else {
            return Err(InterpreterError::TypeError {
                expected: "bound function arguments".to_string(),
                got: "missing bound arguments".to_string(),
            });
        };
        let arguments_object = self
            .heap
            .get(arguments_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: arguments_id.0 })?;
        let bound_count = match arguments_object.properties.get("length") {
            Some(Value::Int(length)) => usize::try_from(*length).unwrap_or(0),
            _ => 0,
        };
        let bound_arguments = (0..bound_count)
            .map(|index| {
                arguments_object
                    .properties
                    .get(&index.to_string())
                    .cloned()
                    .unwrap_or(Value::Undefined)
            })
            .collect();
        Ok((target, bound_this, bound_arguments, state))
    }

    /// The target of a bound function, else the value itself.
    pub(super) fn bound_function_target(
        &self,
        value: &Value,
    ) -> Result<Option<Value>, InterpreterError> {
        match value {
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::BoundFunction =>
            {
                Ok(Some(self.bound_function_parts(builtin)?.0))
            }
            _ => Ok(None),
        }
    }

    /// ES2020 9.4.1.2 [[Construct]] of a bound function: construct the target
    /// with the bound arguments followed by the call's own. `new.target` is
    /// the target unless an explicit one other than the bound function
    /// itself is given (`Reflect.construct(bound, args, F)`), which passes
    /// through. Every argument carries the call's and the bound state's
    /// labels.
    pub(super) fn construct_bound_function(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        new_target: Option<(Value, Label)>,
    ) -> Result<(Value, Label), InterpreterError> {
        let bound = Value::BuiltinFunction(builtin.clone());
        let new_target = new_target.filter(|(value, _)| !Self::same_value(value, &bound));
        let (target, _bound_this, mut arguments, state) = self.bound_function_parts(builtin)?;
        if !self.is_constructible_value(&target) {
            return Err(InterpreterError::TypeError {
                expected: "bound function with a constructible target".to_string(),
                got: target.type_name().to_string(),
            });
        }
        for index in 0..args.count {
            arguments.push(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined));
        }
        let mut label = self.join_arg_range_label(args)?;
        if let Some(state_label) = self.object_mutation_labels.get(&state) {
            label = label.join(state_label);
        }
        let (value, result_label) = self.forward_inline_construct(
            Some(module),
            target,
            arguments,
            Some(IsolatedCallLabels {
                receiver: Label::Public,
                arguments: IsolatedArgumentLabels::Uniform(label.clone()),
            }),
            new_target,
        )?;
        Ok((value, result_label.join(&label)))
    }

    /// `name` ("bound " + the target's name) and `length` (the target's
    /// length less the bound arguments, at least 0) of a bound function, as
    /// `Function.prototype.bind` read them from the target (ES2020 19.2.3.2
    /// steps 5-11).
    pub(super) fn bound_function_property(
        &self,
        builtin: &BuiltinFunction,
        key: &str,
    ) -> Result<Option<Value>, InterpreterError> {
        if !matches!(key, "name" | "length") {
            return Ok(None);
        }
        let state = builtin
            .bound_object
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "bound function state".to_string(),
                got: "bound function without state".to_string(),
            })?;
        Ok(self
            .heap
            .get(state as usize)
            .and_then(|object| object.properties.get(key).cloned()))
    }

    /// ES2020 9.4.1.1 [[Call]] of a bound function: call the target with the
    /// bound `this` and the bound arguments followed by the call's own.
    pub(super) fn invoke_bound_function(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (mut target, mut bound_this, bound_arguments, state) =
            self.bound_function_parts(builtin)?;
        let mut arguments =
            Vec::with_capacity(bound_arguments.len().saturating_add(args.count as usize));
        arguments.extend(bound_arguments);
        for index in 0..args.count {
            arguments.push(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined));
        }
        let mut label = self.join_arg_range_label(args)?;
        if let Some(state_label) = self.object_mutation_labels.get(&state) {
            label = label.join(state_label);
        }
        // Collapse chained `Function.prototype.call.bind(f)` / `call.bind(call)`
        // wrappers directly into invoking `f` with `arguments[0]` as `this` and
        // `arguments[1..]` as arguments, preserving exact `label` and
        // `PromiseConstructor` rejection while avoiding redundant nested frames.
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            if let Value::BuiltinFunction(call_builtin) = &target
                && call_builtin.kind == BuiltinFunctionKind::FunctionPrototypeCall
                && call_builtin.bound_object.is_none()
                && bound_this.is_callable()
                && arguments.len().saturating_sub(1)
                    <= self.config.max_registers.saturating_sub(2) as usize
            {
                Self::reject_promise_constructor_call(&bound_this)?;
                let mut iter = arguments.into_iter();
                let next_this = iter.next().unwrap_or(Value::Undefined);
                target = bound_this;
                bound_this = next_this;
                arguments = iter.collect();
            } else {
                break;
            }
        }
        self.preflight_inline_method_call_with_argument_label(
            Some(module),
            &target,
            arguments.len(),
            Some(&label),
        )?;
        let (result, result_label) = self.invoke_callback_preflighted(
            Some(module),
            target,
            bound_this,
            arguments,
            Some(label),
            CallbackResult::Forwarded,
        )?;
        self.replace_pending_hostcall_result_label(Some(result_label))?;
        Ok(result)
    }

    /// ES2020 25.6.3.1 step 1: Promise's [[Call]] (NewTarget undefined)
    /// throws. The Call instruction refused it (bd-auy04), but
    /// `Promise.call(...)`, `Promise.apply(...)` and `Reflect.apply(Promise,
    /// ...)` reach the builtin dispatcher, which constructs (bd-9vouw.377).
    pub(super) fn reject_promise_constructor_call(
        function: &Value,
    ) -> Result<(), InterpreterError> {
        if matches!(function, Value::BuiltinFunction(builtin)
            if builtin.kind == BuiltinFunctionKind::PromiseConstructor)
        {
            return Err(InterpreterError::TypeError {
                expected: "new Promise(executor)".to_string(),
                got: "Promise constructor called without new".to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn forward_function_invocation(
        &mut self,
        module: Option<&Ir3Module>,
        function: Value,
        function_register: Option<u32>,
        args: RegRange,
        apply: bool,
    ) -> Result<Value, InterpreterError> {
        if !function.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable Function.prototype receiver".to_string(),
                got: function.type_name().to_string(),
            });
        }
        let this_arg = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        // Which function runs and how many arguments it gets are counted by
        // `applied_label` and `observable_apply_arguments`. A guest function's
        // parameters keep the labels of the list's elements.
        let to_guest = !matches!(function, Value::BuiltinFunction(_));
        let mut context_label = function_register
            .map(|register| self.clone_register_label_with_temporary_budget(register))
            .transpose()?
            .unwrap_or(Label::Public);
        let first_argument = args.start.checked_add(u32::from(args.count > 0)).ok_or(
            InterpreterError::RegisterOutOfBounds {
                register: args.start,
                max: self.config.max_registers,
            },
        )?;
        let argument_range = RegRange {
            start: first_argument,
            count: if apply {
                0
            } else {
                args.count.saturating_sub(1)
            },
        };
        let mut labels = self.clone_isolated_call_labels_from_registers(
            (args.count > 0).then_some(args.start),
            argument_range,
        )?;
        let mut reserved = 0u64;
        let result = (|| {
            let values = if apply {
                let source = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                let list = RegRange {
                    start: first_argument,
                    count: 1,
                };
                let source_label = if args.count <= 1 {
                    Label::Public
                } else if to_guest {
                    self.join_list_storage_label(self.join_arg_range_label(list)?, &source)?
                } else {
                    self.join_arg_range_with_object_mutation_label(list)?
                };
                let (values, value_labels, selection_label) = self.observable_apply_arguments(
                    module,
                    source,
                    source_label,
                    &mut reserved,
                    false,
                    MAX_CALL_ARGUMENTS,
                )?;
                if !to_guest {
                    context_label = self
                        .join_owned_label_with_temporary_budget(context_label, &selection_label)?;
                }
                labels.arguments = IsolatedArgumentLabels::Exact(value_labels);
                values
            } else {
                self.preflight_inline_method_call_with_labels(
                    module,
                    &function,
                    argument_range.count as usize,
                    Some(&context_label),
                    Some(&labels),
                    u64::from(argument_range.count)
                        .saturating_mul(std::mem::size_of::<Value>() as u64),
                )?;
                let mut values = Vec::with_capacity(argument_range.count as usize);
                for offset in 0..argument_range.count {
                    values.push(self.read_reg(argument_range.start + offset)?);
                }
                values
            };
            // Call(F, thisArgument, argList) after the list is built.
            Self::reject_promise_constructor_call(&function)?;
            // bd-9vouw.50: a list that does not fit a register frame goes to
            // the builtin as a vector.
            let vector_tag = Self::vector_variadic_builtin_tag(&function)
                .filter(|_| values.len() > self.config.max_registers.saturating_sub(2) as usize);
            let (value, label) = if let Some(vector_tag) = vector_tag {
                self.apply_vector_variadic_builtin(
                    module,
                    vector_tag,
                    values,
                    &labels.arguments,
                    context_label,
                )?
            } else {
                // bd-9vouw.77: this frame holds nothing the call does not pin
                // (callee, receiver, arguments), so the callee may collect.
                self.with_gc_nested_request(Vec::new(), |core| {
                    core.forward_inline_method_call(
                        module,
                        function,
                        this_arg,
                        values,
                        Some(context_label),
                        labels,
                    )
                })?
            };
            self.replace_pending_hostcall_result_label(Some(label))?;
            Ok(value)
        })();
        self.simple_callback_temporary_bytes = self
            .simple_callback_temporary_bytes
            .saturating_sub(reserved);
        result
    }

    /// bd-9vouw.501: the argument list of `f.apply(t, list)`,
    /// `Reflect.apply(f, t, list)` or a spread call `f(...list)` (the
    /// Reflect.apply hostcall over a fresh array) when `f` can run as an
    /// ordinary frame of this run loop, with the list as its arguments,
    /// exactly as the isolated activation of `forward_function_invocation`
    /// would run it: `f` (in `function_register`) is a same-module closure
    /// or function; no embedder hook and no execution context label is
    /// active; `labelled_registers` (the call's own operands) and the
    /// function, receiver and list registers are Public, as are the list's
    /// mutation label and property labels, so the isolated call's context
    /// label would be Public; and the list is an ordinary Array whose
    /// `length` is an Int within MAX_CALL_ARGUMENTS and whose elements
    /// 0..length are own data properties, so CreateListFromArrayLike's
    /// [[Get]]s run no getter. Charges the instruction budget as
    /// `observable_apply_arguments` does: one unit, then one per element.
    pub(super) fn unobservable_apply_arguments(
        &mut self,
        module: &Ir3Module,
        labelled_registers: &[u32],
        function_register: u32,
        receiver_register: u32,
        list_register: u32,
    ) -> Result<Option<Vec<Value>>, InterpreterError> {
        if self.hook.is_some()
            || self
                .active_execution_context_label()
                .is_some_and(|label| *label != Label::Public)
        {
            return Ok(None);
        }
        let operands = [function_register, receiver_register, list_register];
        for &register in labelled_registers.iter().chain(&operands) {
            if *self.get_register_label(register)? != Label::Public {
                return Ok(None);
            }
        }
        let function = self.read_reg(function_register)?;
        if !matches!(function, Value::Closure(_) | Value::Function(_))
            || self.foreign_closure_module(&function, module)?.is_some()
        {
            return Ok(None);
        }
        let Value::Object(list) = self.read_reg(list_register)? else {
            return Ok(None);
        };
        if self
            .object_mutation_labels
            .get(&list)
            .is_some_and(|label| *label != Label::Public)
            || self.active_proxy_record(list, "get")?.is_some()
        {
            return Ok(None);
        }
        let Some(object) = self.heap.get(list.0 as usize) else {
            return Ok(None);
        };
        if !object.is_array || object.typed_array.is_some() || !object.property_labels_is_empty() {
            return Ok(None);
        }
        let length = match object.properties.get_ordinary_int("length") {
            Some(length) if (0..=i64::from(MAX_CALL_ARGUMENTS)).contains(&length) => length as u32,
            _ => return Ok(None),
        };
        let mut values = Vec::with_capacity(length as usize);
        for index in 0..length {
            match object.properties.get_index_value(index) {
                None | Some(Value::Accessor { .. }) => return Ok(None),
                Some(value) => values.push(value),
            }
        }
        for _ in 0..=length {
            self.json_charge_work()?;
        }
        Ok(Some(values))
    }

    /// The CallMethod a spread call's Reflect.apply hostcall runs as, with
    /// its argument list, when `unobservable_apply_arguments` allows it
    /// (bd-9vouw.501); `None` for any other instruction, and while the
    /// profiler observes instructions.
    pub(super) fn spread_call_as_method_call(
        &mut self,
        module: &Ir3Module,
        instruction: &Ir3Instruction,
    ) -> Result<Option<(Ir3Instruction, Vec<Value>)>, InterpreterError> {
        let Ir3Instruction::HostCall {
            capability,
            args,
            dst,
        } = instruction
        else {
            return Ok(None);
        };
        if self.profiling_data.is_some()
            || args.count != 3
            || capability.0 != "builtin:ReflectApply"
            || !self
                .config
                .granted_capabilities
                .contains(&RuntimeCapability::Builtin)
        {
            return Ok(None);
        }
        let Some(values) = self.unobservable_apply_arguments(
            module,
            &[],
            args.start,
            args.start + 1,
            args.start + 2,
        )?
        else {
            return Ok(None);
        };
        let call = Ir3Instruction::CallMethod {
            receiver: args.start + 1,
            callee: args.start,
            args: RegRange {
                start: self.config.max_registers,
                count: values.len() as u32,
            },
            dst: *dst,
        };
        Ok(Some((call, values)))
    }

    /// Make `values` (Public) registers `max_registers..` of the active frame
    /// for the call that binds them, as `stage_argument_overflow` does for a
    /// synthetic call site (bd-9vouw.501).
    pub(super) fn install_apply_argument_overflow(
        &mut self,
        values: Vec<Value>,
    ) -> Result<usize, InterpreterError> {
        let labels = vec![Label::Public; values.len()];
        let bytes = Self::estimate_value_vec_bytes(&values).saturating_add(
            u64::try_from(labels.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(std::mem::size_of::<Label>() as u64),
        );
        self.check_temporary_memory_budget(bytes)?;
        Ok(self.install_argument_overflow(values, labels, bytes))
    }

    /// Only after the observable length read and conversion. A packed array
    /// has an own entry for every index, but a tagged entry can still be an
    /// accessor. The first such entry ends this proof for the entire suffix.
    pub(super) fn packed_apply_array(&self, source: &Value, length: usize) -> Option<ObjectId> {
        let Value::Object(id) = *source else {
            return None;
        };
        let object = self.heap.get(id.0 as usize)?;
        (object.is_array
            && object.properties.is_dense_elems_active()
            && object.properties.dense_elems_len() as usize == length
            && object.property_labels_exact_empty()
            && !object.properties.has_exact_only_keys()
            && object.brand() != Some(PROXY_TYPE_TAG)
            && !object.is_import_meta
            && object.primitive_value().is_none()
            && object.typed_array.is_none()
            && object.array_buffer.is_none()
            && object.data_view.is_none())
        .then_some(id)
    }

    /// CreateListFromArrayLike for apply, not iterable spread. Read length
    /// once, then use observable Get (including inherited values) in order.
    pub(super) fn observable_apply_arguments(
        &mut self,
        module: Option<&Ir3Module>,
        source: Value,
        mut source_label: Label,
        reserved: &mut u64,
        property_keys_only: bool,
        max_length: u32,
    ) -> Result<(Vec<Value>, Vec<Label>, Label), InterpreterError> {
        self.json_charge_work()?;
        if matches!(source, Value::Null | Value::Undefined) {
            return Ok((Vec::new(), Vec::new(), source_label));
        }
        let backing = self.iterator_carrier_backing_id(&source, "array-like object")?;
        let raw_length = if let Some(object_id) = backing {
            let key = RuntimePropertyKey::String("length".into());
            if let Some(module) = module {
                self.run_pre_runtime_property_access_hook(module, object_id, &key)?;
            }
            let length_label = self.runtime_property_label(object_id, &key);
            // The callee sees how many arguments it got, without a label.
            self.raise_run_label(&length_label)?;
            source_label =
                self.join_owned_label_with_temporary_budget(source_label, &length_label)?;
            self.proxy_aware_get_runtime_property(module, object_id, &key, source.clone(), 0)?
        } else {
            Value::Undefined
        };
        let primitive = self.coerce_runtime_primitive(module, raw_length, false)?;
        if let Some(label) = self.take_pending_hostcall_result_label() {
            self.raise_run_label(&label)?;
            source_label = self.join_owned_label_with_temporary_budget(source_label, &label)?;
        }
        let numeric = match &primitive {
            Value::BigInt(_) | Value::Symbol(_) => {
                return Err(InterpreterError::TypeError {
                    expected: "Number-convertible array-like length".to_string(),
                    got: primitive.type_name().to_string(),
                });
            }
            Value::Str(text) => {
                self.check_string_limit(text.len())?;
                for _ in 0..text.len().div_ceil(64) {
                    self.json_charge_work()?;
                }
                Self::array_like_length_string_number(text)
            }
            _ => Self::coerce_to_float(&primitive).unwrap_or(f64::NAN),
        };
        let length = if numeric.is_nan() || numeric <= 0.0 {
            0.0
        } else {
            numeric.floor().min(9_007_199_254_740_991.0)
        };
        // Refuse before indexed getters or allocation. Untrusted length is
        // not permitted to reserve an unbounded Rust Vec or evade VM limits.
        if length > f64::from(max_length) {
            return Err(InterpreterError::RegisterOutOfBounds {
                register: u32::MAX,
                max: self.config.max_registers,
            });
        }
        let length = length as usize;
        let bytes = (length as u64)
            .saturating_mul((std::mem::size_of::<Value>() + std::mem::size_of::<Label>()) as u64);
        self.check_temporary_memory_budget(bytes)?;
        *reserved = reserved.saturating_add(bytes);
        // Keep the carrier in the existing scratch-memory component so a
        // getter's heap mutation/recompute cannot erase this reservation.
        self.simple_callback_temporary_bytes =
            self.simple_callback_temporary_bytes.saturating_add(bytes);
        let mut values = Vec::new();
        let mut labels = Vec::new();
        values
            .try_reserve_exact(length)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        labels
            .try_reserve_exact(length)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        let mut packed = if module.is_some() && self.hook.is_some() {
            None
        } else {
            self.packed_apply_array(&source, length)
        };
        for index in 0..length as u32 {
            self.json_charge_work()?;
            let mut label = source_label.clone();
            let value = if let Some(id) = packed
                && let Some(data) = self.heap[id.0 as usize].properties.get_index_value(index)
                && !matches!(data, Value::Accessor { .. })
            {
                // The stored label is Public. A scoped Get still observes the
                // owner's mutation label and charges before recording success.
                if self.active_inline_callback_context_label.is_some() {
                    self.reflect_observe_own_data_property(id, &Label::Public)?;
                }
                shape_ic::fold_own_index_property_found_mode(
                    self.config.witness_mode,
                    &mut self.nondeterminism_trace.deterministic_witness,
                    index,
                    id,
                );
                data
            } else if let Some(object_id) = backing {
                // An indexed getter can replace or relabel later entries.
                packed = None;
                let key = RuntimePropertyKey::String(index.to_string().into());
                if let Some(module) = module {
                    self.run_pre_runtime_property_access_hook(module, object_id, &key)?;
                }
                label = self.join_owned_label_with_temporary_budget(
                    label,
                    &self.runtime_property_label(object_id, &key),
                )?;
                self.proxy_aware_get_runtime_property(module, object_id, &key, source.clone(), 0)?
            } else {
                Value::Undefined
            };
            if let Some(callback_label) = self.take_pending_hostcall_result_label() {
                label = self.join_owned_label_with_temporary_budget(label, &callback_label)?;
            }
            // CreateListFromArrayLike's elementTypes check precedes Get of
            // the next index. Proxy ownKeys may not read past an invalid key.
            if property_keys_only && !matches!(value, Value::Str(_) | Value::Symbol(_)) {
                return Err(self.not_a_property_name(module, &value));
            }
            let bytes = Self::estimate_value_bytes(&value)
                .saturating_add(Self::estimate_label_bytes(&label));
            self.check_temporary_memory_budget(bytes)?;
            *reserved = reserved.saturating_add(bytes);
            self.simple_callback_temporary_bytes =
                self.simple_callback_temporary_bytes.saturating_add(bytes);
            values.push(value);
            labels.push(label);
        }
        Ok((values, labels, source_label))
    }

    pub(super) fn array_like_length_string_number(text: &JsString) -> f64 {
        primitive_conversion::string_number(text)
    }

    /// Clone an `ApplyHostCall` arguments list only after reserving the full
    /// physical value+label carrier. Each scratch label preserves that exact
    /// element's property, backing-store, and reachable-value provenance. The
    /// separate active callback context carries whole-invocation control
    /// dependence for deferred work without smearing one element's label onto
    /// every other scratch register.
    #[cfg(test)]
    pub(super) fn prepare_delegated_hostcall_arguments(
        &mut self,
        value: Value,
    ) -> Result<DelegatedHostcallArguments, InterpreterError> {
        let max_count = self.config.max_registers;
        self.prepare_delegated_hostcall_arguments_up_to(value, max_count)
    }

    /// As [`Self::prepare_delegated_hostcall_arguments`], refusing lists
    /// longer than `max_count` before any indexed read or allocation.
    pub(super) fn prepare_delegated_hostcall_arguments_up_to(
        &mut self,
        value: Value,
        max_count: u32,
    ) -> Result<DelegatedHostcallArguments, InterpreterError> {
        let (length, dynamic_value_bytes, dynamic_label_bytes) = match &value {
            Value::Undefined | Value::Null => (0usize, 0u64, 0u64),
            Value::Object(object_id) => {
                let length = self.array_like_length(*object_id)?;
                let count =
                    u32::try_from(length).map_err(|_| InterpreterError::RegisterOutOfBounds {
                        register: u32::MAX,
                        max: self.config.max_registers,
                    })?;
                if count > max_count {
                    return Err(InterpreterError::RegisterOutOfBounds {
                        register: count,
                        max: self.config.max_registers,
                    });
                }
                let object = self
                    .heap
                    .get(object_id.0 as usize)
                    .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
                let typed_array = object.typed_array.is_some();
                let dynamic_value_bytes = if typed_array {
                    // Every currently supported typed-array element materializes
                    // as an allocation-free Int/Undefined value.
                    0
                } else {
                    Self::saturating_sum((0..length).map(|index| {
                        object
                            .properties
                            .get(&index.to_string())
                            .map(Self::estimate_value_bytes)
                            .unwrap_or(0)
                    }))
                };
                let dynamic_label_bytes = Self::saturating_sum((0..length).map(|index| {
                    let value = if typed_array {
                        None
                    } else {
                        object.properties.get(&index.to_string())
                    };
                    self.delegated_argument_label_ref(*object_id, index, value)
                        .map(Self::estimate_label_bytes)
                        .unwrap_or(0)
                }));
                (length, dynamic_value_bytes, dynamic_label_bytes)
            }
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "array-like object or null/undefined".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };

        let carrier_bytes = u64::try_from(length)
            .unwrap_or(u64::MAX)
            .saturating_mul((std::mem::size_of::<Value>() + std::mem::size_of::<Label>()) as u64)
            .saturating_add(dynamic_value_bytes)
            .saturating_add(dynamic_label_bytes);
        self.apply_memory_component_delta(0, carrier_bytes)?;

        let extracted = (|| {
            let mut values = Vec::with_capacity(length);
            let mut labels = Vec::with_capacity(length);
            match value {
                Value::Undefined | Value::Null => {}
                Value::Object(object_id) => {
                    for element_index in 0..length {
                        let value = self
                            .array_index_value(object_id, element_index)?
                            .unwrap_or(Value::Undefined);
                        labels.push(
                            self.delegated_argument_label_ref(
                                object_id,
                                element_index,
                                Some(&value),
                            )
                            .cloned()
                            .unwrap_or(Label::Public),
                        );
                        values.push(value);
                    }
                }
                other => {
                    return Err(InterpreterError::InternalError {
                        details: format!(
                            "delegated argument-list shape changed after validation: {}",
                            other.type_name()
                        ),
                    });
                }
            }
            Ok::<_, InterpreterError>((values, labels))
        })();

        match extracted {
            Ok((values, labels)) => {
                let actual_carrier_bytes = Self::estimate_value_vec_bytes(&values)
                    .saturating_add(Self::estimate_label_vec_bytes(&labels));
                if actual_carrier_bytes != carrier_bytes {
                    drop(values);
                    drop(labels);
                    self.estimated_memory_bytes =
                        self.estimated_memory_bytes.saturating_sub(carrier_bytes);
                    return Err(InterpreterError::InternalError {
                        details: format!(
                            "delegated argument carrier estimate drifted: reserved {carrier_bytes}, actual {actual_carrier_bytes}"
                        ),
                    });
                }
                Ok(DelegatedHostcallArguments {
                    values,
                    labels,
                    carrier_bytes,
                })
            }
            Err(error) => {
                self.estimated_memory_bytes =
                    self.estimated_memory_bytes.saturating_sub(carrier_bytes);
                Err(error)
            }
        }
    }

    pub(super) fn delegated_argument_label_ref<'a>(
        &'a self,
        arguments_list: ObjectId,
        element_index: usize,
        value: Option<&Value>,
    ) -> Option<&'a Label> {
        let property_key = JsString::from(element_index.to_string());
        let mut winner = self.heap.get(arguments_list.0 as usize).and_then(|object| {
            object
                .property_labels()
                .and_then(|labels| labels.get_exact(&property_key))
        });
        if let Some(candidate) = self.binary_storage_label_ref(arguments_list)
            && winner.is_none_or(|current| candidate > current)
        {
            winner = Some(candidate);
        }
        if let Some(candidate) = value.and_then(|value| self.dynamic_argument_label_ref(value))
            && winner.is_none_or(|current| candidate > current)
        {
            winner = Some(candidate);
        }
        winner
    }

    /// Borrow the dominant label reachable through a value without allocating
    /// a temporary `Custom` label. Delegation preflight uses this to reserve
    /// the exact carrier before the one clone retained in the scratch frame.
    ///
    /// Guest code can construct an arbitrarily deep graph without recursive
    /// guest calls. Walk it iteratively so a builtin's IFC preflight cannot
    /// exhaust the native stack. Mark objects when scheduling them: cycles
    /// and shared children then require at most one pending entry per object.
    pub(super) fn process_dynamic_value_label_ref<'a>(
        &'a self,
        value: &Value,
        visited: &mut BTreeSet<ObjectId>,
    ) -> Option<&'a Label> {
        let Value::Object(object_id) = value else {
            return None;
        };
        if !visited.insert(*object_id) {
            return None;
        }
        // Keep the next object inline: leaves and single-child chains do not
        // need a separate worklist allocation in this hot preflight path.
        let mut next = Some(*object_id);
        let mut pending = Vec::new();
        let mut winner = None;
        while let Some(object_id) = next.take().or_else(|| pending.pop()) {
            for candidate in self
                .object_mutation_labels
                .get(&object_id)
                .into_iter()
                .chain(self.binary_storage_label_ref(object_id))
                .chain(
                    self.crypto_objects
                        .get(&object_id)
                        .map(CryptoObjectState::lifecycle_label),
                )
            {
                if winner.is_none_or(|current| candidate > current) {
                    winner = Some(candidate);
                }
            }
            if let Some(object) = self.heap.get(object_id.0 as usize) {
                // A view exposes its backing through an inherited accessor,
                // which need not appear in its own data properties. The byte
                // label above does not cover mutations or children of the
                // backing object. Visit it once, including across alias cycles.
                if (object.typed_array.is_some() || object.data_view.is_some())
                    && let Some(backing) = self.array_buffer_id_for_object(object_id)
                    && visited.insert(backing)
                {
                    pending.extend(next.replace(backing));
                }
                if let Some(metadata) = self
                    .crypto_objects
                    .get(&object_id)
                    .and_then(CryptoObjectState::web_crypto_metadata)
                {
                    for child in metadata {
                        if visited.insert(child) {
                            pending.extend(next.replace(child));
                        }
                    }
                }
                // The largest label wins whatever the order (bd-9vouw.333).
                // Visit exact-only (lone-surrogate) string keys too so a child
                // stored under an unpaired surrogate cannot hide taint.
                for property in object.properties.all_data_values() {
                    if let Value::Object(child_id) = property
                        && visited.insert(*child_id)
                    {
                        pending.extend(next.replace(*child_id));
                    }
                }
                if let Some(slots) = object.host_slots() {
                    if let Some(candidate) = slots.dynamic_value_label()
                        && winner.is_none_or(|current| candidate > current)
                    {
                        winner = Some(candidate);
                    }
                    let mut visit_child = |child_id: ObjectId| {
                        if visited.insert(child_id) {
                            pending.extend(next.replace(child_id));
                        }
                    };
                    match slots {
                        HostObjectSlots::LegacyClientRequest(req) => {
                            visit_child(req.headers);
                            if let Value::Object(cb_id) = req.response_cb {
                                visit_child(cb_id);
                            }
                        }
                        HostObjectSlots::IntlResolved(resolved_id) => {
                            visit_child(*resolved_id);
                        }
                        HostObjectSlots::FetchResponse(response) => {
                            visit_child(response.headers);
                            if let Some(stream) = response.body_stream {
                                visit_child(stream);
                            }
                            if let Some(signal) = response.signal {
                                visit_child(signal);
                            }
                        }
                        HostObjectSlots::FetchRequest(request) => {
                            visit_child(request.headers);
                            visit_child(request.signal);
                            if let Some(stream) = request.body_stream {
                                visit_child(stream);
                            }
                        }
                        HostObjectSlots::FetchHeadersIterator(iterator) => {
                            visit_child(iterator.headers);
                        }
                        HostObjectSlots::TimersPromisesInterval(interval) => {
                            if let Value::Object(value_id) = interval.value {
                                visit_child(value_id);
                            }
                        }
                        HostObjectSlots::DisposableStack(stack) => {
                            for child in stack.values() {
                                if let Value::Object(child_id) = *child {
                                    visit_child(child_id);
                                }
                            }
                        }
                        HostObjectSlots::IteratorHelper(helper) => {
                            for child in [
                                &helper.iterated,
                                &helper.next,
                                &helper.callback,
                                &helper.inner,
                                &helper.inner_next,
                            ] {
                                if let Value::Object(child_id) = *child {
                                    visit_child(child_id);
                                }
                            }
                        }
                        HostObjectSlots::RegExpStringIterator(rsi) => {
                            if let Value::Object(re_id) = rsi.regexp {
                                visit_child(re_id);
                            }
                        }
                        HostObjectSlots::EventTarget(target) => {
                            if let Some(listeners) = target.listeners {
                                visit_child(listeners);
                            }
                        }
                        HostObjectSlots::Event(event) => {
                            for child in [&event.target, &event.current_target] {
                                if let Value::Object(child_id) = *child {
                                    visit_child(child_id);
                                }
                            }
                            if let Some(Value::Object(detail_id)) = event.detail {
                                visit_child(detail_id);
                            }
                        }
                        HostObjectSlots::AbortController(signal) => {
                            visit_child(*signal);
                        }
                        HostObjectSlots::AbortSignal(signal) => {
                            if let Some(listeners) = signal.listeners {
                                visit_child(listeners);
                            }
                            if let Value::Object(reason_id) = signal.reason {
                                visit_child(reason_id);
                            }
                            if let Some(algorithms) = signal.algorithms {
                                visit_child(algorithms);
                            }
                            if let Some(dependents) = signal.dependents {
                                visit_child(dependents);
                            }
                            if let Some(sources) = signal.sources {
                                visit_child(sources);
                            }
                        }
                        HostObjectSlots::TextDecoder(_)
                        | HostObjectSlots::FetchHeaders(_)
                        | HostObjectSlots::FsEntryKind(_)
                        | HostObjectSlots::TimerHandle(_)
                        // Recovering identity does not inspect captured
                        // environments or an exotic object's runtime state.
                        | HostObjectSlots::CallableIdentity(_)
                        | HostObjectSlots::ExoticIdentity(_)
                        | HostObjectSlots::CallSites(_) => {}
                    }
                }
            }
        }
        winner
    }

    pub(super) fn release_delegated_hostcall_arguments(
        &mut self,
        arguments: DelegatedHostcallArguments,
    ) {
        let carrier_bytes = arguments.carrier_bytes;
        drop(arguments);
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(carrier_bytes);
    }

    /// Collect an IR rest/slice suffix without first materializing the whole
    /// source. Every indexed Get observes accessors/prototypes, and every
    /// append goes through the same bounded allocation path as spread.
    pub(super) fn slice_array_suffix(
        &mut self,
        module: Option<&Ir3Module>,
        array: Value,
        start: Value,
    ) -> Result<Value, InterpreterError> {
        let Value::Object(array_id) = array else {
            return Err(InterpreterError::TypeError {
                expected: "array object".to_string(),
                got: array.type_name().to_string(),
            });
        };
        let length = self.array_like_length(array_id)?;
        let start = match start {
            Value::Undefined | Value::Null | Value::Bool(false) => 0,
            Value::Bool(true) => 1usize.min(length),
            Value::Int(index) if index < 0 => {
                usize::try_from((length as i64).saturating_add(index).max(0)).unwrap_or(0)
            }
            Value::Int(index) => usize::try_from(index).unwrap_or(usize::MAX).min(length),
            Value::Float(value) => {
                let index = value.inner().trunc();
                if index.is_nan() {
                    0
                } else if index < 0.0 {
                    ((length as f64) + index).max(0.0) as usize
                } else {
                    (index as usize).min(length)
                }
            }
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "integer-compatible array slice start".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };
        let result = self.alloc_array_from_values(&[])?;
        let mut next_index = 0;
        for index in start..length {
            let value = self.proxy_aware_get_property(
                module,
                array_id,
                &index.to_string(),
                Value::Object(array_id),
                0,
            )?;
            self.append_spread_array_element(result, &mut next_index, value)?;
        }
        self.set_object_property(
            result,
            "length".to_string(),
            Value::Int(i64::from(next_index)),
        )?;
        Ok(Value::Object(result))
    }

    pub(super) fn array_prototype_iterator(
        &mut self,
        args: RegRange,
        kind: &'static str,
    ) -> Result<Value, InterpreterError> {
        let receiver = if args.count > 0 {
            self.read_reg(args.start)?
        } else {
            Value::Undefined
        };
        self.array_prototype_iterator_for_receiver(receiver, kind)
    }

    /// The IFC label that calling the intrinsic `Array.prototype[Symbol.iterator]`
    /// (`ArrayValues`) on `object_id` through
    /// `invoke_inline_method_call_with_argument_label` returns (bd-9vouw.70).
    ///
    /// That isolated call runs under one context label: the inherited callback
    /// context where it dominates `argument_label`, else `argument_label`.
    /// Register writes take the context where it dominates, and
    /// `finish_builtin_dispatch` labels the result with the receiver register's
    /// label joined with the receiver's state labels and the builtin's own
    /// result label, which `array_prototype_iterator_for_receiver` never sets.
    /// Labels are totally ordered and join is their maximum, so the isolated
    /// call's label is the join of those.
    pub(super) fn intrinsic_array_values_label(
        &mut self,
        object_id: ObjectId,
        argument_label: Option<Label>,
    ) -> Label {
        let context = match (
            self.active_inline_callback_context_label.as_ref(),
            argument_label,
        ) {
            (Some(inherited), Some(argument)) if *inherited < argument => argument,
            (Some(inherited), _) => inherited.clone(),
            (None, argument) => argument.unwrap_or(Label::Public),
        };
        self.mark_inline_callback_started();
        context
            .join(&self.binary_storage_label(object_id))
            .join(&self.stream_state_label(object_id))
            .join(&self.url_state_label(object_id))
            .join(&self.cluster_state_label(object_id))
    }

    pub(super) fn array_prototype_iterator_for_receiver(
        &mut self,
        receiver: Value,
        kind: &'static str,
    ) -> Result<Value, InterpreterError> {
        // ToObject(this value) (ES2020 22.1.3.4, 22.1.3.14, 22.1.3.30 step
        // 1): an undefined or null receiver is a TypeError, not an empty
        // iterator. Creation performs no length or indexed property reads.
        if matches!(receiver, Value::Undefined | Value::Null) {
            return Err(self.throw_js_error(
                "TypeError",
                format!("Array.prototype.{kind} called on null or undefined"),
            ));
        }
        let receiver = if receiver.is_object_like() {
            receiver
        } else {
            Value::Object(self.alloc_primitive_wrapper(receiver)?)
        };
        let array_id = match &receiver {
            Value::Object(object_id) => Some(*object_id),
            _ => None,
        };
        let projection = match kind {
            "entries" => RuntimeTypedArrayIteratorKind::Entries,
            "keys" => RuntimeTypedArrayIteratorKind::Keys,
            "values" => RuntimeTypedArrayIteratorKind::Values,
            _ => {
                return Err(InterpreterError::TypeError {
                    expected: "array iterator kind".to_string(),
                    got: kind.to_string(),
                });
            }
        };

        let trace_index = self.start_iteration_trace(IterationKind::ForOf, || {
            format!(
                "array_iterator:{kind}|{}",
                array_id
                    .map(|id| id.0.to_string())
                    .unwrap_or_else(|| format!("{}|{}", receiver.type_name(), receiver))
            )
        });
        if self.iteration_traced(trace_index) {
            let iterable_ref = self.iteration_ref_for_value(&receiver);
            self.record_iteration_event(trace_index, |record_id, step_index| {
                make_get_iterator_event(
                    record_id,
                    step_index,
                    IteratorSymbolKind::Iterator,
                    iterable_ref,
                )
            });
        }
        let handle =
            self.alloc_iterator(RuntimeIteratorState::ForOf(Box::new(RuntimeForOfState {
                values: Vec::new(),
                next_index: 0,
                array: Some(RuntimeArrayIterator {
                    receiver,
                    kind: projection,
                }),
                typed_array: None,
                collection: None,
                is_string: false,
                iterator_receiver: None,
                next_method: None,
                timers_interval: None,
                done: false,
                closed: false,
                return_called: false,
                trace_index,
            })))?;
        Ok(Value::Iterator(handle))
    }

    pub(super) fn canonical_array_index_key(key: &str) -> Option<u32> {
        canonical_array_index(key)
    }

    pub(super) fn canonical_array_index_property(key: &str, length: usize) -> Option<usize> {
        let index = Self::canonical_array_index_key(key)?;
        let index = usize::try_from(index).ok()?;
        (index < length).then_some(index)
    }

    pub(super) fn normalize_array_length_assignment(
        value: &Value,
    ) -> Result<i64, InterpreterError> {
        let number = match value {
            Value::Int(n) => Some(*n as f64),
            Value::Float(f) => Some(f.inner()),
            Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Value::Null => Some(0.0),
            // StringToNumber: "0x0B" is 11, "1e1" 10, "" 0 (bd-9vouw.279).
            Value::Str(s) => Some(primitive_conversion::string_number(s)),
            _ => None,
        };

        let Some(number) = number else {
            return Err(InterpreterError::RangeError {
                message: "Invalid array length".to_string(),
            });
        };
        if !number.is_finite() || number < 0.0 || number > u32::MAX as f64 || number.fract() != 0.0
        {
            return Err(InterpreterError::RangeError {
                message: "Invalid array length".to_string(),
            });
        }

        Ok(number as u32 as i64)
    }

    /// Return the indexed own-property keys that an Array `length` write must
    /// delete. A valid write that strictly grows a *trusted dense* length cannot
    /// truncate an index, so avoid enumerating the entire property carrier on
    /// that common path. The dense-length cache is invalidated by public sparse
    /// or named writes; requiring it to agree with the visible length keeps a
    /// low-level caller from using the shortcut after constructing an index
    /// above that length. Equality remains conservative because the low-level
    /// public setter may place an index exactly at the recorded length without
    /// growing it. For all other writes use actual storage, independent of
    /// both length hints. Packed elements occupy the contiguous logical
    /// indices 0..dense_elems_len even after shifts. Sparse storage seeks
    /// the first possible deletion in the numeric index store.
    pub(super) fn array_length_truncation_keys(
        object: &HeapObject,
        new_length: i64,
    ) -> Option<Vec<String>> {
        if let Some(current_length) = object.properties.get_ordinary_int("length")
            && current_length >= 0
            && new_length > current_length
            && u32::try_from(current_length)
                .is_ok_and(|length| object.cached_dense_length == Some(length))
        {
            return None;
        }

        let first = u32::try_from(new_length).unwrap_or(u32::MAX);
        Some(object.properties.index_keys_from(first))
    }

    /// A class private name reaches a function only through its captured
    /// `#x` binding, which the callback mini-interpreters never load, so a
    /// private member access there is an engine fault, not guest behavior.
    pub(super) fn reject_private_name_in_simple_callback(
        &self,
        key: &Value,
    ) -> Result<(), InterpreterError> {
        match self.class_private_name_key(key) {
            Some(_) => Err(InterpreterError::InternalError {
                details: "private member access in a callback mini-interpreter".to_string(),
            }),
            None => Ok(()),
        }
    }

    /// A property read in the reducer mini-interpreter, keeping dynamic
    /// string identity exact and honoring the legacy-hook boundary.
    ///
    /// An object is read with the GetProperty instruction's [[Get]]
    /// (bd-9vouw.175): an inherited member, a getter (called with the object
    /// as its receiver) and a Proxy trap, not only an own data property, which
    /// used to give `undefined` or the accessor itself. The stored property
    /// label joins the enclosing HostCall's result label.
    pub(super) fn simple_callback_get_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_value: Value,
        key_value: &Value,
    ) -> Result<Value, InterpreterError> {
        self.reject_private_name_in_simple_callback(key_value)?;
        let key = self.executable_property_key_from_value(key_value);
        self.preflight_legacy_property_key_for_hook(&key)?;
        match object_value {
            Value::Object(object_id) => {
                if key.as_str() == Some("__proto__") && self.proto_key_reaches_accessor(object_id) {
                    let link = self.ordinary_get_prototype_of(object_id)?;
                    let prototype = self.prototype_value_for_link(module, link);
                    return Ok(self.report_prototype_read(prototype));
                }
                self.iterator_protocol_property(module, object_id, &key, Value::Object(object_id))
            }
            exotic if Self::has_exotic_backing_object(&exotic) => {
                self.iterator_protocol_value_property(module, exotic, &key)
            }
            Value::Str(text) => Ok(key.as_str().map_or(Value::Undefined, |key| {
                Self::string_property_value(&text, key)
            })),
            Value::Int(_) | Value::Float(_) => Ok(key
                .as_str()
                .map_or(Value::Undefined, Self::number_property_value)),
            Value::BigInt(_) => Ok(key
                .as_str()
                .map_or(Value::Undefined, Self::bigint_property_value)),
            Value::Bool(_) => Ok(key
                .as_str()
                .and_then(Self::boolean_prototype_method)
                .unwrap_or(Value::Undefined)),
            Value::BuiltinFunction(builtin) => {
                let Some(property_object) = Self::builtin_function_property_object(&builtin) else {
                    return Ok(Value::Undefined);
                };
                self.iterator_protocol_property(
                    module,
                    property_object,
                    &key,
                    Value::BuiltinFunction(builtin),
                )
            }
            other => Err(InterpreterError::TypeError {
                expected: "object".to_string(),
                got: other.type_name().to_string(),
            }),
        }
    }

    /// Call a reducer. The accumulator and the element come with their labels,
    /// and what it returns is given back with its own.
    pub(super) fn invoke_simple_reduce_callback(
        &mut self,
        module: Option<&Ir3Module>,
        callback: &Value,
        accumulator: (Value, Label),
        current_value: (Value, Label),
        element_index: usize,
        array_id: ObjectId,
    ) -> Result<(Value, Label), InterpreterError> {
        let previous_callback_temporary_bytes = self.simple_callback_temporary_bytes;
        let result = self.invoke_simple_reduce_callback_inner(
            module,
            callback,
            accumulator,
            current_value,
            element_index,
            array_id,
        );
        self.simple_callback_temporary_bytes = previous_callback_temporary_bytes;
        result
    }

    /// Whether every instruction reachable from `entry` (following jumps to a
    /// return, throw or halt) is one the reducer mini-lane below executes.
    pub(super) fn simple_reduce_lane_supports(module: &Ir3Module, entry: usize) -> bool {
        const MAX_SCANNED_INSTRUCTIONS: usize = 4096;
        let mut pending = vec![entry];
        let mut visited = BTreeSet::new();
        while let Some(ip) = pending.pop() {
            if !visited.insert(ip) {
                continue;
            }
            if visited.len() > MAX_SCANNED_INSTRUCTIONS {
                return false;
            }
            let Some(instruction) = module.instructions.get(ip) else {
                return false;
            };
            // The fourth reducer argument is always an object. Its reads
            // require canonical coercion and identity/label transport even
            // when the accumulator and current element are primitives.
            // Reject reads conservatively, including after an overwrite;
            // checking before execution avoids replaying callback work.
            let reads_array_argument = match instruction {
                Ir3Instruction::Move { src, .. }
                | Ir3Instruction::Inc { src, .. }
                | Ir3Instruction::Dec { src, .. } => *src == 3,
                Ir3Instruction::Add { lhs, rhs, .. }
                | Ir3Instruction::Sub { lhs, rhs, .. }
                | Ir3Instruction::Mul { lhs, rhs, .. }
                | Ir3Instruction::Div { lhs, rhs, .. } => *lhs == 3 || *rhs == 3,
                Ir3Instruction::JumpIf { cond, .. } | Ir3Instruction::JumpIfNot { cond, .. } => {
                    *cond == 3
                }
                Ir3Instruction::Return { value } | Ir3Instruction::Throw { value } => *value == 3,
                _ => false,
            };
            if reads_array_argument {
                return false;
            }
            match instruction {
                Ir3Instruction::Return { .. }
                | Ir3Instruction::ReturnUndefined
                | Ir3Instruction::Halt
                | Ir3Instruction::Throw { .. } => {}
                Ir3Instruction::Jump { target } => pending.push(*target as usize),
                Ir3Instruction::JumpIf { target, .. }
                | Ir3Instruction::JumpIfNot { target, .. } => {
                    pending.push(*target as usize);
                    pending.push(ip + 1);
                }
                Ir3Instruction::LoadInt { .. }
                | Ir3Instruction::LoadFloat { .. }
                | Ir3Instruction::LoadStr { .. }
                | Ir3Instruction::LoadBool { .. }
                | Ir3Instruction::LoadNull { .. }
                | Ir3Instruction::LoadUndefined { .. }
                | Ir3Instruction::LoadBigInt { .. }
                | Ir3Instruction::LoadNewTarget { .. }
                | Ir3Instruction::Move { .. }
                | Ir3Instruction::Add { .. }
                | Ir3Instruction::Sub { .. }
                | Ir3Instruction::Inc { .. }
                | Ir3Instruction::Dec { .. }
                | Ir3Instruction::Mul { .. }
                | Ir3Instruction::Div { .. } => pending.push(ip + 1),
                // Heap/name access needs canonical live property, cell,
                // callback and abrupt-label transport.
                // A property write takes the ordinary path (bd-9vouw.175):
                // [[Set]] calls setters and Proxy traps, refuses read-only and
                // non-extensible targets per the write's strictness, and joins
                // the object's mutation label. The mini-lane wrote raw data.
                _ => return false,
            }
        }
        true
    }

    pub(super) fn invoke_simple_reduce_callback_inner(
        &mut self,
        module: Option<&Ir3Module>,
        callback: &Value,
        (accumulator, accumulator_label): (Value, Label),
        (current_value, element_label): (Value, Label),
        element_index: usize,
        array_id: ObjectId,
    ) -> Result<(Value, Label), InterpreterError> {
        let module = module.ok_or_else(|| InterpreterError::TypeError {
            expected: "module-backed reducer callback".to_string(),
            got: "Array.prototype.reduce called without module context".to_string(),
        })?;
        let element_index =
            i64::try_from(element_index).map_err(|_| InterpreterError::TypeError {
                expected: "array reducer callback index within i64".to_string(),
                got: element_index.to_string(),
            })?;
        let function_index = match callback {
            Value::Function(index) => *index,
            Value::Closure(_)
            | Value::GeneratorFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncGeneratorFunction(_)
            | Value::BuiltinFunction(_) => {
                // A closure's function index belongs to its defining module,
                // and its captures/realm may differ from the reducer caller.
                // The canonical boundary restores that execution provenance
                // and the activation semantics of generators/async functions.
                return self.invoke_labeled_reduce_callback(
                    Some(module),
                    callback.clone(),
                    Value::Undefined,
                    [
                        accumulator,
                        current_value,
                        Value::Int(element_index),
                        Value::Object(array_id),
                    ],
                    [accumulator_label, element_label],
                );
            }
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "function".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };
        let function = module.function_table.get(function_index as usize).ok_or(
            InterpreterError::FunctionNotFound {
                index: function_index,
                table_size: module.function_table.len() as u32,
            },
        )?;
        if function.is_generator
            || function.rest_param_index.is_some()
            || accumulator.is_object_like()
            || current_value.is_object_like()
            || !Self::simple_reduce_lane_supports(module, function.entry as usize)
        {
            // Select the canonical callback before execution, so heap/name
            // access, coercion and user effects are never replayed.
            return self.invoke_labeled_reduce_callback(
                Some(module),
                callback.clone(),
                Value::Undefined,
                [
                    accumulator,
                    current_value,
                    Value::Int(element_index),
                    Value::Object(array_id),
                ],
                [accumulator_label, element_label],
            );
        }
        let operands = accumulator_label.join(&element_label);
        let previous_callback_temporary_bytes = self.simple_callback_temporary_bytes;
        let register_count = self.config.max_registers as usize;
        let register_carrier_bytes = u64::try_from(register_count)
            .unwrap_or(u64::MAX)
            .saturating_mul(u64::try_from(std::mem::size_of::<Value>()).unwrap_or(u64::MAX));
        self.check_temporary_memory_budget(register_carrier_bytes)?;
        self.simple_callback_temporary_bytes = self
            .simple_callback_temporary_bytes
            .saturating_add(register_carrier_bytes);
        let mut local_registers = self.take_simple_callback_registers(register_count);
        let outcome = (|| -> Result<Value, InterpreterError> {
            Self::write_local_register(&mut local_registers, 0, accumulator)?;
            Self::write_local_register(&mut local_registers, 1, current_value)?;
            Self::write_local_register(&mut local_registers, 2, Value::Int(element_index))?;
            Self::write_local_register(&mut local_registers, 3, Value::Object(array_id))?;

            let mut instruction_pointer = function.entry as usize;
            for _step in 0..self.config.instruction_budget {
                // Share the run's remaining budget and cancellation boundary;
                // a reducer must not receive a fresh allowance per element.
                self.json_charge_work()?;
                self.simple_callback_temporary_bytes = previous_callback_temporary_bytes
                    .saturating_add(Self::simple_callback_register_bytes(&local_registers));
                let instruction_ref = module.instructions.get(instruction_pointer).ok_or(
                    InterpreterError::InstructionOutOfBounds {
                        ip: instruction_pointer,
                        count: module.instructions.len(),
                    },
                )?;
                if let Ir3Instruction::LoadBigInt { value, .. } = instruction_ref {
                    self.check_temporary_memory_budget(
                        Self::bigint_literal_construction_peak_bytes(value),
                    )?;
                }
                let instruction = instruction_ref.clone();
                match instruction {
                    Ir3Instruction::LoadInt { dst, value } => {
                        Self::write_local_register(&mut local_registers, dst, Value::Int(value))?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::LoadBigInt { dst, value } => {
                        Self::write_local_register(
                            &mut local_registers,
                            dst,
                            Value::BigInt(Arc::from(value)),
                        )?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::LoadFloat { dst, bits } => {
                        Self::write_local_register(
                            &mut local_registers,
                            dst,
                            Value::Float(Float64::new(f64::from_bits(bits))),
                        )?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::LoadStr { dst, pool_index } => {
                        let value = module
                            .constant_pool
                            .get(pool_index as usize)
                            .cloned()
                            .ok_or(InterpreterError::StringPoolOutOfBounds {
                                index: pool_index,
                                pool_size: module.constant_pool.len() as u32,
                            })?;
                        Self::write_local_register(&mut local_registers, dst, Value::str(value))?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::LoadBool { dst, value } => {
                        Self::write_local_register(&mut local_registers, dst, Value::Bool(value))?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::LoadNull { dst } => {
                        Self::write_local_register(&mut local_registers, dst, Value::Null)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::LoadUndefined { dst } => {
                        Self::write_local_register(&mut local_registers, dst, Value::Undefined)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::LoadName {
                        dst,
                        name_pool_index,
                        allow_missing,
                    } => {
                        let name = Self::scoped_constant_name(module, name_pool_index);
                        let value = match self.load_runtime_name(name.as_ref(), false) {
                            // This lane runs no guest code: a data property of the
                            // global object only, as its GetProperty reads.
                            Err(InterpreterError::UndefinedBinding { .. }) => {
                                match self.global_object_data_property(name.as_ref()) {
                                    Some(value) => value,
                                    None if allow_missing => Value::Undefined,
                                    None => {
                                        return Err(InterpreterError::UndefinedBinding {
                                            name: name.into_owned(),
                                        });
                                    }
                                }
                            }
                            loaded => loaded?,
                        };
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::ResolveNameStatus {
                        dst,
                        name_pool_index,
                    } => {
                        let name = Self::scoped_constant_name(module, name_pool_index);
                        let reference_token = self.capture_runtime_name_reference(name.as_ref())?;
                        Self::write_local_register(
                            &mut local_registers,
                            dst,
                            Value::Int(i64::from(reference_token)),
                        )?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::PutName {
                        src,
                        name_pool_index,
                        strict,
                    } => {
                        let name = Self::scoped_constant_name(module, name_pool_index);
                        let value = Self::read_local_register(&local_registers, src)?;
                        self.put_runtime_name(name.as_ref(), value, strict)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::PutNameWithStatus {
                        src,
                        status,
                        name_pool_index,
                        strict,
                    } => {
                        let name = Self::scoped_constant_name(module, name_pool_index);
                        let value = Self::read_local_register(&local_registers, src)?;
                        let reference_token = Self::runtime_name_reference_token(
                            Self::read_local_register(&local_registers, status)?,
                        )?;
                        self.put_runtime_name_with_status(
                            name.as_ref(),
                            value,
                            strict,
                            reference_token,
                        )?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::LoadNewTarget { dst } => {
                        Self::write_local_register(&mut local_registers, dst, Value::Undefined)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::Move { dst, src } => {
                        let value = Self::read_local_register(&local_registers, src)?;
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::Add { dst, lhs, rhs } => {
                        let left = Self::read_local_register(&local_registers, lhs)?;
                        let right = Self::read_local_register(&local_registers, rhs)?;
                        let value = self.eval_add_values(Some(module), &left, &right)?;
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::Sub { dst, lhs, rhs } => {
                        let left = Self::read_local_register(&local_registers, lhs)?;
                        let right = Self::read_local_register(&local_registers, rhs)?;
                        let value = Self::eval_arith_values(&left, &right, "sub")?;
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::Inc { dst, src } | Ir3Instruction::Dec { dst, src } => {
                        let delta = if matches!(instruction_ref, Ir3Instruction::Inc { .. }) {
                            1
                        } else {
                            -1
                        };
                        let value = Self::read_local_register(&local_registers, src)?;
                        let value = Self::step_numeric(&value, delta)?;
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::Mul { dst, lhs, rhs } => {
                        let left = Self::read_local_register(&local_registers, lhs)?;
                        let right = Self::read_local_register(&local_registers, rhs)?;
                        let value = Self::eval_arith_values(&left, &right, "mul")?;
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::Div { dst, lhs, rhs } => {
                        let left = Self::read_local_register(&local_registers, lhs)?;
                        let right = Self::read_local_register(&local_registers, rhs)?;
                        let value = Self::eval_div_values(&left, &right)?;
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::GetProperty { obj, key, dst } => {
                        let object_value = Self::read_local_register(&local_registers, obj)?;
                        let key_value = Self::read_local_register(&local_registers, key)?;
                        let value = self.simple_callback_get_property(
                            Some(module),
                            object_value,
                            &key_value,
                        )?;
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::GetPropertyStatic {
                        obj,
                        key_pool_index,
                        dst,
                    } => {
                        let object_value = Self::read_local_register(&local_registers, obj)?;
                        let key_str = module
                            .constant_pool
                            .get(key_pool_index as usize)
                            .cloned()
                            .ok_or(InterpreterError::StringPoolOutOfBounds {
                                index: key_pool_index,
                                pool_size: module.constant_pool.len() as u32,
                            })?;
                        let key_value = Value::str(key_str);
                        let value = self.simple_callback_get_property(
                            Some(module),
                            object_value,
                            &key_value,
                        )?;
                        Self::write_local_register(&mut local_registers, dst, value)?;
                        instruction_pointer += 1;
                    }
                    Ir3Instruction::Jump { target } => {
                        instruction_pointer = target as usize;
                    }
                    Ir3Instruction::JumpIf { cond, target } => {
                        self.raise_run_label(&operands)?;
                        let value = Self::read_local_register(&local_registers, cond)?;
                        if value.is_truthy() {
                            instruction_pointer = target as usize;
                        } else {
                            instruction_pointer += 1;
                        }
                    }
                    Ir3Instruction::JumpIfNot { cond, target } => {
                        self.raise_run_label(&operands)?;
                        let value = Self::read_local_register(&local_registers, cond)?;
                        if !value.is_truthy() {
                            instruction_pointer = target as usize;
                        } else {
                            instruction_pointer += 1;
                        }
                    }
                    Ir3Instruction::Return { value } => {
                        return Self::read_local_register(&local_registers, value);
                    }
                    Ir3Instruction::ReturnUndefined => {
                        return Ok(Value::Undefined);
                    }
                    Ir3Instruction::Halt => {
                        return Ok(Value::Undefined);
                    }
                    Ir3Instruction::Throw { value } => {
                        // bd-8enww.4.8: preserve the callback's explicitly-thrown
                        // value so an enclosing `try`/`catch` binds the ORIGINAL
                        // value verbatim, instead of the wrapped "unsupported
                        // instruction" TypeError this `match` used to surface via its
                        // `other` arm (which the caller then re-boxed into a generic
                        // Error object — the `[object …]` symptom of this bug).
                        //
                        // Mirror the modern `Throw` arm: arm `pending_exception` with
                        // the value and surface an `UncaughtException`. The `Call` /
                        // `CallMethod` builtin dispatch that ran this reducer then
                        // routes it through `route_isolated_explicit_throw` into the
                        // caller's catch frames, re-raising the preserved value. This
                        // pure mini-lane's inputs are bounded by the reduction's
                        // live observation context and the labels of the two
                        // operands.
                        let thrown = Self::read_local_register(&local_registers, value)?;
                        let label = self.json_parse_context_label()?.join(&operands);
                        self.replace_pending_abrupt_slots(Some((thrown.clone(), label)), None)?;
                        return Err(InterpreterError::UncaughtException {
                            value: self.uncaught_exception_description(&thrown),
                        });
                    }
                    other => {
                        return Err(InterpreterError::TypeError {
                            expected: "simple synchronous reducer callback".to_string(),
                            got: format!("unsupported reducer instruction {other:?}"),
                        });
                    }
                }
            }

            Err(InterpreterError::BudgetExhausted {
                executed: self.config.instruction_budget,
                budget: self.config.instruction_budget,
            })
        })();
        self.return_simple_callback_registers(local_registers);
        // This lane computes with its two operands and does nothing else. That
        // it failed can depend on them too.
        if outcome.is_err() {
            self.raise_run_label(&operands)?;
        }
        outcome.map(|value| (value, operands))
    }

    /// The reducer lane's register file: the pooled one when it has
    /// `register_count` slots (all `Undefined`), else a new one.
    pub(super) fn take_simple_callback_registers(
        &mut self,
        register_count: usize,
    ) -> SimpleCallbackRegisters {
        let mut values = std::mem::take(&mut self.simple_callback_register_pool);
        if values.len() != register_count {
            values = vec![Value::Undefined; register_count];
        }
        SimpleCallbackRegisters {
            values,
            value_bytes: 0,
            high_water: 0,
        }
    }

    /// Reset the written prefix and keep the file for the next callback.
    pub(super) fn return_simple_callback_registers(
        &mut self,
        mut registers: SimpleCallbackRegisters,
    ) {
        for value in &mut registers.values[..registers.high_water] {
            *value = Value::Undefined;
        }
        self.simple_callback_register_pool = registers.values;
    }

    pub(super) fn invoke_inline_method_call(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        let (value, label) = self.invoke_inline_method_call_with_argument_label(
            module, callee, receiver, arguments, None,
        )?;
        self.join_pending_array_result_label(&label)?;
        Ok(value)
    }

    pub(super) fn mark_inline_callback_started(&mut self) {
        if let Some(started) = self.inline_callback_start_probes.last_mut() {
            *started = true;
        }
    }

    pub(super) fn invoke_inline_method_call_tracking_callback_start(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        argument_label: Option<Label>,
    ) -> (Result<(Value, Label), InterpreterError>, bool) {
        self.inline_callback_start_probes.push(false);
        let result = self.invoke_inline_method_call_with_argument_label(
            module,
            callee,
            receiver,
            arguments,
            argument_label,
        );
        let callback_started = self
            .inline_callback_start_probes
            .pop()
            .expect("isolated callback start probe remained balanced");
        if self.inline_callback_start_probes.is_empty() {
            // The probe stack is execution-transient. Drop its allocation at
            // the outer boundary so repeated callbacks do not create hidden
            // resident memory outside the interpreter accounting model.
            self.inline_callback_start_probes = Vec::new();
        }
        (result, callback_started)
    }

    /// Validate every fallible, tracked allocation needed to enter an isolated
    /// inline callback without cloning or mutating interpreter state. Callers
    /// that publish an externally visible in-flight state can use this before
    /// committing that transition, then invoke through the checked path below.
    pub(super) fn preflight_inline_method_call_with_argument_label(
        &self,
        module: Option<&Ir3Module>,
        callee: &Value,
        argument_count: usize,
        argument_label: Option<&Label>,
    ) -> Result<(), InterpreterError> {
        self.preflight_inline_method_call_with_labels(
            module,
            callee,
            argument_count,
            argument_label,
            None,
            0,
        )
        .map(|_| ())
    }

    pub(super) fn preflight_inline_method_call_with_argument_label_and_temporary(
        &self,
        module: Option<&Ir3Module>,
        callee: &Value,
        argument_count: usize,
        argument_label: Option<&Label>,
        additional_temporary_bytes: u64,
    ) -> Result<(), InterpreterError> {
        self.preflight_inline_method_call_with_labels(
            module,
            callee,
            argument_count,
            argument_label,
            None,
            additional_temporary_bytes,
        )
        .map(|_| ())
    }

    /// Return the admitted peak charge as well. A loop filling an intrinsic
    /// result can recheck the *same* boundary against its growing live heap.
    pub(super) fn preflight_inline_method_call_with_labels(
        &self,
        module: Option<&Ir3Module>,
        callee: &Value,
        argument_count: usize,
        argument_label: Option<&Label>,
        call_labels: Option<&IsolatedCallLabels>,
        additional_temporary_bytes: u64,
    ) -> Result<u64, InterpreterError> {
        let caller_module = module.ok_or_else(|| InterpreterError::TypeError {
            expected: "module-backed Function.prototype.call/apply dispatch".to_string(),
            got: "missing module context".to_string(),
        })?;
        // Preserve owner validation before admitting callback state even
        // though the borrowed call site no longer depends on program size.
        self.foreign_closure_module(callee, caller_module)?;
        self.check_module_reentrant_call_depth()?;
        let arg_count = u32::try_from(argument_count).map_err(|_| InterpreterError::TypeError {
            expected: "u32-bounded Function.prototype.call/apply argument count".to_string(),
            got: format!("{argument_count} arguments"),
        })?;
        // bd-9vouw.50: arguments past the register frame are staged out of
        // band, so only the list length is bounded.
        if arg_count > MAX_CALL_ARGUMENTS {
            return Err(InterpreterError::TypeError {
                expected: "Function.prototype.call/apply argument list within MAX_CALL_ARGUMENTS"
                    .to_string(),
                got: format!("{arg_count} arguments"),
            });
        }
        if let Some(IsolatedCallLabels {
            arguments: IsolatedArgumentLabels::Exact(argument_labels),
            ..
        }) = call_labels
            && argument_labels.len() != argument_count
        {
            return Err(InterpreterError::TypeError {
                expected: "one IFC label per isolated callback argument".to_string(),
                got: format!(
                    "{} labels for {argument_count} arguments",
                    argument_labels.len()
                ),
            });
        }

        let transient_execution_bytes = Self::isolated_call_site_bytes()
            .saturating_add(self.module_execution_snapshot_memory_bytes());
        let callback_context_label = match (
            self.active_inline_callback_context_label.as_ref(),
            argument_label,
        ) {
            (Some(inherited), Some(argument)) => Some(if inherited >= argument {
                inherited
            } else {
                argument
            }),
            (Some(inherited), None) => Some(inherited),
            (None, argument) => argument,
        };
        let callback_context_bytes = callback_context_label
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        let label_transport_bytes = call_labels
            .map(|labels| Self::isolated_call_label_transport_bytes(labels, argument_count))
            .unwrap_or(0);
        let charge = transient_execution_bytes
            .saturating_add(callback_context_bytes)
            .saturating_add(label_transport_bytes)
            .saturating_add(additional_temporary_bytes);
        self.check_temporary_memory_budget(charge)?;
        Ok(charge)
    }

    /// Invoke an isolated inline callback under one aggregate IFC context.
    /// EventEmitter supplies its emission label here; ordinary inline calls use
    /// `None` and retain their existing value-only behavior. The context is
    /// joined by register writes even after callee frame clearing, while the
    /// single snapshotted label avoids max-register Custom-label amplification.
    pub(super) fn invoke_inline_method_call_with_argument_label(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: impl AsRef<[Value]> + Into<Vec<Value>>,
        argument_label: Option<Label>,
    ) -> Result<(Value, Label), InterpreterError> {
        self.preflight_inline_method_call_with_argument_label(
            module,
            &callee,
            arguments.as_ref().len(),
            argument_label.as_ref(),
        )?;
        self.invoke_inline_method_call_with_argument_label_preflighted(
            module,
            callee,
            receiver,
            arguments,
            argument_label,
        )
    }

    pub(super) fn invoke_inline_method_call_with_labels(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        argument_label: Option<Label>,
        call_labels: IsolatedCallLabels,
    ) -> Result<(Value, Label), InterpreterError> {
        self.preflight_inline_method_call_with_labels(
            module,
            &callee,
            arguments.len(),
            argument_label.as_ref(),
            Some(&call_labels),
            0,
        )?;
        self.invoke_inline_method_call_with_labels_preflighted(
            module,
            callee,
            receiver,
            arguments,
            argument_label,
            Some(call_labels),
        )
    }

    /// `invoke_inline_method_call_with_labels` for the target of the current
    /// instruction itself (`CallbackResult::Forwarded`).
    pub(super) fn forward_inline_method_call(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        argument_label: Option<Label>,
        call_labels: IsolatedCallLabels,
    ) -> Result<(Value, Label), InterpreterError> {
        self.preflight_inline_method_call_with_labels(
            module,
            &callee,
            arguments.len(),
            argument_label.as_ref(),
            Some(&call_labels),
            0,
        )?;
        self.run_labeled_callback(
            module,
            callee,
            receiver,
            arguments,
            argument_label,
            Some(call_labels),
            CallbackResult::Forwarded,
        )
    }

    /// Run a callback whose result the caller treats as `result` says. Without
    /// it, the current instruction decides, and an event-loop job has none.
    pub(super) fn invoke_callback(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: impl AsRef<[Value]> + Into<Vec<Value>>,
        argument_label: Option<Label>,
        result: CallbackResult,
    ) -> Result<(Value, Label), InterpreterError> {
        self.preflight_inline_method_call_with_argument_label(
            module,
            &callee,
            arguments.as_ref().len(),
            argument_label.as_ref(),
        )?;
        self.invoke_callback_preflighted(
            module,
            callee,
            receiver,
            arguments,
            argument_label,
            result,
        )
    }

    /// Run a callback that is called whatever its labelled arguments hold. They
    /// keep their labels and nothing else gets one. Only for a caller whose
    /// decision to call, and how often, is public or counted in the run label
    /// (see `implicit_flow`). Any other caller uses `invoke_callback`.
    pub(super) fn invoke_callback_with_labels(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        labels: IsolatedCallLabels,
        result: CallbackResult,
    ) -> Result<(Value, Label), InterpreterError> {
        self.preflight_inline_method_call_with_labels(
            module,
            &callee,
            arguments.len(),
            Some(&Label::Public),
            Some(&labels),
            0,
        )?;
        self.run_labeled_callback(
            module,
            callee,
            receiver,
            arguments,
            Some(Label::Public),
            Some(labels),
            result,
        )
    }

    /// `invoke_callback_with_labels` with one label for every argument.
    pub(super) fn invoke_callback_with_labeled_arguments(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        label: Label,
        result: CallbackResult,
    ) -> Result<(Value, Label), InterpreterError> {
        if label == Label::Public {
            return self.invoke_callback(module, callee, receiver, arguments, Some(label), result);
        }
        let receiver_label = if matches!(receiver, Value::Undefined) {
            Label::Public
        } else {
            label.clone()
        };
        self.invoke_callback_with_labels(
            module,
            callee,
            receiver,
            arguments,
            IsolatedCallLabels {
                receiver: receiver_label,
                arguments: IsolatedArgumentLabels::Uniform(label),
            },
            result,
        )
    }

    pub(super) fn invoke_inline_method_call_with_argument_label_preflighted(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: impl AsRef<[Value]> + Into<Vec<Value>>,
        argument_label: Option<Label>,
    ) -> Result<(Value, Label), InterpreterError> {
        self.invoke_callback_preflighted(
            module,
            callee,
            receiver,
            arguments,
            argument_label,
            CallbackResult::ByInstruction,
        )
    }

    pub(super) fn invoke_callback_preflighted(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: impl AsRef<[Value]> + Into<Vec<Value>>,
        argument_label: Option<Label>,
        result: CallbackResult,
    ) -> Result<(Value, Label), InterpreterError> {
        if let Some(module) = module {
            // An explicit aggregate opens a new observation context.
            // Only reuse an already Public context when isolation will
            // also preserve the caller's pending Public result.
            let fast = match argument_label.as_ref() {
                None => {
                    self.try_fast_public_callback(module, &callee, &receiver, arguments.as_ref())
                }
                Some(Label::Public) => self.try_fast_isolated_public_callback(
                    module,
                    &callee,
                    &receiver,
                    arguments.as_ref(),
                ),
                Some(_) => None,
            };
            if let Some(value) = fast {
                return Ok((value, Label::Public));
            }
        }
        // Array iteration supplies fixed-size argument arrays. Move them
        // into a vector only when entering an actual nested call. Dynamic
        // callers already own a Vec and pass it through unchanged.
        self.run_labeled_callback(
            module,
            callee,
            receiver,
            arguments.into(),
            argument_label,
            None,
            result,
        )
    }

    pub(super) fn invoke_inline_method_call_with_labels_preflighted(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        argument_label: Option<Label>,
        call_labels: Option<IsolatedCallLabels>,
    ) -> Result<(Value, Label), InterpreterError> {
        self.run_labeled_callback(
            module,
            callee,
            receiver,
            arguments,
            argument_label,
            call_labels,
            CallbackResult::ByInstruction,
        )
    }

    /// One callback. The run label is raised by whatever entering it, or using
    /// its result, gives away.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_labeled_callback(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        argument_label: Option<Label>,
        call_labels: Option<IsolatedCallLabels>,
        result: CallbackResult,
    ) -> Result<(Value, Label), InterpreterError> {
        let chosen_by = match module {
            Some(module) => self.raise_for_guest_entry(module, &callee, result)?,
            None => None,
        };
        let (value, label) = self.while_chosen_by(chosen_by, |core| {
            core.run_inline_method_call(
                module,
                callee,
                receiver,
                arguments,
                argument_label,
                call_labels,
            )
        })?;
        if let Some(module) = module {
            self.raise_for_callback_result(module, &value, &label, result)?;
        }
        Ok((value, label))
    }

    fn run_inline_method_call(
        &mut self,
        module: Option<&Ir3Module>,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        argument_label: Option<Label>,
        call_labels: Option<IsolatedCallLabels>,
    ) -> Result<(Value, Label), InterpreterError> {
        // A request applies to this call only, whatever path it takes.
        let gc_request = self.gc_nested_request.take();
        let caller_module = module.ok_or_else(|| InterpreterError::TypeError {
            expected: "module-backed Function.prototype.call/apply dispatch".to_string(),
            got: "missing module context".to_string(),
        })?;
        let (callee_module_specifier, callee_generated_artifact) =
            self.closure_execution_provenance(&callee, caller_module)?;
        let contained_codegen_grant = callee_generated_artifact
            .map(|handle| self.contained_codegen_grant_for_artifact(handle))
            .transpose()?;
        // Deferred callbacks (timers, EventEmitter, streams, Promise jobs) are
        // commonly invoked while the entry module is active. Select the
        // closure's retained owner program here as well as in direct Call/
        // CallMethod, otherwise the callback path can reintroduce the same
        // cross-module function-index collision.
        let foreign_module = self.foreign_closure_module(&callee, caller_module)?;
        let is_foreign_call = foreign_module.is_some();
        // Only an ordinary imported closure may select its own loop plan.
        // Generated functions, suspension and constructors retain their
        // existing dispatch paths, even when instruction indices coincide.
        let synchronous_import = is_foreign_call
            && matches!(&callee, Value::Closure(_))
            && callee_generated_artifact.is_none()
            && self.active_generated_function_artifact.is_none();
        // bd-9vouw.26: every async callee (not only foreign ones) keeps its
        // activation parked at a pending `await`, so the caller resumes now.
        let isolated_async_call = matches!(&callee, Value::AsyncFunction(_));
        let foreign_async_index = isolated_async_call.then_some(self.async_functions.len());
        self.check_module_reentrant_call_depth()?;
        // Isolating a same-module callback hides caller frames just as surely
        // as entering a foreign module. Preserve them in the shared depth
        // budget before clearing the visible call stack.
        let hidden_call_depth = self.effective_call_depth();
        let module = foreign_module.as_deref().unwrap_or(caller_module);
        let arg_count =
            u32::try_from(arguments.len()).map_err(|_| InterpreterError::TypeError {
                expected: "u32-bounded Function.prototype.call/apply argument count".to_string(),
                got: format!("{} arguments", arguments.len()),
            })?;
        // bd-9vouw.50: arguments past the register frame are staged out of
        // band, so only the list length is bounded.
        if arg_count > MAX_CALL_ARGUMENTS {
            return Err(InterpreterError::TypeError {
                expected: "Function.prototype.call/apply argument list within MAX_CALL_ARGUMENTS"
                    .to_string(),
                got: format!("{arg_count} arguments"),
            });
        }

        let transient_wrapper_bytes = Self::isolated_call_site_bytes();
        let transient_execution_bytes = transient_wrapper_bytes;
        let mut remaining_label_transport_bytes = call_labels
            .as_ref()
            .map(|labels| Self::isolated_call_label_transport_bytes(labels, arguments.len()))
            .unwrap_or(0);
        let inherited_context_dominates = match (
            self.active_inline_callback_context_label.as_ref(),
            argument_label.as_ref(),
        ) {
            (Some(inherited), Some(argument)) => inherited >= argument,
            (Some(_), None) => true,
            (None, _) => false,
        };
        // The wrapper and caller snapshot coexist with the isolated callee
        // state. Charge both before either clone so a near-budget guest cannot
        // make the re-entrant module seam temporarily exceed containment.
        let callback_context_label = if inherited_context_dominates {
            // The lower owned argument aggregate is dead. Release it before
            // cloning the inherited winner so the strict physical peak
            // contains exactly one temporary context name, not both.
            drop(argument_label);
            let inherited = self
                .active_inline_callback_context_label
                .as_ref()
                .expect("dominant inherited callback context was checked");
            Some(inherited.clone())
        } else {
            // Move the argument aggregate directly into the isolated context;
            // no second attacker-sized String allocation is needed.
            argument_label
        };
        let callback_context_label = if matches!(callee, Value::BuiltinFunction(_)) {
            callback_context_label
        } else {
            Self::context_of_guest_code(callback_context_label)
        };
        self.apply_memory_component_delta(
            0,
            transient_execution_bytes.saturating_add(remaining_label_transport_bytes),
        )?;
        if Self::callee_runs_nested(&callee)
            && !is_foreign_call
            && contained_codegen_grant.is_none()
            && callee_generated_artifact.is_none()
            && self.active_generated_function_artifact.is_none()
            && self.pending_exception.is_none()
            && self.pending_return.is_none()
            && self.pending_finally_entry.is_none()
            && self.pending_hostcall_result_label.is_none()
            && self.generator_delegation.is_none()
        {
            let saved_module_specifier = self
                .current_module_specifier
                .replace(callee_module_specifier);
            // The caller's registers stay live under the callback's frame, so
            // only what the requesting Rust frames hold needs pinning.
            let gc_arm = gc_request.as_ref().and_then(|held| {
                self.gc_arm_nested_values(
                    held.iter()
                        .chain([&callee, &receiver])
                        .chain(arguments.iter()),
                )
            });
            let outcome = self.invoke_nested_callback(
                module,
                callee,
                receiver,
                arguments,
                callback_context_label,
                call_labels,
                &mut remaining_label_transport_bytes,
            );
            self.gc_disarm_nested(gc_arm);
            self.current_module_specifier = saved_module_specifier;
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(
                transient_execution_bytes.saturating_add(remaining_label_transport_bytes),
            );
            return outcome;
        }
        // The synthetic call site runs past the end of the immutable owner
        // program. This applies to async callees too: suspension retains the
        // activation and the owner's Arc, not this borrowed trampoline. On
        // resumption the async frame returns past the owner's instruction
        // stream, whose normal end-of-stream completion releases the wrapper.
        // Copying the whole program here made every async call O(module size).
        let wrapper_instructions = [
            Ir3Instruction::CallMethod {
                receiver: 0,
                callee: 1,
                args: RegRange {
                    start: 2,
                    count: arg_count,
                },
                dst: 0,
            },
            Ir3Instruction::Return { value: 0 },
        ];
        let wrapper_start = module.instructions.len();

        let setup_previous_register_bytes = self.registers_memory_bytes();
        let setup_previous_register_context_label_bytes =
            self.register_context_labels_memory_bytes();
        // The snapshot takes the caller's registers and labels, leaving the
        // fresh files the callback starts on.
        let snapshot = match self.isolate_module_execution() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(
                    transient_execution_bytes.saturating_add(remaining_label_transport_bytes),
                );
                return Err(error);
            }
        };
        let (receiver_label, argument_labels) = match call_labels {
            Some(labels) => (Some(labels.receiver), labels.arguments),
            None => (None, IsolatedArgumentLabels::Public),
        };
        let saved_active_cjs_context = self.active_cjs_context.clone();
        let setup_previous_scope_bytes = self.scope_chain_memory_bytes();
        let setup_previous_call_stack_bytes = self.call_stack_memory_bytes();
        let mut wrapper_memory_committed = false;
        let previous_granted_capabilities =
            self.replace_with_contained_codegen_grant(contained_codegen_grant);
        // The caller's execution now lives only in `snapshot`, a Rust local:
        // pin it with what the requesting frames hold (bd-9vouw.77).
        let gc_arm = gc_request.as_ref().and_then(|held| {
            let pins = held
                .iter()
                .chain([&callee, &receiver])
                .chain(arguments.iter())
                .map(GcPin::Value)
                .chain(std::iter::once(GcPin::ModuleExecution(&snapshot)))
                .chain(foreign_async_index.map(GcPin::AsyncFunctionsFrom))
                .collect::<Vec<_>>();
            self.gc_arm_nested(&pins)
        });
        let mut overflow_depth = None;
        let mut result = (|| -> Result<Value, InterpreterError> {
            // An isolated callback is not the suspended delegating generator.
            // In particular, a foreign async callback must not retain its
            // caller's yield* record in the callback's own activation.
            self.take_generator_delegation();
            self.active_inline_callback_context_label = callback_context_label;
            self.call_stack.clear(&mut self.closures.cold_cells);
            self.ip = wrapper_start;
            self.register_base = 0;
            self.register_width = self.config.max_registers as usize;
            self.catch_frames.clear();
            self.pending_exception = None;
            self.pending_exception_label = Label::Public;
            self.pending_hostcall_result_label = None;
            self.pending_return = None;
            self.suspended_abrupt_completions.clear();
            self.finally_frames.clear();
            self.pending_finally_entry = None;
            self.current_module_specifier = Some(callee_module_specifier);
            self.active_generated_function_artifact = callee_generated_artifact;
            if let Some(artifact_label) = self.active_generated_artifact_source_label() {
                self.active_inline_callback_context_label =
                    match self.active_inline_callback_context_label.take() {
                        Some(existing) => Some(
                            self.join_owned_label_with_temporary_budget(existing, &artifact_label)?,
                        ),
                        None => Some(artifact_label),
                    };
            }
            self.apply_register_context_scope_call_stack_memory_delta(
                setup_previous_register_bytes,
                setup_previous_register_context_label_bytes,
                setup_previous_scope_bytes,
                setup_previous_call_stack_bytes,
            )?;
            wrapper_memory_committed = true;
            self.seed_isolated_receiver(
                0,
                receiver,
                receiver_label,
                &mut remaining_label_transport_bytes,
            )?;
            self.write_reg(1, callee)?;
            let (mut arguments, mut argument_labels) = (arguments, argument_labels);
            overflow_depth =
                Some(self.stage_argument_overflow(2, &mut arguments, &mut argument_labels)?);
            let wrapper_width = 2usize.saturating_add(arguments.len());
            self.seed_isolated_arguments(
                2,
                arguments,
                argument_labels,
                &mut remaining_label_transport_bytes,
                "Function.prototype.call/apply argument register",
            )?;
            // The wrapper frame uses r0 (receiver and destination), r1 (the
            // callee) and the argument registers; the callee's window starts
            // right above them, not a whole window up, so a parked async
            // activation holds one window, not two (bd-9vouw.167).
            self.register_width = wrapper_width.min(self.config.max_registers as usize);
            let previous_reentrant_depth = self.module_reentrant_call_depth;
            let previous_foreign_call_depth = self.active_foreign_module_call_depth;
            self.module_reentrant_call_depth = hidden_call_depth;
            if is_foreign_call {
                self.active_foreign_module_call_depth =
                    previous_foreign_call_depth.saturating_add(1);
            }
            self.isolated_async_entry_pending = isolated_async_call;
            let pushed_caller_stack = self.push_suspended_caller_stack_from_snapshot(&snapshot);
            let candidate = if synchronous_import {
                self.imported_loop_candidate_for(module)
            } else {
                None
            };
            let result = if candidate.is_some_and(|plan| plan.verified_on_demand(module)) {
                self.run_loop_labeled_with_trampoline(
                    module,
                    DispatchMode::OnDemand,
                    &wrapper_instructions,
                )
                .map(|completion| completion.value)
            } else if let Some(program) = candidate.and_then(|plan| plan.for_owner(module)) {
                self.run_loop_labeled_with_trampoline(
                    module,
                    DispatchMode::Tables(Some(&program)),
                    &wrapper_instructions,
                )
                .map(|completion| completion.value)
            } else {
                self.run_loop_with_trampoline(module, &wrapper_instructions)
            };
            if pushed_caller_stack {
                self.pop_suspended_caller_stack();
            }
            self.isolated_async_entry_pending = false;
            self.module_reentrant_call_depth = previous_reentrant_depth;
            self.active_foreign_module_call_depth = previous_foreign_call_depth;
            result
        })();
        self.gc_disarm_nested(gc_arm);
        if let Some(depth) = overflow_depth {
            self.restore_argument_overflow(depth);
        }
        let mut isolated_async_result_label = None;
        let mut isolated_async_execution_rehomed = false;
        let mut isolated_async_execution_owner = None;
        let mut abandoned_async_ids = Vec::new();
        let mut abandoned_async_label = Label::Public;
        // bd-j9r60: a parked async callee's activation moves into its async
        // function object and the caller is restored without accounting. That
        // transfer is charged below as one delta over the live activation and
        // the one receiving async object, not by re-deriving the estimate.
        let rehome_async_id =
            foreign_async_index
                .filter(|_| result.is_ok())
                .and_then(|async_index| {
                    self.suspended_async_function_id_in_call_stack(&self.call_stack, async_index)
                });
        let rehome_previous_bytes = self.active_module_execution_memory_bytes().saturating_add(
            rehome_async_id.map_or(0, |id| self.async_function_memory_bytes_at(id)),
        );
        #[cfg(test)]
        let rehome_drift = self.memory_walk_drift();
        if let Some(async_index) = foreign_async_index {
            if result.is_ok() {
                // A pending `await` exits with the async callee's register base
                // still active. The synthetic caller's destination is absolute
                // register zero, not `read_reg(0)` in that callee frame.
                match self.retain_isolated_async_execution(async_index, contained_codegen_grant) {
                    Ok(Some((result_promise, result_label, suspended_async_id))) => {
                        isolated_async_result_label = Some(result_label);
                        isolated_async_execution_rehomed = true;
                        isolated_async_execution_owner = Some(suspended_async_id);
                        result = Ok(Value::Promise(result_promise));
                    }
                    Ok(None) => {}
                    Err(error) => {
                        abandoned_async_ids = self.async_function_ids_created_since(async_index);
                        abandoned_async_label = self
                            .active_inline_callback_context_label
                            .as_ref()
                            .map_or(Label::Public, Self::terminal_async_failure_label);
                        result = Err(error);
                    }
                }
            } else {
                abandoned_async_ids = self.async_function_ids_created_since(async_index);
                abandoned_async_label = self
                    .active_inline_callback_context_label
                    .as_ref()
                    .map_or(Label::Public, Self::terminal_async_failure_label);
            }
        }
        let result_label = if result.is_ok() {
            match isolated_async_result_label {
                Some(label) => Ok(label),
                None => self.clone_register_label_with_temporary_budget(0),
            }
        } else {
            Ok(Label::Public)
        };
        // If the callee threw and nothing inside it caught the exception, the
        // isolated run cleared `catch_frames` so an *enclosing* try/catch was
        // invisible here. Capture the thrown VALUE before the snapshot restore
        // discards it, then re-arm `pending_exception` in the restored (caller)
        // context so the caller can re-route the throw through its own unwinding
        // (e.g. `ForOfNext` for `for (… of …)`). (bd-bg9l1.27.7)
        let thrown_value = match &result {
            Err(InterpreterError::UncaughtException { .. }) => self
                .pending_exception
                .clone()
                .map(|v| (v, self.pending_exception_label.clone())),
            _ => None,
        };
        let native_error_label = match &result {
            Err(error) if Self::js_catchable_error_name(error).is_some() => {
                let ctx = self
                    .active_execution_context_label()
                    .cloned()
                    .unwrap_or(Label::Public);
                let pending = self
                    .pending_hostcall_result_label
                    .clone()
                    .unwrap_or(Label::Public);
                let joined = ctx.join(&pending);
                (joined != Label::Public).then_some(joined)
            }
            _ => None,
        };
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(
            transient_execution_bytes.saturating_add(remaining_label_transport_bytes),
        );
        self.restore_module_execution(
            snapshot,
            wrapper_memory_committed && !isolated_async_execution_rehomed,
        );
        self.active_cjs_context = saved_active_cjs_context;
        self.restore_replaced_codegen_grants(previous_granted_capabilities);
        if result.is_err() && !abandoned_async_ids.is_empty() {
            self.terminally_reject_abandoned_async_functions(
                &abandoned_async_ids,
                abandoned_async_label,
            );
        }
        let rehome_result = if isolated_async_execution_rehomed {
            let rehome_next_bytes = self.active_module_execution_memory_bytes().saturating_add(
                rehome_async_id.map_or(0, |id| self.async_function_memory_bytes_at(id)),
            );
            let applied =
                self.apply_memory_component_delta(rehome_previous_bytes, rehome_next_bytes);
            // The wrapper reservation released above is the only unwalked
            // charge that changed since `rehome_drift`.
            #[cfg(test)]
            if applied.is_ok() {
                debug_assert_eq!(
                    self.memory_walk_drift(),
                    rehome_drift
                        - i128::from(
                            transient_execution_bytes
                                .saturating_add(remaining_label_transport_bytes)
                        ),
                    "async rehome transfer drifted from the full walk (bd-j9r60)"
                );
            }
            applied
        } else {
            Ok(0)
        };
        if let Err(error) = rehome_result {
            let mut abandoned_async_ids = self.async_function_ids_created_since(
                foreign_async_index
                    .expect("rehomed foreign async execution has a published object"),
            );
            let retained_async_ids = isolated_async_execution_owner
                .and_then(|owner_id| {
                    self.closures.replace_activation(
                        &mut self.async_functions[owner_id as usize].isolated_execution,
                        None,
                    )
                })
                .map(|execution| {
                    Self::async_function_ids_in_call_stack(
                        &execution.call_stack,
                        foreign_async_index
                            .expect("rehomed foreign async execution has a published object"),
                    )
                })
                .unwrap_or_default();
            Self::extend_unique_async_function_ids(&mut abandoned_async_ids, retained_async_ids);
            let failure_label = result_label.as_ref().map_or(Label::Public, |label| {
                Self::terminal_async_failure_label(label)
            });
            self.terminally_reject_abandoned_async_functions(&abandoned_async_ids, failure_label);
            result = Err(error);
        }
        if let Some((value, label)) = thrown_value {
            self.replace_pending_abrupt_slots(Some((value, label)), None)?;
        }
        if let Some(label) = native_error_label {
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        let result_label = result_label?;
        result.map(|value| (value, result_label))
    }

    /// Run a same-module synchronous callback as a nested call on the live
    /// stack. A native boundary frame is pushed for the builtin caller, the
    /// receiver, callee and arguments are staged in a scratch register frame,
    /// and the dispatch loop runs the `CallMethod` + `Halt` trampoline until
    /// the callee returns. Exception routing, async rejection and completion
    /// clearing stop at the boundary, so the callback is as isolated from its
    /// caller's handlers as the snapshotting path, without cloning the
    /// execution state or reallocating the register file per call.
    ///
    /// The caller guarantees no pending exception, return, finally entry,
    /// hostcall result label or generator delegation, so none needs parking.
    /// Identity of a module for the lifetime of a run: the top-level module
    /// reference outlives every nested dispatch, so an equal address is the
    /// same module.
    pub(super) fn module_address(module: &Ir3Module) -> usize {
        std::ptr::from_ref(module) as usize
    }

    /// The caller has installed the foreign activation, including the
    /// receiver, arguments and their labels. The ordinary compact dispatcher
    /// still checks the live IFC state, hook policy and budgets at each site.
    fn imported_loop_candidate_for(&self, module: &Ir3Module) -> Option<&RetainedCallbackPlan> {
        if self.module_state.imported_loops.is_empty()
            || self.top_level_compact_tier1.is_none()
            || self.profiling_data.is_some()
            || self.state_capture_tick.is_some()
            || self.active_generated_function_artifact.is_some()
            || self
                .hook
                .as_ref()
                .is_some_and(|hook| hook.instruction_hooks_enabled())
        {
            return None;
        }
        self.retained_cfg_owner(module)?;
        self.module_state
            .imported_loops
            .iter()
            .find(|plan| std::ptr::eq(plan.owner.as_ptr(), module))
    }

    /// Only the entry and its verified retained copy can use the entry plan.
    /// A hot, engine-supplied library can instead use its own verified plan
    /// while the entry has Tier I enabled. Imported loop plans are available
    /// only at the synchronous call site above, never through this lookup.
    #[inline]
    pub(super) fn top_level_compact_tier1_for(
        &self,
        module: &Ir3Module,
    ) -> Option<Arc<CompactTier1Program>> {
        let (identity, program) = self.top_level_compact_tier1.as_ref()?;
        if identity.matches(module) {
            return Some(Arc::clone(program));
        }
        if self.module_state.native_callbacks.is_empty()
            || self.profiling_data.is_some()
            || self.state_capture_tick.is_some()
        {
            return None;
        }
        self.retained_cfg_owner(module)?;
        self.module_state
            .native_callbacks
            .iter()
            .find_map(|plan| plan.for_owner(module))
    }

    /// Callees an inline method call runs on the live stack through
    /// [`Self::invoke_nested_callback`] (when nothing else needs isolation):
    /// same-module closures, and builtins other than a Function-constructor
    /// generated function, whose contained codegen grant needs the isolated
    /// run. The nested trampoline runs the same CallMethod as the isolated
    /// wrapper. A builtin reached by `fn.call(...)`, `fn.apply(...)` or
    /// through a bound function used to snapshot and restore the whole
    /// module execution around one builtin dispatch: 7-9x a closure call
    /// (bd-9vouw.312).
    pub(super) fn callee_runs_nested(callee: &Value) -> bool {
        match callee {
            Value::Closure(_) | Value::Function(_) => true,
            Value::BuiltinFunction(builtin) => {
                builtin.kind != BuiltinFunctionKind::GeneratedFunction
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn invoke_nested_callback(
        &mut self,
        module: &Ir3Module,
        callee: Value,
        receiver: Value,
        arguments: Vec<Value>,
        callback_context_label: Option<Label>,
        call_labels: Option<IsolatedCallLabels>,
        remaining_label_transport_bytes: &mut u64,
    ) -> Result<(Value, Label), InterpreterError> {
        let arg_count = u32::try_from(arguments.len()).unwrap_or(u32::MAX);
        let saved_ip = self.ip;
        let saved_register_base = self.register_base;
        let saved_register_width = self.register_width;

        let saved_context = if callback_context_label.is_none()
            && self.active_inline_callback_context_label.is_none()
        {
            if self.memory_request_exceeds_budget(
                self.estimated_memory_bytes,
                self.config.max_total_memory_bytes,
            ) {
                return Err(self.memory_budget_error(
                    self.estimated_memory_bytes,
                    self.heap_object_count_u32(),
                ));
            }
            None
        } else {
            let previous_context_bytes = self.active_inline_callback_context_memory_bytes();
            let saved_context = std::mem::replace(
                &mut self.active_inline_callback_context_label,
                callback_context_label,
            );
            let context_bytes = self.active_inline_callback_context_memory_bytes();
            if let Err(error) =
                self.apply_memory_component_delta(previous_context_bytes, context_bytes)
            {
                self.active_inline_callback_context_label = saved_context;
                return Err(error);
            }
            saved_context
        };

        let previous_call_stack_bytes = self.call_stack_memory_bytes();
        let boundary_index = self.call_stack.len();
        let pushed_frame = CallFrame {
            return_ip: saved_ip,
            return_reg: 0,
            register_base: saved_register_base,
            register_width: saved_register_width,
            function_index: None,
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
            saved_suspended_abrupt_depth: self.suspended_abrupt_completions.len(),
            saved_finally_mode_depth: self.finally_frames.len(),
            saved_scope_depth: self.scope_chain.depth(),
            saved_scope_chain: None,
            scope_inert_virtual_scope_bytes: 0,
            async_function_id: None,
            native_boundary: true,
        };
        self.call_stack
            .push(pushed_frame, &mut self.closures.cold_cells);
        let catch_frames_before = self.catch_frames.len();
        let mut overflow_depth = None;

        let run = (|| -> Result<(Value, Label), InterpreterError> {
            self.apply_call_stack_memory_delta(previous_call_stack_bytes)?;
            // The trampoline reads only the receiver, callee and arguments.
            // A full-width request would pin the shared clear high-water mark
            // at max_registers, so every later call would clear the whole
            // window.
            self.enter_stacked_register_frame_width(
                usize::try_from(arg_count)
                    .unwrap_or(usize::MAX)
                    .saturating_add(2)
                    .min(self.config.max_registers as usize),
            )?;
            let (receiver_label, mut argument_labels) = match call_labels {
                Some(labels) => (Some(labels.receiver), labels.arguments),
                None => (None, IsolatedArgumentLabels::Public),
            };
            let mut arguments = arguments;
            overflow_depth =
                Some(self.stage_argument_overflow(2, &mut arguments, &mut argument_labels)?);
            self.seed_isolated_receiver(
                0,
                receiver,
                receiver_label,
                remaining_label_transport_bytes,
            )?;
            self.write_reg(1, callee)?;
            self.seed_isolated_arguments(
                2,
                arguments,
                argument_labels,
                remaining_label_transport_bytes,
                "nested callback argument register",
            )?;
            let trampoline = [
                Ir3Instruction::CallMethod {
                    receiver: 0,
                    callee: 1,
                    args: RegRange {
                        start: 2,
                        count: arg_count,
                    },
                    dst: 0,
                },
                Ir3Instruction::Halt,
            ];
            self.ip = module.instructions.len();
            let compact_tier1 = self.top_level_compact_tier1_for(module);
            match self.run_loop_labeled_with_trampoline(
                module,
                DispatchMode::Tables(compact_tier1.as_deref()),
                &trampoline,
            ) {
                Err(InterpreterError::Halted) if self.call_stack.len() == boundary_index + 1 => {
                    let value = self.read_reg(0)?;
                    let label = self.clone_register_label_with_temporary_budget(0)?;
                    Ok((value, label))
                }
                Ok(completion) => Ok((completion.value, completion.label)),
                Err(InterpreterError::Halted) => Err(InterpreterError::InternalError {
                    details: "nested callback halted above its native boundary".to_string(),
                }),
                Err(error) => Err(error),
            }
        })();
        if let Some(depth) = overflow_depth {
            self.restore_argument_overflow(depth);
        }

        // Unwind whatever the callee left above the boundary (an escaping
        // throw or a native fault), then drop the boundary frame itself.
        let unwound = if self.call_stack.len() > boundary_index + 1 {
            self.unwind_call_stack_to(boundary_index + 1).map(|_| ())
        } else {
            Ok(())
        };
        self.catch_frames.truncate(catch_frames_before);
        let previous_call_stack_bytes = self.call_stack_memory_bytes();
        if let Some(boundary) = self.call_stack.pop(&mut self.closures.cold_cells) {
            debug_assert!(
                boundary.native_boundary,
                "nested callback lost its boundary frame"
            );
            self.truncate_finally_frames(boundary.saved_finally_mode_depth);
            self.restore_scope_chain_for_frame(&boundary);
        }
        let popped = self.apply_call_stack_memory_delta(previous_call_stack_bytes);
        self.register_base = saved_register_base;
        self.register_width = saved_register_width;
        self.ip = saved_ip;

        let native_error_label = match &run {
            Err(error) if Self::js_catchable_error_name(error).is_some() => self
                .active_execution_context_label()
                .cloned()
                .filter(|label| *label != Label::Public),
            _ => None,
        };
        let restored =
            if saved_context.is_none() && self.active_inline_callback_context_label.is_none() {
                // Both context labels are `None`, and `apply_call_stack_memory_delta`
                // above already validated budget for `self.estimated_memory_bytes`.
                Ok(self.estimated_memory_bytes)
            } else {
                let previous_context_bytes = self.active_inline_callback_context_memory_bytes();
                self.active_inline_callback_context_label = saved_context;
                let context_bytes = self.active_inline_callback_context_memory_bytes();
                self.apply_memory_component_delta(previous_context_bytes, context_bytes)
            };
        unwound?;
        popped?;
        restored?;
        if let Some(label) = native_error_label {
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        if run.is_ok() {
            // The result carries its label. What the callee read last says
            // nothing to its caller, as after an isolated call.
            self.clear_pending_hostcall_result_label();
        }
        run
    }

    #[cfg(test)]
    pub(super) fn invoke_inline_construct(
        &mut self,
        module: Option<&Ir3Module>,
        constructor: Value,
        arguments: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        self.invoke_inline_construct_with_labels(module, constructor, arguments, None, None)
            .map(|(value, _label)| value)
    }

    pub(super) fn invoke_inline_construct_with_labels(
        &mut self,
        module: Option<&Ir3Module>,
        constructor: Value,
        arguments: Vec<Value>,
        call_labels: Option<IsolatedCallLabels>,
        explicit_new_target: Option<(Value, Label)>,
    ) -> Result<(Value, Label), InterpreterError> {
        let chosen_by = match module {
            Some(module) => {
                self.raise_for_guest_entry(module, &constructor, CallbackResult::ByInstruction)?
            }
            None => None,
        };
        let (value, label) = self.while_chosen_by(chosen_by, |core| {
            core.run_inline_construct(
                module,
                constructor,
                arguments,
                call_labels,
                explicit_new_target,
            )
        })?;
        if let Some(module) = module {
            self.raise_for_callback_result(module, &value, &label, CallbackResult::ByInstruction)?;
        }
        Ok((value, label))
    }

    /// `invoke_inline_construct_with_labels` for the target of the current
    /// instruction itself (`CallbackResult::Forwarded`).
    pub(super) fn forward_inline_construct(
        &mut self,
        module: Option<&Ir3Module>,
        constructor: Value,
        arguments: Vec<Value>,
        call_labels: Option<IsolatedCallLabels>,
        explicit_new_target: Option<(Value, Label)>,
    ) -> Result<(Value, Label), InterpreterError> {
        self.run_inline_construct(
            module,
            constructor,
            arguments,
            call_labels,
            explicit_new_target,
        )
    }

    fn run_inline_construct(
        &mut self,
        module: Option<&Ir3Module>,
        constructor: Value,
        arguments: Vec<Value>,
        call_labels: Option<IsolatedCallLabels>,
        explicit_new_target: Option<(Value, Label)>,
    ) -> Result<(Value, Label), InterpreterError> {
        // A request applies to this construction only, whatever path it takes.
        let gc_request = self.gc_nested_request.take();
        let caller_module = module.ok_or_else(|| InterpreterError::TypeError {
            expected: "module-backed Reflect.construct dispatch".to_string(),
            got: "missing module context".to_string(),
        })?;
        let (constructor_module_specifier, constructor_generated_artifact) =
            self.closure_execution_provenance(&constructor, caller_module)?;
        let contained_codegen_grant = constructor_generated_artifact
            .map(|handle| self.contained_codegen_grant_for_artifact(handle))
            .transpose()?;
        let foreign_module = self.foreign_closure_module(&constructor, caller_module)?;
        if let Some((new_target, _)) = explicit_new_target.as_ref() {
            // Resolve independently from the target: function indices are
            // module-local, and equal indices from two retained modules must
            // never alias their prototype owners.
            let _ = self.foreign_closure_module(new_target, caller_module)?;
        }
        let is_foreign_construct = foreign_module.is_some();
        self.check_module_reentrant_call_depth()?;
        // Isolating a same-module callback hides caller frames just as surely
        // as entering a foreign module. Preserve them in the shared depth
        // budget before clearing the visible call stack.
        let hidden_call_depth = self.effective_call_depth();
        let module = foreign_module.as_deref().unwrap_or(caller_module);
        let arg_count =
            u32::try_from(arguments.len()).map_err(|_| InterpreterError::TypeError {
                expected: "u32-bounded Reflect.construct argument count".to_string(),
                got: format!("{} arguments", arguments.len()),
            })?;
        let argument_start: u32 = if explicit_new_target.is_some() { 2 } else { 1 };
        // bd-9vouw.50: arguments past the register frame are staged out of
        // band, so only the list length is bounded.
        if arg_count > MAX_CALL_ARGUMENTS {
            return Err(InterpreterError::TypeError {
                expected: "Reflect.construct argument list within MAX_CALL_ARGUMENTS".to_string(),
                got: format!("{arg_count} arguments"),
            });
        }
        if let Some(IsolatedCallLabels {
            arguments: IsolatedArgumentLabels::Exact(argument_labels),
            ..
        }) = call_labels.as_ref()
            && argument_labels.len() != arguments.len()
        {
            return Err(InterpreterError::TypeError {
                expected: "one IFC label per isolated constructor argument".to_string(),
                got: format!(
                    "{} labels for {} arguments",
                    argument_labels.len(),
                    arguments.len()
                ),
            });
        }

        let transient_wrapper_bytes = Self::isolated_call_site_bytes();
        let transient_execution_bytes = transient_wrapper_bytes;
        let mut remaining_label_transport_bytes = call_labels
            .as_ref()
            .map(|labels| Self::isolated_call_label_transport_bytes(labels, arguments.len()))
            .unwrap_or(0)
            .saturating_add(
                explicit_new_target
                    .as_ref()
                    .map(|(_, label)| Self::estimate_label_bytes(label))
                    .unwrap_or(0),
            );
        self.check_temporary_memory_budget(
            transient_execution_bytes
                .saturating_add(self.module_execution_snapshot_memory_bytes())
                .saturating_add(remaining_label_transport_bytes),
        )?;
        self.apply_memory_component_delta(
            0,
            transient_execution_bytes.saturating_add(remaining_label_transport_bytes),
        )?;
        // Trampoline past the end of the module, as for isolated calls.
        let wrapper_instructions = [
            if explicit_new_target.is_some() {
                Ir3Instruction::ConstructWithNewTarget {
                    callee: 0,
                    new_target: 1,
                    args: RegRange {
                        start: argument_start,
                        count: arg_count,
                    },
                    dst: 0,
                }
            } else {
                Ir3Instruction::Construct {
                    callee: 0,
                    args: RegRange {
                        start: argument_start,
                        count: arg_count,
                    },
                    dst: 0,
                }
            },
            Ir3Instruction::Return { value: 0 },
        ];
        let wrapper_start = module.instructions.len();

        let setup_previous_register_bytes = self.registers_memory_bytes();
        let setup_previous_register_context_label_bytes =
            self.register_context_labels_memory_bytes();
        // The snapshot takes the caller's registers and labels, leaving the
        // fresh files the constructor starts on.
        let snapshot = match self.isolate_module_execution() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(
                    transient_execution_bytes.saturating_add(remaining_label_transport_bytes),
                );
                return Err(error);
            }
        };
        let (constructor_label, argument_labels) = match call_labels {
            Some(labels) => (Some(labels.receiver), labels.arguments),
            None => (None, IsolatedArgumentLabels::Public),
        };
        let saved_active_cjs_context = self.active_cjs_context.clone();
        let setup_previous_scope_bytes = self.scope_chain_memory_bytes();
        let setup_previous_call_stack_bytes = self.call_stack_memory_bytes();
        let mut wrapper_memory_committed = false;
        let previous_granted_capabilities =
            self.replace_with_contained_codegen_grant(contained_codegen_grant);
        let mut overflow_depth = None;
        let result = (|| -> Result<Value, InterpreterError> {
            self.call_stack.clear(&mut self.closures.cold_cells);
            self.ip = wrapper_start;
            self.register_base = 0;
            self.register_width = self.config.max_registers as usize;
            self.catch_frames.clear();
            self.pending_exception = None;
            self.pending_exception_label = Label::Public;
            self.pending_hostcall_result_label = None;
            self.pending_return = None;
            self.suspended_abrupt_completions.clear();
            self.finally_frames.clear();
            self.pending_finally_entry = None;
            self.current_module_specifier = Some(constructor_module_specifier);
            self.active_generated_function_artifact = constructor_generated_artifact;
            self.active_inline_callback_context_label =
                Self::context_of_guest_code(self.active_inline_callback_context_label.take());
            if let Some(artifact_label) = self.active_generated_artifact_source_label() {
                self.active_inline_callback_context_label =
                    match self.active_inline_callback_context_label.take() {
                        Some(existing) => Some(
                            self.join_owned_label_with_temporary_budget(existing, &artifact_label)?,
                        ),
                        None => Some(artifact_label),
                    };
            }
            self.apply_register_context_scope_call_stack_memory_delta(
                setup_previous_register_bytes,
                setup_previous_register_context_label_bytes,
                setup_previous_scope_bytes,
                setup_previous_call_stack_bytes,
            )?;
            wrapper_memory_committed = true;
            self.seed_isolated_receiver(
                0,
                constructor,
                constructor_label,
                &mut remaining_label_transport_bytes,
            )?;
            if let Some((new_target, new_target_label)) = explicit_new_target {
                self.seed_isolated_receiver(
                    1,
                    new_target,
                    Some(new_target_label),
                    &mut remaining_label_transport_bytes,
                )?;
            }
            let (mut arguments, mut argument_labels) = (arguments, argument_labels);
            overflow_depth = Some(self.stage_argument_overflow(
                argument_start,
                &mut arguments,
                &mut argument_labels,
            )?);
            self.seed_isolated_arguments(
                argument_start,
                arguments,
                argument_labels,
                &mut remaining_label_transport_bytes,
                "Reflect.construct argument register",
            )?;
            let previous_reentrant_depth = self.module_reentrant_call_depth;
            let previous_foreign_call_depth = self.active_foreign_module_call_depth;
            self.module_reentrant_call_depth = hidden_call_depth;
            if is_foreign_construct {
                self.active_foreign_module_call_depth =
                    previous_foreign_call_depth.saturating_add(1);
            }
            // bd-9vouw.77: the constructor, new target and arguments are in
            // the wrapper's registers; the caller's execution is in
            // `snapshot`.
            let gc_arm = gc_request.as_ref().and_then(|held| {
                let pins = held
                    .iter()
                    .map(GcPin::Value)
                    .chain(std::iter::once(GcPin::ModuleExecution(&snapshot)))
                    .collect::<Vec<_>>();
                self.gc_arm_nested(&pins)
            });
            let pushed_caller_stack = self.push_suspended_caller_stack_from_snapshot(&snapshot);
            let result = self.run_loop_with_trampoline(module, &wrapper_instructions);
            if pushed_caller_stack {
                self.pop_suspended_caller_stack();
            }
            self.gc_disarm_nested(gc_arm);
            self.module_reentrant_call_depth = previous_reentrant_depth;
            self.active_foreign_module_call_depth = previous_foreign_call_depth;
            result
        })();
        if let Some(depth) = overflow_depth {
            self.restore_argument_overflow(depth);
        }
        let result_label = if result.is_ok() {
            self.clone_register_label_with_temporary_budget(0)
        } else {
            Ok(Label::Public)
        };
        let thrown_value = match &result {
            Err(InterpreterError::UncaughtException { .. }) => self
                .pending_exception
                .clone()
                .map(|value| (value, self.pending_exception_label.clone())),
            _ => None,
        };
        let native_error_label = match &result {
            Err(error) if Self::js_catchable_error_name(error).is_some() => {
                let ctx = self
                    .active_execution_context_label()
                    .cloned()
                    .unwrap_or(Label::Public);
                let pending = self
                    .pending_hostcall_result_label
                    .clone()
                    .unwrap_or(Label::Public);
                let joined = ctx.join(&pending);
                (joined != Label::Public).then_some(joined)
            }
            _ => None,
        };
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(
            transient_execution_bytes.saturating_add(remaining_label_transport_bytes),
        );
        self.restore_module_execution(snapshot, wrapper_memory_committed);
        self.active_cjs_context = saved_active_cjs_context;
        self.restore_replaced_codegen_grants(previous_granted_capabilities);
        if let Some((value, label)) = thrown_value {
            self.replace_pending_abrupt_slots(Some((value, label)), None)?;
        }
        if let Some(label) = native_error_label {
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        let result_label = result_label?;
        result.map(|value| (value, result_label))
    }

    pub(super) fn read_local_register(
        registers: &SimpleCallbackRegisters,
        register: u32,
    ) -> Result<Value, InterpreterError> {
        registers.values.get(register as usize).cloned().ok_or(
            InterpreterError::RegisterOutOfBounds {
                register,
                max: registers.values.len() as u32,
            },
        )
    }

    pub(super) fn write_local_register(
        registers: &mut SimpleCallbackRegisters,
        register: u32,
        value: Value,
    ) -> Result<(), InterpreterError> {
        let max_registers = registers.values.len() as u32;
        let register_index = register as usize;
        let Some(slot) = registers.values.get_mut(register_index) else {
            return Err(InterpreterError::RegisterOutOfBounds {
                register,
                max: max_registers,
            });
        };
        let released = Self::estimate_execution_seed_value_bytes(slot);
        let added = Self::estimate_execution_seed_value_bytes(&value);
        *slot = value;
        registers.value_bytes = registers
            .value_bytes
            .saturating_sub(released)
            .saturating_add(added);
        registers.high_water = registers.high_water.max(register_index + 1);
        Ok(())
    }

    pub(super) fn simple_callback_register_bytes(registers: &SimpleCallbackRegisters) -> u64 {
        u64::try_from(registers.values.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(u64::try_from(std::mem::size_of::<Value>()).unwrap_or(u64::MAX))
            .saturating_add(registers.value_bytes)
    }

    pub(super) fn eval_add_values(
        &self,
        module: Option<&Ir3Module>,
        left: &Value,
        right: &Value,
    ) -> Result<Value, InterpreterError> {
        match (left, right) {
            // bd-9vouw.2: the callback mini-lanes (reduce, Array.from) share
            // the main evaluator's Number semantics instead of wrapping i64.
            (Value::Int(left_int), Value::Int(right_int)) => Ok(js_int_add(*left_int, *right_int)),
            (Value::BigInt(left_bigint), Value::BigInt(right_bigint)) => {
                self.check_temporary_memory_budget(Self::bigint_add_construction_peak_bytes(
                    left_bigint,
                    right_bigint,
                ))?;
                Ok(Value::BigInt(Arc::from(Self::add_bigint_decimal(
                    left_bigint,
                    right_bigint,
                ))))
            }
            (Value::Float(left_float), Value::Float(right_float)) => {
                Ok(js_number_to_value(left_float.inner() + right_float.inner()))
            }
            (Value::Int(left_int), Value::Float(right_float)) => {
                Ok(js_number_to_value(*left_int as f64 + right_float.inner()))
            }
            (Value::Float(left_float), Value::Int(right_int)) => {
                Ok(js_number_to_value(left_float.inner() + *right_int as f64))
            }
            (Value::Str(left_string), Value::Str(right_string)) => {
                self.check_string_limit(left_string.len().saturating_add(right_string.len()))?;
                // Exact-code-unit concat heals split surrogate pairs (bd-neika).
                Ok(Value::Str(left_string.concat(right_string)))
            }
            (Value::Str(_), Value::Symbol(_)) | (Value::Symbol(_), Value::Str(_)) => {
                Err(Self::symbol_to_string_error())
            }
            (Value::Str(left_string), other) => {
                let other_string = if other.is_callable() {
                    self.function_native_source_text(module, other)
                } else {
                    self.value_to_string(other)
                };
                self.check_string_limit(left_string.len().saturating_add(other_string.len()))?;
                Ok(Value::Str(
                    left_string.concat(&JsString::from(other_string)),
                ))
            }
            (other, Value::Str(right_string)) => {
                let other_string = if other.is_callable() {
                    self.function_native_source_text(module, other)
                } else {
                    self.value_to_string(other)
                };
                self.check_string_limit(other_string.len().saturating_add(right_string.len()))?;
                Ok(Value::Str(
                    JsString::from(other_string).concat(right_string),
                ))
            }
            _ => {
                let left_number =
                    Self::coerce_to_float(left).ok_or_else(|| InterpreterError::TypeError {
                        expected: "number or string".to_string(),
                        got: format!("{} + {}", left.type_name(), right.type_name()),
                    })?;
                let right_number =
                    Self::coerce_to_float(right).ok_or_else(|| InterpreterError::TypeError {
                        expected: "number or string".to_string(),
                        got: format!("{} + {}", left.type_name(), right.type_name()),
                    })?;
                Self::number_value(left_number + right_number)
            }
        }
    }
}

#[cfg(test)]
mod typed_array_set_budget_tests {
    use super::*;

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "typed-array-set-budget")
    }

    fn pair() -> (InterpreterCore, ObjectId, TypedArrayView, ObjectId) {
        let mut core = core();
        let source = core
            .alloc_typed_array_with_fresh_buffer(TypedArrayKind::Uint8, 128)
            .unwrap();
        let target = core
            .alloc_typed_array_with_fresh_buffer(TypedArrayKind::Uint8, 128)
            .unwrap();
        let (_, source_view) = core
            .typed_array_receiver_view(Value::Object(source), "set")
            .unwrap();
        let (_, target_view) = core
            .typed_array_receiver_view(Value::Object(target), "set")
            .unwrap();
        core.with_array_buffer_bytes_mut(source_view.buffer, |bytes| bytes.fill(7))
            .unwrap();
        (core, target, target_view, source)
    }

    fn assert_accounted(core: &InterpreterCore) {
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert!(core.pending_exception.is_none());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn distinct_buffer_bytes_translates_both_offsets_after_sparse_collections() {
        let mut heap = Heap::new();
        let n = HEAP_CHUNK_SLOTS;
        let [a, b, c] = [ObjectId(9), ObjectId(17), ObjectId((n + 11) as u32)];
        for id in 0..n + 12 {
            if [a, b, c].contains(&ObjectId(id as u32)) {
                heap.push(HeapObject {
                    array_buffer: Some(Box::new(ArrayBufferBacking::with_bytes(vec![id as u8; 3]))),
                    ..HeapObject::default()
                });
            } else {
                heap.push_plain_empty(None, None, false, 1);
            }
        }
        heap.sweep(|id| id % 2 == 1, |_, _| {});
        heap.sweep(|id| [a, b, c].contains(&ObjectId(id as u32)), |_, _| {});
        let bytes = heap.estimated_bytes();
        assert!(heap.distinct_buffer_bytes(a, a).is_none());
        assert!(heap.distinct_buffer_bytes(ObjectId(0), b).is_none());
        assert!(heap.distinct_buffer_bytes(a, ObjectId(n as u32)).is_none());
        for (src, dst) in [(a, b), (b, c), (c, a)] {
            heap.set_slot_shape_id(dst.0 as usize, 17);
            let (read, write) = heap.distinct_buffer_bytes(src, dst).unwrap();
            assert_eq!(read, &[9; 3]);
            assert_eq!(write, &[dst.0 as u8; 3]);
            write.copy_from_slice(read);
            assert_eq!(
                heap.slot_shape_id(dst.0 as usize),
                Some(shape_ic::SHAPE_ID_UNVERIFIED)
            );
            assert_eq!(heap.estimated_bytes(), bytes);
        }
        for id in [a, b, c] {
            assert_eq!(
                heap[id.0 as usize].array_buffer.as_ref().unwrap().bytes,
                [9; 3]
            );
        }
    }

    #[test]
    fn raw_set_groups_only_complete_uninterrupted_copies() {
        // (source start, destination start, aliases)
        for (from, to, aliases) in [(1, 4, true), (4, 1, true), (2, 2, true), (2, 5, false)] {
            for count in [0_usize, 1, 63, 64, 65, 129, 259] {
                let bytes: Vec<u8> = (0..count + 8).map(|i| (i * 37 + 9) as u8).collect();
                for budget in 0..=count.div_ceil(64) {
                    let mut expected = if aliases {
                        bytes.clone()
                    } else {
                        vec![0; bytes.len()]
                    };
                    let width = count.min(budget * 64);
                    let offset = if aliases && to > from && to < from + count {
                        count - width
                    } else {
                        0
                    };
                    expected[to + offset..to + offset + width]
                        .copy_from_slice(&bytes[from + offset..from + offset + width]);

                    let execute = |poll: bool| {
                        let mut core = core();
                        let buffer = core.alloc_array_buffer_object(bytes.len()).unwrap();
                        let dest = if aliases {
                            buffer
                        } else {
                            core.alloc_array_buffer_object(bytes.len()).unwrap()
                        };
                        let source = core
                            .alloc_typed_array_view_object(
                                TypedArrayKind::Uint8,
                                buffer,
                                from,
                                count,
                                count,
                            )
                            .unwrap();
                        let target = core
                            .alloc_typed_array_view_object(
                                TypedArrayKind::Uint8,
                                dest,
                                0,
                                bytes.len(),
                                bytes.len(),
                            )
                            .unwrap();
                        let view = core.typed_array_view_for_object(target).unwrap().unwrap();
                        core.with_array_buffer_bytes_mut(buffer, |v| v.copy_from_slice(&bytes))
                            .unwrap();
                        core.join_binary_storage_label(source, &Label::Secret)
                            .unwrap();
                        let start = core.instructions_executed;
                        let epoch = core.seed_epoch;
                        core.config.cancellation_token = poll.then(CancellationToken::new);
                        core.config.instruction_budget = start + budget as u64;
                        let result =
                            core.typed_array_set_from_typed_array(target, &view, to as f64, source);
                        if width < count {
                            assert!(matches!(
                                result,
                                Err(InterpreterError::BudgetExhausted { .. })
                            ));
                        } else {
                            assert_eq!(result, Ok(Value::Undefined));
                        }
                        assert_eq!(core.instructions_executed - start, budget as u64);
                        core.with_array_buffer_bytes(dest, |actual| {
                            assert_eq!(
                                actual,
                                expected.as_slice(),
                                "from {from} to {to} count {count} budget {budget} poll {poll}"
                            );
                        })
                        .unwrap();
                        let label = if aliases || width != 0 {
                            Label::Secret
                        } else {
                            Label::Public
                        };
                        assert_eq!(core.binary_storage_label(target), label);
                        assert_accounted(&core);
                        (
                            core.seed_epoch.wrapping_sub(epoch),
                            core.estimated_memory_bytes(),
                        )
                    };
                    assert_eq!(execute(false), execute(true));
                }
            }
        }
    }

    #[test]
    fn raw_set_checks_work_and_cancellation_and_labels_partial_copies() {
        let (mut core, target, target_view, source) = pair();
        core.join_binary_storage_label(source, &Label::Secret)
            .unwrap();
        core.config.instruction_budget = core.instructions_executed + 1;
        assert!(matches!(
            core.typed_array_set_from_typed_array(target, &target_view, 0.0, source),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        core.with_array_buffer_bytes(target_view.buffer, |bytes| {
            assert_eq!(&bytes[..64], &[7u8; 64]);
            assert_eq!(&bytes[64..], &[0u8; 64]);
        })
        .unwrap();
        assert_eq!(core.binary_storage_label(target), Label::Secret);
        assert_accounted(&core);

        let (mut core, target, target_view, source) = pair();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        core.config.cancellation_token = Some(cancellation);
        assert_eq!(
            core.typed_array_set_from_typed_array(target, &target_view, 0.0, source),
            Err(InterpreterError::Cancelled)
        );
        core.with_array_buffer_bytes(target_view.buffer, |bytes| {
            assert_eq!(bytes, &[0u8; 128]);
        })
        .unwrap();
        assert_accounted(&core);
    }

    #[test]
    fn overlapping_conversion_admits_snapshot_before_changing_bytes() {
        let mut core = core();
        let storage = core
            .alloc_typed_array_with_fresh_buffer(TypedArrayKind::Uint8, 64)
            .unwrap();
        let (_, storage_view) = core
            .typed_array_receiver_view(Value::Object(storage), "set")
            .unwrap();
        let source = core
            .alloc_typed_array_view_object(TypedArrayKind::Uint8, storage_view.buffer, 0, 32, 32)
            .unwrap();
        let target = core
            .alloc_typed_array_view_object(TypedArrayKind::Uint16, storage_view.buffer, 0, 64, 32)
            .unwrap();
        let (_, target_view) = core
            .typed_array_receiver_view(Value::Object(target), "set")
            .unwrap();
        core.with_array_buffer_bytes_mut(storage_view.buffer, |bytes| bytes.fill(7))
            .unwrap();
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before + 31;
        assert!(matches!(
            core.typed_array_set_from_typed_array(target, &target_view, 0.0, source),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        core.with_array_buffer_bytes(storage_view.buffer, |bytes| {
            assert_eq!(bytes, &[7u8; 64]);
        })
        .unwrap();
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_accounted(&core);
    }
}

#[cfg(test)]
mod buffer_from_native_tests {
    use super::*;

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "buffer-from-native")
    }

    fn native_copy(core: &mut InterpreterCore, source: ObjectId) -> TypedArrayView {
        let value_of = RuntimePropertyKey::String(JsString::from("valueOf"));
        assert!(matches!(
            core.buffer_from_property(None, &Value::Object(source), &value_of)
                .unwrap(),
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::ObjectPrototypeValueOf
        ));
        core.seed_register(0, Value::Object(source)).unwrap();
        let result = core
            .dispatch_builtin_hostcall("builtin:BufferFrom", RegRange { start: 0, count: 1 }, None)
            .unwrap();
        let (result_id, view) = core.buffer_receiver_view(result, "from").unwrap();
        assert_ne!(result_id, source);
        assert_eq!(view.length, 3);
        core.with_array_buffer_bytes(view.buffer, |bytes| {
            assert_eq!(bytes, &[1, 2, 255]);
        })
        .unwrap();
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        view
    }

    #[test]
    fn native_buffer_from_array_uses_inherited_value_of_without_a_module() {
        let mut core = core();
        let prototype = core.ensure_builtin_prototype("Array").unwrap();
        let source = core.alloc_array_with_prototype(Some(prototype)).unwrap();
        for (index, value) in [1, 258, -1].into_iter().enumerate() {
            core.set_object_property(source, index.to_string(), Value::Int(value))
                .unwrap();
        }
        core.set_object_property(source, "length".to_string(), Value::Int(3))
            .unwrap();
        core.mutate_heap(|heap| heap[source.0 as usize].cached_dense_length = Some(3));
        native_copy(&mut core, source);
    }

    #[test]
    fn native_buffer_from_typed_array_uses_inherited_value_of_without_a_module() {
        let mut core = core();
        let source = core
            .alloc_typed_array_from_values(
                TypedArrayKind::Uint16,
                &[Value::Int(1), Value::Int(258), Value::Int(65535)],
            )
            .unwrap();
        let (_, source_view) = core
            .typed_array_receiver_view(Value::Object(source), "set")
            .unwrap();
        let copied_view = native_copy(&mut core, source);
        assert_ne!(copied_view.buffer, source_view.buffer);
        core.with_array_buffer_bytes_mut(copied_view.buffer, |bytes| bytes[0] = 9)
            .unwrap();
        core.with_array_buffer_bytes(source_view.buffer, |bytes| {
            assert_eq!(
                InterpreterCore::read_typed_array_element_bytes(&source_view, bytes, 0),
                Ok(Value::Int(1))
            );
        })
        .unwrap();
    }
}
