//! PromiseReactionJob with an arbitrary species capability. Its resolve/reject
//! receives the handler completion directly, in the original reaction job.

use super::*;

const REACTION_PROMISE: &str = "promise";
const REACTION_FULFILLED: &str = "onFulfilled";
const REACTION_REJECTED: &str = "onRejected";
const REACTION_FULFILLED_JOB: &str = "fulfillmentJob";
const REACTION_REJECTED_JOB: &str = "rejectionJob";

impl InterpreterCore {
    pub(in crate::baseline_interpreter) fn register_promise_capability_reaction(
        &mut self,
        source: crate::promise_model::PromiseHandle,
        on_fulfilled: Option<crate::closure_model::ClosureHandle>,
        on_rejected: Option<crate::closure_model::ClosureHandle>,
        capability: PromiseCapabilityRecord,
        label: Label,
    ) -> Result<Value, InterpreterError> {
        let handler = |core: &Self, handle: Option<crate::closure_model::ClosureHandle>| {
            handle.map_or(Ok(Value::Undefined), |handle| {
                core.promise_reaction_callee(handle)
            })
        };
        // Ordinary heap storage participates in accounting, GC and snapshots.
        // Both jobs retain the same capability, unreachable from guest code.
        let holder = self.alloc_object_with_properties(&[
            (REACTION_PROMISE, capability.promise.clone()),
            (CAPABILITY_RESOLVE, capability.resolve),
            (CAPABILITY_REJECT, capability.reject),
            (REACTION_FULFILLED, handler(self, on_fulfilled)?),
            (REACTION_REJECTED, handler(self, on_rejected)?),
            (REACTION_FULFILLED_JOB, Value::Undefined),
            (REACTION_REJECTED_JOB, Value::Undefined),
        ])?;
        let fulfilled = self.register_promise_reaction_callable(Value::BuiltinFunction(
            BuiltinFunction::bound_to(
                BuiltinFunctionKind::PromiseCapabilityFulfillReaction,
                holder,
            ),
        ))?;
        let rejected = match self.register_promise_reaction_callable(Value::BuiltinFunction(
            BuiltinFunction::bound_to(BuiltinFunctionKind::PromiseCapabilityRejectReaction, holder),
        )) {
            Ok(handler) => handler,
            Err(error) => {
                self.release_capability_reaction_callables(&[fulfilled.0]);
                return Err(error);
            }
        };
        let result = (|| {
            self.set_object_property(
                holder,
                REACTION_FULFILLED_JOB.to_string(),
                Value::Int(i64::from(fulfilled.0)),
            )?;
            self.set_object_property(
                holder,
                REACTION_REJECTED_JOB.to_string(),
                Value::Int(i64::from(rejected.0)),
            )?;
            // The result handle is only a queue/GC carrier, as for await.
            // It is removed after the selected job without resolving it.
            self.register_promise_then(source, Some(fulfilled), Some(rejected), label)
        })();
        if let Err(error) = result {
            self.release_capability_reaction_callables(&[fulfilled.0, rejected.0]);
            return Err(error);
        }
        Ok(capability.promise)
    }

    pub(in crate::baseline_interpreter) fn promise_capability_reaction(
        &self,
        handler: crate::closure_model::ClosureHandle,
    ) -> Option<BuiltinFunction> {
        match self.promise_reaction_callables.get(&handler.0) {
            Some(Value::BuiltinFunction(builtin))
                if matches!(
                    builtin.kind,
                    BuiltinFunctionKind::PromiseCapabilityFulfillReaction
                        | BuiltinFunctionKind::PromiseCapabilityRejectReaction
                ) =>
            {
                Some(builtin.clone())
            }
            _ => None,
        }
    }

    fn release_capability_reaction_callables(&mut self, handles: &[u32]) {
        let before = self.promise_reaction_callables_memory_bytes();
        for handle in handles {
            self.promise_reaction_callables.remove(handle);
        }
        let released = before.saturating_sub(self.promise_reaction_callables_memory_bytes());
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
    }

    pub(in crate::baseline_interpreter) fn execute_promise_capability_reaction(
        &mut self,
        module: Option<&Ir3Module>,
        builtin: &BuiltinFunction,
        carrier: crate::promise_model::PromiseHandle,
        argument: &crate::object_model::JsValue,
        task_label: &Label,
    ) -> Result<(), InterpreterError> {
        let holder =
            builtin
                .bound_object
                .map(ObjectId)
                .ok_or_else(|| InterpreterError::InternalError {
                    details: "Promise capability reaction lost its holder".to_string(),
                })?;
        let mut handles = [0; 2];
        for (index, slot) in [REACTION_FULFILLED_JOB, REACTION_REJECTED_JOB]
            .into_iter()
            .enumerate()
        {
            let Value::Int(handle) = self.capability_holder_slot(holder, slot) else {
                return Err(InterpreterError::InternalError {
                    details: "Promise capability reaction lost its job identity".to_string(),
                });
            };
            handles[index] =
                u32::try_from(handle).map_err(|_| InterpreterError::InternalError {
                    details: "invalid Promise capability reaction job identity".to_string(),
                })?;
        }
        let result = self.execute_promise_capability_reaction_inner(
            module,
            holder,
            carrier,
            builtin.kind == BuiltinFunctionKind::PromiseCapabilityRejectReaction,
            argument,
            task_label,
        );
        // Only one job can run. Drop both private callables so the unused
        // branch cannot retain every species capability forever.
        self.release_capability_reaction_callables(&handles);
        result
    }

    fn execute_promise_capability_reaction_inner(
        &mut self,
        module: Option<&Ir3Module>,
        holder: ObjectId,
        carrier: crate::promise_model::PromiseHandle,
        rejected: bool,
        argument: &crate::object_model::JsValue,
        task_label: &Label,
    ) -> Result<(), InterpreterError> {
        let module = module.ok_or_else(|| InterpreterError::TypeError {
            expected: "module-backed Promise capability reaction".to_string(),
            got: "missing module context".to_string(),
        })?;
        let argument_bytes = match argument {
            crate::object_model::JsValue::Function(id) if *id >= PROMISE_VALUE_CARRIER_BASE => self
                .promise_value_carriers
                .get(id)
                .map_or(0, Self::estimate_value_bytes),
            other => crate::promise_model::estimate_js_value_memory_bytes(other),
        };
        self.with_promise_temporary_bytes(argument_bytes, |core| {
            let argument = core.js_value_to_value(argument);
            core.in_promise_resolution_context(task_label, |core| {
                let handler = core.capability_holder_slot(
                    holder,
                    if rejected {
                        REACTION_REJECTED
                    } else {
                        REACTION_FULFILLED
                    },
                );
                let (reject_completion, completion, completion_label) =
                    if matches!(handler, Value::Undefined) {
                        (rejected, argument, task_label.clone())
                    } else {
                        let outcome = core.with_event_job_gc_request(
                            vec![Value::Object(holder), Value::Promise(carrier.0)],
                            |core| {
                                core.execute_promise_reaction_callee(
                                    Some(module),
                                    handler,
                                    vec![argument],
                                    task_label.clone(),
                                    CallbackResult::Settles,
                                )
                            },
                        );
                        match outcome {
                            Ok((value, label)) => (false, value, label),
                            Err(error) => {
                                // Resource/cancellation/containment failures
                                // leave without invoking a guest capability.
                                let (thrown, label) = core.promise_rejection_completion(error)?;
                                (true, thrown, label)
                            }
                        }
                    };
                let label = task_label.join(&completion_label);
                let callback = core.capability_holder_slot(
                    holder,
                    if reject_completion {
                        CAPABILITY_REJECT
                    } else {
                        CAPABILITY_RESOLVE
                    },
                );
                core.with_promise_temporary_bytes(
                    Self::estimate_value_bytes(&completion),
                    |core| {
                        core.with_event_job_gc_request(
                            vec![Value::Object(holder), Value::Promise(carrier.0)],
                            |core| {
                                core.invoke_callback(
                                    Some(module),
                                    callback,
                                    Value::Undefined,
                                    vec![completion],
                                    Some(label),
                                    CallbackResult::Unused,
                                )
                            },
                        )
                    },
                )?;
                // Ignore the callback's result without PromiseResolve. A
                // thrown resolve/reject hook remains this job's abrupt result.
                Ok(())
            })
        })
    }
}
