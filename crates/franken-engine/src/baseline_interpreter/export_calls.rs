//! Serve a host's calls to the exports of the program that has just loaded
//! (`extension_calls`).

use super::*;
use crate::extension_calls::{ExportCall, ExportOutcome, ExportReply, HostRequest};

/// A value with its label, or the program's own error.
type Completion = Result<(Value, Label), ExportOutcome>;

impl InterpreterCore {
    /// Answer calls until the host has no more, then let pending timers finish.
    /// An error returned here ends the instance.
    pub(super) fn serve_export_calls(
        &mut self,
        module: &Ir3Module,
    ) -> Result<(), InterpreterError> {
        let Some(calls) = self.export_calls.clone() else {
            return Ok(());
        };
        // The host may call as soon as the entry is evaluated, and a call can
        // import the entry again.
        let entry = self
            .entry_module_specifier
            .as_deref()
            .unwrap_or(&module.header.source_label);
        if let Some(record) = self.module_state.modules.get_mut(entry) {
            record.status = ModuleRuntimeStatus::Evaluated;
        }
        let left_by_load = self
            .config
            .instruction_budget
            .saturating_sub(self.instructions_executed);
        loop {
            let call = match calls.next_request() {
                HostRequest::Call(call) => call,
                HostRequest::Close => break,
                HostRequest::Stop(reason) => return Err(InterpreterError::Terminated { reason }),
            };
            let started = self.instructions_executed;
            self.config.instruction_budget = started.saturating_add(call.instruction_budget);
            let outcome = self
                .run_export_call(module, &call)
                .and_then(|outcome| self.flush_open_console_lines().map(|()| outcome));
            calls.finish_call(&ExportReply {
                instructions: self.instructions_executed.saturating_sub(started),
                console: self.take_console_output(),
                outcome: match &outcome {
                    Ok(outcome) => outcome.clone(),
                    Err(InterpreterError::Halted) => ExportOutcome::Ended {
                        error: "the extension called process.exit".to_string(),
                        label: self.run_label.clone(),
                    },
                    Err(error) => ExportOutcome::Ended {
                        error: error.to_string(),
                        label: self.failure_text_label(error),
                    },
                },
            });
            outcome?;
        }
        self.config.instruction_budget = self.instructions_executed.saturating_add(left_by_load);
        self.run_event_loop_until_idle_with_module(Some(module))?;
        self.emit_before_exit(module)
    }

    fn run_export_call(
        &mut self,
        module: &Ir3Module,
        call: &ExportCall,
    ) -> Result<ExportOutcome, InterpreterError> {
        self.check_event_job_cancellation()?;
        let completion = self.invoke_export(module, call)?;
        let returned = match completion {
            Ok((value, label)) => {
                self.gc_pin_event_loop_value(value.clone());
                let settled = self.settle_export_result(module, value, label);
                self.gc_unpin_event_loop_value();
                settled?
            }
            Err(thrown) => Err(thrown),
        };
        let mut outcome = match returned {
            Ok((value, label)) => {
                match self.call_json_builtin(module, "builtin:JsonStringify", value, label)? {
                    Ok((text, label)) => ExportOutcome::Returned {
                        json: match text {
                            Value::Str(text) => Some(text.to_string()),
                            _ => None,
                        },
                        // Whether and what the program answered can depend on
                        // anything that steered it.
                        label: label.join(&self.run_label),
                    },
                    Err(thrown) => thrown,
                }
            }
            Err(outcome) => outcome,
        };
        // An answer is at least as protected as what the host passed in.
        if let ExportOutcome::Returned { label, .. } | ExportOutcome::Threw { label, .. } =
            &mut outcome
        {
            *label = label.join(&call.label);
        }
        // A `toJSON` method can queue jobs, and a call that threw has not run
        // the ones it queued.
        self.drain_runtime_checkpoint(Some(module))?;
        self.raise_unhandled_rejection()?;
        self.clear_pending_abrupt_slots();
        self.replace_pending_hostcall_result_label(None)?;
        Ok(outcome)
    }

    fn invoke_export(
        &mut self,
        module: &Ir3Module,
        call: &ExportCall,
    ) -> Result<Completion, InterpreterError> {
        let callee = match self.entry_export(module, &call.export) {
            Ok(Some(callee)) => callee,
            Ok(None) => return Ok(Err(ExportOutcome::NotCallable)),
            Err(error) => return self.thrown_by_export(error).map(Err),
        };
        let text = Value::str(call.arguments.as_str());
        let arguments =
            match self.call_json_builtin(module, "builtin:JsonParse", text, call.label.clone())? {
                Ok((Value::Object(id), _)) => self.export_call_arguments(id)?,
                Ok(_) => {
                    return Err(InterpreterError::InternalError {
                        details: "the arguments of an export call are not a JSON array".to_string(),
                    });
                }
                Err(thrown) => return Ok(Err(thrown)),
            };
        // The arguments carry the label from here on. Left pending, it would
        // say that they decided to call the export, and as the label of the
        // whole call it would say that they chose the function.
        self.replace_pending_hostcall_result_label(None)?;
        let invoked = if call.label == Label::Public {
            self.invoke_callback(
                Some(module),
                callee,
                Value::Undefined,
                arguments,
                Some(Label::Public),
                CallbackResult::Unused,
            )
        } else {
            let labels = IsolatedCallLabels {
                receiver: Label::Public,
                arguments: IsolatedArgumentLabels::Uniform(call.label.clone()),
            };
            self.preflight_inline_method_call_with_labels(
                Some(module),
                &callee,
                arguments.len(),
                None,
                Some(&labels),
                0,
            )
            .and_then(|_| {
                self.run_labeled_callback(
                    Some(module),
                    callee,
                    Value::Undefined,
                    arguments,
                    None,
                    Some(labels),
                    CallbackResult::Unused,
                )
            })
        };
        match invoked {
            Ok(completion) => Ok(Ok(completion)),
            Err(error) => self.thrown_by_export(error).map(Err),
        }
    }

    /// The function the entry module exports under `name`.
    fn entry_export(
        &mut self,
        module: &Ir3Module,
        name: &str,
    ) -> Result<Option<Value>, InterpreterError> {
        let entry = self
            .entry_module_specifier
            .as_deref()
            .unwrap_or(&module.header.source_label);
        let Some(record) = self.module_state.modules.get(entry) else {
            return Ok(None);
        };
        let namespace = record.namespace_object;
        let key = RuntimePropertyKey::String(JsString::from(name));
        let observation = self.begin_property_observation([])?;
        let selected = self.iterator_protocol_property(
            Some(module),
            namespace,
            &key,
            Value::Object(namespace),
        );
        let value = self.finish_property_read_observation(observation, selected)?;
        // Which function runs is a decision, and this read was not an
        // instruction the implicit-flow rule sees.
        if let Some(label) = self.pending_hostcall_result_label.clone() {
            self.raise_run_label(&label)?;
        }
        Ok(value.is_callable().then_some(value))
    }

    fn export_call_arguments(&mut self, array: ObjectId) -> Result<Vec<Value>, InterpreterError> {
        let object = self
            .heap
            .get(array.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: array.0 })?;
        let mut arguments = Vec::new();
        loop {
            let key = RuntimePropertyKey::String(JsString::from(arguments.len().to_string()));
            match object.own_runtime_property_value(&key) {
                Some(value) => arguments.push(value),
                None => return Ok(arguments),
            }
        }
    }

    fn call_json_builtin(
        &mut self,
        module: &Ir3Module,
        builtin: &'static str,
        argument: Value,
        label: Label,
    ) -> Result<Completion, InterpreterError> {
        let result = self.invoke_callback(
            Some(module),
            Value::BuiltinFunction(BuiltinFunction::static_hostcall(builtin)),
            Value::Undefined,
            vec![argument],
            Some(label),
            CallbackResult::Unused,
        );
        match result {
            Ok(completion) => Ok(Ok(completion)),
            Err(error) => self.thrown_by_export(error).map(Err),
        }
    }

    /// Run the jobs the call queued and, for a promise, what it waits for.
    /// Timers nobody waits for stay for a later call.
    fn settle_export_result(
        &mut self,
        module: &Ir3Module,
        value: Value,
        label: Label,
    ) -> Result<Completion, InterpreterError> {
        let Value::Promise(id) = value else {
            self.drain_runtime_checkpoint(Some(module))?;
            self.raise_unhandled_rejection()?;
            return Ok(Ok((value, label)));
        };
        let handle = crate::promise_model::PromiseHandle(id);
        let missing = |error: crate::promise_model::PromiseError| InterpreterError::InternalError {
            details: format!("the promise an export returned: {error}"),
        };
        // The host is the promise's handler.
        self.promise_store
            .mark_rejection_handled(handle)
            .map_err(missing)?;
        self.drain_runtime_checkpoint(Some(module))?;
        self.raise_unhandled_rejection()?;
        if !self.promise_is_settled(handle) {
            // How long the host waits now depends on which promise this is.
            self.raise_run_label(&label)?;
        }
        self.run_event_loop_until(Some(module), |core| core.promise_is_settled(handle))?;
        let record = self.promise_store.get(handle).map_err(missing)?;
        let label = label.join(&record.label);
        match &record.state {
            crate::promise_model::PromiseState::Fulfilled(value) => {
                Ok(Ok((self.js_value_to_value(value), label)))
            }
            crate::promise_model::PromiseState::Rejected(reason) => {
                let reason = self.js_value_to_value(reason);
                let value = self.uncaught_exception_description(&reason);
                self.replace_pending_abrupt_slots(Some((reason, label)), None)?;
                self.thrown_by_export(InterpreterError::UncaughtException { value })
                    .map(Err)
            }
            crate::promise_model::PromiseState::Pending => Ok(Err(ExportOutcome::NeverSettled)),
        }
    }

    /// Turn an error the program could have caught into the call's outcome.
    /// Any other error ends the instance.
    fn thrown_by_export(
        &mut self,
        error: InterpreterError,
    ) -> Result<ExportOutcome, InterpreterError> {
        if matches!(error, InterpreterError::Halted) || Self::stops_guest_execution(&error) {
            return Err(error);
        }
        let label = self.failure_text_label(&error);
        self.clear_pending_abrupt_slots();
        let error = match error {
            InterpreterError::UncaughtException { value } => value,
            error => error.to_string(),
        };
        Ok(ExportOutcome::Threw { error, label })
    }

    fn take_console_output(&mut self) -> Vec<ConsoleEntry> {
        self.console_output_bytes = 0;
        std::mem::take(&mut self.console_output)
    }
}
