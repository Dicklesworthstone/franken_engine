//! What `lowering_pipeline/process_module.js` needs from the engine
//! (bd-zfara): text written without a line break, the environment object, and
//! the events of the end of a run.

use super::*;

/// How an error got to where nothing caught it. Listeners for
/// `uncaughtException` get the name as their second argument.
#[derive(Clone, Copy)]
pub(super) enum UncaughtFrom {
    Throw,
    Rejection,
}

impl UncaughtFrom {
    const fn name(self) -> &'static str {
        match self {
            Self::Throw => "uncaughtException",
            Self::Rejection => "unhandledRejection",
        }
    }
}

/// The environment object of the `process` module.
pub(super) const PROCESS_ENVIRONMENT_KEY: &str = "\0franken-engine/process-environment";

/// Standard output, then standard error.
pub(super) type OpenLines = [String; 2];

fn open_line(level: ConsoleLevel) -> usize {
    match level {
        ConsoleLevel::Log | ConsoleLevel::Info => 0,
        ConsoleLevel::Warn | ConsoleLevel::Error => 1,
    }
}

impl InterpreterCore {
    /// `process.stdout.write` and `process.stderr.write`. The console record
    /// holds lines, so text after the last line break waits for the rest.
    pub(super) fn write_process_output(
        &mut self,
        capability: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let Value::Str(text) = self.arg_or_undefined(args, 0)? else {
            return Err(InterpreterError::TypeError {
                expected: "output text".to_string(),
                got: "another value".to_string(),
            });
        };
        let level = if capability == crate::capability::PROCESS_STDERR_CAPABILITY {
            ConsoleLevel::Error
        } else {
            ConsoleLevel::Log
        };
        let text = text.as_utf8_projection();
        let mut rest = text;
        while let Some((line, after)) = rest.split_once('\n') {
            self.push_console_output(level, line.to_string())?;
            rest = after;
        }
        if !rest.is_empty() {
            let waiting: usize = self.open_console_lines.iter().map(String::len).sum();
            let bytes = self
                .console_output_bytes
                .saturating_add(waiting)
                .saturating_add(rest.len());
            if bytes > self.config.max_console_bytes {
                return Err(InterpreterError::ConsoleBudgetExceeded {
                    entries: self.console_output.len(),
                    max_entries: self.config.max_console_entries,
                    bytes,
                    max_bytes: self.config.max_console_bytes,
                });
            }
            self.open_console_lines[open_line(level)].push_str(rest);
        }
        self.emit_witness(WitnessEventKind::HostcallDispatched, Some(capability));
        Ok(Value::Undefined)
    }

    /// `message` after the text that waits on its stream.
    pub(super) fn finish_open_console_line(
        &mut self,
        level: ConsoleLevel,
        message: String,
    ) -> String {
        let mut line = std::mem::take(&mut self.open_console_lines[open_line(level)]);
        if line.is_empty() {
            return message;
        }
        line.push_str(&message);
        line
    }

    /// Record text that no line break has ended.
    pub(super) fn flush_open_console_lines(&mut self) -> Result<(), InterpreterError> {
        for level in [ConsoleLevel::Log, ConsoleLevel::Error] {
            if !self.open_console_lines[open_line(level)].is_empty() {
                self.push_console_output(level, String::new())?;
            }
        }
        Ok(())
    }

    /// The proxy that `process.env` is. The engine's own source supplies the
    /// handler, so a walk of the module's state may look inside this one.
    pub(super) fn process_environment(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (Value::Object(target), handler) = (
            self.arg_or_undefined(args, 0)?,
            self.arg_or_undefined(args, 1)?,
        ) else {
            return Err(InterpreterError::TypeError {
                expected: "the assigned environment names".to_string(),
                got: "another value".to_string(),
            });
        };
        let environment = self.create_proxy_object(target, handler)?;
        self.mutate_builtin_prototypes(|prototypes| {
            prototypes.insert(PROCESS_ENVIRONMENT_KEY.to_string(), environment);
        });
        Ok(Value::Object(environment))
    }

    /// The names of the variables that the operator supplies, or `undefined`
    /// where only the host knows them or the program may not read them. That
    /// there are none is known without a grant.
    pub(super) fn process_environment_names(&mut self) -> Result<Value, InterpreterError> {
        let is_granted = self
            .config
            .granted_capabilities
            .contains(&RuntimeCapability::EnvRead);
        let names: Vec<Value> = match self.config.ordinary_environment.as_deref() {
            Some(names) if is_granted || names.is_empty() => {
                names.iter().map(|name| Value::str(name.as_str())).collect()
            }
            _ => return Ok(Value::Undefined),
        };
        if !names.is_empty() {
            // As for `name in process.env`.
            self.join_into_pending_hostcall_result_label(Some(Label::Internal))?;
        }
        Ok(Value::Object(self.alloc_array_from_values(&names)?))
    }

    /// `process.getBuiltinModule(id)` for a string: a core module, under the
    /// grant, the import check and the label of `require`, or `undefined`. A
    /// resolver that the embedder installed decides alone which modules exist.
    pub(super) fn process_builtin_module(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let id = self.arg_or_undefined(args, 0)?;
        let is_known = self.module_resolver.is_none()
            && matches!(&id, Value::Str(id) if id
                .as_str()
                .is_some_and(|id| NativeBuiltinModule::from_specifier(id).is_some()));
        if !is_known {
            return Ok(Value::Undefined);
        }
        check_hostcall_capability_gate(self, "module_load", self.ip as u32)?;
        self.emit_witness(
            WitnessEventKind::HostcallDispatched,
            Some("cap:module_load"),
        );
        let mut loaded_from = LoadedFrom::Host;
        let exports = self.dispatch_require_hostcall_from(args, module, &mut loaded_from)?;
        if loaded_from == LoadedFrom::EngineEffects
            && let (Some(module), Value::Object(object)) = (module, &exports)
        {
            let state =
                self.native_builtin_state_label_with_floor(module, *object, Label::Public)?;
            self.join_into_pending_hostcall_result_label(Some(state))?;
        }
        Ok(exports)
    }

    /// `beforeExit`, whenever nothing is left to do. A listener may start more
    /// work, and the event comes again after it.
    pub(super) fn emit_before_exit(&mut self, module: &Ir3Module) -> Result<(), InterpreterError> {
        let mut rounds = 0;
        while let Some(process) = self.process_listening_for("beforeExit") {
            self.count_round(&mut rounds)?;
            let emitted = self.emit_process_event(module, process, "beforeExit");
            let failed = emitted.is_err();
            if let Err(error) = emitted {
                self.uncaught_error(Some(module), error, UncaughtFrom::Throw)?;
            }
            self.end_tick(Some(module))?;
            let idle = !failed
                && self.next_tick_queue.is_empty()
                && self.event_loop.microtasks.is_empty()
                && (!self.event_loop.has_pending_work()
                    || self.only_unref_or_cancelled_timers_pending());
            if idle {
                break;
            }
            self.run_event_loop_until_idle_with_module(Some(module))?;
        }
        Ok(())
    }

    /// `exit`, after a run that ended by itself, by `process.exit` or by an
    /// error that nothing caught. What a listener starts is not carried out.
    pub(super) fn emit_process_exit(
        &mut self,
        module: &Ir3Module,
        result: Result<LabeledReturn, InterpreterError>,
    ) -> Result<LabeledReturn, InterpreterError> {
        if result.as_ref().is_err_and(Self::stops_guest_execution) {
            return result;
        }
        let failed = matches!(&result, Err(error) if *error != InterpreterError::Halted);
        let Some(process) = self
            .process_listening_for("exit")
            .filter(|_| !self.exit_event_is_over)
        else {
            return result;
        };
        // A halted script leaves its value in the first register, which a
        // listener would overwrite.
        let completion = match result {
            Ok(completion) => completion,
            Err(error) if failed => {
                return Err(self.emit_exit_after_error(module, process, error));
            }
            Err(_) => LabeledReturn {
                value: self.read_reg(0).unwrap_or(Value::Undefined),
                label: self.get_register_label(0).cloned().unwrap_or(Label::Public),
            },
        };
        let emitted = self
            .emit_process_event(module, process, "exit")
            .or_else(|error| self.uncaught_error(Some(module), error, UncaughtFrom::Throw));
        match emitted {
            Ok(()) => {}
            Err(InterpreterError::ProcessExit { code }) => self.process_exit_code = Some(code),
            Err(error) => return Err(error),
        }
        Ok(completion)
    }

    /// `exit` with code 1, or 13 for an entry that waits for ever. The run
    /// keeps the error it failed with, whatever a listener does, unless a
    /// listener meets a limit or a refusal.
    fn emit_exit_after_error(
        &mut self,
        module: &Ir3Module,
        process: ObjectId,
        error: InterpreterError,
    ) -> InterpreterError {
        // That the program failed is known by what its error is known by.
        let mut label = self.failure_text_label(&error);
        let mut code = 1;
        if error == Self::unsettled_top_level_await(false) {
            label = label.join(&self.process_exit_code_label());
            code = self.process_exit_code.unwrap_or(13);
        }
        self.process_exit_code = Some(code);
        let arguments = vec![Value::Int(i64::from(code))];
        let emitted = self.run_after_failure(|core| {
            match core.emit_event_listener_records(module, process, "exit", arguments, label) {
                Err(stopped)
                    if !matches!(stopped, InterpreterError::ProcessExit { .. })
                        && Self::stops_guest_execution(&stopped) =>
                {
                    Err(stopped)
                }
                _ => Ok(()),
            }
        });
        match emitted {
            Ok(()) => error,
            Err(stopped) => stopped,
        }
    }

    /// Let the program run once more after the error that ended it, which stays
    /// what the run failed with unless `run` fails.
    fn run_after_failure(
        &mut self,
        run: impl FnOnce(&mut Self) -> Result<(), InterpreterError>,
    ) -> Result<(), InterpreterError> {
        self.leave_failed_functions()?;
        let place = self.failure_place.take();
        let thrown = self.take_pending_exception_slot();
        let held = thrown.as_ref().map(|(value, _)| value.clone());
        let pins = self.gc_pin_network_values(held);
        let ran = run(self);
        self.gc_unpin_network_values(pins);
        ran?;
        self.failure_place = place;
        self.replace_pending_abrupt_slots(thrown, None)
    }

    /// What still runs after the entry has failed without waiting. The promise
    /// of its evaluation tells of that after the queued jobs and before any
    /// tick. Since Node 26 only a module that waits has such a promise.
    pub(super) fn end_failed_entry(&mut self, module: &Ir3Module) -> Result<(), InterpreterError> {
        if self.config.node_builtins.major() >= 26 {
            return Ok(());
        }
        self.run_after_failure(|core| core.continue_module_checkpoint(Some(module)).map(|_| ()))
    }

    /// The error of an entry whose `await` nothing can settle any more.
    pub(super) fn unsettled_top_level_await(has_pending_work: bool) -> InterpreterError {
        let got = if has_pending_work {
            "pending module Promise after the deterministic event-loop turn limit"
        } else {
            "pending module Promise with no remaining event-loop work"
        };
        InterpreterError::TypeError {
            expected: "top-level await to settle before the event loop became idle".to_string(),
            got: got.to_string(),
        }
    }

    /// Whether the program goes on after `error` if nothing catches it.
    pub(super) fn outlives_error(&self, error: &InterpreterError) -> bool {
        !Self::stops_guest_execution(error)
            && self.process_listening_for("uncaughtException").is_some()
    }

    /// Whether the program listens for errors that nothing caught.
    pub(super) fn hears_uncaught_errors(&self) -> bool {
        [
            "uncaughtException",
            "uncaughtExceptionMonitor",
            "unhandledRejection",
        ]
        .into_iter()
        .any(|event| self.process_listening_for(event).is_some())
    }

    /// Limits, refusals and `process.exit` are not the program's errors.
    pub(super) fn hears_of(&self, error: &InterpreterError) -> bool {
        !Self::stops_guest_execution(error)
            && *error != InterpreterError::Halted
            && self.hears_uncaught_errors()
    }

    /// An error that nothing caught ends the run, unless the program listens
    /// for `uncaughtException`: then the listeners get it and the next job
    /// runs.
    pub(super) fn uncaught_error(
        &mut self,
        module: Option<&Ir3Module>,
        error: InterpreterError,
        from: UncaughtFrom,
    ) -> Result<(), InterpreterError> {
        let Some(module) = module.filter(|_| self.hears_of(&error)) else {
            return Err(error);
        };
        // The listeners run because there was an error.
        let known_by = self.failure_text_label(&error);
        let observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        let (thrown, thrown_label) = self.thrown_completion_value(error.clone(), &observed)?;
        let label = known_by.join(&thrown_label);
        let place = self.failure_place.take();
        self.gc_pin_event_loop_value(thrown.clone());
        let told = self.tell_of_uncaught_error(module, &thrown, &label, from);
        self.gc_unpin_event_loop_value();
        match told {
            Ok(false) => self.failure_place = place,
            // The job that failed did not settle its accounts.
            Ok(true) => return self.sync_estimated_memory_bytes().map(|_| ()),
            Err(failed) => {
                self.exit_event_is_over = !matches!(failed, InterpreterError::ProcessExit { .. });
                return Err(failed);
            }
        }
        if !matches!(error, InterpreterError::UncaughtException { .. }) {
            return Err(error);
        }
        let value = self.uncaught_exception_description(&thrown);
        self.replace_pending_abrupt_slots(Some((thrown, thrown_label)), None)?;
        Err(InterpreterError::UncaughtException { value })
    }

    /// Returns whether a listener took the error.
    fn tell_of_uncaught_error(
        &mut self,
        module: &Ir3Module,
        thrown: &Value,
        label: &Label,
        from: UncaughtFrom,
    ) -> Result<bool, InterpreterError> {
        for event in ["uncaughtExceptionMonitor", "uncaughtException"] {
            let Some(process) = self.process_listening_for(event) else {
                continue;
            };
            let arguments = vec![thrown.clone(), Value::str(from.name())];
            self.emit_event_listener_records(module, process, event, arguments, label.clone())?;
            if event == "uncaughtException" {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Listeners are not called by the functions that failed.
    pub(super) fn leave_failed_functions(&mut self) -> Result<(), InterpreterError> {
        self.materialize_scope_inert_terminal_frame()?;
        self.catch_frames.clear();
        self.clear_finally_frames();
        self.pending_finally_entry = None;
        self.unwind_call_stack_to(0).map(|_| ())
    }

    /// An error that the entry left with. A program that listens for it goes
    /// on with what the entry had started by then.
    pub(super) fn failed_entry(
        &mut self,
        module: &Ir3Module,
        error: InterpreterError,
    ) -> Result<LabeledReturn, InterpreterError> {
        self.leave_failed_functions()?;
        // The evaluation of an ES module is a promise, since Node 26 only that
        // of one which waits.
        if self.config.commonjs_entry || self.config.node_builtins.major() >= 26 {
            self.uncaught_error(Some(module), error, UncaughtFrom::Throw)?;
        } else {
            // The jobs in the queue run before the promise tells of the
            // failure. The ticks do not.
            let outcome = self.materialize_module_guest_exception(Err(error));
            if outcome.as_ref().is_err_and(Self::stops_guest_execution) {
                return outcome;
            }
            self.replace_top_level_await_outcome(outcome);
            self.end_waiting_entry(Some(module))?;
        }
        Ok(LabeledReturn {
            value: Value::Undefined,
            label: Label::Public,
        })
    }

    /// `continue_module_checkpoint`, for a program that can go on after an
    /// error of a job.
    pub(super) fn module_checkpoint(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<bool, InterpreterError> {
        self.continue_module_checkpoint(module).or_else(|error| {
            self.uncaught_error(module, error, UncaughtFrom::Throw)
                .map(|()| false)
        })
    }

    /// The promise of an entry that failed tells of it after the queued jobs and
    /// before any tick.
    fn end_waiting_entry(&mut self, module: Option<&Ir3Module>) -> Result<(), InterpreterError> {
        let mut rounds = 0;
        while let Err(error) = self.continue_module_checkpoint(module) {
            self.count_round(&mut rounds)?;
            self.uncaught_error(module, error, UncaughtFrom::Throw)?;
        }
        match self.take_top_level_await_outcome() {
            Some(Err(error)) => self.uncaught_error(module, error, UncaughtFrom::Rejection),
            _ => Ok(()),
        }
    }

    fn entry_failed_after_it_waited(&self) -> bool {
        matches!(self.top_level_await_outcome, Some(Err(_)))
    }

    /// The end of a tick: the jobs and ticks that are queued, then the
    /// rejections that nothing has handled, until nothing is left of either.
    pub(super) fn end_tick(&mut self, module: Option<&Ir3Module>) -> Result<(), InterpreterError> {
        let mut rounds = 0;
        loop {
            self.count_round(&mut rounds)?;
            if self.entry_failed_after_it_waited() {
                self.end_waiting_entry(module)?;
            } else if let Err(error) = self.drain_runtime_checkpoint(module) {
                self.uncaught_error(module, error, UncaughtFrom::Throw)?;
            } else if !self.entry_failed_after_it_waited()
                && !self.report_unhandled_rejections(module)?
            {
                return Ok(());
            }
        }
    }

    /// Listeners can be built-in functions, which run no instruction, so what
    /// repeats because of them has a bound of its own.
    fn count_round(&self, rounds: &mut u64) -> Result<(), InterpreterError> {
        let budget = self.config.instruction_budget.max(10_000);
        *rounds += 1;
        if *rounds > budget {
            return Err(InterpreterError::BudgetExhausted {
                executed: *rounds,
                budget,
            });
        }
        Ok(())
    }

    /// Returns whether a listener ran, which can have queued more jobs.
    fn report_unhandled_rejections(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<bool, InterpreterError> {
        if !self.hears_uncaught_errors() {
            return self.raise_unhandled_rejection().map(|()| false);
        }
        let rejected = self.promise_store.take_unhandled_rejections();
        let pins =
            self.gc_pin_network_values(rejected.iter().map(|promise| Value::Promise(promise.0)));
        let reported = rejected
            .iter()
            .try_for_each(|promise| self.report_unhandled_rejection(module, *promise));
        self.gc_unpin_network_values(pins);
        reported.map(|()| !rejected.is_empty())
    }

    fn report_unhandled_rejection(
        &mut self,
        module: Option<&Ir3Module>,
        promise: crate::promise_model::PromiseHandle,
    ) -> Result<(), InterpreterError> {
        let Ok(crate::promise_model::PromiseRecord {
            state: crate::promise_model::PromiseState::Rejected(reason),
            label,
            ..
        }) = self.promise_store.get(promise)
        else {
            return Ok(());
        };
        let label = label.clone();
        let reason = self.js_value_to_value(reason);
        if let Some(module) = module
            && let Some(process) = self.process_listening_for("unhandledRejection")
        {
            let arguments = vec![reason, Value::Promise(promise.0)];
            return match self.emit_event_listener_records(
                module,
                process,
                "unhandledRejection",
                arguments,
                label,
            ) {
                Ok(_) => Ok(()),
                Err(error) => self.uncaught_error(Some(module), error, UncaughtFrom::Throw),
            };
        }
        let error = self.rejection_as_error(module, reason, &label)?;
        let value = self.uncaught_exception_description(&error);
        self.replace_pending_abrupt_slots(Some((error, label)), None)?;
        self.uncaught_error(
            module,
            InterpreterError::UncaughtException { value },
            UncaughtFrom::Rejection,
        )
    }

    /// What `uncaughtException` gets for a rejection: the reason, if it has a
    /// stack, and otherwise an error that names it.
    fn rejection_as_error(
        &mut self,
        module: Option<&Ir3Module>,
        reason: Value,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        if let Value::Object(id) = &reason
            && self
                .heap
                .get(id.0 as usize)
                .is_some_and(|object| object.own_runtime_property_value(&"stack".into()).is_some())
        {
            return Ok(reason);
        }
        let shown = self.value_in_message(module, &reason);
        let error = self.construct_buffer_node_error(
            "Error",
            "ERR_UNHANDLED_REJECTION",
            format!(
                "This error originated either by throwing inside of an async function without a \
                 catch block, or by rejecting a promise which was not handled with .catch(). The \
                 promise rejected with the reason \"{shown}\"."
            ),
        )?;
        if let Value::Object(id) = &error {
            let name = Value::str("UnhandledPromiseRejection");
            self.set_object_property(*id, "name".to_string(), name)?;
            if *label != Label::Public {
                self.set_own_runtime_property_label(*id, &"message".into(), label)?;
            }
        }
        Ok(error)
    }

    /// The `process` module, when the program loaded it and listens for `event`.
    fn process_listening_for(&self, event: &str) -> Option<ObjectId> {
        let process = *self.builtin_prototypes.get(PROCESS_MODULE_KEY)?;
        (!self.event_listener_records_for(process, event).is_empty()).then_some(process)
    }

    fn emit_process_event(
        &mut self,
        module: &Ir3Module,
        process: ObjectId,
        event: &str,
    ) -> Result<(), InterpreterError> {
        let label = self.process_exit_code_label();
        let code = Value::Int(i64::from(self.process_exit_code.unwrap_or(0)));
        self.emit_event_listener_records(module, process, event, vec![code], label)
            .map(|_| ())
    }

    /// `process.exitCode` accepts values up to Internal, and keeps no label.
    pub(super) fn process_exit_code_label(&self) -> Label {
        if self.process_exit_code.is_some() {
            Label::Internal
        } else {
            Label::Public
        }
    }
}
