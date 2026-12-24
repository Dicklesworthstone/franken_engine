//! What `lowering_pipeline/process_module.js` needs from the engine
//! (bd-zfara): text written without a line break, the environment object, and
//! the events of the end of a run.

use super::*;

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
        while let Some(process) = self.process_listening_for("beforeExit") {
            self.emit_process_event(module, process, "beforeExit")?;
            self.drain_runtime_checkpoint(Some(module))?;
            self.raise_unhandled_rejection()?;
            let idle = self.next_tick_queue.is_empty()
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

    /// `exit`, after a run that ended by itself or by `process.exit`. What a
    /// listener starts is not carried out, and a program that failed gets no
    /// event.
    pub(super) fn emit_process_exit(
        &mut self,
        module: &Ir3Module,
        result: Result<LabeledReturn, InterpreterError>,
    ) -> Result<LabeledReturn, InterpreterError> {
        let completed = matches!(&result, Ok(_) | Err(InterpreterError::Halted));
        let Some(process) = completed
            .then(|| self.process_listening_for("exit"))
            .flatten()
        else {
            return result;
        };
        // A halted script leaves its value in the first register, which a
        // listener would overwrite.
        let completion = match result {
            Ok(completion) => completion,
            Err(_) => LabeledReturn {
                value: self.read_reg(0).unwrap_or(Value::Undefined),
                label: self.get_register_label(0).cloned().unwrap_or(Label::Public),
            },
        };
        match self.emit_process_event(module, process, "exit") {
            Ok(()) => {}
            Err(InterpreterError::ProcessExit { code }) => self.process_exit_code = Some(code),
            Err(error) => return Err(error),
        }
        Ok(completion)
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
