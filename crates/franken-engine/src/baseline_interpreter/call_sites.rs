//! What a program can change about the `stack` of an error, as in V8:
//! `Error.stackTraceLimit`, the function below which
//! `Error.captureStackTrace(target, function)` starts, and
//! `Error.prepareStackTrace(error, callSites)`, which makes the value itself.
//!
//! V8 takes the frames when an error is made and writes the text when `stack`
//! is first read, so that a `name` or `message` set in between shows. Packages
//! use the hook, which runs at that moment too, to find out which file called
//! them. An error therefore gets a pair of accessors over an engine-owned
//! holder, which has the frames, the call sites if a hook is set and, from the
//! first read on, the value.
//!
//! Three differences from V8 remain. A hook that is set only after the error
//! was made is not run. `getThis` and `getFunction` answer undefined, which V8
//! does for strict code only. The receiver's type is told for a method that
//! the receiver holds under the method's own name, and is null otherwise.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::lane_router::{StackFrameInfo, StackFunction, StackTraceConfig};
use super::*;

type ResultOf<T> = Result<T, InterpreterError>;

/// Key of the call sites' prototype in `builtin_prototypes`; no program can
/// name it.
const PROTOTYPE: &str = "\0franken-engine/call-site";

/// Frames in a `stack` until a program sets `Error.stackTraceLimit`.
const DEFAULT_STACK_TRACE_LIMIT: usize = 10;

/// Frames in a `stack` at most. V8 has no such bound; here writing frames is
/// work that the instruction budget does not count.
const MAX_STACK_TRACE_LIMIT: usize = 200;

/// `CallSite.prototype`, in V8's order. `getPosition`, `getScriptHash` and the
/// two `getEnclosing…` members are absent: the engine does not know them.
pub(super) const METHODS: [&str; 18] = [
    "getColumnNumber",
    "getEvalOrigin",
    "getFileName",
    "getFunction",
    "getFunctionName",
    "getLineNumber",
    "getMethodName",
    "getPromiseIndex",
    "getScriptNameOrSourceURL",
    "getThis",
    "getTypeName",
    "isAsync",
    "isConstructor",
    "isEval",
    "isNative",
    "isPromiseAll",
    "isToplevel",
    "toString",
];

/// One frame of a stack, as a `CallSite` object reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct CallSite {
    pub(super) function_name: Option<String>,
    pub(super) file_name: String,
    /// 1-based, 0 if unknown.
    pub(super) line: u32,
    /// 1-based, 0 if unknown.
    pub(super) column: u32,
    /// The receiver's class, if the function is a method of the receiver.
    pub(super) type_name: Option<String>,
    pub(super) is_constructor: bool,
}

impl CallSite {
    pub(super) fn estimated_bytes(&self) -> u64 {
        let texts = self.file_name.len()
            + self.function_name.as_ref().map_or(0, String::len)
            + self.type_name.as_ref().map_or(0, String::len);
        (std::mem::size_of::<Self>() as u64).saturating_add(texts as u64)
    }

    fn member(&self, method: &str) -> Option<Value> {
        let text = |text: &Option<String>| text.as_deref().map_or(Value::Null, Value::str);
        let position = |position: u32| match position {
            0 => Value::Null,
            known => Value::Int(i64::from(known)),
        };
        Some(match method {
            "getFileName" | "getScriptNameOrSourceURL" => Value::str(self.file_name.as_str()),
            "getLineNumber" => position(self.line),
            "getColumnNumber" => position(self.column),
            "getFunctionName" => text(&self.function_name),
            "getTypeName" => text(&self.type_name),
            "getMethodName" => match &self.type_name {
                Some(_) => text(&self.function_name),
                None => Value::Null,
            },
            "getEvalOrigin" | "getFunction" | "getThis" => Value::Undefined,
            "getPromiseIndex" => Value::Null,
            "isConstructor" => Value::Bool(self.is_constructor),
            "isToplevel" => Value::Bool(self.type_name.is_none() && !self.is_constructor),
            // Generated code is a program of its own here, and neither native
            // frames nor the awaiting callers of a function are on the stack.
            "isAsync" | "isEval" | "isNative" | "isPromiseAll" => Value::Bool(false),
            "toString" => Value::str(self.to_string()),
            _ => return None,
        })
    }
}

/// V8's text of a call site: `f (file:1:2)`, `new A (…)`, `A.m (…)`, or only
/// the place outside of a named function.
impl fmt::Display for CallSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let named = match (&self.function_name, &self.type_name) {
            (name, _) if self.is_constructor => {
                write!(f, "new {} (", name.as_deref().unwrap_or("<anonymous>"))?;
                true
            }
            (Some(name), Some(owner)) => {
                write!(f, "{owner}.{name} (")?;
                true
            }
            (Some(name), None) => {
                write!(f, "{name} (")?;
                true
            }
            (None, _) => false,
        };
        f.write_str(&self.file_name)?;
        if self.line > 0 {
            write!(f, ":{}", self.line)?;
            if self.column > 0 {
                write!(f, ":{}", self.column)?;
            }
        }
        if named { f.write_str(")") } else { Ok(()) }
    }
}

/// What the program set on `Error`.
struct StackSettings {
    /// `None` if `Error.stackTraceLimit` is not a number: then `stack` is
    /// undefined.
    limit: Option<usize>,
    hook: Option<Value>,
}

impl InterpreterCore {
    /// An error's `stack` shows both settings, so a protected one counts for
    /// the whole run.
    fn stack_settings(&mut self) -> ResultOf<StackSettings> {
        let untouched = StackSettings {
            limit: Some(DEFAULT_STACK_TRACE_LIMIT),
            hook: None,
        };
        let error = Value::BuiltinFunction(BuiltinFunction::standard_constructor("Error"));
        let Some(statics) = self.function_own_property_object_optional_module(None, &error)? else {
            return Ok(untouched);
        };
        let read = |name: &str| {
            let key = RuntimePropertyKey::from(name);
            let value = self
                .heap
                .get(statics.0 as usize)
                .and_then(|object| object.own_runtime_property_value(&key));
            (value, self.own_stored_runtime_property_label(statics, &key))
        };
        let (limit, limit_label) = read("stackTraceLimit");
        let (hook, hook_label) = read("prepareStackTrace");
        self.raise_run_label(&limit_label.join(&hook_label))?;
        let most = MAX_STACK_TRACE_LIMIT;
        Ok(StackSettings {
            limit: match limit {
                Some(Value::Int(limit)) => Some(usize::try_from(limit).unwrap_or(0).min(most)),
                Some(Value::Float(limit)) => Some(limit.inner().clamp(0.0, most as f64) as usize),
                _ => None,
            },
            hook: hook.filter(Value::is_callable),
        })
    }

    /// The frames that `console.trace` prints.
    pub(super) fn format_stack_trace(&mut self) -> ResultOf<String> {
        let max_frames = self.stack_settings()?.limit.unwrap_or(0);
        let frames = self.capture_stack_frames(&StackTraceConfig::first(max_frames));
        Ok(Self::format_captured_frames(&frames))
    }

    /// Give `target` its own `stack` with the frames of the present call stack,
    /// or with those that follow the newest call of `below`.
    pub(super) fn set_error_stack(
        &mut self,
        target: ObjectId,
        below: Option<StackFunction>,
    ) -> ResultOf<()> {
        let settings = self.stack_settings()?;
        let key = RuntimePropertyKey::from("stack");
        let Some(max_frames) = settings.limit else {
            self.set_object_property(target, "stack".to_string(), Value::Undefined)?;
            return self.set_own_property_attributes(target, &key, NON_ENUMERABLE_DATA_ATTRIBUTES);
        };
        let frames = self.capture_stack_frames(&StackTraceConfig {
            with_receivers: settings.hook.is_some(),
            below,
            ..StackTraceConfig::first(max_frames)
        });
        let holder = self.alloc_object_with_prototype(None)?;
        if settings.hook.is_some() {
            let sites = frames
                .iter()
                .filter_map(|frame| frame.call_site())
                .collect();
            self.set_host_slots(holder, HostObjectSlots::CallSites(sites))?;
        }
        let lines = Self::format_captured_frames(&frames);
        self.set_object_property(holder, "error".to_string(), Value::Object(target))?;
        self.set_object_property(holder, "frames".to_string(), Value::str(lines))?;
        for (kind, accessor) in [
            (BuiltinFunctionKind::ErrorStackGetter, AccessorKind::Get),
            (BuiltinFunctionKind::ErrorStackSetter, AccessorKind::Set),
        ] {
            let function = Value::BuiltinFunction(BuiltinFunction::bound_to(kind, holder));
            self.define_accessor_property(target, key.clone(), function, accessor)?;
        }
        // The labels are in the holder, which a getter taken off the error
        // reads as well.
        self.set_own_runtime_property_label(target, &key, &Label::Public)?;
        let attributes = PropertyAttributes {
            writable: false,
            enumerable: false,
            configurable: true,
        };
        self.set_own_property_attributes(target, &key, attributes)
    }

    /// The present stack, as long as a program can ask for, and with what its
    /// `Error.prepareStackTrace` could ask the frames.
    pub(super) fn longest_stack(&self) -> Vec<StackFrameInfo> {
        let error = Value::BuiltinFunction(BuiltinFunction::standard_constructor("Error"));
        let with_receivers = self
            .function_own_property_object_optional_module(None, &error)
            .ok()
            .flatten()
            .and_then(|statics| self.heap.get(statics.0 as usize))
            .and_then(|statics| statics.own_runtime_property_value(&"prepareStackTrace".into()))
            .is_some_and(|hook| hook.is_callable());
        self.capture_stack_frames(&StackTraceConfig {
            with_receivers,
            ..StackTraceConfig::first(MAX_STACK_TRACE_LIMIT)
        })
    }

    /// Give the object made of an engine error the stack of the place where
    /// it happened. If that was in a function that the engine called (a
    /// promise reaction, the callback of `forEach`), the calls down to it have
    /// been left by now.
    pub(super) fn restore_failure_stack(
        &mut self,
        target: ObjectId,
        error: &InterpreterError,
    ) -> ResultOf<()> {
        let Some(place) = self.failure_place.as_deref().filter(|place| {
            place.instructions_executed == self.instructions_executed && place.error == *error
        }) else {
            return Ok(());
        };
        let mut frames = place.frames.clone();
        let stack = self
            .heap
            .get(target.0 as usize)
            .and_then(|object| object.own_runtime_property_value(&"stack".into()));
        let settings = self.stack_settings()?;
        let (Some(limit), Some(holder)) = (
            settings.limit,
            stack.as_ref().and_then(Self::error_stack_holder),
        ) else {
            return Ok(());
        };
        frames.truncate(limit);
        if settings.hook.is_some() {
            let sites = frames
                .iter()
                .filter_map(|frame| frame.call_site())
                .collect();
            self.set_host_slots(holder, HostObjectSlots::CallSites(sites))?;
        }
        let lines = Self::format_captured_frames(&frames);
        self.set_object_property(holder, "frames".to_string(), Value::str(lines))
    }

    /// Give an error that `set_error_stack` has just prepared a finished
    /// `stack`: the one of the error that it is a copy of.
    pub(super) fn settle_error_stack(
        &mut self,
        error: ObjectId,
        stack: Value,
        label: &Label,
    ) -> ResultOf<()> {
        let own = self
            .heap
            .get(error.0 as usize)
            .and_then(|object| object.own_runtime_property_value(&"stack".into()));
        let (owner, name) = match own.as_ref().and_then(Self::error_stack_holder) {
            Some(holder) => (holder, "value"),
            None => (error, "stack"),
        };
        self.set_object_property(owner, name.to_string(), stack)?;
        self.set_own_runtime_property_label(owner, &name.into(), label)
    }

    /// The holder behind the `stack` of an error.
    fn error_stack_holder(stack: &Value) -> Option<ObjectId> {
        match stack {
            Value::Accessor { get: Some(get), .. } => match get.as_ref() {
                Value::BuiltinFunction(getter)
                    if getter.kind == BuiltinFunctionKind::ErrorStackGetter =>
                {
                    getter.bound_object.map(ObjectId)
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn held_by_stack(&self, holder: ObjectId, name: &str) -> Option<(Value, Label)> {
        let key = RuntimePropertyKey::from(name);
        let object = self.heap.get(holder.0 as usize)?;
        Some((
            object.own_runtime_property_value(&key)?,
            self.own_stored_runtime_property_label(holder, &key),
        ))
    }

    /// Whether reading the `stack` behind this getter runs a program's hook:
    /// one was set when the error was made, and nothing read or assigned the
    /// `stack` since.
    pub(super) fn error_stack_waits_for_hook(&self, getter: &BuiltinFunction) -> bool {
        getter.bound_object.map(ObjectId).is_some_and(|holder| {
            self.has_call_sites(holder) && self.held_by_stack(holder, "value").is_none()
        })
    }

    fn has_call_sites(&self, holder: ObjectId) -> bool {
        self.heap
            .get(holder.0 as usize)
            .and_then(HeapObject::host_slots)
            .is_some_and(|slots| matches!(slots, HostObjectSlots::CallSites(_)))
    }

    /// The own or inherited `stack` of `error` for engine code that prints it:
    /// text, or whatever a program put there. Runs nothing. The label is the
    /// one of a text that a holder stands for; any other `stack` has its label
    /// where every property has it.
    pub(super) fn shown_stack(&self, error: ObjectId) -> Option<(Value, Label)> {
        let stack = self.chain_data_property(error, "stack")?;
        let Some(holder) = Self::error_stack_holder(stack) else {
            return Some((stack.clone(), Label::Public));
        };
        self.held_by_stack(holder, "value")
            .filter(|(value, _)| matches!(value, Value::Str(_)))
            .or_else(|| {
                let (line, label) = self.plain_first_line(self.error_of_stack(holder)?);
                Some((self.stack_text(holder, line), label))
            })
    }

    fn error_of_stack(&self, holder: ObjectId) -> Option<ObjectId> {
        match self.held_by_stack(holder, "error")?.0 {
            Value::Object(error) => Some(error),
            _ => None,
        }
    }

    /// The first line of a `stack` as `Error.prototype.toString` makes it, from
    /// the `name` and `message` that the error has or inherits as data. An error
    /// that shows its code has the present `code` there.
    fn plain_first_line(&self, error: ObjectId) -> (JsString, Label) {
        let read = |key: &str| match self.chain_data_property(error, key) {
            None | Some(Value::Undefined | Value::Accessor { .. }) => None,
            Some(Value::Str(text)) => Some(text.clone()),
            Some(other) => Some(JsString::from(self.value_to_string(other))),
        };
        let name = read("name").unwrap_or_else(|| JsString::from("Error"));
        let message = read("message").unwrap_or_else(|| JsString::from(""));
        let mut label = self
            .runtime_property_label(error, &"name".into())
            .join(&self.runtime_property_label(error, &"message".into()));
        for key in ["name", "message", "code"] {
            if let Some(value) = self.chain_data_property(error, key)
                && let Some(contents) = self.dynamic_argument_label_ref(value)
            {
                label = label.join(contents);
            }
        }
        let line = if self.shown_error_code(error).is_some() {
            label = label.join(&self.runtime_property_label(error, &"code".into()));
            let code = read("code").unwrap_or_else(|| JsString::from("undefined"));
            name.concat(&JsString::from(" ["))
                .concat(&code)
                .concat(&JsString::from("]: "))
                .concat(&message)
        } else if name.is_empty() {
            message
        } else if message.is_empty() {
            name
        } else {
            name.concat(&JsString::from(": ")).concat(&message)
        };
        (line, label)
    }

    /// The first line for a program that reads the `stack`: getters and
    /// conversions run, and what they throw reaches the reader.
    fn first_line(&mut self, module: &Ir3Module, error: ObjectId) -> ResultOf<(JsString, Label)> {
        let earlier = self.take_pending_hostcall_result_label();
        let line = if self.shown_error_code(error).is_some() {
            self.node_error_text(module, &Value::Object(error), None)
        } else {
            self.error_prototype_to_string(module, Value::Object(error))
        };
        let label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        self.join_into_pending_hostcall_result_label(earlier)?;
        match line {
            Ok(Value::Str(line)) => Ok((line, label)),
            Ok(other) => Ok((JsString::from(self.value_to_string(&other)), label)),
            Err(error) => {
                self.join_into_pending_hostcall_result_label(Some(label))?;
                Err(error)
            }
        }
    }

    fn stack_text(&self, holder: ObjectId, first_line: JsString) -> Value {
        Value::Str(match self.held_by_stack(holder, "frames") {
            Some((Value::Str(frames), _)) if !frames.is_empty() => {
                first_line.concat(&JsString::from("\n")).concat(&frames)
            }
            _ => first_line,
        })
    }

    /// Settle the `stack` of an error that is about to be copied, if nothing
    /// read it before. Runs nothing.
    pub(super) fn settle_copied_stack(&mut self, error: ObjectId) -> ResultOf<()> {
        let holder = self
            .chain_data_property(error, "stack")
            .and_then(Self::error_stack_holder);
        if let Some(holder) = holder {
            self.error_stack_value(None, holder)?;
        }
        Ok(())
    }

    /// The `stack` of an error that is about to be printed, read as a program
    /// reads it, and the label of what that shows. `None` if the read throws.
    pub(super) fn read_shown_stack(
        &mut self,
        module: Option<&Ir3Module>,
        error: ObjectId,
    ) -> ResultOf<(Option<Value>, Label)> {
        let Some(stack) = self.chain_data_property(error, "stack").cloned() else {
            return Ok((None, Label::Public));
        };
        let read = match (Self::error_stack_holder(&stack), &stack) {
            (Some(holder), _) => self.error_stack_value(module, holder),
            (None, Value::Accessor { .. }) => {
                // A program's own getter runs only where its labels are kept.
                if module.is_none() || self.active_inline_callback_context_label.is_none() {
                    return Ok((None, Label::Public));
                }
                self.resolve_accessor_get(module, stack, Value::Object(error))
                    .map(|value| (value, Label::Public))
            }
            // Its label is where every property has it.
            (None, _) => return Ok((Some(stack), Label::Public)),
        };
        self.unless_thrown(read)
    }

    /// `Error.prototype.toString` of an error that is about to be printed.
    /// `None` if that throws.
    pub(super) fn shown_first_line(
        &mut self,
        module: Option<&Ir3Module>,
        error: ObjectId,
    ) -> ResultOf<(Option<JsString>, Label)> {
        let line = match module {
            Some(module) => self.first_line(module, error),
            None => Ok(self.plain_first_line(error)),
        };
        self.unless_thrown(line)
    }

    /// What a program's code throws while its error is printed changes the
    /// print and goes no further.
    fn unless_thrown<T>(&mut self, read: ResultOf<(T, Label)>) -> ResultOf<(Option<T>, Label)> {
        let shown = match read {
            Ok((value, label)) => (Some(value), label),
            Err(InterpreterError::UncaughtException { value }) => {
                (None, self.take_thrown_value(value).1)
            }
            // A `name` or `message` without a text, such as a symbol.
            Err(error) if Self::js_catchable_error_name(&error).is_some() => (None, Label::Public),
            Err(error) => return Err(error),
        };
        self.observe_scoped_callback_result()?;
        Ok(shown)
    }

    /// The value of a `stack` and its label, made when this is the first read,
    /// by the program's hook if there is one. The hook in force then is the one
    /// that runs. Errors that a hook makes, or reads, have the ordinary text.
    fn error_stack_value(
        &mut self,
        module: Option<&Ir3Module>,
        holder: ObjectId,
    ) -> ResultOf<(Value, Label)> {
        if let Some(found) = self.held_by_stack(holder, "value") {
            return Ok(found);
        }
        // The first read settles the value, and the program can find out later
        // which error it was, as with an iterator that was used up.
        let mut chosen_by = self.json_parse_context_label()?;
        if let Some(module) = module
            && let Some(operands) = self.active_operand_label(module)?
        {
            chosen_by = chosen_by.join(operands);
        }
        if let Some(found) = &self.builtin_chosen_by {
            chosen_by = chosen_by.join(found);
        }
        let mut hook = None;
        if self.has_call_sites(holder) {
            // The hook runs now or never, so what chose the error counts for
            // the run.
            self.raise_run_label(&chosen_by)?;
            if module.is_some() && !self.stack_hook_running {
                hook = self.stack_settings()?.hook;
            }
        }
        let error = self.error_of_stack(holder);
        let (value, label) = match hook {
            None => {
                let (line, label) = match (module, error) {
                    (Some(module), Some(error)) => self.first_line(module, error)?,
                    (None, Some(error)) => self.plain_first_line(error),
                    (_, None) => (JsString::from("Error"), Label::Public),
                };
                let text = self.stack_text(holder, line);
                if chosen_by != Label::Public && !self.has_call_sites(holder) {
                    // An error that protected data chose is read without
                    // settling it, so nothing is left to find out. A `message`
                    // that changes after this read shows, unlike in V8.
                    return Ok((text, label));
                }
                (text, label)
            }
            Some(hook) => {
                let error = error.map_or(Value::Undefined, Value::Object);
                let sites = self.alloc_call_sites(holder)?;
                let receiver =
                    Value::BuiltinFunction(BuiltinFunction::standard_constructor("Error"));
                // The caller may hold values that nothing else keeps alive.
                self.gc_nested_request = None;
                self.stack_hook_running = true;
                let outcome = self.invoke_callback_with_labels(
                    module,
                    hook,
                    receiver,
                    vec![error, sites],
                    IsolatedCallLabels {
                        receiver: Label::Public,
                        arguments: IsolatedArgumentLabels::Public,
                    },
                    CallbackResult::Copied,
                );
                self.stack_hook_running = false;
                outcome?
            }
        };
        self.set_object_property(holder, "value".to_string(), value.clone())?;
        self.set_own_runtime_property_label(holder, &"value".into(), &label)?;
        Ok((value, label))
    }

    pub(super) fn error_stack_getter(
        &mut self,
        module: &Ir3Module,
        getter: &BuiltinFunction,
    ) -> ResultOf<Value> {
        let holder = Self::holder_of(getter)?;
        let (value, label) = self.error_stack_value(Some(module), holder)?;
        self.join_into_pending_hostcall_result_label(Some(label))?;
        Ok(value)
    }

    /// Assignment replaces the value and keeps the accessor, also when the
    /// error is frozen or only inherited from.
    pub(super) fn error_stack_setter(
        &mut self,
        setter: &BuiltinFunction,
        args: RegRange,
    ) -> ResultOf<Value> {
        let holder = Self::holder_of(setter)?;
        let observation =
            self.begin_property_observation((args.count != 0).then_some(args.start))?;
        let outcome = self
            .arg_or_undefined(args, 0)
            .and_then(|value| self.json_store_parsed_property(holder, "value".into(), value))
            .map(|_| Value::Undefined);
        self.finish_property_read_observation(observation, outcome)
    }

    fn holder_of(accessor: &BuiltinFunction) -> ResultOf<ObjectId> {
        accessor
            .bound_object
            .map(ObjectId)
            .ok_or_else(|| InterpreterError::InternalError {
                details: "the accessor of an error's stack has no holder".to_string(),
            })
    }

    fn alloc_call_sites(&mut self, holder: ObjectId) -> ResultOf<Value> {
        let sites = match self
            .heap
            .get(holder.0 as usize)
            .and_then(HeapObject::host_slots)
        {
            Some(HostObjectSlots::CallSites(sites)) => sites.clone(),
            _ => Vec::new(),
        };
        let prototype = self.call_site_prototype()?;
        let mut objects = Vec::with_capacity(sites.len());
        for site in sites {
            let object = self.alloc_object_with_prototype(Some(prototype))?;
            self.set_host_slots(object, HostObjectSlots::CallSites(vec![site]))?;
            objects.push(Value::Object(object));
        }
        self.alloc_array_from_values(&objects).map(Value::Object)
    }

    fn call_site_prototype(&mut self) -> ResultOf<ObjectId> {
        if let Some(existing) = self.builtin_prototypes.get(PROTOTYPE) {
            return Ok(*existing);
        }
        let member = |name: &str| {
            Value::BuiltinFunction(BuiltinFunction {
                module_specifier: name.to_string().into(),
                ..BuiltinFunction::new_kind(BuiltinFunctionKind::CallSiteMethod)
            })
        };
        let parent = self.ensure_builtin_prototype("Object")?;
        let prototype = self.alloc_object_with_prototype(Some(parent))?;
        self.install_prototype_constructor(prototype, member("CallSite"))?;
        for name in METHODS {
            let key = RuntimePropertyKey::from(name);
            self.set_object_runtime_property(prototype, key.clone(), member(name))?;
            self.set_own_property_attributes(prototype, &key, READ_ONLY_VALUE_ATTRIBUTES)?;
        }
        self.mutate_builtin_prototypes(|prototypes| {
            prototypes.insert(PROTOTYPE.to_string(), prototype);
        });
        Ok(prototype)
    }

    /// A member of `CallSite.prototype`, or its constructor, which no program
    /// may use.
    pub(super) fn call_site_method(
        &self,
        function: &BuiltinFunction,
        receiver: Option<&Value>,
    ) -> ResultOf<Value> {
        let method = function.display_name();
        let slots = match receiver {
            Some(Value::Object(id)) => self
                .heap
                .get(id.0 as usize)
                .and_then(HeapObject::host_slots),
            _ => None,
        };
        let site = match slots {
            Some(HostObjectSlots::CallSites(sites)) => sites.first(),
            _ => None,
        };
        let Some(site) = site else {
            return Err(InterpreterError::type_error(format!(
                "CallSite method {method} expects CallSite as receiver"
            )));
        };
        site.member(method)
            .ok_or_else(|| InterpreterError::type_error("Not supported".to_string()))
    }

    /// The class of the object, or the class itself, that holds the running
    /// function under the name `method`. `None` for any other function, and
    /// when a protected value had a part in it.
    pub(super) fn receiver_type_name(
        &self,
        module: &Ir3Module,
        receiver: StackReceiver,
        function_index: u32,
        method: &str,
    ) -> Option<String> {
        let (holder, class) = match receiver {
            StackReceiver::Object(id) if self.realm_global_object == Some(id) => return None,
            StackReceiver::Object(id) => (id, None),
            StackReceiver::Function(closure) => {
                let class = Value::Closure(closure);
                let statics = self
                    .function_own_property_object_optional_module(Some(module), &class)
                    .ok()??;
                (statics, Some(class))
            }
        };
        let function = self.public_chain_property(holder, method)?;
        let running = StackFunction::new(module, function_index);
        if self.stack_function(module, &function)? != running {
            return None;
        }
        let name = class
            .or_else(|| self.public_chain_property(holder, "constructor"))
            .filter(Value::is_callable)
            .map(|class| self.inspect_function_name(Some(module), &class))
            .filter(|name| !name.is_empty());
        Some(name.unwrap_or_else(|| "Object".to_string()))
    }

    /// The nearest data property `name` of `object`, unless it is protected.
    fn public_chain_property(&self, object: ObjectId, name: &str) -> Option<Value> {
        let key = RuntimePropertyKey::from(name);
        let mut current = Some(object);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let owner = current?;
            let value = self
                .heap
                .get(owner.0 as usize)?
                .own_runtime_property_value(&key);
            match value {
                Some(Value::Accessor { .. }) => return None,
                Some(value) => {
                    let label = self.own_stored_runtime_property_label(owner, &key);
                    return (label == Label::Public).then_some(value);
                }
                None => current = self.observable_prototype_of(owner),
            }
        }
        None
    }

    /// Where `Error.captureStackTrace(target, function)` starts. A class
    /// without a constructor of its own makes no frame: its parent's runs.
    /// `None` leaves nothing out, which a native function does here because
    /// the engine cannot tell whether it is running.
    pub(super) fn stack_start(
        &self,
        module: &Ir3Module,
        function: &Value,
    ) -> ResultOf<Option<StackFunction>> {
        let mut function = function.clone();
        let mut foreign = self.foreign_closure_module(&function, module)?;
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let owner = foreign.as_deref().unwrap_or(module);
            let owners = self.prototype_owner_ids(owner);
            let prototype = match &function {
                Value::Closure(id) => self.function_prototypes.get(&(owners.closure, *id)),
                Value::Function(index) => self.function_prototypes.get(&(owners.function, *index)),
                _ => None,
            };
            let inherits_constructor = prototype
                .and_then(|prototype| self.heap.get(prototype.0 as usize))
                .is_some_and(|prototype| prototype.is_default_derived_constructor);
            if !inherits_constructor {
                return Ok(self.stack_function(owner, &function));
            }
            let Some(parent) = self.derived_constructor_parent(owner, &function) else {
                return Ok(None);
            };
            let above = self.foreign_closure_module(&parent, owner)?;
            foreign = above.or(foreign);
            function = parent;
        }
        Ok(None)
    }

    /// Which function of which program `function` is, if calling it makes a
    /// frame. Native, bound and proxied functions do not.
    pub(super) fn stack_function(
        &self,
        module: &Ir3Module,
        function: &Value,
    ) -> Option<StackFunction> {
        let index = match function {
            Value::Function(index) => return Some(StackFunction::new(module, *index)),
            other => self
                .closure_function_index(Self::callable_closure_id(other)?)
                .ok()?,
        };
        let owner = self.foreign_closure_module(function, module).ok()?;
        Some(StackFunction::new(
            owner.as_deref().unwrap_or(module),
            index,
        ))
    }
}

/// What a frame's `this` was, as far as a call site can tell something of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StackReceiver {
    Object(ObjectId),
    /// A class, the receiver of its static methods.
    Function(u32),
}

impl SuspendedCallFrame {
    pub(super) fn of(frame: &CallFrame) -> Self {
        Self {
            function_index: frame.function_index,
            return_ip: frame.return_ip,
            is_async: frame.async_function_id.is_some(),
            constructs: frame.construct_this.is_some() || frame.derived_constructor,
            receiver: match &frame.this_value {
                _ if frame.this_label != Label::Public => None,
                Value::Object(id) => Some(StackReceiver::Object(*id)),
                Value::Closure(id) => Some(StackReceiver::Function(*id)),
                _ => None,
            },
        }
    }
}
