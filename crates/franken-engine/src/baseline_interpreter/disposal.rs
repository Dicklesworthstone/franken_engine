//! Explicit resource management. The Node 22 extensions are registered
//! symbols. Later targets share two unregistered identities across every
//! consumer of the same symbol state.

use super::*;

const SYMBOLS: &str = "\0franken-engine/disposal-symbols";
pub(super) const CONSTRUCTORS: [&str; 3] =
    ["SuppressedError", "DisposableStack", "AsyncDisposableStack"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Hint {
    Sync,
    Async,
}

impl Hint {
    pub(super) fn from_constructor(name: &str) -> Option<Self> {
        match name {
            "DisposableStack" => Some(Self::Sync),
            "AsyncDisposableStack" => Some(Self::Async),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sync => "DisposableStack",
            Self::Async => "AsyncDisposableStack",
        }
    }

    fn close(self) -> &'static str {
        match self {
            Self::Sync => "dispose",
            Self::Async => "disposeAsync",
        }
    }

    fn method(self, name: &'static str) -> Value {
        Value::BuiltinFunction(BuiltinFunction {
            kind: match self {
                Self::Sync => BuiltinFunctionKind::DisposableStackMethod,
                Self::Async => BuiltinFunctionKind::AsyncDisposableStackMethod,
            },
            module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
            iterator_handle: None,
            bound_object: None,
        })
    }
}

pub(super) fn method_name(name: &str) -> &'static str {
    [
        "use",
        "dispose",
        "disposeAsync",
        "adopt",
        "defer",
        "move",
        "get disposed",
    ]
    .into_iter()
    .find(|method| *method == name)
    .unwrap_or("")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Action {
    Method,
    /// Only a lexical scope can mix sync and async methods. A public
    /// stack instead takes its disposal hint from its constructor.
    AsyncMethod,
    FromSync,
    Adopt,
    Defer,
    AwaitNull,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Resource {
    action: Action,
    value: Value,
    method: Value,
}

impl Resource {
    fn estimated_bytes(&self) -> u64 {
        (std::mem::size_of::<Self>() as u64)
            .saturating_add(InterpreterCore::estimate_execution_seed_value_bytes(
                &self.value,
            ))
            .saturating_add(InterpreterCore::estimate_execution_seed_value_bytes(
                &self.method,
            ))
    }
}

/// Exactly one outstanding await owns the two private reaction handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Continuation {
    remaining: usize,
    output: Value,
    carrier: Value,
    failure: Option<Value>,
    handlers: [u32; 2],
}

impl Continuation {
    fn estimated_bytes(&self) -> u64 {
        (std::mem::size_of::<Self>() as u64)
            .saturating_add(InterpreterCore::estimate_execution_seed_value_bytes(
                &self.output,
            ))
            .saturating_add(
                self.failure
                    .as_ref()
                    .map_or(0, InterpreterCore::estimate_execution_seed_value_bytes),
            )
    }
}

/// A lexical resource list suspends in the *enclosing* async frame. The
/// next Await instruction takes the actual return value, including falsy
/// primitives. An absent value means there is no await at this point.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Scope {
    remaining: usize,
    has_awaited: bool,
    needs_await: bool,
    failure: Option<Value>,
    awaitable: Option<Value>,
}

impl Scope {
    fn values(&self) -> impl Iterator<Item = &Value> {
        self.failure.iter().chain(self.awaitable.iter())
    }

    fn estimated_bytes(&self) -> u64 {
        self.values()
            .fold(std::mem::size_of::<Self>() as u64, |size, value| {
                size.saturating_add(InterpreterCore::estimate_execution_seed_value_bytes(value))
            })
    }
}

/// Keep all roots live while any callback can still run. The disposal
/// cursor moves in reverse and the final completion drops the vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Stack {
    hint: Hint,
    disposed: bool,
    resources: Vec<Resource>,
    waiting: Option<Box<Continuation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<Box<Scope>>,
    pub(super) label: Label,
}

impl Stack {
    // Reserve in powers of two and charge the same headroom after a seed
    // restore. Vec cloning and deserialization may drop spare capacity.
    fn slots(len: usize) -> usize {
        if len == 0 {
            0
        } else {
            len.checked_next_power_of_two().unwrap_or(usize::MAX)
        }
    }

    fn spare_bytes(len: usize) -> u64 {
        (Self::slots(len).saturating_sub(len) as u64)
            .saturating_mul(std::mem::size_of::<Resource>() as u64)
    }

    pub(super) fn valid_for_restore(&self) -> bool {
        let valid_wait = self.waiting.as_ref().is_none_or(|next| {
            self.hint == Hint::Async
                && self.disposed
                && next.remaining < self.resources.len()
                && matches!(next.output, Value::Promise(_))
                && matches!(next.carrier, Value::Promise(_))
                && next.carrier != next.output
                && next.handlers[0] != next.handlers[1]
                && next
                    .handlers
                    .iter()
                    .all(|id| *id >= PROMISE_REACTION_CALLABLE_BASE)
        });
        let valid_scope = self.scope.as_deref().is_none_or(|scope| {
            self.hint == Hint::Async
                && self.waiting.is_none()
                && scope.remaining <= self.resources.len()
                && (self.disposed
                    || (scope.remaining == 0
                        && !scope.has_awaited
                        && !scope.needs_await
                        && scope.awaitable.is_none()))
        });
        valid_wait
            && valid_scope
            && self.resources.iter().all(|record| match record.action {
                Action::AwaitNull => {
                    self.hint == Hint::Async
                        && record.value == Value::Undefined
                        && record.method == Value::Undefined
                }
                Action::FromSync | Action::Method | Action::AsyncMethod => {
                    (record.action == Action::Method || self.hint == Hint::Async)
                        && (record.action != Action::AsyncMethod || self.scope.is_some())
                        && record.value.is_object_like()
                        && record.method.is_callable()
                }
                Action::Adopt => self.scope.is_none() && record.method.is_callable(),
                Action::Defer => {
                    self.scope.is_none()
                        && record.value == Value::Undefined
                        && record.method.is_callable()
                }
            })
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Value> {
        self.resources
            .iter()
            .flat_map(|resource| [&resource.value, &resource.method])
            .chain(self.scope.iter().flat_map(|scope| scope.values()))
            .chain(self.waiting.iter().flat_map(|next| {
                [&next.output, &next.carrier]
                    .into_iter()
                    .chain(next.failure.iter())
            }))
    }

    pub(super) fn estimated_bytes(&self) -> u64 {
        let bytes = (std::mem::size_of::<Self>() as u64)
            .saturating_add(InterpreterCore::estimate_label_bytes(&self.label))
            .saturating_add(Self::spare_bytes(self.resources.len()))
            .saturating_add(self.scope.as_deref().map_or(0, Scope::estimated_bytes))
            .saturating_add(
                self.waiting
                    .as_deref()
                    .map_or(0, Continuation::estimated_bytes),
            );
        self.resources.iter().fold(bytes, |total, record| {
            total.saturating_add(record.estimated_bytes())
        })
    }
}

fn invalid_state() -> InterpreterError {
    InterpreterError::InternalError {
        details: "lost private disposal state".into(),
    }
}

impl InterpreterCore {
    pub(super) fn install_disposable_stack_prototype(
        &mut self,
        prototype: ObjectId,
        hint: Hint,
    ) -> Result<(), InterpreterError> {
        let constructor =
            Value::BuiltinFunction(BuiltinFunction::standard_constructor(hint.name()));
        for (name, value) in [
            ("constructor", constructor),
            ("use", hint.method("use")),
            (hint.close(), hint.method(hint.close())),
            ("adopt", hint.method("adopt")),
            ("defer", hint.method("defer")),
            ("move", hint.method("move")),
        ] {
            let key = RuntimePropertyKey::from(name);
            self.set_object_runtime_property(prototype, key.clone(), value)?;
            self.set_own_property_attributes(prototype, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)?;
        }
        let readonly = PropertyAttributes {
            writable: false,
            enumerable: false,
            configurable: true,
        };
        let key = RuntimePropertyKey::from("disposed");
        self.define_accessor_property(
            prototype,
            key.clone(),
            hint.method("get disposed"),
            AccessorKind::Get,
        )?;
        self.set_own_property_attributes(prototype, &key, readonly)?;
        let symbol = RuntimePropertyKey::Symbol(self.disposal_symbol(hint)?);
        self.set_object_runtime_property(prototype, symbol.clone(), hint.method(hint.close()))?;
        self.set_own_property_attributes(prototype, &symbol, NON_ENUMERABLE_DATA_ATTRIBUTES)?;
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
        self.set_object_runtime_property(prototype, key.clone(), Value::str(hint.name()))?;
        self.set_own_property_attributes(prototype, &key, readonly)
    }

    pub(super) fn new_disposable_stack(
        &mut self,
        prototype: ObjectId,
        hint: Hint,
        label: Label,
    ) -> Result<ObjectId, InterpreterError> {
        let object = self.alloc_object_with_prototype(Some(prototype))?;
        self.set_host_slots(
            object,
            HostObjectSlots::DisposableStack(Stack {
                hint,
                disposed: false,
                resources: Vec::new(),
                waiting: None,
                scope: None,
                label,
            }),
        )?;
        Ok(object)
    }

    fn stack_slots(&self, id: ObjectId) -> Result<&Stack, InterpreterError> {
        match self
            .heap
            .get(id.0 as usize)
            .and_then(HeapObject::host_slots)
        {
            Some(HostObjectSlots::DisposableStack(stack)) => Ok(stack),
            _ => Err(invalid_state()),
        }
    }

    fn stack_receiver(
        &mut self,
        receiver: &Value,
        hint: Hint,
    ) -> Result<ObjectId, InterpreterError> {
        if let Value::Object(id) = receiver
            && let Some(HostObjectSlots::DisposableStack(stack)) = self
                .heap
                .get(id.0 as usize)
                .and_then(HeapObject::host_slots)
            && stack.hint == hint
            && stack.scope.is_none()
        {
            self.json_observe_label(stack.label.clone())?;
            return Ok(*id);
        }
        Err(InterpreterError::TypeError {
            expected: format!("{} receiver", hint.name()),
            got: receiver.type_name().into(),
        })
    }
}

impl InterpreterCore {
    /// These tags are emitted by the compiler only. In particular neither
    /// the constructor nor a property on a public stack participates in
    /// BindingInitialization, even if a program replaces all those methods.
    pub(super) fn disposal_scope_operation(
        &mut self,
        cap: &str,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        let module = module.ok_or_else(invalid_state)?;
        let end = args
            .start
            .checked_add(args.count)
            .ok_or_else(invalid_state)?;
        let observation = self.begin_property_observation(args.start..end)?;
        let outcome = self.disposal_scope_inner(cap, args, module);
        self.finish_property_read_observation(observation, outcome)
    }

    fn disposal_scope_inner(
        &mut self,
        cap: &str,
        args: RegRange,
        module: &Ir3Module,
    ) -> Result<Value, InterpreterError> {
        if cap == "builtin:OpenDisposableScope" && args.count == 0 {
            let id = self.alloc_object_with_prototype(None)?;
            let stack = Stack {
                // Async-capable. Each record retains its own hint.
                hint: Hint::Async,
                disposed: false,
                resources: Vec::new(),
                waiting: None,
                scope: Some(Box::default()),
                label: self.json_parse_context_label()?,
            };
            self.set_host_slots(id, HostObjectSlots::DisposableStack(stack))?;
            return Ok(Value::Object(id));
        }
        let last = args.count.checked_sub(1).ok_or_else(invalid_state)?;
        let Some(Value::Object(id)) = self.builtin_arg(args, last)? else {
            return Err(invalid_state());
        };
        let stack = self.stack_slots(id)?;
        let scope = stack.scope.as_deref().ok_or_else(invalid_state)?;
        let disposed = stack.disposed;
        let has_pending = scope.awaitable.is_some();
        let label = stack.label.clone();
        let observed = self.join_arg_range_with_object_mutation_label(args)?;
        self.json_observe_label(label.join(&observed))?;
        match (cap, args.count) {
            ("builtin:AddDisposableResource" | "builtin:AddAsyncDisposableResource", 2)
                if !disposed =>
            {
                let value = self.builtin_arg(args, 0)?.ok_or_else(invalid_state)?;
                let hint = if cap == "builtin:AddDisposableResource" {
                    Hint::Sync
                } else {
                    Hint::Async
                };
                self.add_disposable_resource(module, id, value, hint)
            }
            ("builtin:DisposalThrow", 2) if !has_pending => {
                let reason = self.builtin_arg(args, 0)?.ok_or_else(invalid_state)?;
                self.record_scope_failure(id, reason)?;
                Ok(Value::Undefined)
            }
            ("builtin:DisposeResources", 1) if !has_pending => {
                self.advance_disposal_scope(module, id).map(Value::Bool)
            }
            ("builtin:TakeDisposalAwaitable", 1) if disposed && has_pending => {
                let mut scope = self.disposal_state(id)?.clone();
                let value = scope.awaitable.take().ok_or_else(invalid_state)?;
                self.store_disposal_state(id, scope)?;
                Ok(value)
            }
            _ => Err(invalid_state()),
        }
    }

    fn disposal_state(&self, id: ObjectId) -> Result<&Scope, InterpreterError> {
        self.stack_slots(id)?
            .scope
            .as_deref()
            .ok_or_else(invalid_state)
    }

    // Only the cursor and completion change at a suspension. Replacing the
    // whole host slot here would copy the resource list on every await.
    fn store_disposal_state(&mut self, id: ObjectId, state: Scope) -> Result<(), InterpreterError> {
        let stack = self.stack_slots(id)?;
        let label = stack.label.join(&self.json_parse_context_label()?);
        let before = self
            .disposal_state(id)?
            .estimated_bytes()
            .saturating_add(Self::estimate_label_bytes(&stack.label));
        let after = state
            .estimated_bytes()
            .saturating_add(Self::estimate_label_bytes(&label));
        self.apply_memory_component_delta(before, after)?;
        self.mutate_heap(|heap| {
            let stack = Self::stack_mut(heap, id)?;
            *stack.scope.as_deref_mut().ok_or_else(invalid_state)? = state;
            stack.label = label;
            Ok::<_, InterpreterError>(())
        })?;
        self.gc_write_barrier(id);
        Ok(())
    }

    fn record_scope_failure(
        &mut self,
        id: ObjectId,
        reason: Value,
    ) -> Result<(), InterpreterError> {
        let mut state = self.disposal_state(id)?.clone();
        state.failure = Some(self.suppress_disposal_failure(state.failure, reason)?);
        self.store_disposal_state(id, state)
    }

    /// DisposeResources. Reach the next required Await or finish. A
    /// nullish async declaration before a sync method in reverse order
    /// inserts an await *before* that method. This implicit await clears
    /// needsAwait without counting as an awaited async disposal method.
    fn advance_disposal_scope(
        &mut self,
        module: &Ir3Module,
        id: ObjectId,
    ) -> Result<bool, InterpreterError> {
        let mut state = self.disposal_state(id)?.clone();
        if !self.stack_slots(id)?.disposed {
            self.seal_stack(id)?;
            state.remaining = self.stack_slots(id)?.resources.len();
        }
        while state.remaining > 0 {
            self.json_charge_work()?;
            let next = state.remaining - 1;
            let record = self
                .stack_slots(id)?
                .resources
                .get(next)
                .ok_or_else(invalid_state)?;
            if record.action == Action::Method && state.needs_await && !state.has_awaited {
                state.needs_await = false;
                state.awaitable = Some(Value::Undefined);
                self.store_disposal_state(id, state)?;
                return Ok(true);
            }
            state.remaining = next;
            if record.action == Action::AwaitNull {
                state.needs_await = true;
                continue;
            }
            self.check_temporary_memory_budget(record.estimated_bytes())?;
            let asynchronous = matches!(record.action, Action::AsyncMethod | Action::FromSync);
            let record = record.clone();
            match self.invoke_disposer(module, record) {
                Err(error) => {
                    let reason = self.disposal_failure(error)?;
                    self.record_scope_failure(id, reason)?;
                    state.failure = self.disposal_state(id)?.failure.clone();
                }
                Ok(value) if asynchronous => {
                    state.has_awaited = true;
                    state.awaitable = Some(value);
                    self.store_disposal_state(id, state)?;
                    return Ok(true);
                }
                Ok(_) => {}
            }
        }
        if state.needs_await && !state.has_awaited {
            state.needs_await = false;
            state.awaitable = Some(Value::Undefined);
            self.store_disposal_state(id, state)?;
            return Ok(true);
        }
        self.finish_stack_disposal(id, None, state.failure)?;
        Ok(false)
    }
}

impl InterpreterCore {
    /// Only message is coerced. Neither error operand is inspected and
    /// SuppressedError never performs InstallErrorCause on a fourth argument.
    pub(super) fn construct_suppressed_error(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        prototype: ObjectId,
        kind: NativeErrorKind,
    ) -> Result<Value, InterpreterError> {
        let context = self.clone_active_execution_context_label()?;
        let argument = |index: u32| -> Result<_, InterpreterError> {
            let Some(value) = self.builtin_arg(args, index)? else {
                return Ok((Value::Undefined, context.clone()));
            };
            let label = context.join(self.get_register_label(args.start.saturating_add(index))?);
            Ok((value, label))
        };
        let operands = [argument(0)?, argument(1)?];
        let id = self.alloc_object_with_prototype(Some(prototype))?;
        let pins = self.gc_pin_network_values([Value::Object(id)]);
        let converted = self.error_message_with_label_from_args(
            Some(module),
            RegRange {
                start: args.start.saturating_add(2),
                count: args.count.saturating_sub(2),
            },
        );
        self.gc_unpin_network_values(pins);
        let (message, label) = converted?;
        self.initialize_error_object_with_label(id, kind, message, &label, None)?;
        self.install_suppressed_errors(id, operands)?;
        Ok(Value::Object(id))
    }

    fn install_suppressed_errors(
        &mut self,
        id: ObjectId,
        operands: [(Value, Label); 2],
    ) -> Result<(), InterpreterError> {
        for (name, (value, label)) in ["error", "suppressed"].into_iter().zip(operands) {
            let key = RuntimePropertyKey::from(name);
            self.set_own_runtime_property_label(id, &key, &label)?;
            self.set_object_property(id, name.to_string(), value)?;
            self.set_own_property_attributes(id, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)?;
        }
        Ok(())
    }

    pub(super) fn disposable_stack_method(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Value,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let hint = if builtin.kind == BuiltinFunctionKind::DisposableStackMethod {
            Hint::Sync
        } else {
            Hint::Async
        };
        let observation = self.begin_property_observation(receiver_register)?;
        let result = if builtin.display_name() == "disposeAsync" {
            self.start_async_disposal(module, &receiver)
        } else {
            self.stack_operation(module, &receiver, hint, builtin.display_name(), args)
        };
        self.finish_property_read_observation(observation, result)
    }

    fn stack_operation(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        hint: Hint,
        method: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let id = self.stack_receiver(receiver, hint)?;
        let disposed = self.stack_slots(id)?.disposed;
        if method == "get disposed" {
            return Ok(Value::Bool(disposed));
        }
        if method == "dispose" {
            if !disposed {
                self.seal_stack(id)?;
                self.drain_stack(module, id, None, None)?;
            }
            return Ok(Value::Undefined);
        }
        if disposed {
            return Err(self.throw_js_error(
                "ReferenceError",
                format!("{} is already disposed", hint.name()),
            ));
        }
        if method == "move" {
            // Moving uses the intrinsic prototype and never consults
            // this.constructor or @@species, even on a derived instance.
            let prototype = self.ensure_builtin_prototype(hint.name())?;
            let label = self.json_parse_context_label()?;
            let next = self.new_disposable_stack(prototype, hint, label)?;
            self.seal_stack(id)?;
            self.mutate_heap(|heap| {
                let resources = std::mem::take(&mut Self::stack_mut(heap, id)?.resources);
                Self::stack_mut(heap, next)?.resources = resources;
                Ok::<_, InterpreterError>(())
            })?;
            self.gc_write_barrier(id);
            self.gc_write_barrier(next);
            return Ok(Value::Object(next));
        }
        let observed = self.join_arg_range_with_object_mutation_label(args)?;
        self.json_observe_label(observed)?;
        let first = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let record = match method {
            "use" => return self.add_disposable_resource(module, id, first, hint),
            "adopt" | "defer" => {
                let (action, value, method) = if method == "adopt" {
                    (
                        Action::Adopt,
                        first.clone(),
                        self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined),
                    )
                } else {
                    (Action::Defer, Value::Undefined, first.clone())
                };
                if !method.is_callable() {
                    return Err(InterpreterError::TypeError {
                        expected: "callable disposal callback".into(),
                        got: method.type_name().into(),
                    });
                }
                Resource {
                    action,
                    value,
                    method,
                }
            }
            _ => return Err(invalid_state()),
        };
        self.append_resource(id, record)?;
        Ok(if method == "defer" {
            Value::Undefined
        } else {
            first
        })
    }

    fn add_disposable_resource(
        &mut self,
        module: &Ir3Module,
        id: ObjectId,
        value: Value,
        hint: Hint,
    ) -> Result<Value, InterpreterError> {
        let record = if matches!(value, Value::Undefined | Value::Null) {
            if hint == Hint::Sync {
                return Ok(value);
            }
            Resource {
                action: Action::AwaitNull,
                value: Value::Undefined,
                method: Value::Undefined,
            }
        } else {
            let (mut action, method) = self.resource_disposer(module, &value, hint)?;
            if hint == Hint::Async
                && action == Action::Method
                && self.stack_slots(id)?.scope.is_some()
            {
                action = Action::AsyncMethod;
            }
            Resource {
                action,
                value: value.clone(),
                method,
            }
        };
        // A symbol getter can move or dispose a public stack. Never append
        // into the transferred list or resurrect a drained stack.
        if !self.stack_slots(id)?.disposed {
            self.append_resource(id, record)?;
        }
        Ok(value)
    }

    fn resource_disposer(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        hint: Hint,
    ) -> Result<(Action, Value), InterpreterError> {
        if !value.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "disposable object".into(),
                got: value.type_name().into(),
            });
        }
        let mut lookup = hint;
        loop {
            let key = RuntimePropertyKey::Symbol(self.disposal_symbol(lookup)?);
            let method = self.get_v(module, value, &key)?;
            self.observe_scoped_callback_result()?;
            if method.is_callable() {
                let action = if hint == lookup {
                    Action::Method
                } else {
                    Action::FromSync
                };
                return Ok((action, method));
            }
            if lookup == Hint::Async && matches!(method, Value::Null | Value::Undefined) {
                lookup = Hint::Sync;
                continue;
            }
            return Err(InterpreterError::TypeError {
                expected: "callable disposal method".into(),
                got: method.type_name().into(),
            });
        }
    }

    fn stack_mut(heap: &mut Heap, id: ObjectId) -> Result<&mut Stack, InterpreterError> {
        match heap
            .get_mut(id.0 as usize)
            .and_then(HeapObject::host_slots_mut)
        {
            Some(HostObjectSlots::DisposableStack(stack)) => Ok(stack),
            _ => Err(invalid_state()),
        }
    }

    // Admission for a single record is constant time. Cloning the whole
    // host slot on every registration would copy a quadratic number of roots.
    fn append_resource(&mut self, id: ObjectId, record: Resource) -> Result<(), InterpreterError> {
        let stack = self.stack_slots(id)?;
        let label = stack.label.join(&self.json_parse_context_label()?);
        let len = stack.resources.len();
        let next = len.saturating_add(1);
        let before =
            Self::estimate_label_bytes(&stack.label).saturating_add(Stack::spare_bytes(len));
        let after = Self::estimate_label_bytes(&label)
            .saturating_add(Stack::spare_bytes(next))
            .saturating_add(record.estimated_bytes());
        self.check_temporary_memory_budget(after.saturating_sub(before))?;
        let stored = self.mutate_heap(|heap| {
            let stack = Self::stack_mut(heap, id)?;
            if stack
                .resources
                .try_reserve_exact(Stack::slots(next).saturating_sub(len))
                .is_err()
            {
                return Ok::<_, InterpreterError>(false);
            }
            stack.resources.push(record);
            stack.label = label;
            Ok(true)
        })?;
        if !stored {
            return Err(self.memory_budget_error(u64::MAX, self.heap_object_count_u32()));
        }
        self.apply_memory_component_delta(before, after)?;
        self.gc_write_barrier(id);
        Ok(())
    }

    fn seal_stack(&mut self, id: ObjectId) -> Result<(), InterpreterError> {
        let old = &self.stack_slots(id)?.label;
        let label = old.join(&self.json_parse_context_label()?);
        self.apply_memory_component_delta(
            Self::estimate_label_bytes(old),
            Self::estimate_label_bytes(&label),
        )?;
        self.mutate_heap(|heap| {
            let stack = Self::stack_mut(heap, id)?;
            stack.label = label;
            stack.disposed = true;
            Ok(())
        })
    }

    /// A cleanup failure replaces the completion. If a previous failure
    /// exists, preserve it (including a thrown undefined) as suppressed.
    fn suppress_disposal_failure(
        &mut self,
        earlier: Option<Value>,
        error: Value,
    ) -> Result<Value, InterpreterError> {
        let Some(suppressed) = earlier else {
            return Ok(error);
        };
        let label = self.json_parse_context_label()?;
        let prototype = self.ensure_builtin_prototype("SuppressedError")?;
        let id = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_object_with_label(
            id,
            NativeErrorKind::SuppressedError,
            Some("An error was suppressed during disposal".into()),
            &label,
            None,
        )?;
        self.install_suppressed_errors(id, [(error, label.clone()), (suppressed, label)])?;
        Ok(Value::Object(id))
    }

    fn disposal_failure(&mut self, error: InterpreterError) -> Result<Value, InterpreterError> {
        let (thrown, label) = self.catchable_thrown_value(error)?;
        self.json_observe_label(label)?;
        self.observe_scoped_callback_result()?;
        Ok(thrown)
    }

    fn invoke_disposer(
        &mut self,
        module: &Ir3Module,
        record: Resource,
    ) -> Result<Value, InterpreterError> {
        let receiver = match record.action {
            Action::Method | Action::AsyncMethod | Action::FromSync => record.value.clone(),
            _ => Value::Undefined,
        };
        let arguments = if record.action == Action::Adopt {
            vec![record.value]
        } else {
            Vec::new()
        };
        let label = self.json_parse_context_label()?;
        // GetDisposeMethod wraps a synchronous fallback. Its return value
        // (even a thenable) is ignored, but an exception rejects the wrapper.
        let wrapper = if record.action == Action::FromSync {
            Some(self.create_promise()?)
        } else {
            None
        };
        let pins = self.gc_pin_network_values(wrapper.map(|p| Value::Promise(p.0)));
        let call = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            record.method,
            receiver,
            arguments,
            Some(label),
        );
        self.gc_unpin_network_values(pins);
        let Some(wrapper) = wrapper else {
            let (value, label) = call?;
            self.json_observe_label(label)?;
            return Ok(value);
        };
        match call {
            Ok((_, label)) => {
                self.json_observe_label(label)?;
                let context = self.json_parse_context_label()?;
                self.fulfill_promise(wrapper, crate::object_model::JsValue::Undefined, context)?;
            }
            Err(error) => {
                let reason = self.disposal_failure(error)?;
                let value = self.promise_value(&reason)?;
                let context = self.json_parse_context_label()?;
                self.reject_promise(wrapper, value, context)?;
            }
        }
        Ok(Value::Promise(wrapper.0))
    }

    fn drain_stack(
        &mut self,
        module: &Ir3Module,
        id: ObjectId,
        output: Option<crate::promise_model::PromiseHandle>,
        mut failure: Option<Value>,
    ) -> Result<(), InterpreterError> {
        let stack = self.stack_slots(id)?;
        let mut remaining = stack
            .waiting
            .as_ref()
            .map_or(stack.resources.len(), |next| next.remaining);
        let mut awaited = stack.waiting.is_some();
        let mut needs_await = false;
        // A callback may run the collector, move other stacks, register
        // more resources elsewhere or reenter this already closed instance.
        let pins = self.gc_pin_network_values(
            std::iter::once(Value::Object(id)).chain(output.map(|p| Value::Promise(p.0))),
        );
        let outcome = (|| {
            while remaining != 0 {
                self.json_charge_work()?;
                remaining -= 1;
                let record = self
                    .stack_slots(id)?
                    .resources
                    .get(remaining)
                    .ok_or_else(invalid_state)?;
                if record.action == Action::AwaitNull {
                    needs_await = true;
                    continue;
                }
                self.check_temporary_memory_budget(record.estimated_bytes())?;
                let record = record.clone();
                let guard = self.gc_pin_network_values(failure.iter().cloned());
                let result = self.invoke_disposer(module, record);
                self.gc_unpin_network_values(guard);
                let error = match (result, output) {
                    (Err(error), _) => error,
                    (Ok(_), None) => continue,
                    (Ok(value), Some(output)) => {
                        awaited = true;
                        match self.await_disposal(
                            module,
                            id,
                            output,
                            remaining,
                            value,
                            failure.as_ref(),
                        ) {
                            Ok(()) => return Ok(()),
                            Err(error) => error,
                        }
                    }
                };
                let reason = self.disposal_failure(error)?;
                failure = Some(self.suppress_disposal_failure(failure, reason)?);
            }
            if needs_await
                && !awaited
                && let Some(output) = output
            {
                return self.await_disposal(
                    module,
                    id,
                    output,
                    0,
                    Value::Undefined,
                    failure.as_ref(),
                );
            }
            self.finish_stack_disposal(id, output, failure)
        })();
        self.gc_unpin_network_values(pins);
        outcome
    }

    fn finish_stack_disposal(
        &mut self,
        id: ObjectId,
        output: Option<crate::promise_model::PromiseHandle>,
        failure: Option<Value>,
    ) -> Result<(), InterpreterError> {
        let stack = self.stack_slots(id)?;
        let handlers = stack.waiting.as_ref().map(|next| next.handlers);
        let empty = Stack {
            hint: stack.hint,
            disposed: true,
            resources: Vec::new(),
            waiting: None,
            scope: None,
            label: stack.label.clone(),
        };
        self.set_host_slots(id, HostObjectSlots::DisposableStack(empty))?;
        // These bound callbacks belong only to this serial sequence of
        // awaits. The final reaction is already running and cannot recur.
        if let Some(handlers) = handlers {
            self.release_disposal_handlers(&handlers)?;
        }
        let label = self.json_parse_context_label()?;
        match (output, failure) {
            (None, None) => Ok(()),
            (None, Some(thrown)) => Err(self.throw_guest_value(thrown, label)?),
            (Some(promise), None) => {
                self.fulfill_promise(promise, crate::object_model::JsValue::Undefined, label)
            }
            (Some(promise), Some(thrown)) => {
                let reason = self.promise_value(&thrown)?;
                self.reject_promise(promise, reason, label)
            }
        }
    }

    fn start_async_disposal(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
    ) -> Result<Value, InterpreterError> {
        let output = self.create_promise()?;
        let id = match self.stack_receiver(receiver, Hint::Async) {
            Ok(id) => id,
            Err(error) => {
                let thrown = self.disposal_failure(error)?;
                let reason = self.promise_value(&thrown)?;
                let label = self.json_parse_context_label()?;
                self.reject_promise(output, reason, label)?;
                return Ok(Value::Promise(output.0));
            }
        };
        if self.stack_slots(id)?.disposed {
            let label = self.json_parse_context_label()?;
            self.fulfill_promise(output, crate::object_model::JsValue::Undefined, label)?;
        } else {
            self.seal_stack(id)?;
            self.drain_stack(module, id, Some(output), None)?;
        }
        Ok(Value::Promise(output.0))
    }

    fn release_disposal_handlers(&mut self, handlers: &[u32]) -> Result<(), InterpreterError> {
        for handle in handlers {
            let callable = self
                .promise_reaction_callables
                .remove(handle)
                .ok_or_else(invalid_state)?;
            let released = MEMORY_ESTIMATE_MAP_ENTRY_BYTES
                .saturating_add(Self::estimate_value_bytes(&callable));
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
        }
        Ok(())
    }

    fn bind_disposal_handlers(&mut self, id: ObjectId) -> Result<[u32; 2], InterpreterError> {
        // The shared registration path accounts for the complete table.
        // Register once for the whole sequence and retire the pair together.
        for _ in 0..self.promise_reaction_callables.len().div_ceil(64) {
            self.json_charge_work()?;
        }
        let mut bind = |kind| {
            self.register_promise_reaction_callable(Value::BuiltinFunction(
                BuiltinFunction::bound_to(kind, id),
            ))
            .map(|handle| handle.0)
        };
        let fulfilled = bind(BuiltinFunctionKind::DisposalFulfilled)?;
        match bind(BuiltinFunctionKind::DisposalRejected) {
            Ok(rejected) => Ok([fulfilled, rejected]),
            Err(error) => {
                self.release_disposal_handlers(&[fulfilled])?;
                self.next_promise_reaction_callable_id = fulfilled;
                Err(error)
            }
        }
    }

    fn await_disposal(
        &mut self,
        module: &Ir3Module,
        id: ObjectId,
        output: crate::promise_model::PromiseHandle,
        remaining: usize,
        value: Value,
        failure: Option<&Value>,
    ) -> Result<(), InterpreterError> {
        use crate::closure_model::ClosureHandle;
        // PromiseResolve may read a guest constructor, adopt a thenable
        // or throw. Install no continuation until it has succeeded.
        let label = self.json_parse_context_label()?;
        let pins =
            self.gc_pin_network_values(std::iter::once(value.clone()).chain(failure.cloned()));
        let awaited = self.promise_resolve_with_constructor(
            module,
            Value::BuiltinFunction(BuiltinFunction::standard_constructor("Promise")),
            value,
            label,
        );
        self.gc_unpin_network_values(pins);
        let Value::Promise(awaited) = awaited? else {
            return Err(invalid_state());
        };
        self.observe_scoped_callback_result()?;
        let label = self.json_parse_context_label()?;
        let prior = self.stack_slots(id)?.waiting.as_deref();
        let before = prior.map_or(0, Continuation::estimated_bytes);
        let existing = prior.map(|state| state.handlers);
        let handlers = match existing {
            Some(handles) => handles,
            None => self.bind_disposal_handlers(id)?,
        };
        let mut state = Continuation {
            remaining,
            output: Value::Promise(output.0),
            // Only the final handle is published, after both admissions.
            carrier: Value::Undefined,
            failure: failure.cloned(),
            handlers,
        };
        let after = state.estimated_bytes();
        let admission = (|| {
            self.apply_memory_component_delta(before, after)?;
            let result = self.register_promise_then(
                crate::promise_model::PromiseHandle(awaited),
                Some(ClosureHandle(handlers[0])),
                Some(ClosureHandle(handlers[1])),
                label,
            );
            if result.is_err() {
                self.estimated_memory_bytes = self
                    .estimated_memory_bytes
                    .saturating_sub(after)
                    .saturating_add(before);
            }
            result
        })();
        state.carrier = match admission {
            Ok(handle) => Value::Promise(handle.0),
            Err(error) => {
                if existing.is_none() {
                    self.release_disposal_handlers(&handlers)?;
                    self.next_promise_reaction_callable_id = handlers[0];
                }
                return Err(error);
            }
        };
        self.mutate_heap(|heap| {
            let slot = &mut Self::stack_mut(heap, id)?.waiting;
            match slot.as_deref_mut() {
                Some(current) => *current = state,
                None => *slot = Some(Box::new(state)),
            }
            Ok::<_, InterpreterError>(())
        })?;
        self.gc_write_barrier(id);
        Ok(())
    }

    pub(super) fn disposal_reaction(
        &self,
        handler: crate::closure_model::ClosureHandle,
    ) -> Option<(ObjectId, bool)> {
        if handler.0 < PROMISE_REACTION_CALLABLE_BASE {
            return None;
        }
        let Value::BuiltinFunction(builtin) = self.promise_reaction_callables.get(&handler.0)?
        else {
            return None;
        };
        let rejected = match builtin.kind {
            BuiltinFunctionKind::DisposalFulfilled => false,
            BuiltinFunctionKind::DisposalRejected => true,
            _ => return None,
        };
        Some((ObjectId(builtin.bound_object?), rejected))
    }

    pub(super) fn resume_disposable_stack(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        carrier: crate::promise_model::PromiseHandle,
        rejection: Option<&crate::object_model::JsValue>,
        task_label: &Label,
    ) -> Result<(), InterpreterError> {
        let module = module.ok_or_else(invalid_state)?;
        let observation = self.begin_property_observation([])?;
        let outcome = (|| {
            let stack = self.stack_slots(id)?;
            let state = stack.waiting.as_deref().ok_or_else(invalid_state)?;
            let Value::Promise(output) = state.output else {
                return Err(invalid_state());
            };
            if state.carrier != Value::Promise(carrier.0) {
                return Err(invalid_state());
            }
            for (handle, kind) in state.handlers.into_iter().zip([
                BuiltinFunctionKind::DisposalFulfilled,
                BuiltinFunctionKind::DisposalRejected,
            ]) {
                let expected = Value::BuiltinFunction(BuiltinFunction::bound_to(kind, id));
                if self.promise_reaction_callables.get(&handle) != Some(&expected) {
                    return Err(invalid_state());
                }
            }
            let mut failure = state.failure.clone();
            let label = stack.label.join(task_label);
            self.json_observe_label(label)?;
            if let Some(argument) = rejection {
                let reason = self.js_value_to_value(argument);
                failure = Some(self.suppress_disposal_failure(failure, reason)?);
            }
            self.drain_stack(
                module,
                id,
                Some(crate::promise_model::PromiseHandle(output)),
                failure,
            )?;
            Ok(())
        })();
        self.finish_property_write_observation(observation, outcome)
    }

    /// GetMethod and Call are both observable. Unlike IteratorClose the
    /// return value need not be an object. Both targeted Node versions pass
    /// a single undefined argument for async disposal and none for sync.
    fn call_disposal_return(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        hint: Hint,
    ) -> Result<Option<Value>, InterpreterError> {
        let method = self.get_v(
            module,
            &receiver,
            &RuntimePropertyKey::String("return".into()),
        )?;
        let label = self.json_parse_context_label()?;
        self.json_observe_label(label.clone())?;
        if matches!(method, Value::Undefined | Value::Null) {
            return Ok(None);
        }
        if !method.is_callable() {
            return Err(InterpreterError::not_a_function(&method));
        }
        let arguments = match hint {
            Hint::Sync => Vec::new(),
            Hint::Async => vec![Value::Undefined],
        };
        let (value, label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            method,
            receiver,
            arguments,
            Some(label),
        )?;
        self.json_observe_label(label)?;
        Ok(Some(value))
    }

    pub(super) fn dispose_iterator(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        hint: Hint,
    ) -> Result<Value, InterpreterError> {
        if hint == Hint::Sync {
            let _ = self.call_disposal_return(module, receiver, hint)?;
            return Ok(Value::Undefined);
        }

        // Even a throwing getter or an invalid receiver yields a rejected
        // intrinsic Promise. Keep its identity live through reentrant calls.
        let result = self.create_promise()?;
        let pins = self.gc_pin_network_values([receiver.clone(), Value::Promise(result.0)]);
        let settled = self.async_iterator_dispose(module, receiver, result);
        self.gc_unpin_network_values(pins);
        if let Err(error) = settled {
            let (reason, label) = self.catchable_thrown_value(error)?;
            let label = label.join(&self.json_parse_context_label()?);
            let reason = self.promise_value(&reason)?;
            self.reject_promise(result, reason, label)?;
        }
        Ok(Value::Promise(result.0))
    }

    fn async_iterator_dispose(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        result: crate::promise_model::PromiseHandle,
    ) -> Result<(), InterpreterError> {
        let Some(value) = self.call_disposal_return(module, receiver, Hint::Async)? else {
            let label = self.json_parse_context_label()?;
            return self.fulfill_promise(result, crate::object_model::JsValue::Undefined, label);
        };
        // PromiseResolve observes constructor and thenable access, whereas
        // PerformPromiseThen must bypass guest overrides of Promise.prototype.then.
        let label = self.json_parse_context_label()?;
        let Value::Promise(source) = self.promise_resolve_with_constructor(
            module,
            Value::BuiltinFunction(BuiltinFunction::standard_constructor("Promise")),
            value,
            label,
        )?
        else {
            return Err(InterpreterError::InternalError {
                details: "intrinsic PromiseResolve produced a non-Promise".into(),
            });
        };
        let label = self.json_parse_context_label()?;
        let ignore = self.disposal_fulfillment_handler()?;
        self.register_promise_then_into(
            crate::promise_model::PromiseHandle(source),
            Some(ignore),
            None,
            result,
            label,
        )
    }

    /// The intrinsic Function.prototype call ignores every input and
    /// returns undefined. The reaction is private, so the handler is never
    /// exposed or looked up through a replaceable JavaScript property.
    fn disposal_fulfillment_handler(
        &mut self,
    ) -> Result<crate::closure_model::ClosureHandle, InterpreterError> {
        let ignore = Value::BuiltinFunction(BuiltinFunction::new_kind(
            BuiltinFunctionKind::FunctionPrototype,
        ));
        // Reuse a single retained reaction instead of growing the callable
        // table on every iteration. Charge the bounded lookup in blocks.
        for _ in 0..self.promise_reaction_callables.len().div_ceil(64) {
            self.json_charge_work()?;
        }
        if let Some((&id, _)) = self
            .promise_reaction_callables
            .iter()
            .find(|(_, value)| **value == ignore)
        {
            return Ok(crate::closure_model::ClosureHandle(id));
        }
        self.register_promise_reaction_callable(ignore)
    }

    /// Keep the thirteen serialized ES2020 identities and every historical
    /// dynamic ID intact. The ordinary private-symbol records and their
    /// traced holder travel together in execution seeds. No user-registry
    /// string can select a disposal identity on a modern target.
    pub(super) fn disposal_symbol(&mut self, hint: Hint) -> Result<SymbolId, InterpreterError> {
        if !self.config.node_builtins.has_explicit_resource_management() {
            return self.intern_global_symbol(JsString::from(match hint {
                Hint::Sync => "nodejs.dispose",
                Hint::Async => "nodejs.asyncDispose",
            }));
        }
        let key = match hint {
            Hint::Sync => "dispose",
            Hint::Async => "asyncDispose",
        };
        self.private_symbol(
            SYMBOLS,
            &[
                ("dispose", "Symbol.dispose"),
                ("asyncDispose", "Symbol.asyncDispose"),
            ],
            key,
        )
    }

    /// The engine's own symbol `key` out of `names`, each with its
    /// description. `holder` keeps them; the first use makes them all.
    pub(super) fn private_symbol(
        &mut self,
        holder: &str,
        names: &[(&str, &str)],
        key: &str,
    ) -> Result<SymbolId, InterpreterError> {
        let holder = match self.builtin_prototypes.get(holder) {
            Some(id) => *id,
            None => self.create_private_symbols(holder, names)?,
        };
        match self
            .heap
            .get(holder.0 as usize)
            .and_then(|object| object.properties.get_value(key))
        {
            Some(Value::Symbol(id)) => Ok(id),
            _ => Err(InterpreterError::InternalError {
                details: format!("missing intrinsic symbol {key}"),
            }),
        }
    }

    fn create_private_symbols(
        &mut self,
        holder: &str,
        names: &[(&str, &str)],
    ) -> Result<ObjectId, InterpreterError> {
        let start = self.symbol_state.next_symbol_id;
        let old_len = self.heap.len();
        let old_bytes = self.estimated_memory_bytes;
        // All operations are private and non-reentrant. Publish the holder
        // only after every charged identity and its property exist.
        let result = (|| {
            let mut symbols = Vec::with_capacity(names.len());
            for &(key, description) in names {
                let symbol = self.allocate_private_symbol(Some(description.into()))?;
                symbols.push((key, Value::Symbol(symbol)));
            }
            self.alloc_object_with_properties(&symbols)
        })();
        match result {
            Ok(id) => {
                self.mutate_builtin_prototypes(|roots| {
                    roots.insert(holder.to_string(), id);
                });
                Ok(id)
            }
            Err(error) => {
                self.rollback_heap_to_len(old_len);
                if self.symbol_state.next_symbol_id != start {
                    self.mutate_symbol_state(|state| {
                        for raw in start..state.next_symbol_id {
                            state.symbols.remove(&SymbolId(raw));
                        }
                        state.next_symbol_id = start;
                    });
                }
                self.estimated_memory_bytes = old_bytes;
                Err(error)
            }
        }
    }
}
