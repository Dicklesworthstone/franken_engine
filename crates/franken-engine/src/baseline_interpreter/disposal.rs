//! Explicit resource management. The Node 22 extensions are registered
//! symbols. Later targets share two unregistered identities across every
//! consumer of the same symbol state.

use super::*;

const SYMBOLS: &str = "\0franken-engine/disposal-symbols";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Hint {
    Sync,
    Async,
}

impl InterpreterCore {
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
            return Err(InterpreterError::TypeError {
                expected: "a callable iterator return method".into(),
                got: method.type_name().into(),
            });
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
        let holder = match self.builtin_prototypes.get(SYMBOLS) {
            Some(id) => *id,
            None => self.create_disposal_symbols()?,
        };
        let key = match hint {
            Hint::Sync => "dispose",
            Hint::Async => "asyncDispose",
        };
        match self
            .heap
            .get(holder.0 as usize)
            .and_then(|object| object.properties.get_value(key))
        {
            Some(Value::Symbol(id)) => Ok(id),
            _ => Err(InterpreterError::InternalError {
                details: "missing intrinsic disposal symbol".into(),
            }),
        }
    }

    fn create_disposal_symbols(&mut self) -> Result<ObjectId, InterpreterError> {
        let start = self.symbol_state.next_symbol_id;
        let old_len = self.heap.len();
        let old_bytes = self.estimated_memory_bytes;
        // All operations are private and non-reentrant. Publish the holder
        // only after both charged identities and both properties exist.
        let result = (|| {
            let sync = self.allocate_private_symbol(Some("Symbol.dispose".into()))?;
            let asynchronous = self.allocate_private_symbol(Some("Symbol.asyncDispose".into()))?;
            self.alloc_object_with_properties(&[
                ("dispose", Value::Symbol(sync)),
                ("asyncDispose", Value::Symbol(asynchronous)),
            ])
        })();
        match result {
            Ok(id) => {
                self.mutate_builtin_prototypes(|roots| {
                    roots.insert(SYMBOLS.to_string(), id);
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
