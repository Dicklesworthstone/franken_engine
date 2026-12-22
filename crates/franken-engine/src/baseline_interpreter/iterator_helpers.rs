//! ES2025 Iterator helpers (bd-9vouw.179), as Node v22 ships them: the
//! `Iterator` global, an abstract constructor whose `prototype` is
//! %IteratorPrototype%; `Iterator.from`; and on %IteratorPrototype% the lazy
//! `map`, `filter`, `take`, `drop` and `flatMap`, which return iterator
//! helpers (%IteratorHelperPrototype%), and the eager `reduce`, `toArray`,
//! `forEach`, `some`, `every` and `find`.
//! Node 26 also exposes `Iterator.concat`. It remembers how to open each
//! input at construction and consumes at most one iterator at a time.
//!
//! A helper is an ordinary object whose hidden slots hold its kind, the
//! underlying iterator record (the iterator and its `next` method, read once),
//! the callback, a counter and the remaining take/drop count; a `flatMap`
//! helper also holds its current inner iterator record. `next` advances it one
//! step and `return` closes the inner and the underlying iterator. A callback
//! that throws closes the underlying iterator before the throw propagates
//! (IteratorClose with a throw completion: an error from `return` is dropped),
//! and so does a bad argument (ES2025's argument validation closes the
//! receiver).
//!
//! A helper's generator state uses one running flag. Reentrant calls to
//! next or return raise TypeError. The shared iterator prototype owns
//! accessors for constructor and @@toStringTag.

use super::*;

/// %IteratorHelperPrototype%: `next` and `return` of the lazy helpers.
pub(super) const ITERATOR_HELPER_PROTOTYPE: &str = "%IteratorHelperPrototype%";
/// %WrapForValidIteratorPrototype%: what `Iterator.from` wraps an iterator
/// that does not inherit from %IteratorPrototype% in.
pub(super) const WRAP_FOR_VALID_ITERATOR_PROTOTYPE: &str = "%WrapForValidIteratorPrototype%";
/// %RegExpStringIteratorPrototype% (ES2020 21.2.7.1): the prototype of the
/// iterator String.prototype.matchAll returns (bd-9vouw.476).
pub(super) const REGEXP_STRING_ITERATOR_PROTOTYPE: &str = "%RegExpStringIteratorPrototype%";

/// (specifier, owner, name) of each built-in: the specifier names the
/// `IteratorHelperMethod` builtin, the owner and name give its `name` and
/// `length` (builtin_function_lengths). %IteratorPrototype%'s methods are in
/// Node's own-key order.
pub(super) const ITERATOR_HELPER_METHODS: [(&str, &str, &str); 22] = [
    ("Iterator.from", "Iterator", "from"),
    ("Iterator.concat", "Iterator", "concat"),
    // The intrinsic owner keeps the descriptor functions out of the
    // ordinary method list installed by the Iterator.prototype loop.
    (
        "Iterator.getConstructor",
        ITERATOR_PROTOTYPE,
        "get constructor",
    ),
    (
        "Iterator.setConstructor",
        ITERATOR_PROTOTYPE,
        "set constructor",
    ),
    (
        "Iterator.getTag",
        ITERATOR_PROTOTYPE,
        "get [Symbol.toStringTag]",
    ),
    (
        "Iterator.setTag",
        ITERATOR_PROTOTYPE,
        "set [Symbol.toStringTag]",
    ),
    ("Iterator.prototype.reduce", "Iterator.prototype", "reduce"),
    (
        "Iterator.prototype.toArray",
        "Iterator.prototype",
        "toArray",
    ),
    (
        "Iterator.prototype.forEach",
        "Iterator.prototype",
        "forEach",
    ),
    ("Iterator.prototype.some", "Iterator.prototype", "some"),
    ("Iterator.prototype.every", "Iterator.prototype", "every"),
    ("Iterator.prototype.find", "Iterator.prototype", "find"),
    ("Iterator.prototype.map", "Iterator.prototype", "map"),
    ("Iterator.prototype.filter", "Iterator.prototype", "filter"),
    ("Iterator.prototype.take", "Iterator.prototype", "take"),
    ("Iterator.prototype.drop", "Iterator.prototype", "drop"),
    (
        "Iterator.prototype.flatMap",
        "Iterator.prototype",
        "flatMap",
    ),
    ("IteratorHelper.next", ITERATOR_HELPER_PROTOTYPE, "next"),
    ("IteratorHelper.return", ITERATOR_HELPER_PROTOTYPE, "return"),
    (
        "WrapForValidIterator.next",
        WRAP_FOR_VALID_ITERATOR_PROTOTYPE,
        "next",
    ),
    (
        "WrapForValidIterator.return",
        WRAP_FOR_VALID_ITERATOR_PROTOTYPE,
        "return",
    ),
    (
        "RegExpStringIterator.next",
        REGEXP_STRING_ITERATOR_PROTOTYPE,
        "next",
    ),
];

fn helper_kind_from_name(name: &str) -> Option<IteratorHelperKind> {
    match name {
        "map" => Some(IteratorHelperKind::Map),
        "filter" => Some(IteratorHelperKind::Filter),
        "flatMap" => Some(IteratorHelperKind::FlatMap),
        "take" => Some(IteratorHelperKind::Take),
        "drop" => Some(IteratorHelperKind::Drop),
        _ => None,
    }
}

pub(super) fn helper_method(specifier: &'static str) -> Value {
    Value::BuiltinFunction(BuiltinFunction {
        kind: BuiltinFunctionKind::IteratorHelperMethod,
        module_specifier: BuiltinModuleSpecifier::from_nonempty(specifier),
        iterator_handle: None,
        bound_object: None,
    })
}

fn string_key(key: &str) -> RuntimePropertyKey {
    RuntimePropertyKey::String(JsString::from(key))
}

impl IteratorHelperSlots {
    fn finish(&mut self) {
        self.done = true;
        if self.kind == IteratorHelperKind::Concat {
            self.iterated = Value::Undefined;
            self.inner = Value::Undefined;
            self.inner_next = Value::Undefined;
        }
    }
}

impl InterpreterCore {
    /// `new Iterator()` (and Reflect.construct with Iterator as NewTarget):
    /// Iterator is abstract (ES2025 27.1.3.1), Node's message.
    pub(super) fn abstract_iterator_construction_error(&mut self) -> InterpreterError {
        self.throw_js_error(
            "TypeError",
            "Abstract class Iterator not directly constructable".to_string(),
        )
    }

    pub(super) fn define_iterator_accessor(
        &mut self,
        prototype: ObjectId,
        key: RuntimePropertyKey,
        getter: &'static str,
        setter: &'static str,
    ) -> Result<(), InterpreterError> {
        for (spec, kind) in [(getter, AccessorKind::Get), (setter, AccessorKind::Set)] {
            self.define_accessor_property(prototype, key.clone(), helper_method(spec), kind)?;
        }
        self.set_own_property_attributes(
            prototype,
            &key,
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: true,
            },
        )
    }

    /// SetterThatIgnoresPrototypeProperties. Check the receiver's own
    /// descriptor once. Creating a missing key must bypass inherited
    /// setters, even on a descendant of a frozen iterator prototype.
    fn iterator_prototype_set(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        key: RuntimePropertyKey,
        value: Value,
        label: Label,
    ) -> Result<Value, InterpreterError> {
        self.scoped_conversion(|core| {
            core.json_observe_label(label)?;
            let Some(object) = core.own_property_holder(Some(module), &receiver, true)? else {
                return Err(InterpreterError::TypeError {
                    expected: "object receiver for an Iterator.prototype setter".to_string(),
                    got: receiver.type_name().to_string(),
                });
            };
            if core.builtin_prototypes.get(ITERATOR_PROTOTYPE) == Some(&object) {
                return Err(InterpreterError::TypeError {
                    expected: "a receiver distinct from Iterator.prototype".to_string(),
                    got: "Iterator.prototype".to_string(),
                });
            }
            let own = core.proxy_aware_own_property_descriptor(Some(module), object, &key, 0)?;
            core.observe_scoped_callback_result()?;
            core.generic_species_output_write(object, &key, |core| {
                if !matches!(own, Value::Undefined) {
                    return core.generic_set_with_receiver(
                        Some(module),
                        object,
                        &key,
                        value,
                        receiver,
                    );
                }
                let fields = PropertyDescriptorFields {
                    value: Some(value),
                    writable: Some(true),
                    enumerable: Some(true),
                    configurable: Some(true),
                    get: None,
                    set: None,
                };
                if core.proxy_aware_define_own_property(
                    Some(module),
                    object,
                    key.clone(),
                    fields,
                    0,
                )? {
                    Ok(())
                } else {
                    Err(InterpreterError::TypeError {
                        expected: "definable property on iterator receiver".to_string(),
                        got: "refused [[DefineOwnProperty]]".to_string(),
                    })
                }
            })?;
            Ok(Value::Undefined)
        })
    }

    pub(super) fn iterator_helper_method(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        let specifier = builtin.module_specifier.0.as_deref().unwrap_or_default();
        let receiver = receiver.unwrap_or(Value::Undefined);
        let mut call_label = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            call_label = call_label.join(exec_ctx);
        }
        let arg = |core: &Self, index: u32| -> Result<Value, InterpreterError> {
            Ok(core.builtin_arg(args, index)?.unwrap_or(Value::Undefined))
        };
        match specifier {
            "Iterator.getConstructor" => Ok(Value::BuiltinFunction(
                BuiltinFunction::standard_constructor("Iterator"),
            )),
            "Iterator.getTag" => Ok(Value::str("Iterator")),
            "Iterator.setConstructor" | "Iterator.setTag" => {
                let key = if specifier == "Iterator.setConstructor" {
                    string_key("constructor")
                } else {
                    RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id())
                };
                self.iterator_prototype_set(module, receiver, key, arg(self, 0)?, call_label)
            }
            "Iterator.from" => {
                let object = arg(self, 0)?;
                self.iterator_from(module, object, &call_label)
            }
            "Iterator.concat" if self.config.node_builtins.has_iterator_concat() => {
                self.iterator_concat(module, args, call_label)
            }
            "IteratorHelper.next" => self.iterator_helper_next(module, &receiver, &call_label),
            "RegExpStringIterator.next" => {
                self.regexp_string_iterator_next(module, &receiver, &call_label)
            }
            "IteratorHelper.return" => self.iterator_helper_return(module, &receiver, &call_label),
            "WrapForValidIterator.next" => {
                let wrapper = self.iterator_helper_receiver(&receiver, true, "next")?;
                let slots = self.iterator_helper_slots(wrapper)?;
                let mut wrapper_label = call_label;
                if let Some(lbl) = self.object_mutation_labels.get(&wrapper) {
                    wrapper_label = wrapper_label.join(lbl);
                }
                let (result, next_label) = self.invoke_inline_method_call_with_argument_label(
                    Some(module),
                    slots.next.clone(),
                    slots.iterated.clone(),
                    Vec::new(),
                    (wrapper_label != Label::Public).then(|| wrapper_label.clone()),
                )?;
                let combined = wrapper_label.join(&next_label);
                if combined != Label::Public {
                    if let Value::Object(result_id) = result {
                        self.join_object_mutation_label(result_id, &combined)?;
                    }
                    self.replace_pending_hostcall_result_label(Some(combined))?;
                }
                Ok(result)
            }
            "WrapForValidIterator.return" => {
                let wrapper = self.iterator_helper_receiver(&receiver, true, "return")?;
                let iterated = self.iterator_helper_slots(wrapper)?.iterated.clone();
                let mut wrapper_label = call_label;
                if let Some(lbl) = self.object_mutation_labels.get(&wrapper) {
                    wrapper_label = wrapper_label.join(lbl);
                }
                self.clear_pending_hostcall_result_label();
                let return_method = self.get_v(module, &iterated, &string_key("return"))?;
                if let Some(get_label) = self.take_pending_hostcall_result_label() {
                    wrapper_label = wrapper_label.join(&get_label);
                }
                if matches!(return_method, Value::Undefined | Value::Null) {
                    if wrapper_label != Label::Public {
                        self.replace_pending_hostcall_result_label(Some(wrapper_label.clone()))?;
                    }
                    return self.alloc_iterator_result_object_with_label(
                        None,
                        &wrapper_label,
                        &wrapper_label,
                    );
                }
                let (result, ret_label) = self.invoke_inline_method_call_with_argument_label(
                    Some(module),
                    return_method,
                    iterated,
                    Vec::new(),
                    (wrapper_label != Label::Public).then(|| wrapper_label.clone()),
                )?;
                let combined = wrapper_label.join(&ret_label);
                if combined != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(combined))?;
                }
                Ok(result)
            }
            other => {
                let method = other.strip_prefix("Iterator.prototype.").unwrap_or(other);
                // GetIteratorDirect's first step: the receiver is an object.
                if !receiver.is_object_like() {
                    return Err(InterpreterError::TypeError {
                        expected: format!("an iterator object for Iterator.prototype.{method}"),
                        got: receiver.type_name().to_string(),
                    });
                }
                match method {
                    "map" | "filter" | "flatMap" | "take" | "drop" => {
                        let argument = arg(self, 0)?;
                        self.iterator_helper_create(module, method, receiver, argument, &call_label)
                    }
                    _ => self.iterator_eager_method(module, method, receiver, args),
                }
            }
        }
    }

    /// The helper behind `receiver` (or the `Iterator.from` wrapper when
    /// `wrapper` is set): an object with engine-private `IteratorHelperSlots`.
    fn iterator_helper_receiver(
        &self,
        receiver: &Value,
        wrapper: bool,
        method: &str,
    ) -> Result<ObjectId, InterpreterError> {
        if let Value::Object(id) = receiver
            && let Some(slots) = self
                .heap
                .get(id.0 as usize)
                .and_then(HeapObject::iterator_helper_slots)
            && (slots.kind == IteratorHelperKind::Wrap) == wrapper
        {
            return Ok(*id);
        }
        Err(InterpreterError::TypeError {
            expected: format!(
                "an {} for {method}",
                if wrapper {
                    "Iterator.from wrapper"
                } else {
                    "iterator helper"
                }
            ),
            got: receiver.type_name().to_string(),
        })
    }

    fn iterator_helper_slots(
        &self,
        id: ObjectId,
    ) -> Result<&IteratorHelperSlots, InterpreterError> {
        self.heap
            .get(id.0 as usize)
            .and_then(HeapObject::iterator_helper_slots)
            .ok_or_else(|| InterpreterError::InternalError {
                details: "iterator helper lost its internal slots".to_string(),
            })
    }

    fn mutate_iterator_helper_slots<R>(
        &mut self,
        id: ObjectId,
        mutate: impl FnOnce(&mut IteratorHelperSlots) -> R,
    ) -> Result<R, InterpreterError> {
        self.mutate_host_slots(id, |slots| match slots {
            HostObjectSlots::IteratorHelper(helper) => Ok(mutate(helper)),
            _ => Err(InterpreterError::InternalError {
                details: "iterator helper lost its internal slots".to_string(),
            }),
        })?
    }

    /// CreateRegExpStringIterator(R, S, global, fullUnicode) (ES2024
    /// 22.2.9.1): each `next` runs one exec, so only the match being
    /// consumed is alive (bd-9vouw.476), and a guest `exec` runs when `next`
    /// is called, not when the iterator is made (bd-9vouw.498). `label` is
    /// the matchAll arguments' label.
    pub(super) fn create_regexp_string_iterator(
        &mut self,
        regexp: Value,
        subject: JsString,
        global: bool,
        full_unicode: bool,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        let prototype = self.ensure_builtin_prototype(REGEXP_STRING_ITERATOR_PROTOTYPE)?;
        let iterator = self.alloc_object_with_prototype(Some(prototype))?;
        self.set_host_slots(
            iterator,
            HostObjectSlots::RegExpStringIterator(RegExpStringIteratorSlots {
                regexp,
                subject,
                subject_label: label.clone(),
                global,
                full_unicode,
                done: false,
            }),
        )?;
        Ok(Value::Object(iterator))
    }

    /// %RegExpStringIteratorPrototype%.next (ES2024 22.2.9.2.1): the next
    /// match, or done once exec finds none, or after the one match of a
    /// RegExp that is not global. An empty match of a global RegExp moves
    /// lastIndex on (AdvanceStringIndex), or the next exec would find it
    /// again. The matcher answers for a pristine RegExp; for any other (a
    /// user or overridden exec, a subclass instance, a non-number lastIndex,
    /// overridden since the iterator was made) RegExpExec, Get and Set run as
    /// the specification reads them (bd-9vouw.498).
    fn regexp_string_iterator_next(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        call_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let (iterator, rsi) = match receiver {
            Value::Object(id) => match self
                .heap
                .get(id.0 as usize)
                .and_then(HeapObject::regexp_string_iterator_slots)
                .cloned()
            {
                Some(slots) => (*id, slots),
                None => {
                    return Err(InterpreterError::TypeError {
                        expected: "a RegExp String Iterator for next".to_string(),
                        got: receiver.type_name().to_string(),
                    });
                }
            },
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "a RegExp String Iterator for next".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };
        let mut step_label = call_label.join(&rsi.subject_label);
        if let Some(iter_label) = self.object_mutation_labels.get(&iterator) {
            step_label = step_label.join(iter_label);
        }
        if rsi.done {
            if step_label != Label::Public {
                self.replace_pending_hostcall_result_label(Some(step_label.clone()))?;
            }
            return self.alloc_iterator_result_object_with_label(None, &step_label, &step_label);
        }
        let regexp = rsi.regexp;
        let text = rsi.subject;
        let global = rsi.global;
        let full_unicode = rsi.full_unicode;
        let label = rsi.subject_label;
        // Each exec costs what the guest `re.exec(s)` it stands for would:
        // one instruction of the run's budget.
        self.charge_property_copy_work()?;
        if !self.regexp_is_pristine(&regexp) {
            self.clear_pending_hostcall_result_label();
            let found = self.regexp_string_iterator_step_generic(
                module,
                &regexp,
                &text,
                global,
                full_unicode,
                &label,
            )?;
            if let Some(exec_label) = self.take_pending_hostcall_result_label() {
                step_label = step_label.join(&exec_label);
            }
            if found.is_none() || !global {
                self.set_regexp_string_iterator_done(iterator)?;
            }
            if step_label != Label::Public {
                if let Some(Value::Object(found_id)) = found {
                    self.join_object_mutation_label(found_id, &step_label)?;
                }
                self.replace_pending_hostcall_result_label(Some(step_label.clone()))?;
            }
            return self.alloc_iterator_result_object_with_label(found, &step_label, &step_label);
        }
        let subject_value = Value::Str(text.clone());
        self.clear_pending_hostcall_result_label();
        let result = self.regexp_prototype_exec(regexp.clone(), &subject_value)?;
        if let Some(exec_label) = self.take_pending_hostcall_result_label() {
            step_label = step_label.join(&exec_label);
        }
        let Value::Object(result_id) = result else {
            self.set_regexp_string_iterator_done(iterator)?;
            if step_label != Label::Public {
                self.replace_pending_hostcall_result_label(Some(step_label.clone()))?;
            }
            return self.alloc_iterator_result_object_with_label(None, &step_label, &step_label);
        };
        if step_label != Label::Public {
            self.join_object_mutation_label(result_id, &step_label)?;
            self.replace_pending_hostcall_result_label(Some(step_label.clone()))?;
        }
        if !global {
            self.set_regexp_string_iterator_done(iterator)?;
            return self.alloc_iterator_result_object_with_label(
                Some(result),
                &step_label,
                &step_label,
            );
        }
        let empty_match = matches!(
            self.heap
                .get(result_id.0 as usize)
                .and_then(|object| object.properties.get("0")),
            Some(Value::Str(matched)) if matched.is_empty()
        );
        if empty_match && let Value::Object(regexp_id) = &regexp {
            let this_index = match self
                .heap
                .get(regexp_id.0 as usize)
                .and_then(|object| object.properties.get("lastIndex"))
            {
                Some(Value::Int(index)) => usize::try_from(*index).unwrap_or(0),
                _ => 0,
            };
            let surrogate_pair = full_unicode
                && text
                    .code_unit_at(this_index)
                    .is_some_and(|unit| (0xD800..=0xDBFF).contains(&unit))
                && text
                    .code_unit_at(this_index + 1)
                    .is_some_and(|unit| (0xDC00..=0xDFFF).contains(&unit));
            let next = this_index + if surrogate_pair { 2 } else { 1 };
            self.set_object_property(
                *regexp_id,
                "lastIndex".to_string(),
                Value::Int(i64::try_from(next).unwrap_or(i64::MAX)),
            )?;
            if step_label != Label::Public {
                self.set_own_runtime_property_label(
                    *regexp_id,
                    &RuntimePropertyKey::String(JsString::from("lastIndex")),
                    &step_label,
                )?;
                self.join_object_mutation_label(*regexp_id, &step_label)?;
            }
        }
        self.alloc_iterator_result_object_with_label(Some(result), &step_label, &step_label)
    }

    fn set_regexp_string_iterator_done(&mut self, id: ObjectId) -> Result<(), InterpreterError> {
        self.mutate_host_slots(id, |slots| match slots {
            HostObjectSlots::RegExpStringIterator(rsi) => {
                rsi.done = true;
                Ok(())
            }
            _ => Err(InterpreterError::InternalError {
                details: "RegExp String Iterator lost its internal slots".to_string(),
            }),
        })?
    }

    /// GetIteratorDirect(obj): the iterator record of an iterator object, its
    /// `next` read once.
    fn iterator_direct_next(
        &mut self,
        module: &Ir3Module,
        iterator: &Value,
    ) -> Result<Value, InterpreterError> {
        self.get_v(module, iterator, &string_key("next"))
    }

    /// IteratorStepValue: call `next`, check the result is an object, and
    /// read `done` then `value`. Returns `(Some((value, value_label)), done_label)`
    /// or `(None, done_label)` once the iterator is done, preserving IFC
    /// labels from `next()`, `done`, and `value` independently.
    fn iterator_helper_step_value(
        &mut self,
        module: &Ir3Module,
        iterator: &Value,
        next: &Value,
        context_label: &Label,
    ) -> Result<(Option<(Value, Label)>, Label), InterpreterError> {
        let mut iter_label = context_label.clone();
        if let Value::Object(iter_id) = *iterator
            && let Some(lbl) = self.object_mutation_labels.get(&iter_id)
        {
            iter_label = iter_label.join(lbl);
        }
        let (result, next_label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            next.clone(),
            iterator.clone(),
            Vec::new(),
            (iter_label != Label::Public).then(|| iter_label.clone()),
        )?;
        let base_label = iter_label.join(&next_label);
        if !result.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "an iterator result object".to_string(),
                got: result.type_name().to_string(),
            });
        }
        let done_key = string_key("done");
        let mut done_label = base_label.clone();
        if let Value::Object(res_id) = result {
            done_label = done_label.join(&self.runtime_property_label(res_id, &done_key));
        }
        self.clear_pending_hostcall_result_label();
        // The result was checked above. Reuse the key from the label
        // lookup, keeping the full property protocol for getters and proxies.
        let is_done = self
            .iterator_protocol_value_property(Some(module), result.clone(), &done_key)?
            .is_truthy();
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            done_label = done_label.join(&pending);
        }
        self.raise_run_label(&done_label)?;
        if is_done {
            return Ok((None, done_label));
        }
        let value_key = string_key("value");
        let mut value_label = done_label.clone();
        if let Value::Object(res_id) = result {
            value_label = value_label.join(&self.runtime_property_label(res_id, &value_key));
        }
        self.clear_pending_hostcall_result_label();
        let value = self.iterator_protocol_value_property(Some(module), result, &value_key)?;
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            value_label = value_label.join(&pending);
        }
        Ok((Some((value, value_label)), done_label))
    }

    /// IteratorClose(iterator, normal completion): call `return` if there is
    /// one, which must give an object.
    fn iterator_helper_close(
        &mut self,
        module: &Ir3Module,
        iterator: &Value,
    ) -> Result<(), InterpreterError> {
        let return_method = self.get_v(module, iterator, &string_key("return"))?;
        if matches!(return_method, Value::Undefined | Value::Null) {
            return Ok(());
        }
        if !return_method.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "a callable iterator return method".to_string(),
                got: return_method.type_name().to_string(),
            });
        }
        let result = self.invoke_inline_method_call(
            Some(module),
            return_method,
            iterator.clone(),
            Vec::new(),
        )?;
        if !result.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "an object from iterator return()".to_string(),
                got: result.type_name().to_string(),
            });
        }
        Ok(())
    }

    /// IteratorClose(iterator, throw completion): `return` is called and its
    /// own outcome dropped; the original throw continues. Budget,
    /// containment and exit errors are not JS throws and pass through.
    fn iterator_helper_close_after_throw(
        &mut self,
        module: &Ir3Module,
        iterator: &Value,
        error: InterpreterError,
    ) -> InterpreterError {
        let pending = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        let error_label = self
            .active_execution_context_label()
            .cloned()
            .unwrap_or(Label::Public)
            .join(&pending);
        let (thrown, label) = match self.thrown_completion_value(error, &error_label) {
            Ok(thrown) => thrown,
            Err(fatal) => return fatal,
        };
        match self.get_v(module, iterator, &string_key("return")) {
            Ok(return_method) if return_method.is_callable() => {
                if let Err(error) = self.invoke_inline_method_call(
                    Some(module),
                    return_method,
                    iterator.clone(),
                    Vec::new(),
                ) && let Err(fatal) = self.thrown_completion_value(error, &Label::Public)
                {
                    return fatal;
                }
            }
            Ok(_) => {}
            Err(error) => {
                if let Err(fatal) = self.thrown_completion_value(error, &Label::Public) {
                    return fatal;
                }
            }
        }
        let _ = self.take_pending_hostcall_result_label();
        self.throw_guest_value(thrown, label)
            .unwrap_or_else(|error| error)
    }

    /// A TypeError or RangeError about an argument, after closing the
    /// receiver (ES2025 closes the underlying iterator on a failed argument
    /// check).
    fn iterator_helper_argument_error(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        name: &'static str,
        message: String,
    ) -> InterpreterError {
        let error = self.throw_js_error(name, message);
        self.iterator_helper_close_after_throw(module, receiver, error)
    }

    /// `map`, `filter`, `flatMap`, `take` and `drop`: validate the argument,
    /// read `next`, and make the helper.
    fn iterator_helper_create(
        &mut self,
        module: &Ir3Module,
        kind: &str,
        receiver: Value,
        argument: Value,
        call_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let mut helper_label = call_label.clone();
        if let Value::Object(recv_id) = receiver
            && let Some(lbl) = self.object_mutation_labels.get(&recv_id)
        {
            helper_label = helper_label.join(lbl);
        }
        let (callback, remaining) = match kind {
            "take" | "drop" => {
                let mut label = None;
                self.clear_pending_hostcall_result_label();
                let number =
                    match self.builtin_argument_to_number(Some(module), argument, &mut label) {
                        Ok(number) => number,
                        Err(error) => {
                            return Err(
                                self.iterator_helper_close_after_throw(module, &receiver, error)
                            );
                        }
                    };
                if let Some(num_label) = label {
                    helper_label = helper_label.join(&num_label);
                }
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    helper_label = helper_label.join(&pending);
                }
                let limit = if number.is_infinite() {
                    number
                } else {
                    number.trunc()
                };
                if number.is_nan() || limit < 0.0 {
                    return Err(self.iterator_helper_argument_error(
                        module,
                        &receiver,
                        "RangeError",
                        format!("{kind} limit must be a non-negative number"),
                    ));
                }
                (Value::Undefined, Value::Float(Float64::new(limit)))
            }
            _ => {
                if !argument.is_callable() {
                    return Err(self.iterator_helper_argument_error(
                        module,
                        &receiver,
                        "TypeError",
                        format!(
                            "{} is not a function",
                            self.uncaught_exception_description(&argument)
                        ),
                    ));
                }
                (argument, Value::Undefined)
            }
        };
        self.clear_pending_hostcall_result_label();
        let next = self.iterator_direct_next(module, &receiver)?;
        if let Some(next_get_label) = self.take_pending_hostcall_result_label() {
            helper_label = helper_label.join(&next_get_label);
        }
        let helper_kind =
            helper_kind_from_name(kind).ok_or_else(|| InterpreterError::InternalError {
                details: format!("unknown iterator helper kind {kind}"),
            })?;
        self.allocate_iterator_helper(
            helper_kind,
            receiver,
            next,
            callback,
            remaining,
            helper_label,
        )
    }

    fn allocate_iterator_helper(
        &mut self,
        helper_kind: IteratorHelperKind,
        receiver: Value,
        next: Value,
        callback: Value,
        remaining: Value,
        helper_label: Label,
    ) -> Result<Value, InterpreterError> {
        let prototype = self.ensure_builtin_prototype(ITERATOR_HELPER_PROTOTYPE)?;
        let helper = self.alloc_object_with_prototype(Some(prototype))?;
        self.set_host_slots(
            helper,
            HostObjectSlots::IteratorHelper(IteratorHelperSlots {
                kind: helper_kind,
                iterated: receiver,
                next,
                callback,
                counter: 0,
                remaining,
                inner: Value::Undefined,
                inner_next: Value::Undefined,
                done: false,
                running: false,
            }),
        )?;
        if helper_label != Label::Public {
            self.join_object_mutation_label(helper, &helper_label)?;
            self.replace_pending_hostcall_result_label(Some(helper_label))?;
        }
        Ok(Value::Object(helper))
    }

    /// Get each @@iterator once, in argument order, before opening any
    /// input. Keep the receiver alongside its method in a private, traced
    /// array. Its elements count against the normal heap budget and cannot
    /// inherit getters or expose the list to a guest.
    fn iterator_concat(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        mut label: Label,
    ) -> Result<Value, InterpreterError> {
        if args.count > u32::MAX / 2 {
            return Err(InterpreterError::InternalError {
                details: "iterator input list exceeds the register limit".to_string(),
            });
        }
        // Getters may execute arbitrary code while the list is rooted
        // only in this native frame.
        self.gc_nested_request = None;
        let entries = self.alloc_array_with_prototype(None)?;
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id());
        for index in 0..args.count {
            self.json_charge_work()?;
            let value = self.builtin_arg(args, index)?.unwrap_or(Value::Undefined);
            if !value.is_object_like() {
                self.join_pending_array_result_label(&label)?;
                return Err(InterpreterError::TypeError {
                    expected: "an iterable object".to_string(),
                    got: value.type_name().to_string(),
                });
            }
            if let Value::Object(id) = value {
                label = label.join(&self.runtime_property_label(id, &key));
                if let Some(mutation) = self.object_mutation_labels.get(&id) {
                    label = label.join(mutation);
                }
            }
            self.clear_pending_hostcall_result_label();
            let method = self.get_v(module, &value, &key)?;
            self.observe_scoped_callback_result()?;
            if let Some(pending) = self.take_pending_hostcall_result_label() {
                label = label.join(&pending);
            }
            if !method.is_callable() {
                self.join_pending_array_result_label(&label)?;
                return Err(InterpreterError::TypeError {
                    expected: "a callable iterator method".to_string(),
                    got: method.type_name().to_string(),
                });
            }
            self.set_object_property(entries, (2 * index).to_string(), value)?;
            self.set_object_property(entries, (2 * index + 1).to_string(), method)?;
        }
        self.allocate_iterator_helper(
            IteratorHelperKind::Concat,
            Value::Object(entries),
            Value::Undefined,
            Value::Undefined,
            Value::Int(i64::from(args.count)),
            label,
        )
    }

    fn iterator_concat_step(
        &mut self,
        module: &Ir3Module,
        helper: ObjectId,
        step_label: &Label,
    ) -> Result<(Option<(Value, Label)>, Label), InterpreterError> {
        let mut label = step_label.clone();
        loop {
            self.json_charge_work()?;
            let slots = self.iterator_helper_slots(helper)?;
            if !matches!(slots.inner, Value::Undefined) {
                let inner = slots.inner.clone();
                let next = slots.inner_next.clone();
                let (step, done_label) =
                    self.iterator_helper_step_value(module, &inner, &next, &label)?;
                // Whether an input finished determines which iterator all
                // future next/return calls will observe.
                if done_label != Label::Public {
                    self.join_object_mutation_label(helper, &done_label)?;
                }
                if step.is_some() {
                    return Ok((step, done_label));
                }
                label = done_label;
                self.mutate_iterator_helper_slots(helper, |state| {
                    state.inner = Value::Undefined;
                    state.inner_next = Value::Undefined;
                })?;
                continue;
            }
            let invalid = || InterpreterError::InternalError {
                details: "invalid iterator input list".to_string(),
            };
            let (Value::Object(entries), Value::Int(count)) = (&slots.iterated, &slots.remaining)
            else {
                return Err(invalid());
            };
            if slots.counter >= *count {
                return Ok((None, label));
            }
            let index = u32::try_from(slots.counter)
                .ok()
                .and_then(|i| i.checked_mul(2))
                .ok_or_else(invalid)?;
            let pair = &self
                .heap
                .get(entries.0 as usize)
                .ok_or_else(invalid)?
                .properties;
            let value = pair.get_index_value(index).ok_or_else(invalid)?;
            let method = pair.get_index_value(index + 1).ok_or_else(invalid)?;
            if let Value::Object(id) = value
                && let Some(mutation) = self.object_mutation_labels.get(&id)
            {
                label = label.join(mutation);
            }
            let (inner, inner_next, opened) = self.iterator_open(module, value, method, label)?;
            label = opened;
            if label != Label::Public {
                self.join_object_mutation_label(helper, &label)?;
            }
            self.mutate_iterator_helper_slots(helper, |state| {
                state.inner = inner;
                state.inner_next = inner_next;
                state.counter += 1;
            })?;
        }
    }

    fn iterator_helper_next(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        call_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let helper = self.iterator_helper_receiver(receiver, false, "next")?;
        let slots = self.iterator_helper_slots(helper)?;
        let mut step_label = call_label.clone();
        if let Some(lbl) = self.object_mutation_labels.get(&helper) {
            step_label = step_label.join(lbl);
        }
        if slots.running {
            return Err(InterpreterError::TypeError {
                expected: "an iterator helper that is not running".to_string(),
                got: "a reentrant next()".to_string(),
            });
        }
        if slots.done {
            if step_label != Label::Public {
                self.replace_pending_hostcall_result_label(Some(step_label.clone()))?;
            }
            return self.alloc_iterator_result_object_with_label(None, &step_label, &step_label);
        }
        self.mutate_iterator_helper_slots(helper, |state| state.running = true)?;
        let step = self.iterator_helper_step(module, helper, &step_label);
        self.mutate_iterator_helper_slots(helper, |state| state.running = false)?;
        match step {
            Ok((Some((value, value_label)), done_label)) => {
                if done_label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(done_label.clone()))?;
                } else {
                    self.clear_pending_hostcall_result_label();
                }
                self.alloc_iterator_result_object_with_label(Some(value), &value_label, &done_label)
            }
            Ok((None, done_label)) => {
                self.mutate_iterator_helper_slots(helper, IteratorHelperSlots::finish)?;
                if done_label != Label::Public {
                    self.join_object_mutation_label(helper, &done_label)?;
                    self.replace_pending_hostcall_result_label(Some(done_label.clone()))?;
                } else {
                    self.clear_pending_hostcall_result_label();
                }
                self.alloc_iterator_result_object_with_label(None, &done_label, &done_label)
            }
            Err(error) => {
                self.mutate_iterator_helper_slots(helper, IteratorHelperSlots::finish)?;
                Err(error)
            }
        }
    }

    fn iterator_helper_bump(
        &mut self,
        helper: ObjectId,
        counter: i64,
    ) -> Result<(), InterpreterError> {
        self.mutate_iterator_helper_slots(helper, |state| {
            state.counter = counter.saturating_add(1);
        })
    }

    /// One step of a lazy helper: `(Some((value, value_label)), done_label)`
    /// or `(None, done_label)` when done.
    fn iterator_helper_step(
        &mut self,
        module: &Ir3Module,
        helper: ObjectId,
        step_label: &Label,
    ) -> Result<(Option<(Value, Label)>, Label), InterpreterError> {
        let slots = self.iterator_helper_slots(helper)?;
        let kind = slots.kind;
        let iterated = slots.iterated.clone();
        let next = slots.next.clone();
        let callback = slots.callback.clone();
        match kind {
            IteratorHelperKind::Map => {
                let (step, done_label) =
                    self.iterator_helper_step_value(module, &iterated, &next, step_label)?;
                let Some((value, value_label)) = step else {
                    return Ok((None, done_label));
                };
                let counter = self.iterator_helper_slots(helper)?.counter;
                let arg_label = value_label.join(&done_label);
                let (mapped, mapped_label) = match self
                    .invoke_inline_method_call_with_argument_label(
                        Some(module),
                        callback,
                        Value::Undefined,
                        vec![value, Value::Int(counter)],
                        (arg_label != Label::Public).then(|| arg_label.clone()),
                    ) {
                    Ok(mapped) => mapped,
                    Err(error) => {
                        return Err(
                            self.iterator_helper_close_after_throw(module, &iterated, error)
                        );
                    }
                };
                self.iterator_helper_bump(helper, counter)?;
                Ok((Some((mapped, arg_label.join(&mapped_label))), done_label))
            }
            IteratorHelperKind::Filter => {
                let mut filter_label = step_label.clone();
                loop {
                    let (step, done_label) =
                        self.iterator_helper_step_value(module, &iterated, &next, &filter_label)?;
                    filter_label = filter_label.join(&done_label);
                    let Some((value, value_label)) = step else {
                        return Ok((None, filter_label));
                    };
                    let counter = self.iterator_helper_slots(helper)?.counter;
                    let arg_label = value_label.join(&filter_label);
                    let (selected, selected_label) =
                        match self.invoke_inline_method_call_with_argument_label(
                            Some(module),
                            callback.clone(),
                            Value::Undefined,
                            vec![value.clone(), Value::Int(counter)],
                            (arg_label != Label::Public).then(|| arg_label.clone()),
                        ) {
                            Ok(selected) => selected,
                            Err(error) => {
                                return Err(self
                                    .iterator_helper_close_after_throw(module, &iterated, error));
                            }
                        };
                    filter_label = filter_label.join(&selected_label);
                    if selected_label != Label::Public {
                        self.join_object_mutation_label(helper, &selected_label)?;
                    }
                    self.iterator_helper_bump(helper, counter)?;
                    if selected.is_truthy() {
                        return Ok((Some((value, value_label.join(&filter_label))), filter_label));
                    }
                }
            }
            IteratorHelperKind::Take => {
                let remaining = self.iterator_helper_remaining(helper)?;
                if remaining == 0.0 {
                    self.iterator_helper_close(module, &iterated)?;
                    return Ok((None, step_label.clone()));
                }
                if remaining.is_finite() {
                    self.mutate_iterator_helper_slots(helper, |state| {
                        state.remaining = Value::Float(Float64::new(remaining - 1.0));
                    })?;
                }
                self.iterator_helper_step_value(module, &iterated, &next, step_label)
            }
            IteratorHelperKind::Drop => {
                let mut remaining = self.iterator_helper_remaining(helper)?;
                let mut drop_label = step_label.clone();
                while remaining > 0.0 {
                    if remaining.is_finite() {
                        remaining -= 1.0;
                        self.mutate_iterator_helper_slots(helper, |state| {
                            state.remaining = Value::Float(Float64::new(remaining));
                        })?;
                    }
                    let (step, done_label) =
                        self.iterator_helper_step_value(module, &iterated, &next, &drop_label)?;
                    drop_label = drop_label.join(&done_label);
                    if step.is_none() {
                        return Ok((None, drop_label));
                    }
                }
                self.iterator_helper_step_value(module, &iterated, &next, &drop_label)
            }
            IteratorHelperKind::FlatMap => {
                let mut flat_label = step_label.clone();
                loop {
                    let current = self.iterator_helper_slots(helper)?;
                    if !matches!(current.inner, Value::Undefined) {
                        let inner = current.inner.clone();
                        let inner_next = current.inner_next.clone();
                        match self.iterator_helper_step_value(
                            module,
                            &inner,
                            &inner_next,
                            &flat_label,
                        ) {
                            Ok((Some((value, value_label)), done_label)) => {
                                return Ok((
                                    Some((value, value_label.join(&flat_label))),
                                    done_label.join(&flat_label),
                                ));
                            }
                            Ok((None, done_label)) => {
                                flat_label = flat_label.join(&done_label);
                                if done_label != Label::Public {
                                    self.join_object_mutation_label(helper, &done_label)?;
                                }
                                self.mutate_iterator_helper_slots(helper, |state| {
                                    state.inner = Value::Undefined;
                                    state.inner_next = Value::Undefined;
                                })?;
                            }
                            Err(error) => {
                                return Err(self
                                    .iterator_helper_close_after_throw(module, &iterated, error));
                            }
                        }
                    }
                    let (step, done_label) =
                        self.iterator_helper_step_value(module, &iterated, &next, &flat_label)?;
                    flat_label = flat_label.join(&done_label);
                    let Some((value, value_label)) = step else {
                        return Ok((None, flat_label));
                    };
                    let counter = self.iterator_helper_slots(helper)?.counter;
                    let arg_label = value_label.join(&flat_label);
                    let flattened = self
                        .invoke_inline_method_call_with_argument_label(
                            Some(module),
                            callback.clone(),
                            Value::Undefined,
                            vec![value, Value::Int(counter)],
                            (arg_label != Label::Public).then(|| arg_label.clone()),
                        )
                        .and_then(|(mapped, mapped_label)| {
                            let inner_label = arg_label.join(&mapped_label);
                            self.iterator_flattenable(module, mapped, false, &inner_label)
                        });
                    let (inner, inner_next, inner_label) = match flattened {
                        Ok(record) => record,
                        Err(error) => {
                            return Err(
                                self.iterator_helper_close_after_throw(module, &iterated, error)
                            );
                        }
                    };
                    if inner_label != Label::Public {
                        if let Value::Object(inner_id) = inner {
                            self.join_object_mutation_label(inner_id, &inner_label)?;
                        }
                        self.join_object_mutation_label(helper, &inner_label)?;
                        flat_label = flat_label.join(&inner_label);
                    }
                    self.mutate_iterator_helper_slots(helper, |state| {
                        state.inner = inner;
                        state.inner_next = inner_next;
                    })?;
                    self.iterator_helper_bump(helper, counter)?;
                }
            }
            IteratorHelperKind::Concat => self.iterator_concat_step(module, helper, step_label),
            IteratorHelperKind::Wrap => Err(InterpreterError::InternalError {
                details: "unexpected wrap helper in iterator_helper_step".to_string(),
            }),
        }
    }

    fn iterator_helper_remaining(&self, helper: ObjectId) -> Result<f64, InterpreterError> {
        Ok(match self.iterator_helper_slots(helper)?.remaining {
            Value::Float(remaining) => remaining.inner(),
            Value::Int(remaining) => remaining as f64,
            _ => 0.0,
        })
    }

    /// %IteratorHelperPrototype%.return: close the inner iterator of a
    /// `flatMap` helper, then the underlying one, and finish the helper.
    fn iterator_helper_return(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        call_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let helper = self.iterator_helper_receiver(receiver, false, "return")?;
        let slots = self.iterator_helper_slots(helper)?;
        let mut ret_label = call_label.clone();
        if let Some(lbl) = self.object_mutation_labels.get(&helper) {
            ret_label = ret_label.join(lbl);
        }
        if slots.running {
            return Err(InterpreterError::TypeError {
                expected: "an iterator helper that is not running".to_string(),
                got: "a reentrant return()".to_string(),
            });
        }
        if slots.done {
            if ret_label != Label::Public {
                self.replace_pending_hostcall_result_label(Some(ret_label.clone()))?;
            }
            return self.alloc_iterator_result_object_with_label(None, &ret_label, &ret_label);
        }
        let inner = slots.inner.clone();
        if slots.kind == IteratorHelperKind::Concat {
            // Only the active iterator has opened. Reentrant next/return
            // during its close must see a running generator.
            self.mutate_iterator_helper_slots(helper, |state| state.running = true)?;
            let closed = if matches!(inner, Value::Undefined) {
                Ok(())
            } else {
                self.iterator_helper_close(module, &inner)
            };
            self.mutate_iterator_helper_slots(helper, |state| {
                state.running = false;
                state.finish();
            })?;
            closed?;
            if let Some(label) = self.take_pending_hostcall_result_label() {
                ret_label = ret_label.join(&label);
            }
            if ret_label != Label::Public {
                self.join_object_mutation_label(helper, &ret_label)?;
                self.replace_pending_hostcall_result_label(Some(ret_label.clone()))?;
            }
            return self.alloc_iterator_result_object_with_label(None, &ret_label, &ret_label);
        }
        let iterated = slots.iterated.clone();
        self.mutate_iterator_helper_slots(helper, |state| state.done = true)?;
        if !matches!(inner, Value::Undefined) {
            self.mutate_iterator_helper_slots(helper, |state| state.inner = Value::Undefined)?;
            if let Err(error) = self.iterator_helper_close(module, &inner) {
                return Err(self.iterator_helper_close_after_throw(module, &iterated, error));
            }
        }
        self.iterator_helper_close(module, &iterated)?;
        if ret_label != Label::Public {
            self.replace_pending_hostcall_result_label(Some(ret_label.clone()))?;
        }
        self.alloc_iterator_result_object_with_label(None, &ret_label, &ret_label)
    }

    /// GetIteratorFlattenable(value): its @@iterator result, or the value
    /// itself when it has none; a primitive is refused, except a string when
    /// `iterate_strings` (Iterator.from). Returns the iterator, its `next`,
    /// and any observed IFC label.
    fn iterator_flattenable(
        &mut self,
        module: &Ir3Module,
        value: Value,
        iterate_strings: bool,
        input_label: &Label,
    ) -> Result<(Value, Value, Label), InterpreterError> {
        let mut label = input_label.clone();
        if !value.is_object_like() && !(iterate_strings && matches!(value, Value::Str(_))) {
            return Err(InterpreterError::TypeError {
                expected: "an iterable or iterator object".to_string(),
                got: value.type_name().to_string(),
            });
        }
        // GetMethod observes String.prototype too, retaining the primitive as
        // the getter/call receiver and honoring replacement or missing hooks.
        self.clear_pending_hostcall_result_label();
        let method = self.get_v(
            module,
            &value,
            &RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id()),
        )?;
        self.observe_scoped_callback_result()?;
        if let Some(get_label) = self.take_pending_hostcall_result_label() {
            label = label.join(&get_label);
        }
        self.iterator_open(module, value, method, label)
    }

    fn iterator_open(
        &mut self,
        module: &Ir3Module,
        value: Value,
        method: Value,
        mut label: Label,
    ) -> Result<(Value, Value, Label), InterpreterError> {
        let iterator = if matches!(method, Value::Undefined | Value::Null) {
            value
        } else {
            let (iter, iter_call_label) = self.invoke_inline_method_call_with_argument_label(
                Some(module),
                method,
                value,
                Vec::new(),
                (label != Label::Public).then(|| label.clone()),
            )?;
            label = label.join(&iter_call_label);
            self.join_pending_array_result_label(&iter_call_label)?;
            self.observe_scoped_callback_result()?;
            iter
        };
        if !iterator.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "an iterator object".to_string(),
                got: iterator.type_name().to_string(),
            });
        }
        self.clear_pending_hostcall_result_label();
        let next = self.iterator_direct_next(module, &iterator)?;
        self.observe_scoped_callback_result()?;
        if let Some(next_label) = self.take_pending_hostcall_result_label() {
            label = label.join(&next_label);
        }
        Ok((iterator, next, label))
    }

    /// Whether `value` inherits from %IteratorPrototype% (OrdinaryHasInstance
    /// with %Iterator%).
    fn inherits_iterator_prototype(
        &mut self,
        module: &Ir3Module,
        value: &Value,
    ) -> Result<bool, InterpreterError> {
        let prototype = self.ensure_builtin_prototype(ITERATOR_PROTOTYPE)?;
        self.value_prototype_chain_contains(Some(module), value, &Value::Object(prototype))
    }

    /// Iterator.from(O): the iterator itself when it already inherits from
    /// %IteratorPrototype%, else a %WrapForValidIteratorPrototype% wrapper.
    fn iterator_from(
        &mut self,
        module: &Ir3Module,
        object: Value,
        call_label: &Label,
    ) -> Result<Value, InterpreterError> {
        // Hook lookup, calling it, reading next and testing the prototype
        // chain form one observable operation. Keep their labels across later
        // public callbacks and retain them on both normal and abrupt exits.
        let observation = self.begin_property_observation([])?;
        let outcome = (|| {
            let call_context =
                self.clone_dominant_label_with_temporary_budget(call_label, &Label::Public, 0)?;
            self.json_observe_label(call_context)?;
            let (iterator, next, label) =
                self.iterator_flattenable(module, object, true, call_label)?;
            self.json_observe_label(label)?;
            let inherits = self.inherits_iterator_prototype(module, &iterator)?;
            self.observe_scoped_callback_result()?;
            let label = self.json_parse_context_label()?;
            if inherits {
                if label != Label::Public {
                    if let Value::Object(iter_id) = iterator {
                        self.join_object_mutation_label(iter_id, &label)?;
                    }
                    self.replace_pending_hostcall_result_label(Some(label))?;
                }
                return Ok(iterator);
            }
            let prototype = self.ensure_builtin_prototype(WRAP_FOR_VALID_ITERATOR_PROTOTYPE)?;
            let wrapper = self.alloc_object_with_prototype(Some(prototype))?;
            self.set_host_slots(
                wrapper,
                HostObjectSlots::IteratorHelper(IteratorHelperSlots {
                    kind: IteratorHelperKind::Wrap,
                    iterated: iterator,
                    next,
                    callback: Value::Undefined,
                    counter: 0,
                    remaining: Value::Undefined,
                    inner: Value::Undefined,
                    inner_next: Value::Undefined,
                    done: false,
                    running: false,
                }),
            )?;
            if label != Label::Public {
                self.join_object_mutation_label(wrapper, &label)?;
                self.replace_pending_hostcall_result_label(Some(label))?;
            }
            Ok(Value::Object(wrapper))
        })();
        self.finish_property_read_observation(observation, outcome)
    }

    /// Collect a toArray list with its native storage admitted across every
    /// observable next/done/value call. Reusing one iterator-result object
    /// must not let a guest retain an unbounded list outside the heap budget.
    fn iterator_to_array(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        next: &Value,
        mut structural_label: Label,
    ) -> Result<Value, InterpreterError> {
        // The retained list lives in native locals, outside the collector's
        // root tables. As in typed-array collection, defer nested collection
        // instead of inheriting a request that cannot pin these entries.
        self.gc_nested_request = None;
        let mut retained = 0;
        let outcome = (|| {
            let mut items = Vec::new();
            loop {
                self.json_charge_work()?;
                let (step, done_label) =
                    self.iterator_helper_step_value(module, receiver, next, &structural_label)?;
                structural_label = structural_label.join(&done_label);
                let Some((value, value_label)) = step else {
                    break;
                };
                let required = items.len().saturating_add(1);
                StringOutputBuffer::grow_vec(
                    self,
                    &mut items,
                    required,
                    usize::MAX,
                    &mut retained,
                )?;
                let label = if value_label >= structural_label {
                    &value_label
                } else {
                    &structural_label
                };
                StringOutputBuffer::reserve(
                    self,
                    &mut retained,
                    Self::estimate_value_bytes(&value)
                        .saturating_add(Self::estimate_label_bytes(label)),
                )?;
                items.push((value, value_label.join(&structural_label)));
            }

            // Move into the result instead of cloning the entire list into a
            // second native Vec. Both the remaining list and result stay
            // accounted while ownership transfers, including on refusal.
            let array_id = self.alloc_array_with_prototype(None)?;
            let length = items.len() as i64;
            for (index, (value, elem_label)) in items.into_iter().enumerate() {
                self.json_charge_work()?;
                let owned_bytes = Self::estimate_value_bytes(&value)
                    .saturating_add(Self::estimate_label_bytes(&elem_label));
                self.set_object_property(array_id, index.to_string(), value)?;
                if elem_label != Label::Public {
                    self.set_own_runtime_property_label(
                        array_id,
                        &RuntimePropertyKey::String(JsString::from(index.to_string())),
                        &elem_label,
                    )?;
                    self.join_object_mutation_label(array_id, &elem_label)?;
                }
                drop(elem_label);
                self.json_release_temporary(owned_bytes);
                retained -= owned_bytes;
            }
            self.set_object_property(array_id, "length".to_string(), Value::Int(length))?;
            if structural_label != Label::Public {
                self.set_own_runtime_property_label(
                    array_id,
                    &RuntimePropertyKey::String(JsString::from("length")),
                    &structural_label,
                )?;
                self.join_object_mutation_label(array_id, &structural_label)?;
                self.replace_pending_hostcall_result_label(Some(structural_label))?;
            } else {
                self.clear_pending_hostcall_result_label();
            }
            Ok(Value::Object(array_id))
        })();
        // The closure drops all native entries before releasing their lease;
        // guest throws and host budget/cancellation refusals take this path too.
        self.json_release_temporary(retained);
        outcome
    }

    /// `reduce`, `toArray`, `forEach`, `some`, `every` and `find`.
    fn iterator_eager_method(
        &mut self,
        module: &Ir3Module,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let callback = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let initial = if args.count > 1 {
            Some(self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined))
        } else {
            None
        };
        let callback_label = if args.count > 0 {
            self.get_register_label(args.start)?.clone()
        } else {
            Label::Public
        };
        let initial_label = if args.count > 1 {
            self.get_register_label(args.start + 1)?.clone()
        } else {
            Label::Public
        };
        if method != "toArray" && !callback.is_callable() {
            return Err(self.iterator_helper_argument_error(
                module,
                &receiver,
                "TypeError",
                format!(
                    "{} is not a function",
                    self.uncaught_exception_description(&callback)
                ),
            ));
        }
        let mut structural_label = self
            .active_execution_context_label()
            .cloned()
            .unwrap_or(Label::Public)
            .join(&callback_label);
        if let Value::Object(recv_id) = receiver
            && let Some(lbl) = self.object_mutation_labels.get(&recv_id)
        {
            structural_label = structural_label.join(lbl);
        }
        self.clear_pending_hostcall_result_label();
        let next = self.iterator_direct_next(module, &receiver)?;
        if let Some(next_label) = self.take_pending_hostcall_result_label() {
            structural_label = structural_label.join(&next_label);
        }
        if method == "toArray" {
            return self.iterator_to_array(module, &receiver, &next, structural_label);
        }
        let mut counter: i64 = 0;
        let mut accumulator = Value::Undefined;
        let mut accumulator_label = structural_label.clone();
        if method == "reduce" {
            match initial {
                Some(initial) => {
                    accumulator = initial;
                    accumulator_label = accumulator_label.join(&initial_label);
                }
                None => {
                    let (step, done_label) = self.iterator_helper_step_value(
                        module,
                        &receiver,
                        &next,
                        &structural_label,
                    )?;
                    structural_label = structural_label.join(&done_label);
                    let Some((first, first_label)) = step else {
                        return Err(self.throw_js_error(
                            "TypeError",
                            "Reduce of empty iterator with no initial value".to_string(),
                        ));
                    };
                    accumulator = first;
                    accumulator_label = first_label.join(&structural_label);
                    counter = 1;
                }
            }
        }
        let mut predicate_label = structural_label.clone();
        loop {
            let (step, done_label) =
                self.iterator_helper_step_value(module, &receiver, &next, &structural_label)?;
            structural_label = structural_label.join(&done_label);
            predicate_label = predicate_label.join(&done_label);
            let Some((value, value_label)) = step else {
                break;
            };
            let (arguments, arg_label) = if method == "reduce" {
                (
                    vec![accumulator.clone(), value.clone(), Value::Int(counter)],
                    accumulator_label.join(&value_label).join(&structural_label),
                )
            } else {
                (
                    vec![value.clone(), Value::Int(counter)],
                    value_label.join(&structural_label),
                )
            };
            let (result, result_label) = match self.invoke_inline_method_call_with_argument_label(
                Some(module),
                callback.clone(),
                Value::Undefined,
                arguments,
                (arg_label != Label::Public).then(|| arg_label.clone()),
            ) {
                Ok(result) => result,
                Err(error) => {
                    return Err(self.iterator_helper_close_after_throw(module, &receiver, error));
                }
            };
            counter = counter.saturating_add(1);
            predicate_label = predicate_label.join(&result_label);
            match method {
                "reduce" => {
                    accumulator = result;
                    accumulator_label = arg_label.join(&result_label);
                }
                "some" if result.is_truthy() => {
                    self.iterator_helper_close(module, &receiver)?;
                    if predicate_label != Label::Public {
                        self.replace_pending_hostcall_result_label(Some(predicate_label))?;
                    }
                    return Ok(Value::Bool(true));
                }
                "every" if !result.is_truthy() => {
                    self.iterator_helper_close(module, &receiver)?;
                    if predicate_label != Label::Public {
                        self.replace_pending_hostcall_result_label(Some(predicate_label))?;
                    }
                    return Ok(Value::Bool(false));
                }
                "find" if result.is_truthy() => {
                    self.iterator_helper_close(module, &receiver)?;
                    let found_label = value_label.join(&predicate_label);
                    if found_label != Label::Public {
                        self.replace_pending_hostcall_result_label(Some(found_label))?;
                    }
                    return Ok(value);
                }
                _ => {}
            }
        }
        match method {
            "reduce" => {
                let final_label = accumulator_label.join(&structural_label);
                if final_label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(final_label))?;
                }
                Ok(accumulator)
            }
            "some" => {
                if predicate_label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(predicate_label))?;
                }
                Ok(Value::Bool(false))
            }
            "every" => {
                if predicate_label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(predicate_label))?;
                }
                Ok(Value::Bool(true))
            }
            _ => {
                if predicate_label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(predicate_label))?;
                }
                Ok(Value::Undefined)
            }
        }
    }
}

#[cfg(test)]
mod to_array_resource_tests {
    use super::*;
    use crate::ir_contract::Ir0Module;
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser_api_stability::parse_script;

    fn run_concat(source: &str, target: NodeBuiltinTarget, expected: &str) {
        let tree = parse_script(source).expect("concat fixture parses");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "concat.js"),
            &LoweringContext::new("concat", "protocol", "native"),
        )
        .expect("concat fixture lowers")
        .ir3;
        let execution = ExecutionConfig {
            node_builtins: target,
            ..ExecutionConfig::default()
        };
        for mut config in [
            InterpreterConfig::deterministic_from_config(&execution),
            InterpreterConfig::throughput_from_config(&execution),
        ] {
            config.granted_capabilities.extend([
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
            ]);
            let mut core = InterpreterCore::new(config, "concat");
            let outcome = core.execute(&module).expect("concat fixture runs");
            assert_eq!(outcome.value, Value::str(expected), "{target:?}");
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn iterator_concat_uses_the_recorded_target_and_iterator_helper_prototype() {
        let source = r#"
            const concat = Iterator.concat;
            let result = typeof concat;
            if (result === 'function') {
                const d = Object.getOwnPropertyDescriptor(Iterator, 'concat');
                const order = Object.getOwnPropertyNames(Iterator);
                const sequence = concat([1], [], new Set([2, 3]));
                result = [concat.name, concat.length, d.writable, d.enumerable, d.configurable,
                    order.indexOf('from') < order.indexOf('concat'), sequence instanceof Iterator,
                    concat().next().done, sequence.map(x => x * 2).toArray().join(',')].join('|');
            }
            result;
        "#;
        for target in [NodeBuiltinTarget::Node22, NodeBuiltinTarget::Node24] {
            run_concat(source, target, "undefined");
        }
        run_concat(
            source,
            NodeBuiltinTarget::Node26,
            "concat|0|true|false|true|true|true|true|2,4,6",
        );
    }

    #[test]
    fn iterator_concat_caches_openers_but_reads_live_inputs_and_closes_only_the_active_one() {
        run_concat(
            r#"
                let trace = '';
                function source(id, value) {
                    return {
                        value,
                        get [Symbol.iterator]() {
                            trace += 'get' + id;
                            return function () {
                                trace += 'open' + id;
                                let v = this.value;
                                return {
                                    next() { return {value: v++, done: false}; },
                                    return() { trace += 'close' + id; return {}; }
                                };
                            };
                        }
                    };
                }
                const a = source('A', 1);
                const b = source('B', 100);
                const rows = Iterator.concat([], a, b);
                a.value = 20;
                Object.defineProperty(a, Symbol.iterator, { value: null });
                const before = trace;
                const values = rows.take(2).toArray();
                [before, values.join(','), trace, rows.next().done].join('|');
            "#,
            NodeBuiltinTarget::Node26,
            "getAgetB|20,21|getAgetBopenAcloseA|true",
        );
    }

    #[test]
    fn iterator_concat_finishes_on_throw_and_rejects_reentrancy_during_next_and_close() {
        // IteratorStepValue propagates a throw directly. IteratorClose is
        // required only on abrupt resumption of a suspended yield.
        run_concat(
            r#"
                const token = {};
                let closed = 0;
                let caught = 0;
                let opens = 0;
                const src = {
                    [Symbol.iterator]() { ++opens; return this; },
                    next() {
                        try { rows.return(); } catch (e) { if (e instanceof TypeError) ++caught; }
                        throw token;
                    },
                    return() { ++closed; return {}; }
                };
                try { Iterator.concat(src, 'bad'); } catch (e) { if (e instanceof TypeError) ++caught; }
                try { Iterator.concat({ next() {} }); } catch (e) { if (e instanceof TypeError) ++caught; }
                Iterator.concat(src).return();
                let rows = Iterator.concat(src, src);
                try { rows.next(); } catch (e) { if (e === token) ++caught; }
                const done = rows.next().done;
                src.next = function () { return { value: 1, done: false }; };
                src.return = function () {
                    ++closed;
                    try { rows.next(); } catch (e) { if (e instanceof TypeError) ++caught; }
                    throw token;
                };
                rows = Iterator.concat(src);
                rows.next();
                try { rows.return(); } catch (e) { if (e === token) ++caught; }
                [opens, closed, caught, done, rows.next().done, rows.return().done].join('|');
            "#,
            NodeBuiltinTarget::Node26,
            "2|1|6|true|true|true",
        );
    }

    #[test]
    fn iterator_concat_carries_completion_labels_across_empty_inputs_and_cancels_before_open() {
        let tree = parse_script(
            r#"
            const stop = { done: true };
            const item = { done: false, value: 42 };
            const first = { [Symbol.iterator]() { return this; }, next() { return stop; } };
            const last = { [Symbol.iterator]() { return this; }, next() { return item; } };
            ({ stop, item, helper: Iterator.concat(first, last), other: Iterator.concat(first) });
            "#,
        )
        .unwrap();
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "concat-label.js"),
            &LoweringContext::new("concat", "labels", "native"),
        )
        .unwrap()
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.node_builtins = NodeBuiltinTarget::Node26;
        config.granted_capabilities.extend([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]);
        let mut core = InterpreterCore::new(config, "concat");
        let Value::Object(root) = core.execute(&module).unwrap().value else {
            panic!("expected concat fixture");
        };
        let object = |name| match property(&core, root, name) {
            Value::Object(id) => id,
            _ => panic!("missing {name}"),
        };
        let (stop, item, helper, other) = (
            object("stop"),
            object("item"),
            object("helper"),
            object("other"),
        );
        core.set_own_runtime_property_label(stop, &string_key("done"), &Label::Confidential)
            .unwrap();
        core.set_own_runtime_property_label(item, &string_key("value"), &Label::Secret)
            .unwrap();
        for _ in 0..2 {
            let Value::Object(result) = core
                .iterator_helper_next(&module, &Value::Object(helper), &Label::Public)
                .unwrap()
            else {
                panic!("expected iterator result");
            };
            assert_eq!(property(&core, result, "value"), Value::Int(42));
            assert!(
                core.runtime_property_label(result, &string_key("done")) >= Label::Confidential
            );
            assert!(core.runtime_property_label(result, &string_key("value")) >= Label::Secret);
        }
        let cancel = CancellationToken::new();
        cancel.cancel();
        core.config.cancellation_token = Some(cancel);
        assert!(matches!(
            core.iterator_helper_next(&module, &Value::Object(other), &Label::Public),
            Err(InterpreterError::Cancelled)
        ));
        let slots = core.iterator_helper_slots(other).unwrap();
        assert!(slots.done && !slots.running);
        assert_eq!(slots.counter, 0);
        assert!(matches!(slots.iterated, Value::Undefined));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    fn fixture() -> (InterpreterCore, Ir3Module, ObjectId, ObjectId) {
        let source = r#"({
            count: 0, limit: 4096, throwAt: 0, closed: 0, marker: {},
            step: { done: false, value: 7 },
            next() {
                this.count++;
                if (this.count === this.throwAt) throw this.marker;
                this.step.done = this.count > this.limit;
                return this.step;
            },
            return() { this.closed++; return {}; }
        })"#;
        let tree = parse_script(source).expect("iterator fixture parses");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "iterator-to-array-resources.js"),
            &LoweringContext::new("iterator-resources", "bounded-collection", "native"),
        )
        .expect("iterator fixture lowers")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities.extend([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]);
        let mut core = InterpreterCore::new(config, "iterator-to-array-resources");
        let Value::Object(iterator) = core.execute(&module).expect("iterator fixture runs").value
        else {
            panic!("fixture must return an iterator object");
        };
        let Value::Object(step) = property(&core, iterator, "step") else {
            panic!("fixture must retain its reused result object");
        };
        (core, module, iterator, step)
    }

    fn property(core: &InterpreterCore, object: ObjectId, name: &str) -> Value {
        core.heap[object.0 as usize]
            .properties
            .get(name)
            .unwrap_or_else(|| panic!("missing fixture property {name}"))
            .clone()
    }

    fn count(core: &InterpreterCore, iterator: ObjectId) -> i64 {
        let Value::Int(count) = property(core, iterator, "count") else {
            panic!("iterator count must be an integer");
        };
        count
    }

    fn collect(
        core: &mut InterpreterCore,
        module: &Ir3Module,
        iterator: ObjectId,
    ) -> Result<Value, InterpreterError> {
        core.iterator_eager_method(
            module,
            "toArray",
            Value::Object(iterator),
            RegRange { start: 0, count: 0 },
        )
    }

    #[test]
    fn iterator_to_array_bounds_reused_results_payloads_and_labels_before_exhaustion() {
        let mut advances = Vec::new();
        for mode in 0..3 {
            let (mut core, module, iterator, step) = fixture();
            if mode == 1 {
                core.set_object_property(step, "value".into(), Value::str("x".repeat(8192)))
                    .unwrap();
            } else if mode == 2 {
                core.set_own_runtime_property_label(
                    step,
                    &string_key("value"),
                    &Label::Custom {
                        name: "s".repeat(8192),
                        level: 5,
                    },
                )
                .unwrap();
            }
            // Warm the callable before imposing the incremental ceiling, so
            // compilation/call setup cannot masquerade as collection refusal.
            let receiver = Value::Object(iterator);
            let next = core.iterator_direct_next(&module, &receiver).unwrap();
            core.iterator_helper_step_value(&module, &receiver, &next, &Label::Public)
                .unwrap();
            core.set_object_property(iterator, "count".into(), Value::Int(0))
                .unwrap();
            core.clear_pending_hostcall_result_label();
            core.json_reserve_temporary(17).unwrap();
            let memory_budget = core.config.max_total_memory_bytes;
            core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 128 * 1024;

            let outcome = collect(&mut core, &module, iterator);
            assert!(
                matches!(outcome, Err(InterpreterError::MemoryBudgetExceeded { .. })),
                "mode {mode}: {outcome:?}"
            );
            let advanced = count(&core, iterator);
            assert!((1..4096).contains(&advanced), "mode {mode}: {advanced}");
            advances.push(advanced);
            assert_eq!(property(&core, iterator, "closed"), Value::Int(0));
            assert_eq!(core.json_parse_temporary_bytes, 17);

            core.config.max_total_memory_bytes = memory_budget;
            core.set_object_property(iterator, "limit".into(), Value::Int(advanced + 2))
                .unwrap();
            let Value::Object(array) = collect(&mut core, &module, iterator).unwrap() else {
                panic!("toArray must recover after a host memory refusal");
            };
            assert_eq!(property(&core, array, "length"), Value::Int(2));
            assert_eq!(core.json_parse_temporary_bytes, 17);
            core.json_release_temporary(17);
        }
        // Capacity alone is insufficient: each retained string or custom
        // label must consume its payload allowance across later next calls.
        assert!(advances[1] < advances[0] / 4, "{advances:?}");
        assert!(advances[2] < advances[0] / 4, "{advances:?}");
    }

    #[test]
    fn iterator_to_array_releases_scratch_on_work_cancel_and_guest_throw() {
        for mode in 0..3 {
            let (mut core, module, iterator, _) = fixture();
            core.json_reserve_temporary(17).unwrap();
            let instruction_budget = core.config.instruction_budget;
            match mode {
                0 => core.config.instruction_budget = core.instructions_executed + 500,
                1 => {
                    let cancellation = CancellationToken::new();
                    cancellation.cancel();
                    core.config.cancellation_token = Some(cancellation);
                }
                _ => core
                    .set_object_property(iterator, "throwAt".into(), Value::Int(3))
                    .unwrap(),
            }
            let outcome = collect(&mut core, &module, iterator);
            match mode {
                0 => assert!(matches!(
                    outcome,
                    Err(InterpreterError::BudgetExhausted { .. })
                )),
                1 => {
                    assert!(matches!(outcome, Err(InterpreterError::Cancelled)));
                    assert_eq!(count(&core, iterator), 0);
                }
                _ => {
                    assert!(matches!(
                        outcome,
                        Err(InterpreterError::UncaughtException { .. })
                    ));
                    let (thrown, _) = core.take_pending_exception_slot().unwrap();
                    assert_eq!(thrown, property(&core, iterator, "marker"));
                    assert_eq!(count(&core, iterator), 3);
                }
            }
            assert_eq!(core.json_parse_temporary_bytes, 17);
            assert_eq!(property(&core, iterator, "closed"), Value::Int(0));

            core.config.instruction_budget = instruction_budget;
            core.config.cancellation_token = None;
            core.set_object_property(iterator, "throwAt".into(), Value::Int(0))
                .unwrap();
            let limit = count(&core, iterator) + 2;
            core.set_object_property(iterator, "limit".into(), Value::Int(limit))
                .unwrap();
            let Value::Object(array) = collect(&mut core, &module, iterator).unwrap() else {
                panic!("toArray must recover after a stopped collection");
            };
            assert_eq!(property(&core, array, "length"), Value::Int(2));
            assert_eq!(core.json_parse_temporary_bytes, 17);
            core.json_release_temporary(17);
        }
    }

    #[test]
    fn iterator_to_array_preserves_exact_values_and_element_and_length_labels() {
        let (mut core, module, iterator, step) = fixture();
        core.set_object_property(iterator, "limit".into(), Value::Int(2))
            .unwrap();
        let value = Value::Str(JsString::from_code_units(&[0xd800, b'x' as u16]));
        core.set_object_property(step, "value".into(), value.clone())
            .unwrap();
        let value_label = Label::Custom {
            name: "iterator-value".repeat(32),
            level: 5,
        };
        core.set_own_runtime_property_label(step, &string_key("value"), &value_label)
            .unwrap();
        let receiver = Value::Object(iterator);
        let next = core.iterator_direct_next(&module, &receiver).unwrap();
        core.json_reserve_temporary(17).unwrap();
        let Value::Object(array) = core
            .iterator_to_array(&module, &receiver, &next, Label::Confidential)
            .unwrap()
        else {
            panic!("toArray must return an array");
        };
        assert_eq!(property(&core, array, "length"), Value::Int(2));
        for index in ["0", "1"] {
            assert_eq!(property(&core, array, index), value);
            assert!(core.runtime_property_label(array, &string_key(index)) >= value_label);
        }
        assert!(core.runtime_property_label(array, &string_key("length")) >= Label::Confidential);
        assert!(core.pending_hostcall_result_label.as_ref().unwrap() >= &Label::Confidential);
        assert_eq!(core.json_parse_temporary_bytes, 17);
        core.json_release_temporary(17);
    }

    #[test]
    fn iterator_to_array_keeps_yielded_objects_alive_under_gc_stress() {
        let (mut core, _, _, _) = fixture();
        let source = r#"
            let cursor = 0;
            const iterator = {
                next() {
                    const value = { index: cursor++ };
                    const discarded = { nested: {}, values: [] };
                    return { value, done: cursor > 16 };
                }
            };
            Iterator.prototype.toArray.call(iterator);
        "#;
        let tree = parse_script(source).expect("GC iterator source parses");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "iterator-to-array-gc.js"),
            &LoweringContext::new("iterator-gc", "retained-values", "native"),
        )
        .expect("GC iterator source lowers")
        .ir3;
        core.set_gc_stress_interval(Some(1));
        let Value::Object(array) = core
            .execute(&module)
            .expect("GC-stressed toArray runs")
            .value
        else {
            panic!("toArray must return an array");
        };
        assert_eq!(property(&core, array, "length"), Value::Int(16));
        for index in 0..16 {
            let Value::Object(value) = property(&core, array, &index.to_string()) else {
                panic!("yielded object was lost");
            };
            assert_eq!(property(&core, value, "index"), Value::Int(index));
        }
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }
}
