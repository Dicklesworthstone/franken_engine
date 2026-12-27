//! Object identity operations and the private [[Extensible]] slot.
//!
//! Proxy invariants are checked against the target AFTER the trap runs. A
//! successful trap is not permission to fabricate a new target state. Ordinary
//! prototype-cycle checks inspect private links and stop at exotic boundaries;
//! they must not invoke a proposed prototype's getPrototypeOf trap.

use super::*;

/// Annex B.2.2.2-5 (bd-9vouw.172).
pub(super) const LEGACY_ACCESSOR_METHODS: [&str; 4] = [
    "__defineGetter__",
    "__defineSetter__",
    "__lookupGetter__",
    "__lookupSetter__",
];

#[derive(Clone, Copy)]
pub(super) enum ObjectIntegrityOperation {
    GetPrototype,
    SetPrototype,
    IsExtensible,
    PreventExtensions,
}

impl InterpreterCore {
    /// Annex B.2.2.2-5: `o.__defineGetter__(P, getter)` (and the setter
    /// form) is `Object.defineProperty(o, P, { get: getter, enumerable:
    /// true, configurable: true })` after a callable check;
    /// `o.__lookupGetter__(P)` (and the setter form) returns the getter of the
    /// first own property named P up the prototype chain, undefined for a
    /// data property or none. `this` is ToObject'd: a primitive acts on a
    /// fresh wrapper, undefined and null throw.
    pub(super) fn legacy_accessor_method(
        &mut self,
        module: &Ir3Module,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if matches!(receiver, Value::Undefined | Value::Null) {
            return Err(Self::integrity_type_error(
                "object-coercible this",
                receiver.type_name(),
            ));
        }
        let object_id = match self.own_property_holder(Some(module), &receiver, true)? {
            Some(id) => id,
            None => self.alloc_primitive_wrapper(receiver)?,
        };
        // Annex B.2.2.2-3 step 2: a non-callable function is a TypeError
        // before ToPropertyKey(P) runs the key's toString (bd-9vouw.316).
        let defined_function = if method.starts_with("__define") {
            let function = self.arg_or_undefined(args, 1)?;
            if !function.is_callable() {
                return Err(InterpreterError::TypeError {
                    expected: format!("callable argument for Object.prototype.{method}"),
                    got: function.type_name().to_string(),
                });
            }
            Some(function)
        } else {
            None
        };
        let key_value = self.arg_or_undefined(args, 0)?;
        let key_value = self.property_key_primitive(module, key_value)?;
        let key = self.executable_property_key_from_value(&key_value);
        let getter = method.ends_with("Getter__");
        if let Some(function) = defined_function {
            let fields = PropertyDescriptorFields {
                value: None,
                writable: None,
                get: getter.then(|| function.clone()),
                set: (!getter).then_some(function),
                enumerable: Some(true),
                configurable: Some(true),
            };
            let defined = key.clone();
            if !self.proxy_aware_define_own_property(Some(module), object_id, key, fields, 0)? {
                return Err(self.refused_definition(object_id, &defined));
            }
            let label = self.join_arg_range_with_object_mutation_label(args)?;
            self.join_object_mutation_label(object_id, &label)?;
            return Ok(Value::Undefined);
        }
        let field = RuntimePropertyKey::String((if getter { "get" } else { "set" }).into());
        let mut current = Some(object_id);
        let mut depth = 0u32;
        while let Some(id) = current {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                break;
            }
            self.join_pending_hostcall_stream_label(id)?;
            let descriptor = self.proxy_aware_own_property_descriptor(Some(module), id, &key, 0)?;
            if let Value::Object(descriptor_id) = descriptor {
                return self.proxy_aware_get_runtime_property(
                    Some(module),
                    descriptor_id,
                    &field,
                    descriptor,
                    0,
                );
            }
            current = match self.object_get_prototype(Some(module), id, 0)? {
                Value::Object(parent) => Some(parent),
                _ => None,
            };
            depth += 1;
        }
        Ok(Value::Undefined)
    }

    /// Use the same private property object as ordinary builtin member access.
    /// A callable value is not a primitive, but accepting it must not invent
    /// a second object whose prototype/extensibility diverges from its storage.
    pub(super) fn reflection_target_object(
        &self,
        target: &Value,
    ) -> Result<ObjectId, InterpreterError> {
        self.iterator_carrier_backing_id(target, "object target")?
            .ok_or_else(|| {
                Self::integrity_type_error("object with property storage", target.type_name())
            })
    }

    pub(super) fn object_integrity_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        operation: ObjectIntegrityOperation,
        reflect: bool,
    ) -> Result<Value, InterpreterError> {
        let target = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let proposed = if matches!(operation, ObjectIntegrityOperation::SetPrototype) {
            self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined)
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
        let scratch = saved_bytes
            .saturating_add(Self::estimate_value_bytes(&target))
            .saturating_add(Self::estimate_value_bytes(&proposed));
        self.json_reserve_temporary(scratch)?;
        if let Err(error) =
            self.apply_memory_component_delta(saved_bytes, Self::estimate_label_bytes(&context))
        {
            self.json_release_temporary(scratch);
            return Err(error);
        }
        let previous = self.active_inline_callback_context_label.replace(context);
        let mut outcome = (|| {
            self.json_charge_work()?;
            // These walks perform no guest Get and do not test Proxy revocation.
            // The internal operation retains its required validation order.
            self.json_observe_reachable_value(&target)?;
            self.json_observe_reachable_value(&proposed)?;
            // Callable and exotic carriers share the internal methods of
            // their authoritative property backing. Callable proxies retain
            // their own internal methods and revocation checks.
            if (target.is_callable() || Self::has_exotic_backing_object(&target))
                && !Self::is_callable_proxy(&target)
            {
                return match operation {
                    ObjectIntegrityOperation::GetPrototype => {
                        if Self::has_exotic_backing_object(&target) {
                            let link = self.exotic_prototype_link(module, &target)?;
                            Ok(self.prototype_value_for_link(module, link))
                        } else {
                            self.function_value_prototype(module, &target)
                        }
                    }
                    ObjectIntegrityOperation::SetPrototype => {
                        let accepted =
                            self.set_function_value_prototype(module, &target, &proposed)?;
                        if reflect {
                            Ok(Value::Bool(accepted))
                        } else if accepted {
                            Ok(target.clone())
                        } else {
                            Err(InterpreterError::type_error(format!(
                                "{} is not extensible",
                                self.value_in_message(module, &target)
                            )))
                        }
                    }
                    // [[Extensible]] is its backing object's (bd-9vouw.149).
                    ObjectIntegrityOperation::IsExtensible => {
                        Ok(Value::Bool(self.backing_is_extensible(module, &target)?))
                    }
                    ObjectIntegrityOperation::PreventExtensions => {
                        self.prevent_backing_extensions(module, &target, reflect)
                    }
                };
            }
            let target_id = match &target {
                value if value.is_object_like() => Some(self.reflection_target_object(value)?),
                _ if reflect => {
                    return Err(InterpreterError::type_error(match operation {
                        ObjectIntegrityOperation::GetPrototype => {
                            "Reflect.getPrototypeOf called on non-object"
                        }
                        ObjectIntegrityOperation::SetPrototype => {
                            "Reflect.setPrototypeOf called on non-object"
                        }
                        ObjectIntegrityOperation::IsExtensible => {
                            "Reflect.isExtensible called on non-object"
                        }
                        ObjectIntegrityOperation::PreventExtensions => {
                            "Reflect.preventExtensions called on non-object"
                        }
                    }));
                }
                _ => None,
            };
            match operation {
                ObjectIntegrityOperation::GetPrototype => {
                    if let Some(id) = target_id {
                        // A function's backing object reports as the
                        // function (bd-9vouw.98).
                        return Ok(match self.object_get_prototype(module, id, 0)? {
                            Value::Object(link) => {
                                self.prototype_value_for_link(module, Some(link))
                            }
                            other => other,
                        });
                    }
                    // ToObject of a primitive has this realm's intrinsic
                    // prototype. No guest-visible wrapper allocation is needed.
                    let name = match target {
                        Value::Str(_) => "String",
                        Value::Int(_) | Value::Float(_) => "Number",
                        Value::Bool(_) => "Boolean",
                        Value::BigInt(_) => "BigInt",
                        Value::Symbol(_) => "Symbol",
                        _ => {
                            return Err(Self::integrity_type_error(
                                "object-coercible target",
                                target.type_name(),
                            ));
                        }
                    };
                    Ok(Value::Object(self.ensure_builtin_prototype(name)?))
                }
                ObjectIntegrityOperation::SetPrototype => {
                    // Object.setPrototypeOf requires coercibility before
                    // validating V, but does not box a non-nullish primitive.
                    if matches!(target, Value::Undefined | Value::Null) {
                        return Err(InterpreterError::type_error(
                            "Object.setPrototypeOf called on null or undefined",
                        ));
                    }
                    // A function prototype links to its own-property
                    // backing (bd-9vouw.98).
                    let Some(prototype) = self.prototype_link_for_value(module, &proposed)? else {
                        return Err(self.refused_prototype(&proposed));
                    };
                    let Some(id) = target_id else {
                        return Ok(target);
                    };
                    let success = self.object_set_prototype(module, id, prototype, 0)?;
                    if reflect {
                        Ok(Value::Bool(success))
                    } else if success {
                        Ok(target)
                    } else {
                        Err(self.refused_prototype_change(module, id))
                    }
                }
                ObjectIntegrityOperation::IsExtensible => Ok(Value::Bool(match target_id {
                    Some(id) => self.object_is_extensible(module, id, 0)?,
                    None => false,
                })),
                ObjectIntegrityOperation::PreventExtensions => {
                    let Some(id) = target_id else {
                        return Ok(target);
                    };
                    let success = self.object_prevent_extensions(module, id, 0)?;
                    if reflect {
                        Ok(Value::Bool(success))
                    } else if success {
                        Ok(target)
                    } else {
                        Err(InterpreterError::type_error(
                            "'preventExtensions' on proxy: trap returned falsish",
                        ))
                    }
                }
            }
        })();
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
            .expect("nested identity operations restore their caller's context");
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
        self.active_inline_callback_context_label = previous;
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(Self::estimate_label_bytes(&context))
            .saturating_add(saved_bytes);
        self.json_release_temporary(scratch);
        outcome
    }

    /// The record of a Proxy (an object one or a callable one) whose
    /// integrity operations run through its traps; `None` for anything else.
    pub(super) fn integrity_proxy_id(
        &self,
        value: &Value,
        operation: &str,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        Ok(match value {
            Value::Object(id) if self.active_proxy_record(*id, operation)?.is_some() => Some(*id),
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::CallableProxy =>
            {
                Some(Self::callable_proxy_record_id(builtin)?)
            }
            _ => None,
        })
    }

    /// ES2020 7.3.14 SetIntegrityLevel of a Proxy: [[PreventExtensions]],
    /// then DefinePropertyOrThrow of every key [[OwnPropertyKeys]] lists, all
    /// through its traps (bd-9vouw.149). `false` when preventExtensions is
    /// refused.
    pub(super) fn proxy_set_integrity_level(
        &mut self,
        module: Option<&Ir3Module>,
        proxy_id: ObjectId,
        frozen: bool,
    ) -> Result<bool, InterpreterError> {
        if !self.object_prevent_extensions(module, proxy_id, 0)? {
            return Ok(false);
        }
        for key_value in self.proxy_aware_own_property_keys(module, proxy_id, 0)? {
            let key = self.executable_property_key_from_value(&key_value);
            let mut fields = PropertyDescriptorFields {
                configurable: Some(false),
                ..PropertyDescriptorFields::default()
            };
            if frozen {
                match self.proxy_target_descriptor_fields(module, proxy_id, &key, 0)? {
                    None => continue,
                    Some(current) if current.is_accessor() => {}
                    Some(_) => fields.writable = Some(false),
                }
            }
            let defined = key.clone();
            if !self.proxy_aware_define_own_property(module, proxy_id, key, fields, 0)? {
                return Err(self.refused_definition(proxy_id, &defined));
            }
        }
        Ok(true)
    }

    /// ES2020 7.3.15 TestIntegrityLevel of a Proxy, through its
    /// isExtensible, ownKeys and getOwnPropertyDescriptor traps.
    pub(super) fn proxy_test_integrity_level(
        &mut self,
        module: Option<&Ir3Module>,
        proxy_id: ObjectId,
        frozen: bool,
    ) -> Result<bool, InterpreterError> {
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        let outcome: Result<bool, InterpreterError> = (|| {
            if self.object_is_extensible(module, proxy_id, 0)? {
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&pending);
                }
                return Ok(false);
            }
            if let Some(pending) = self.take_pending_hostcall_result_label() {
                observed = observed.join(&pending);
            }
            let keys = self.proxy_aware_own_property_keys(module, proxy_id, 0)?;
            if let Some(pending) = self.take_pending_hostcall_result_label() {
                observed = observed.join(&pending);
            }
            for key_value in keys {
                let key = self.executable_property_key_from_value(&key_value);
                self.clear_pending_hostcall_result_label();
                let current = self.proxy_target_descriptor_fields(module, proxy_id, &key, 0)?;
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&pending);
                }
                if let Some(current) = current
                    && (current.configurable == Some(true)
                        || (frozen && current.is_data() && current.writable == Some(true)))
                {
                    return Ok(false);
                }
            }
            Ok(true)
        })();
        if observed != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(observed))?;
            self.observe_scoped_callback_result()?;
        }
        outcome
    }

    /// [[IsExtensible]] of a function, promise, generator or iterator value:
    /// its backing object's, and true before one exists (bd-9vouw.149).
    fn backing_is_extensible(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<bool, InterpreterError> {
        match self.own_property_holder(module, value, false)? {
            Some(backing) => self.object_is_extensible(module, backing, 0),
            None => Ok(true),
        }
    }

    /// [[PreventExtensions]] of a function, promise, generator or iterator
    /// value, on its backing object (created for it): Reflect's result is
    /// `true`, Object.preventExtensions returns the value.
    fn prevent_backing_extensions(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        reflect: bool,
    ) -> Result<Value, InterpreterError> {
        let Some(backing) = self.own_property_holder(module, value, true)? else {
            return Err(Self::integrity_type_error(
                "object with property storage",
                value.type_name(),
            ));
        };
        let success = self.object_prevent_extensions(module, backing, 0)?;
        Ok(if reflect {
            Value::Bool(success)
        } else {
            value.clone()
        })
    }

    /// [[GetPrototypeOf]] of a function value: a derived class's parent, the
    /// link recorded by `Object.setPrototypeOf`, else `Function.prototype`.
    /// ES2020 19.5.6.2 (ES2021 20.5.7.2 for AggregateError): each
    /// NativeError constructor's [[Prototype]] is %Error%, so a read of a
    /// static it lacks (`RangeError.captureStackTrace`) continues on Error.
    /// Node's key classes and those of `fs.Stats` extend one another.
    pub(super) fn native_error_constructor_parent(function: &Value) -> Option<Value> {
        let Value::BuiltinFunction(builtin) = function else {
            return None;
        };
        if builtin.kind == BuiltinFunctionKind::StandardConstructor
            && let Some(parent) = crypto_keys::class(&builtin.module_specifier)
                .map(|class| class.parent)
                .or_else(|| fs_classes::class(&builtin.module_specifier).map(|class| class.parent))
        {
            return parent.map(|parent| {
                Value::BuiltinFunction(BuiltinFunction::standard_constructor(parent))
            });
        }
        (builtin.kind == BuiltinFunctionKind::StandardConstructor
            && Self::standard_constructor_name(builtin)
                .is_ok_and(|name| name != "Error" && ERROR_PROTOTYPE_NAMES.contains(&name)))
        .then(|| Value::BuiltinFunction(BuiltinFunction::standard_constructor("Error")))
    }

    pub(super) fn function_value_prototype(
        &mut self,
        module: Option<&Ir3Module>,
        function: &Value,
    ) -> Result<Value, InterpreterError> {
        if let Some(backing) = self.own_property_holder(module, function, false)? {
            self.integrity_step(backing, 0)?;
            let link = self.ordinary_get_prototype_of(backing)?;
            return Ok(self.prototype_value_for_link(module, link));
        }
        self.initial_function_value_prototype(module, function)
    }

    /// Actual prototype of an exotic carrier. Before property storage
    /// exists it uses the creation snapshot; afterwards the ordinary link
    /// is authoritative, including an explicit null prototype.
    pub(super) fn exotic_prototype_link(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        if let Some(backing) = self.own_property_holder(module, value, false)? {
            self.integrity_step(backing, 0)?;
            return self.ordinary_get_prototype_of(backing);
        }
        self.initial_exotic_prototype_link(value).map(Some)
    }

    /// Intrinsic or class-definition parent, used only until a callable has
    /// property storage. Once materialized, its ordinary link is authoritative,
    /// including an explicit null link or a later change to a derived class.
    pub(super) fn initial_function_value_prototype(
        &mut self,
        module: Option<&Ir3Module>,
        function: &Value,
    ) -> Result<Value, InterpreterError> {
        if let Some(module) = module {
            let is_constructor_candidate = match function {
                Value::Function(_) => true,
                Value::Closure(id) => !self.closure_method_metadata.contains_key(id),
                _ => false,
            };
            // A derived class's constructor inherits from its parent; for
            // `extends null` that is %Function.prototype% (ES2020 14.6.13
            // step 6.e.ii), the default below (bd-9vouw.325).
            if is_constructor_candidate
                && let Ok((true, _, parent, parent_label)) =
                    self.derived_constructor_metadata(module, function)
                && parent != Value::Null
            {
                if self.active_inline_callback_context_label.is_some() {
                    self.json_observe_label(parent_label)?;
                }
                return Ok(match parent {
                    Value::Str(name) => STANDARD_CONSTRUCTOR_GLOBALS
                        .iter()
                        .copied()
                        .find(|candidate| Some(*candidate) == name.as_str())
                        .map(|name| {
                            Value::BuiltinFunction(BuiltinFunction::standard_constructor(name))
                        })
                        .unwrap_or(Value::Str(name)),
                    parent => parent,
                });
            }
        }
        // ES2020 22.2.5: every concrete typed array constructor's
        // [[Prototype]] is %TypedArray%.
        if let Value::BuiltinFunction(builtin) = function
            && builtin.kind == BuiltinFunctionKind::StandardConstructor
            && Self::standard_constructor_name(builtin)
                .ok()
                .and_then(TypedArrayKind::from_type_name)
                .is_some()
        {
            return Ok(Value::BuiltinFunction(
                BuiltinFunction::standard_constructor(TYPED_ARRAY_INTRINSIC),
            ));
        }
        // Node: `Object.setPrototypeOf(Buffer, Uint8Array)`.
        if let Value::BuiltinFunction(builtin) = function
            && builtin.kind == BuiltinFunctionKind::StandardConstructor
            && Self::standard_constructor_name(builtin).is_ok_and(|name| name == "Buffer")
        {
            return Ok(Value::BuiltinFunction(
                BuiltinFunction::standard_constructor("Uint8Array"),
            ));
        }
        if let Some(parent) = Self::native_error_constructor_parent(function) {
            return Ok(parent);
        }
        // ES2020 25.2.2, 25.7.2; ES2018 25.3.2: %GeneratorFunction%,
        // %AsyncFunction% and %AsyncGeneratorFunction% inherit from %Function%.
        if let Value::BuiltinFunction(builtin) = function
            && builtin.kind == BuiltinFunctionKind::StandardConstructor
            && FUNCTION_KIND_INTRINSICS.contains(&&*builtin.module_specifier)
        {
            return Ok(Value::BuiltinFunction(
                BuiltinFunction::function_constructor(),
            ));
        }
        self.builtin_prototype_value(
            Self::function_intrinsic_prototype_name(function).unwrap_or("Function"),
        )
    }

    /// Initialize lazy property storage with the carrier's actual parent.
    /// No guest code runs and an existing explicit or null link is retained.
    pub(super) fn initialize_function_backing_prototype(
        &mut self,
        module: Option<&Ir3Module>,
        function: &Value,
        backing: ObjectId,
    ) -> Result<(), InterpreterError> {
        let exotic = Self::has_exotic_backing_object(function);
        if (!function.is_callable() && !exotic) || Self::is_callable_proxy(function) {
            return Ok(());
        }
        if exotic {
            self.initialize_exotic_backing_identity(backing, function)?;
        } else {
            self.initialize_callable_backing_identity(module, backing, function)?;
        }
        if self
            .heap
            .get(backing.0 as usize)
            .is_some_and(|object| object.prototype.is_some() || object.is_null_prototype)
        {
            if exotic {
                self.release_exotic_initial_prototype(function);
            }
            return Ok(());
        }
        let parent = if exotic {
            Value::Object(self.initial_exotic_prototype_link(function)?)
        } else {
            self.initial_function_value_prototype(module, function)?
        };
        if let Some(link) = self.prototype_link_for_value(module, &parent)? {
            self.store_prototype_link(backing, link);
            self.gc_write_barrier(backing);
            if exotic {
                self.release_exotic_initial_prototype(function);
            }
        }
        Ok(())
    }

    /// A carrier's [[SetPrototypeOf]] uses the same extensibility, cycle,
    /// proxy-boundary and mutation-label checks as an ordinary object.
    pub(super) fn set_function_value_prototype(
        &mut self,
        module: Option<&Ir3Module>,
        function: &Value,
        proposed: &Value,
    ) -> Result<bool, InterpreterError> {
        let Some(backing) = self.own_property_holder(module, function, true)? else {
            return Ok(false);
        };
        let prototype = self.integrity_prototype(module, proposed)?;
        self.object_set_prototype(module, backing, prototype, 0)
    }

    /// The [[Prototype]] link a proposed prototype value stands for
    /// (bd-9vouw.98): `null`, an object, a callable proxy's record, or a
    /// function's or exotic carrier's own-property backing object, so an
    /// ordinary object can inherit from the original value (`Object.create(Parent)` in bundlers'
    /// `__toESM`, `Object.setPrototypeOf(o, F)`, `{ __proto__: F }`); its
    /// statics and intrinsic members are inherited through the backing.
    /// `None` for any other value.
    pub(super) fn prototype_link_for_value(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<Option<Option<ObjectId>>, InterpreterError> {
        Ok(match value {
            Value::Null => Some(None),
            Value::Object(id) => Some(Some(*id)),
            object if object.is_callable() || Self::has_exotic_backing_object(object) => {
                self.own_property_holder(module, object, true)?.map(Some)
            }
            _ => None,
        })
    }

    /// The value [[GetPrototypeOf]] reports for a stored link: a function's
    /// own-property backing object stands for the function itself
    /// (bd-9vouw.98), and exotic storage reports its original carrier.
    /// Deleting configurable properties does not change that identity.
    pub(super) fn prototype_value_for_link(
        &self,
        module: Option<&Ir3Module>,
        link: Option<ObjectId>,
    ) -> Value {
        let Some(id) = link else {
            return Value::Null;
        };
        if self.builtin_prototypes.get("Function") == Some(&id) {
            return Value::BuiltinFunction(BuiltinFunction::bound_to(
                BuiltinFunctionKind::FunctionPrototype,
                id,
            ));
        }
        if self
            .heap
            .get(id.0 as usize)
            .is_some_and(|object| object.brand() == Some(PROXY_TYPE_TAG))
            && self.proxy_call_target(id).is_some()
        {
            // The private call-target slot retains callable identity even
            // after revocation; merely reporting a link invokes no trap.
            return Self::callable_proxy_value(id);
        }
        if let Some(function) = self.callable_identity_for_backing(module, id) {
            return function;
        }
        if let Some(value) = self
            .heap
            .get(id.0 as usize)
            .and_then(HeapObject::exotic_identity)
        {
            return value.clone();
        }
        Value::Object(id)
    }

    fn integrity_type_error(expected: &str, got: &str) -> InterpreterError {
        InterpreterError::TypeError {
            expected: expected.into(),
            got: got.into(),
        }
    }

    pub(super) fn integrity_prototype(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        self.prototype_link_for_value(module, value)?
            .ok_or_else(|| self.refused_prototype(value))
    }

    fn integrity_step(&mut self, id: ObjectId, depth: u32) -> Result<(), InterpreterError> {
        self.json_charge_work()?;
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::StackOverflow {
                depth: depth as usize,
                max: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
            });
        }
        self.heap
            .get(id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?;
        self.observe_scoped_callback_result()
    }

    pub(super) fn object_get_prototype(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        depth: u32,
    ) -> Result<Value, InterpreterError> {
        self.integrity_step(id, depth)?;
        let Some((target, handler)) = self.active_proxy_record(id, "getPrototypeOf")? else {
            return Ok(self
                .ordinary_get_prototype_of(id)?
                .map_or(Value::Null, Value::Object));
        };
        let Some(result) = self.invoke_proxy_trap(
            module,
            handler,
            "getPrototypeOf",
            vec![self.proxy_trap_target(id, target)],
        )?
        else {
            return self.object_get_prototype(module, target, depth + 1);
        };
        self.observe_scoped_callback_result()?;
        let Some(reported) = self.prototype_link_for_value(module, &result)? else {
            return Err(InterpreterError::type_error(
                "'getPrototypeOf' on proxy: trap returned neither object nor null",
            ));
        };
        if self.object_is_extensible(module, target, depth + 1)? {
            return Ok(result);
        }
        let actual = self.object_get_prototype(module, target, depth + 1)?;
        if reported != self.integrity_prototype(module, &actual)? {
            return Err(InterpreterError::type_error(
                "'getPrototypeOf' on proxy: proxy target is non-extensible but the trap did not \
                 return its actual prototype",
            ));
        }
        Ok(result)
    }

    pub(super) fn object_set_prototype(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        prototype: Option<ObjectId>,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        self.integrity_step(id, depth)?;
        if let Some((target, handler)) = self.active_proxy_record(id, "setPrototypeOf")? {
            let Some(result) = self.invoke_proxy_trap(
                module,
                handler,
                "setPrototypeOf",
                vec![
                    self.proxy_trap_target(id, target),
                    self.prototype_value_for_link(module, prototype),
                ],
            )?
            else {
                return self.object_set_prototype(module, target, prototype, depth + 1);
            };
            self.observe_scoped_callback_result()?;
            if !result.is_truthy() {
                return Ok(false);
            }
            if self.object_is_extensible(module, target, depth + 1)? {
                return Ok(true);
            }
            let actual = self.object_get_prototype(module, target, depth + 1)?;
            if prototype != self.integrity_prototype(module, &actual)? {
                return Err(InterpreterError::type_error(
                    "'setPrototypeOf' on proxy: trap returned truish for setting a new prototype on \
                     the non-extensible proxy target",
                ));
            }
            return Ok(true);
        }
        let unchanged = match prototype {
            // The non-allocating lookup may temporarily skip an unmaterialized
            // Array.prototype and return Object.prototype. Compare with the
            // actual default before deciding that a requested change is a no-op.
            Some(_) => self.ordinary_get_prototype_of(id)? == prototype,
            None => {
                let object = &self.heap[id.0 as usize];
                object.prototype.is_none()
                    && (object.is_null_prototype
                        || self.builtin_prototypes.get("Object") == Some(&id))
            }
        };
        if unchanged {
            return Ok(true);
        }
        if !self.heap[id.0 as usize].extensible()
            || self.builtin_prototypes.get("Object") == Some(&id)
        {
            return Ok(false);
        }
        let mut current = prototype;
        let mut walked = depth;
        while let Some(candidate) = current {
            self.integrity_step(candidate, walked)?;
            if candidate == id {
                return Ok(false);
            }
            // ES2020 OrdinarySetPrototypeOf stops at an exotic internal
            // method. Do not run a trap (or reject a revoked Proxy) here.
            if self.proxy_record(candidate)?.is_some() {
                break;
            }
            current = self.observable_prototype_of(candidate);
            walked += 1;
        }
        self.run_pre_prototype_write_hook(
            module,
            id,
            &RuntimePropertyKey::String(JsString::from("__proto__")),
        )?;
        if self.active_inline_callback_context_label.is_some() {
            self.reflect_admit_mutation_label(id)?;
        } else if let Some(exec_ctx) = self.active_execution_context_label().cloned()
            && exec_ctx != Label::Public
        {
            self.join_object_mutation_label(id, &exec_ctx)?;
        }
        self.store_prototype_link(id, prototype);
        self.gc_write_barrier(id);
        Ok(true)
    }

    pub(super) fn object_is_extensible(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        self.integrity_step(id, depth)?;
        let Some((target, handler)) = self.active_proxy_record(id, "isExtensible")? else {
            self.join_pending_hostcall_stream_label(id)?;
            return Ok(self.heap[id.0 as usize].extensible());
        };
        let Some(result) = self.invoke_proxy_trap(
            module,
            handler,
            "isExtensible",
            vec![self.proxy_trap_target(id, target)],
        )?
        else {
            return self.object_is_extensible(module, target, depth + 1);
        };
        self.observe_scoped_callback_result()?;
        let actual = self.object_is_extensible(module, target, depth + 1)?;
        if result.is_truthy() != actual {
            return Err(InterpreterError::type_error(format!(
                "'isExtensible' on proxy: trap result does not reflect extensibility of proxy \
                 target (which is '{actual}')"
            )));
        }
        Ok(actual)
    }

    fn object_prevent_extensions(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        self.integrity_step(id, depth)?;
        let Some((target, handler)) = self.active_proxy_record(id, "preventExtensions")? else {
            if self.active_inline_callback_context_label.is_some() {
                self.reflect_admit_mutation_label(id)?;
            } else if let Some(exec_ctx) = self.active_execution_context_label().cloned()
                && exec_ctx != Label::Public
            {
                self.join_object_mutation_label(id, &exec_ctx)?;
            }
            self.mutate_heap(|heap| heap[id.0 as usize].is_non_extensible = true);
            return Ok(true);
        };
        let Some(result) = self.invoke_proxy_trap(
            module,
            handler,
            "preventExtensions",
            vec![self.proxy_trap_target(id, target)],
        )?
        else {
            return self.object_prevent_extensions(module, target, depth + 1);
        };
        self.observe_scoped_callback_result()?;
        if !result.is_truthy() {
            return Ok(false);
        }
        if self.object_is_extensible(module, target, depth + 1)? {
            return Err(InterpreterError::type_error(
                "'preventExtensions' on proxy: trap returned truish but the proxy target is \
                 extensible",
            ));
        }
        Ok(true)
    }
}

/// Proxy [[GetOwnProperty]] and [[DefineOwnProperty]] (ES2020 9.5.5, 9.5.6;
/// bd-9vouw.147): `Object.getOwnPropertyDescriptor(proxy, k)` answered
/// undefined and `Object.defineProperty(proxy, ...)` neither called the trap
/// nor reached the target.
impl InterpreterCore {
    /// ES2020 6.2.5.4 FromPropertyDescriptor, after CompletePropertyDescriptor
    /// (6.2.5.6) when `complete`: the descriptor object a trap receives or a
    /// getOwnPropertyDescriptor call returns.
    pub(super) fn descriptor_object_from_fields(
        &mut self,
        fields: &PropertyDescriptorFields,
        complete: bool,
    ) -> Result<Value, InterpreterError> {
        self.descriptor_object_from_fields_with_label(fields, complete, &Label::Public)
    }

    pub(super) fn descriptor_object_from_fields_with_label(
        &mut self,
        fields: &PropertyDescriptorFields,
        complete: bool,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        let object = self.alloc_object_with_prototype(None)?;
        let accessor = fields.is_accessor();
        let set_field =
            |core: &mut Self, name: &str, value: Value| -> Result<(), InterpreterError> {
                core.set_object_property(object, name.to_string(), value)?;
                if label != &Label::Public {
                    core.set_own_runtime_property_label(
                        object,
                        &RuntimePropertyKey::String(JsString::from(name)),
                        label,
                    )?;
                }
                Ok(())
            };
        if !accessor && (complete || fields.value.is_some()) {
            let value = fields.value.clone().unwrap_or(Value::Undefined);
            set_field(self, "value", value)?;
        }
        if !accessor && (complete || fields.writable.is_some()) {
            let writable = fields.writable.unwrap_or(false);
            set_field(self, "writable", Value::Bool(writable))?;
        }
        if accessor && (complete || fields.get.is_some()) {
            let get = fields.get.clone().unwrap_or(Value::Undefined);
            set_field(self, "get", get)?;
        }
        if accessor && (complete || fields.set.is_some()) {
            let set = fields.set.clone().unwrap_or(Value::Undefined);
            set_field(self, "set", set)?;
        }
        for (name, field) in [
            ("enumerable", fields.enumerable),
            ("configurable", fields.configurable),
        ] {
            if complete || field.is_some() {
                set_field(self, name, Value::Bool(field.unwrap_or(false)))?;
            }
        }
        if label != &Label::Public {
            self.join_object_mutation_label(object, label)?;
        }
        Ok(Value::Object(object))
    }

    /// ES2020 9.1.6.2 IsCompatiblePropertyDescriptor(Extensible, Desc,
    /// Current): whether an ordinary object could hold `desc` given
    /// `current`.
    fn descriptor_is_compatible(
        extensible: bool,
        desc: &PropertyDescriptorFields,
        current: Option<&PropertyDescriptorFields>,
    ) -> bool {
        let Some(current) = current else {
            return extensible;
        };
        if current.configurable != Some(true) {
            if desc.configurable == Some(true) {
                return false;
            }
            if desc.enumerable.is_some() && desc.enumerable != current.enumerable {
                return false;
            }
        }
        if !desc.is_accessor() && !desc.is_data() {
            return true;
        }
        if current.is_data() != desc.is_data() {
            return current.configurable == Some(true);
        }
        if current.configurable == Some(true) {
            return true;
        }
        if current.is_data() {
            if current.writable != Some(true) {
                if desc.writable == Some(true) {
                    return false;
                }
                if let (Some(value), Some(existing)) = (&desc.value, &current.value)
                    && !Self::same_value(value, existing)
                {
                    return false;
                }
            }
            return true;
        }
        for (wanted, existing) in [(&desc.get, &current.get), (&desc.set, &current.set)] {
            if let Some(wanted) = wanted
                && !Self::same_value(wanted, existing.as_ref().unwrap_or(&Value::Undefined))
            {
                return false;
            }
        }
        true
    }

    /// An object's own descriptor as fields, for invariant checks and [[Set]]
    /// receiver checks. The completed descriptor must not read inherited fields.
    pub(super) fn proxy_target_descriptor_fields(
        &mut self,
        module: Option<&Ir3Module>,
        target: ObjectId,
        key: &RuntimePropertyKey,
        depth: u32,
    ) -> Result<Option<PropertyDescriptorFields>, InterpreterError> {
        if self.proxy_record(target)?.is_none()
            && self
                .heap
                .get(target.0 as usize)
                .is_some_and(|object| object.typed_array.is_none())
            && self.prototype_getter_at(target, key).is_none()
        {
            self.integrity_step(target, depth)?;
            self.observe_own_property_descriptor_label(target, key)?;
            if let Some(fields) =
                self.function_backing_virtual_descriptor_fields(module, target, key)?
            {
                return Ok(Some(fields));
            }
            return Ok(self.ordinary_own_property_descriptor_fields(target, key));
        }
        match self.proxy_aware_own_property_descriptor(module, target, key, depth)? {
            Value::Object(descriptor_id) => {
                // [[GetOwnProperty]] has already read and completed any guest
                // descriptor. Its result here is our plain FromPropertyDescriptor
                // object, not another guest descriptor to run ToPropertyDescriptor
                // on. Inherited fields on Object.prototype must not change the
                // internal descriptor or invoke getters during an invariant check.
                let descriptor = self.heap.get(descriptor_id.0 as usize).ok_or(
                    InterpreterError::ObjectNotFound {
                        id: descriptor_id.0,
                    },
                )?;
                let own = |name| descriptor.properties.get(name).cloned();
                Ok(Some(PropertyDescriptorFields {
                    value: own("value"),
                    writable: own("writable").map(|value| value.is_truthy()),
                    get: own("get"),
                    set: own("set"),
                    enumerable: own("enumerable").map(|value| value.is_truthy()),
                    configurable: own("configurable").map(|value| value.is_truthy()),
                }))
            }
            _ => Ok(None),
        }
    }

    /// Both the descriptor's shape and its stored value can decide whether an
    /// invariant succeeds. Publish that observation even when a public trap
    /// returns a constant: SameValue must not become an oracle for a secret
    /// frozen property's value. Only this own key is inspected, not inherited
    /// properties or other values on the target.
    fn observe_own_property_descriptor_label(
        &mut self,
        object: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        let stored = self.own_stored_runtime_property_label(object, key);
        let label = stored
            .join(
                self.binary_storage_label_ref(object)
                    .unwrap_or(&Label::Public),
            )
            .join(
                self.pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public),
            );
        self.replace_pending_hostcall_result_label(Some(label))?;
        self.observe_scoped_callback_result()?;
        self.check_namespace_descriptor(object, key)
    }

    /// Proxy [[Get]] observes the target descriptor after the trap has run.
    /// Only a locked data value or an accessor without a getter constrains it;
    /// a non-extensible target alone does not constrain the returned value.
    pub(super) fn validate_proxy_get_trap_result(
        &mut self,
        module: Option<&Ir3Module>,
        target: ObjectId,
        key: &RuntimePropertyKey,
        result: &Value,
        depth: u32,
    ) -> Result<(), InterpreterError> {
        let Some(fields) = self.proxy_target_descriptor_fields(module, target, key, depth)? else {
            return Ok(());
        };
        if fields.configurable == Some(true) {
            return Ok(());
        }
        let incompatible_data = fields.is_data()
            && fields.writable != Some(true)
            && !Self::same_value(result, fields.value.as_ref().unwrap_or(&Value::Undefined));
        let missing_getter = fields.is_accessor()
            && matches!(fields.get.as_ref(), None | Some(Value::Undefined))
            && !matches!(result, Value::Undefined);
        if incompatible_data || missing_getter {
            let name = self.key_in_message(key);
            let shown = self.value_in_message(module, result);
            let error = InterpreterError::type_error(if missing_getter {
                format!(
                    "'get' on proxy: property '{name}' is a non-configurable accessor property on \
                     the proxy target and does not have a getter function, but the trap did not \
                     return 'undefined' (got '{shown}')"
                )
            } else {
                let kept = fields.value.as_ref().unwrap_or(&Value::Undefined);
                format!(
                    "'get' on proxy: property '{name}' is a read-only and non-configurable data \
                     property on the proxy target but the proxy did not return its actual value \
                     (expected '{}' but got '{shown}')",
                    self.value_in_message(module, kept)
                )
            });
            return Err(self.scoped_native_error(&error)?);
        }
        Ok(())
    }

    /// Proxy [[Set]] checks only a truthy trap result. Reporting false is a
    /// normal refusal, and must not query the target or call any of its traps.
    pub(super) fn validate_proxy_set_trap_result(
        &mut self,
        module: Option<&Ir3Module>,
        target: ObjectId,
        key: &RuntimePropertyKey,
        value: &Value,
        depth: u32,
    ) -> Result<(), InterpreterError> {
        let Some(fields) = self.proxy_target_descriptor_fields(module, target, key, depth)? else {
            return Ok(());
        };
        if fields.configurable == Some(true) {
            return Ok(());
        }
        let incompatible_data = fields.is_data()
            && fields.writable != Some(true)
            && !Self::same_value(value, fields.value.as_ref().unwrap_or(&Value::Undefined));
        let missing_setter =
            fields.is_accessor() && matches!(fields.set.as_ref(), None | Some(Value::Undefined));
        if incompatible_data || missing_setter {
            let what = if missing_setter {
                "accessor property without a setter"
            } else {
                "data property with a different value"
            };
            let error = InterpreterError::type_error(format!(
                "'set' on proxy: trap returned truish for property '{}' which exists in the proxy \
                 target as a non-configurable and non-writable {what}",
                self.key_in_message(key)
            ));
            return Err(self.scoped_native_error(&error)?);
        }
        Ok(())
    }

    /// A false `has` result and a true `deleteProperty` result share the
    /// absence invariant: neither may hide a non-configurable own property,
    /// nor a configurable own property of a non-extensible target. The
    /// descriptor and extensibility reads retain their observable order.
    pub(super) fn validate_proxy_property_absence(
        &mut self,
        module: Option<&Ir3Module>,
        target: ObjectId,
        key: &RuntimePropertyKey,
        trap: &str,
        depth: u32,
    ) -> Result<(), InterpreterError> {
        let Some(fields) = self.proxy_target_descriptor_fields(module, target, key, depth)? else {
            return Ok(());
        };
        let locked = fields.configurable != Some(true);
        if locked || !self.object_is_extensible(module, target, depth)? {
            let (answer, reason) = match (trap, locked) {
                ("has", true) => (
                    "falsish",
                    "which exists in the proxy target as non-configurable",
                ),
                ("has", false) => ("falsish", "but the proxy target is not extensible"),
                (_, true) => ("truish", "which is non-configurable in the proxy target"),
                (_, false) => ("truish", "but the proxy target is non-extensible"),
            };
            let error = InterpreterError::type_error(format!(
                "'{trap}' on proxy: trap returned {answer} for property '{}' {reason}",
                self.key_in_message(key)
            ));
            return Err(self.scoped_native_error(&error)?);
        }
        Ok(())
    }

    /// Proxy [[OwnPropertyKeys]] runs IsExtensible, OwnPropertyKeys and every
    /// GetOwnProperty on the target before comparing the key sets. In
    /// particular, an early missing key must not skip later descriptor traps.
    /// `keys` is already validated for String/Symbol types and duplicates.
    pub(super) fn validate_proxy_own_keys_trap_result(
        &mut self,
        module: Option<&Ir3Module>,
        proxy: ObjectId,
        target: ObjectId,
        mut keys: BTreeSet<RuntimePropertyKey>,
        depth: u32,
    ) -> Result<(), InterpreterError> {
        let extensible = self.object_is_extensible(module, target, depth)?;
        let target_keys = self.proxy_target_own_property_keys(module, proxy, target, depth)?;
        let mut non_configurable = Vec::new();
        let mut configurable = Vec::new();
        for value in target_keys {
            self.json_charge_work()?;
            let key = self.executable_property_key_from_value(&value);
            let fields = self.proxy_target_descriptor_fields(module, target, &key, depth)?;
            if fields.is_some_and(|fields| fields.configurable != Some(true)) {
                non_configurable.push(key);
            } else {
                configurable.push(key);
            }
        }
        for key in non_configurable {
            if !keys.remove(&key) {
                let error = InterpreterError::type_error(format!(
                    "'ownKeys' on proxy: trap result did not include '{}'",
                    self.key_in_message(&key)
                ));
                return Err(self.scoped_native_error(&error)?);
            }
        }
        if !extensible {
            for key in configurable {
                if !keys.remove(&key) {
                    let error = InterpreterError::type_error(format!(
                        "'ownKeys' on proxy: trap result did not include '{}'",
                        self.key_in_message(&key)
                    ));
                    return Err(self.scoped_native_error(&error)?);
                }
            }
            if !keys.is_empty() {
                let error = InterpreterError::type_error(
                    "'ownKeys' on proxy: trap returned extra keys but proxy target is \
                     non-extensible",
                );
                return Err(self.scoped_native_error(&error)?);
            }
        }
        Ok(())
    }

    /// [[GetOwnProperty]] of `object_id` as a descriptor object or undefined,
    /// through a Proxy's `getOwnPropertyDescriptor` trap (ES2020 9.5.5).
    pub(super) fn proxy_aware_own_property_descriptor(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        depth: u32,
    ) -> Result<Value, InterpreterError> {
        self.integrity_step(object_id, depth)?;
        self.observe_own_property_descriptor_label(object_id, key)?;
        let Some((target, handler)) =
            self.active_proxy_record(object_id, "getOwnPropertyDescriptor")?
        else {
            if let Some(fields) =
                self.function_backing_virtual_descriptor_fields(module, object_id, key)?
            {
                return self.descriptor_object_from_fields(&fields, false);
            }
            if let Some(descriptor) = self.typed_array_own_property_descriptor(object_id, key)? {
                return Ok(descriptor);
            }
            if let Some(descriptor) = self.prototype_getter_descriptor(object_id, key)? {
                return Ok(descriptor);
            }
            if let Some(Value::Str(text)) = self.primitive_wrapper_value(object_id).cloned()
                && let Some(descriptor) = self.string_own_property_descriptor(&text, key)?
            {
                return Ok(descriptor);
            }
            return self.own_property_descriptor_value(object_id, key);
        };
        // Which properties an object has, and with which attributes, is public.
        // Here a function decides it: which one the handler names, or that it
        // names none, and what that function answers.
        let earlier = self.take_pending_hostcall_result_label();
        let trap = self.proxy_trap_value(module, &handler, "getOwnPropertyDescriptor");
        if let Some(chosen) = self.pending_hostcall_result_label.clone() {
            self.raise_run_label(&chosen)?;
        }
        self.join_into_pending_hostcall_result_label(earlier)?;
        let Some(trap) = trap? else {
            return self.proxy_aware_own_property_descriptor(module, target, key, depth + 1);
        };
        let trap_target = self.proxy_trap_target(object_id, target);
        let mut combined_label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        let outcome: Result<Value, InterpreterError> = (|| {
            let result = self.call_proxy_trap(
                module,
                handler,
                "getOwnPropertyDescriptor",
                trap,
                vec![trap_target, key.value()],
            )?;
            if let Some(trap_label) = self.take_pending_hostcall_result_label() {
                self.raise_run_label(&trap_label)?;
                combined_label = combined_label.join(&trap_label);
            }
            let name = self.key_in_message(key);
            let invariant = |before: &str, after: &str| {
                InterpreterError::type_error(format!(
                    "'getOwnPropertyDescriptor' on proxy: trap {before} for property '{name}'{after}"
                ))
            };
            if !matches!(result, Value::Undefined)
                && !result.is_object_like()
                && !result.is_callable()
            {
                return Err(invariant("returned neither object nor undefined", ""));
            }
            let target_fields =
                self.proxy_target_descriptor_fields(module, target, key, depth + 1)?;
            if let Some(target_label) = self.take_pending_hostcall_result_label() {
                combined_label = combined_label.join(&target_label);
            }
            if matches!(result, Value::Undefined) {
                if let Some(target_fields) = &target_fields {
                    if target_fields.configurable != Some(true) {
                        return Err(invariant(
                            "returned undefined",
                            " which is non-configurable in the proxy target",
                        ));
                    }
                    let extensible = self.object_is_extensible(module, target, depth + 1)?;
                    if let Some(ext_label) = self.take_pending_hostcall_result_label() {
                        combined_label = combined_label.join(&ext_label);
                    }
                    if !extensible {
                        return Err(invariant(
                            "returned undefined",
                            " which exists in the non-extensible proxy target",
                        ));
                    }
                }
                return Ok(Value::Undefined);
            }
            let extensible = self.object_is_extensible(module, target, depth + 1)?;
            if let Some(ext_label) = self.take_pending_hostcall_result_label() {
                combined_label = combined_label.join(&ext_label);
            }
            let (mut fields, shape_label, value_label) =
                self.read_property_descriptor_with_split_labels(module, &result)?;
            self.raise_run_label(&shape_label)?;
            combined_label = combined_label.join(&shape_label).join(&value_label);
            // Proxy [[GetOwnProperty]] completes its returned descriptor BEFORE
            // compatibility checks. Missing value/writable/accessor fields must
            // participate in the invariants, including the non-writable report
            // of a still-writable non-configurable target property (bd-9vouw.513).
            // [[DefineOwnProperty]] deliberately retains partial descriptors.
            if fields.is_accessor() {
                fields.get.get_or_insert(Value::Undefined);
                fields.set.get_or_insert(Value::Undefined);
            } else {
                fields.value.get_or_insert(Value::Undefined);
                fields.writable.get_or_insert(false);
            }
            fields.enumerable.get_or_insert(false);
            fields.configurable.get_or_insert(false);
            if !Self::descriptor_is_compatible(extensible, &fields, target_fields.as_ref()) {
                return Err(invariant(
                    "returned descriptor",
                    " that is incompatible with the existing property in the proxy target",
                ));
            }
            if fields.configurable != Some(true) {
                match &target_fields {
                    None => {
                        return Err(invariant(
                            "reported non-configurability",
                            " which is either non-existent or configurable in the proxy target",
                        ));
                    }
                    Some(target_fields) if target_fields.configurable == Some(true) => {
                        return Err(invariant(
                            "reported non-configurability",
                            " which is either non-existent or configurable in the proxy target",
                        ));
                    }
                    Some(target_fields)
                        if fields.writable == Some(false)
                            && target_fields.writable == Some(true) =>
                    {
                        return Err(invariant(
                            "reported non-configurable and non-writable",
                            " which is non-configurable, writable in the proxy target",
                        ));
                    }
                    _ => {}
                }
            }
            self.descriptor_object_from_fields_with_label(&fields, true, &combined_label)
        })();
        // Restore observed labels across both success and invariant-violation
        // error exits so a caught TypeError cannot launder a Secret target
        // descriptor into a Public oracle.
        if combined_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(combined_label))?;
            self.observe_scoped_callback_result()?;
        }
        outcome
    }

    /// [[DefineOwnProperty]] of `object_id`, through a Proxy's
    /// `defineProperty` trap (ES2020 9.5.6); `Ok(false)` is a rejected
    /// definition (Object.defineProperty throws, Reflect answers false).
    pub(super) fn proxy_aware_define_own_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: RuntimePropertyKey,
        fields: PropertyDescriptorFields,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        self.proxy_aware_define_own_property_with_label(
            module,
            object_id,
            key,
            fields,
            &Label::Public,
            depth,
        )
    }

    pub(super) fn proxy_aware_define_own_property_with_label(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: RuntimePropertyKey,
        mut fields: PropertyDescriptorFields,
        label: &Label,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        self.integrity_step(object_id, depth)?;
        let Some((target, handler)) = self.active_proxy_record(object_id, "defineProperty")? else {
            self.run_pre_prototype_write_hook(module, object_id, &key)?;
            if let Some(defined) = self.typed_array_define_own_property_with_label(
                module, object_id, &key, &fields, label,
            )? {
                return Ok(defined);
            }
            // ArraySetLength (ES2020 9.4.2.4) starts only when the actual
            // array receives [[DefineOwnProperty]]. A forwarding Proxy must
            // preserve the original descriptor until then, and an intercepting
            // trap must never trigger its value's conversion hooks. Running
            // both conversions here also lets the ordinary descriptor logic
            // re-read length/attributes changed by a reentrant valueOf.
            if key.as_str() == Some("length")
                && self
                    .heap
                    .get(object_id.0 as usize)
                    .is_some_and(|object| object.is_array)
                && let Some(value) = fields.value.take()
            {
                fields.value = Some(self.array_length_definition_value(module, value)?);
                // Coercion can select secret data or throw through a getter.
                // Admit its accumulated observation before any truncation,
                // including a partial shrink refused by a locked element.
                if self.active_inline_callback_context_label.is_some() {
                    self.reflect_admit_mutation_label(object_id)?;
                }
            }
            return self
                .define_own_property_from_descriptor_with_label(object_id, key, fields, label);
        };
        let Some(trap) = self.proxy_trap_value(module, &handler, "defineProperty")? else {
            return self.proxy_aware_define_own_property_with_label(
                module,
                target,
                key,
                fields,
                label,
                depth + 1,
            );
        };
        let descriptor = self.descriptor_object_from_fields_with_label(&fields, false, label)?;
        let trap_target = self.proxy_trap_target(object_id, target);
        let mut combined_label = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(label);
        let outcome: Result<bool, InterpreterError> = (|| {
            let result = self.call_proxy_trap_with_argument_label(
                module,
                handler,
                "defineProperty",
                trap,
                vec![trap_target, key.value(), descriptor],
                (label != &Label::Public).then(|| label.clone()),
            )?;
            if let Some(trap_label) = self.take_pending_hostcall_result_label() {
                combined_label = combined_label.join(&trap_label);
            }
            if !result.is_truthy() {
                return Ok(false);
            }
            let name = self.key_in_message(&key);
            let invariant = |what: &str, after: &str| {
                InterpreterError::type_error(format!(
                    "'defineProperty' on proxy: trap returned truish for {what} property \
                     '{name}' {after}"
                ))
            };
            let target_fields =
                self.proxy_target_descriptor_fields(module, target, &key, depth + 1)?;
            if let Some(target_label) = self.take_pending_hostcall_result_label() {
                combined_label = combined_label.join(&target_label);
            }
            let extensible = self.object_is_extensible(module, target, depth + 1)?;
            if let Some(ext_label) = self.take_pending_hostcall_result_label() {
                combined_label = combined_label.join(&ext_label);
            }
            let setting_config_false = fields.configurable == Some(false);
            match &target_fields {
                None => {
                    if !extensible {
                        return Err(invariant("adding", " to the non-extensible proxy target"));
                    }
                    if setting_config_false {
                        return Err(invariant(
                            "defining non-configurable",
                            "which is either non-existent or configurable in the proxy target",
                        ));
                    }
                }
                Some(target_fields) => {
                    if !Self::descriptor_is_compatible(extensible, &fields, Some(target_fields)) {
                        return Err(invariant(
                            "adding",
                            " that is incompatible with the existing property in the proxy target",
                        ));
                    }
                    if setting_config_false && target_fields.configurable == Some(true) {
                        return Err(invariant(
                            "defining non-configurable",
                            "which is either non-existent or configurable in the proxy target",
                        ));
                    }
                    if target_fields.is_data()
                        && target_fields.configurable != Some(true)
                        && target_fields.writable == Some(true)
                        && fields.writable == Some(false)
                    {
                        return Err(invariant(
                            "defining non-configurable",
                            "which cannot be non-writable, unless there exists a corresponding \
                             non-configurable, non-writable own property of the target object.",
                        ));
                    }
                }
            }
            if label != &Label::Public {
                self.join_object_mutation_label(object_id, label)?;
            }
            Ok(true)
        })();
        // Restore observed labels on both success and invariant-violation
        // error exits so a caught TypeError cannot leak Secret target state.
        if combined_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(combined_label))?;
            self.observe_scoped_callback_result()?;
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::ParseGoal;
    use crate::capability::RuntimeCapability;
    use crate::ir_contract::Ir0Module;
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    fn assert_native_true(source: &str) {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "constructor-integrity.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("constructor integrity source must parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "constructor-integrity.js"),
            &LoweringContext::new("integrity-trace", "integrity-decision", "integrity-policy"),
        )
        .expect("constructor integrity source must lower")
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
            let mut core = InterpreterCore::new(config, "constructor-integrity");
            let result = core
                .execute(&module)
                .expect("constructor integrity must execute");
            assert_eq!(result.value, Value::Bool(true), "{source}");
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "constructor reflection must release all temporary charges"
            );
        }
    }

    #[test]
    fn callable_backing_chains_preserve_native_identity_and_memory_accounting() {
        assert_native_true(
            r#"
            function Parent() {}
            function Child() {}
            const object = Object.create(Child);
            const inherited = object.call === Function.prototype.call && object instanceof Function;
            Object.setPrototypeOf(Child, Parent);
            delete Parent.name;
            delete Parent.length;
            const identity = Object.getPrototypeOf(Child) === Parent;
            Object.setPrototypeOf(Child, null);
            const removed = Child.call === undefined && !Reflect.has(Child, 'bind');
            Object.preventExtensions(Child);
            const integrity = Reflect.setPrototypeOf(Child, null) &&
                !Reflect.setPrototypeOf(Child, Parent);
            const target = Object.create(Parent);
            Object.preventExtensions(target);
            const proxy = new Proxy(target, { getPrototypeOf() { return Parent; } });
            inherited && identity && removed && integrity &&
                Object.getPrototypeOf(proxy) === Parent;
            "#,
        );
    }

    #[test]
    fn constructor_prototype_changes_preserve_callable_identity() {
        assert_native_true(
            r#"
            const original = Object.getPrototypeOf(Date);
            const same = original === Reflect.getPrototypeOf(Date);
            const parent = { inherited: 17 };
            const changed = Object.setPrototypeOf(Date, parent) === Date;
            const observed = Object.getPrototypeOf(Date) === parent &&
                Reflect.getPrototypeOf(Date) === parent;
            const restored = Reflect.setPrototypeOf(Date, original);
            same && changed && observed && restored &&
                Object.getPrototypeOf(Date) === original && typeof Date === 'function';
            "#,
        );
    }

    #[test]
    fn constructor_extensibility_uses_persistent_property_storage() {
        assert_native_true(
            r#"
            const before = Object.isExtensible(Date) && Reflect.isExtensible(Date);
            const prototype = Object.getPrototypeOf(Date);
            const identity = Object.preventExtensions(Date) === Date;
            const closed = !Object.isExtensible(Date) && !Reflect.isExtensible(Date);
            const unchanged = Reflect.setPrototypeOf(Date, prototype);
            const rejected = !Reflect.setPrototypeOf(Date, {});
            let threw = false;
            try { Object.setPrototypeOf(Date, {}); }
            catch (error) { threw = error.name === 'TypeError'; }
            before && identity && closed && unchanged && rejected && threw &&
                Reflect.preventExtensions(Date) && typeof Date.now === 'function';
            "#,
        );
    }

    #[test]
    fn promise_constructor_integrity_does_not_replace_the_callable() {
        assert_native_true(
            r#"
            const extensible = Reflect.isExtensible(Promise);
            const original = Reflect.getPrototypeOf(Promise);
            const parent = {};
            const changed = Reflect.setPrototypeOf(Promise, parent);
            const observed = Object.getPrototypeOf(Promise) === parent;
            const restored = Reflect.setPrototypeOf(Promise, original);
            const identity = Object.preventExtensions(Promise) === Promise;
            extensible && changed && observed && restored && identity &&
                !Reflect.isExtensible(Promise) && typeof Promise === 'function' &&
                typeof Promise.resolve === 'function';
            "#,
        );
    }

    #[test]
    fn primitive_object_and_reflect_contracts_remain_distinct() {
        assert_native_true(
            r#"
            let rejected = 0;
            try { Reflect.getPrototypeOf(1); } catch (e) { rejected += e.name === 'TypeError'; }
            try { Reflect.setPrototypeOf(1, null); } catch (e) { rejected += e.name === 'TypeError'; }
            try { Reflect.isExtensible(1); } catch (e) { rejected += e.name === 'TypeError'; }
            try { Reflect.preventExtensions(1); } catch (e) { rejected += e.name === 'TypeError'; }
            rejected === 4 && Object.preventExtensions(1) === 1 &&
                Object.setPrototypeOf(1, null) === 1 && !Object.isExtensible(1) &&
                Object.getPrototypeOf(1) === Number.prototype;
            "#,
        );
    }
}
