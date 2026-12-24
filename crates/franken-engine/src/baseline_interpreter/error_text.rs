//! What an engine error says to the program that catches it (bd-olxwb): the
//! message V8 gives, which programs print, compare and match on.
//!
//! Some messages repeat a value of the operation that failed. That adds
//! nothing to what the failure tells: an operation that fails on protected
//! operands marks the run, and with it the message.

use super::*;
use crate::ir_contract::Reg;

mod receiver;

const NOT_A_SPECIES: &str = "object.constructor[Symbol.species] is not a constructor";
pub(super) const NOT_AN_ARRAY_BUFFER: &str =
    "First argument to DataView constructor must be an ArrayBuffer";
/// The longest string V8 makes. A longer one is an error of the program,
/// whatever this engine's own limit is.
pub(super) const MAX_JS_STRING_LENGTH: usize = 536_870_888;
const NOT_ITERABLE: &str = " is not iterable (cannot read property Symbol(Symbol.iterator))";
pub(super) const NULLISH_SOURCE: &str = "non-nullish object destructuring source";

/// The message for a type error that its `expected` part identifies.
pub(super) fn type_error_text(expected: &str, got: &str) -> Option<String> {
    if expected.is_empty() {
        return Some(got.to_string());
    }
    let fixed = match (expected, got) {
        ("array-like object" | "Reflect argumentsList object", _) => {
            "CreateListFromArrayLike called on non-object"
        }
        ("callable Function.prototype.bind receiver", _) => "Bind must be called on a function",
        ("function", "undefined") => "undefined is not a function",
        ("object receiver for Promise.resolve", _) => "PromiseResolve called on non-object",
        ("object receiver for Promise.reject", _) => "PromiseReject called on non-object",
        ("callable instanceof target", "object") => {
            "Right-hand side of 'instanceof' is not callable"
        }
        ("callable instanceof target", _) => "Right-hand side of 'instanceof' is not an object",
        ("JSON text convertible to a String", _)
        | ("template literal substitution coercible to string", _) => {
            "Cannot convert a Symbol value to a string"
        }
        ("JSON-serializable value (BigInt needs toJSON or a replacer)", _) => {
            "Do not know how to serialize a BigInt"
        }
        ("new Promise(executor)", _) => "Promise constructor cannot be invoked without 'new'",
        ("non-empty array or initialValue", _) => "Reduce of empty array with no initial value",
        (
            "Number-convertible builtin argument"
            | "number-coercible primitive"
            | "value convertible to a number",
            "bigint",
        ) => "Cannot convert a BigInt value to a number",
        (
            "Number-convertible builtin argument"
            | "number-coercible primitive"
            | "value convertible to a number",
            "symbol",
        ) => "Cannot convert a Symbol value to a number",
        ("object returned by @@iterator", _) => {
            "Result of the Symbol.iterator method is not an object"
        }
        ("primitive conversion result" | "primitive from Symbol.toPrimitive", _) => {
            "Cannot convert object to primitive value"
        }
        ("Proxy target object", _) => "Cannot create proxy with a non-object as target or handler",
        ("Proxy handler object", _) => "Cannot create proxy with a non-object as target or handler",
        ("suspended generator", _) => "Generator is already running",
        ("object WeakMap key", _) => "Invalid value used as weak map key",
        ("object WeakSet value", _) => "Invalid value used in weak set",
        ("WeakRef target that is an object or a non-registered symbol", _) => {
            "WeakRef: invalid target"
        }
        ("callable FinalizationRegistry cleanup", _) => {
            "FinalizationRegistry: cleanup must be callable"
        }
        ("FinalizationRegistry target that is an object or a non-registered symbol", _) => {
            "FinalizationRegistry.prototype.register: invalid target"
        }
        ("FinalizationRegistry holdings that are not the target", _) => {
            "FinalizationRegistry.prototype.register: target and holdings must not be same"
        }
        ("successful preventExtensions", _) => {
            "'preventExtensions' on proxy: trap returned falsish"
        }
        ("array-like object returned by Proxy.ownKeys", _) => {
            "CreateListFromArrayLike called on non-object"
        }
        ("BigInt operator other than >>>", _) => {
            "BigInts have no unsigned right shift, use >> instead"
        }
        ("object or undefined from derived constructor", _) => {
            "Derived constructors may only return object or undefined"
        }
        ("object or null from a RegExp exec method", _) => {
            "RegExp exec method returned something other than an Object or null"
        }
        ("writable RegExp lastIndex", _) => {
            "Cannot assign to read only property 'lastIndex' of object '[object RegExp]'"
        }
        ("string for RegExp.escape", _) => "input argument must be a string",
        ("set-like object with a numeric size", _) => "The .size property is NaN",
        ("set-like object with a callable has", _) => "string \"has\" is not a function",
        ("set-like object with a callable keys", _) => "string \"keys\" is not a function",
        ("iterator object from the set-like keys()", _) => {
            "Result of the keys method is not an object"
        }
        ("iterator return result object" | "an object from iterator return()", _) => {
            "return called on non-object"
        }
        ("callable toISOString for Date.prototype.toJSON", _) => "toISOString is not a function",
        (
            "callable iterator.throw method for yield*"
            | "callable iterator.throw method for async yield*",
            _,
        ) => "The iterator does not provide a 'throw' method.",
        ("Symbol description coercible to string" | "Symbol.for key coercible to string", _) => {
            "Cannot convert a Symbol value to a string"
        }
        ("object or undefined constructor for ArraySpeciesCreate", _) => NOT_A_SPECIES,
        ("no access to a strict arguments object's callee", reason) => reason,
        (NULLISH_SOURCE, _) => "Cannot convert undefined or null to object",
        _ => {
            if expected.starts_with("definable property for ") {
                return Some(got.to_string());
            }
            // `new Uint8Array(...)`, called: the reason is the whole text.
            if expected.starts_with("new ") && got.contains("onstructor ") {
                return Some(got.to_string());
            }
            if expected.starts_with("constructor @@species for ") {
                return Some(NOT_A_SPECIES.to_string());
            }
            if expected.starts_with("object or undefined constructor for ")
                || expected == "object or undefined RegExp constructor"
            {
                return Some("The .constructor property is not an object".to_string());
            }
            if expected.starts_with("typed array of length ") {
                return Some(
                    "Derived TypedArray constructor created an array which was too small"
                        .to_string(),
                );
            }
            if let Some(text) = detached_text(expected) {
                return Some(text);
            }
            if let Some(method) = expected.strip_prefix("a resizable ArrayBuffer for ") {
                return Some(format!(
                    "Method {method} called on incompatible receiver #<ArrayBuffer>"
                ));
            }
            if let Some(method) = expected.strip_prefix("callable argument for ") {
                return Some(format!("{method}: Expecting function"));
            }
            if let Some(kind) = refused_number(expected, got) {
                return Some(format!("Cannot convert a {kind} value to a number"));
            }
            if expected.starts_with("object-coercible ")
                || expected.starts_with("object for Object.")
            {
                return Some("Cannot convert undefined or null to object".to_string());
            }
            if let Some(method) = expected.strip_prefix("global RegExp for ") {
                return Some(format!("{method} called with a non-global RegExp argument"));
            }
            if let Some(method) = expected.strip_prefix("a search string for ") {
                return Some(format!(
                    "First argument to {method} must not be a regular expression"
                ));
            }
            if let Some(function) = expected.strip_prefix("object receiver for Promise.")
                && !function.contains('.')
            {
                return Some(format!("Promise.{function} called on non-object"));
            }
            let method = expected
                .strip_prefix("object target for ")
                .or_else(|| expected.strip_prefix("an iterator object for "))
                .or_else(|| expected.strip_suffix(" target object"))?;
            return Some(format!("{method} called on non-object"));
        }
    };
    Some(fixed.to_string())
}

/// The refusal of a detached buffer, or of a view that no longer fits its
/// buffer.
fn detached_text(expected: &str) -> Option<String> {
    if let Some(method) = expected.strip_prefix("an attached ArrayBuffer for ") {
        let method = match method {
            "DataView" => "DataView constructor",
            view if view.starts_with("a ") => "Construct",
            method => method,
        };
        return Some(format!("Cannot perform {method} on a detached ArrayBuffer"));
    }
    let method = expected
        .strip_prefix("an in-bounds typed array for ")
        .or_else(|| expected.strip_prefix("an in-bounds DataView for "))?;
    let getter = matches!(
        method,
        "DataView.prototype.byteLength" | "DataView.prototype.byteOffset"
    );
    let get = if getter { "get " } else { "" };
    Some(format!(
        "Cannot perform {get}{method} on a detached or out-of-bounds ArrayBuffer"
    ))
}

/// Whether ToNumber refused a Symbol or a BigInt, and which.
fn refused_number(expected: &str, got: &str) -> Option<&'static str> {
    let numeric = matches!(
        expected,
        "number" | "number or string" | "comparable primitive"
    ) || expected.starts_with("Number-convertible ")
        || expected.starts_with("value convertible to a Number for ");
    let mut operands = got.split(' ').filter(|_| numeric);
    if operands.clone().any(|kind| kind == "symbol") {
        Some("Symbol")
    } else {
        operands
            .next()
            .filter(|kind| *kind == "bigint" && !got.contains(' '))
            .map(|_| "BigInt")
    }
}

/// An offset or a length that does not fit the buffer of a view.
pub(super) fn refused_view(field: &str, view: &str, value: &str) -> InterpreterError {
    let message = if field.starts_with("byteOffset for ") {
        "Offset is outside the bounds of the DataView".to_string()
    } else if field.starts_with("byteOffset") {
        format!("Start offset {value} is outside the bounds of the buffer")
    } else if view == "DataView" {
        format!("Invalid {view} length {value}")
    } else {
        format!("Invalid {view} length: {value}")
    };
    InterpreterError::RangeError { message }
}

impl InterpreterError {
    /// A type error with the whole text the program reads.
    pub(super) fn type_error(message: impl Into<String>) -> Self {
        Self::TypeError {
            expected: String::new(),
            got: message.into(),
        }
    }

    pub(super) fn not_iterable(value: &Value) -> Self {
        Self::type_error(format!("{}{NOT_ITERABLE}", value_with_type(value)))
    }

    pub(super) fn not_a_function(value: &Value) -> Self {
        Self::type_error(format!("{} is not a function", value_with_type(value)))
    }

    /// `receiver[key]` had to be a method, undefined or null.
    pub(super) fn refused_method(
        receiver: &Value,
        key: &RuntimePropertyKey,
        found: &Value,
    ) -> Self {
        if *key == RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id()) {
            Self::not_iterable(receiver)
        } else {
            Self::not_a_function(found)
        }
    }

    /// A class's `prototype` is not configurable.
    pub(super) fn static_prototype() -> Self {
        Self::type_error("Classes may not have a static property named 'prototype'")
    }

    pub(super) fn read_only_global(name: &str) -> Self {
        Self::type_error(format!(
            "Cannot assign to read only property '{name}' of object '#<Object>'"
        ))
    }

    pub(super) fn no_object() -> Self {
        Self::type_error("Cannot convert undefined or null to object")
    }
}

/// A value where the source has no name for it: `number 5`, `string "a"`,
/// `object null`, `undefined`, `object`.
pub(super) fn value_with_type(value: &Value) -> String {
    match value {
        Value::Null => "object null".to_string(),
        Value::Bool(flag) => format!("boolean {flag}"),
        Value::Int(number) => format!("number {number}"),
        Value::Float(number) => format!("number {number}"),
        Value::Str(text) => format!("string \"{text}\""),
        value if value.is_callable() => "function".to_string(),
        value if value.is_object_like() => "object".to_string(),
        value => value.type_name().to_string(),
    }
}

impl InterpreterCore {
    /// A value inside a message, found without running any guest code: a
    /// primitive as `String(value)` has it, `[object Array]`, `#<Point>`.
    pub(super) fn value_in_message(&self, module: Option<&Ir3Module>, value: &Value) -> String {
        match value {
            Value::Object(id) => self.object_in_message(module, *id),
            value if value.is_callable() => self.function_native_source_text(module, value),
            Value::Promise(_) => "#<Promise>".to_string(),
            value if value.is_object_like() => "#<Object>".to_string(),
            primitive => self.value_to_string(primitive),
        }
    }

    fn object_in_message(&self, module: Option<&Ir3Module>, id: ObjectId) -> String {
        const PLAIN: &str = "#<Object>";
        // The object's shape can come from protected data.
        let Some(object) = self
            .heap
            .get(id.0 as usize)
            .filter(|_| !self.object_mutation_labels.contains_key(&id))
        else {
            return PLAIN.to_string();
        };
        if object.is_array {
            return "[object Array]".to_string();
        }
        if object.is_null_prototype {
            return "[object Object]".to_string();
        }
        if let Some(name) = module.and_then(|module| self.public_throw_constructor_name(module, id))
        {
            return format!("#<{name}>");
        }
        let intrinsic = object.prototype.and_then(|prototype| {
            self.builtin_prototypes
                .iter()
                .find(|(_, id)| **id == prototype)
                .map(|(name, _)| name)
        });
        match intrinsic {
            Some(name) if !name.chars().all(char::is_alphanumeric) => PLAIN.to_string(),
            // Their prototypes have a toString of their own.
            Some(name)
                if name.ends_with("Array")
                    || matches!(
                        name.as_str(),
                        "BigInt" | "Boolean" | "Date" | "Number" | "RegExp" | "String" | "Symbol"
                    ) =>
            {
                format!("[object {name}]")
            }
            Some(name) => format!("#<{name}>"),
            None => PLAIN.to_string(),
        }
    }

    /// The object or function whose properties `id` holds: "object" or
    /// "function", and its text.
    fn holder_in_message(
        &self,
        module: Option<&Ir3Module>,
        id: ObjectId,
    ) -> (&'static str, String) {
        match self.prototype_value_for_link(module, Some(id)) {
            function if function.is_callable() => (
                "function",
                self.function_native_source_text(module, &function),
            ),
            _ => ("object", self.object_in_message(module, id)),
        }
    }

    pub(super) fn key_in_message(&self, key: &RuntimePropertyKey) -> String {
        match key {
            RuntimePropertyKey::String(name) => name.to_string(),
            RuntimePropertyKey::Symbol(id) => self.symbol_display_string(*id),
        }
    }

    /// The object behind `id` that refused an operation, past Proxies without
    /// a `trap` for it; `None` when a trap refused. Runs no guest code.
    fn behind_proxies(&self, mut id: ObjectId, trap: &str) -> Option<ObjectId> {
        let trap = RuntimePropertyKey::from(trap);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Ok(Some((target, handler, _))) = self.proxy_record(id) else {
                return Some(id);
            };
            let Value::Object(handler) = handler else {
                return None;
            };
            let mut current = Some(handler);
            for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
                let Some((owner, object)) =
                    current.and_then(|owner| Some((owner, self.heap.get(owner.0 as usize)?)))
                else {
                    break;
                };
                if object.own_runtime_property_value(&trap).is_some() {
                    return None;
                }
                current = self.observable_prototype_link(object, owner);
            }
            id = target;
        }
        None
    }

    fn refused_by_trap(trap: &str, key: &str) -> InterpreterError {
        InterpreterError::type_error(format!(
            "'{trap}' on proxy: trap returned falsish for property '{key}'"
        ))
    }

    /// Why `object[key] = value` was refused. Reads the heap only: a Proxy
    /// further up the chain gives the general answer.
    pub(super) fn refused_write(
        &self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> InterpreterError {
        let mut name = self.key_in_message(key);
        let Some(id) = self.behind_proxies(id, "set") else {
            return Self::refused_by_trap("set", &name);
        };
        let mut current = Some(id);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some((owner, object)) =
                current.and_then(|owner| Some((owner, self.heap.get(owner.0 as usize)?)))
            else {
                break;
            };
            match object.own_runtime_property_value(key) {
                Some(Value::Accessor { .. }) => {
                    return InterpreterError::type_error(format!(
                        "Cannot set property {name} of {} which has only a getter",
                        self.holder_in_message(module, id).1
                    ));
                }
                Some(_)
                    if owner == id
                        || object.is_frozen
                        || !object.own_property_attributes(key).writable =>
                {
                    break;
                }
                Some(_) => current = None,
                None => current = self.observable_prototype_link(object, owner),
            }
            if current.is_none()
                && let Some(object) = self.heap.get(id.0 as usize)
            {
                if !object.extensible() {
                    return InterpreterError::type_error(format!(
                        "Cannot add property {name}, object is not extensible"
                    ));
                }
                if object.is_array {
                    // A new element would have to raise a read-only length.
                    name = "length".to_string();
                }
            }
        }
        let (kind, holder) = self.holder_in_message(module, id);
        InterpreterError::type_error(format!(
            "Cannot assign to read only property '{name}' of {kind} '{holder}'"
        ))
    }

    /// The refused write to a function's own `name`, `length` or `prototype`.
    pub(super) fn refused_function_write(
        &self,
        module: &Ir3Module,
        function: &Value,
        key: &RuntimePropertyKey,
    ) -> InterpreterError {
        InterpreterError::type_error(format!(
            "Cannot assign to read only property '{}' of function '{}'",
            self.key_in_message(key),
            self.function_native_source_text(Some(module), function)
        ))
    }

    /// `primitive[key] = value` in strict code.
    pub(super) fn refused_primitive_write(
        &self,
        primitive: &Value,
        key: &RuntimePropertyKey,
    ) -> InterpreterError {
        let name = self.key_in_message(key);
        let present = matches!(primitive, Value::Str(text)
            if name == "length"
                || name
                    .parse::<usize>()
                    .is_ok_and(|index| index < text.encode_utf16().count()));
        let action = if present {
            format!("assign to read only property '{name}' of")
        } else {
            format!("create property '{name}' on")
        };
        let kind = match primitive {
            Value::Bool(_) => "boolean",
            Value::Int(_) | Value::Float(_) => "number",
            other => other.type_name(),
        };
        InterpreterError::type_error(format!(
            "Cannot {action} {kind} '{}'",
            self.value_in_message(None, primitive)
        ))
    }

    /// Why `Object.defineProperty(object, key, ...)` was refused.
    /// Reflect.defineProperty recognizes the error and answers false.
    pub(super) fn refused_definition(
        &self,
        id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> InterpreterError {
        let name = self.key_in_message(key);
        let error = match self.behind_proxies(id, "defineProperty") {
            None => Self::refused_by_trap("defineProperty", &name),
            Some(id) => {
                let present = self
                    .heap
                    .get(id.0 as usize)
                    .is_some_and(|object| object.own_runtime_property_value(key).is_some());
                InterpreterError::type_error(if present {
                    format!("Cannot redefine property: {name}")
                } else {
                    format!("Cannot define property {name}, object is not extensible")
                })
            }
        };
        match error {
            InterpreterError::TypeError { got, .. } => InterpreterError::TypeError {
                expected: DEFINE_PROPERTY_REJECTED.to_string(),
                got,
            },
            other => other,
        }
    }

    pub(super) fn refused_deletion(
        &self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> InterpreterError {
        let name = self.key_in_message(key);
        match self.behind_proxies(id, "deleteProperty") {
            None => Self::refused_by_trap("deleteProperty", &name),
            Some(id) => InterpreterError::type_error(format!(
                "Cannot delete property '{name}' of {}",
                self.holder_in_message(module, id).1
            )),
        }
    }

    /// `delete object[key]` in strict code, which lowering checks with an
    /// instruction of its own: the operands are those of the `delete` just
    /// before it. The message names them, so their labels count.
    pub(super) fn refused_strict_deletion(
        &mut self,
        module: Option<&Ir3Module>,
        answer: Reg,
    ) -> InterpreterError {
        let operands = module.and_then(|module| {
            let before = module
                .instructions
                .get(self.ip.saturating_sub(3)..self.ip)?;
            // The answer arrives as a copy, which must not have replaced an
            // operand.
            let (mut answer, mut written) = (answer, Vec::new());
            for instruction in before.iter().rev() {
                match instruction {
                    Ir3Instruction::Move { dst, src } => {
                        written.push(*dst);
                        if *dst == answer {
                            answer = *src;
                        }
                    }
                    Ir3Instruction::DeleteProperty { obj, key, dst } if *dst == answer => {
                        written.push(*dst);
                        let kept = !written.contains(obj) && !written.contains(key);
                        return kept.then_some((*obj, *key));
                    }
                    _ => return None,
                }
            }
            None
        });
        let Some((object, key)) = operands else {
            return InterpreterError::type_error("Cannot delete property");
        };
        self.named_deletion(module, object, key)
            .unwrap_or_else(|error| error)
    }

    fn named_deletion(
        &mut self,
        module: Option<&Ir3Module>,
        object: Reg,
        key: Reg,
    ) -> Result<InterpreterError, InterpreterError> {
        let label = self
            .get_register_label(object)?
            .join(self.get_register_label(key)?);
        self.raise_run_label(&label)?;
        let object = self.read_reg(object)?;
        let key = self.executable_property_key_from_value(&self.read_reg(key)?);
        Ok(match object {
            Value::Object(id) => self.refused_deletion(module, id, &key),
            other => InterpreterError::type_error(format!(
                "Cannot delete property '{}' of {}",
                self.key_in_message(&key),
                self.value_in_message(module, &other)
            )),
        })
    }

    pub(super) fn refused_prototype(&self, value: &Value) -> InterpreterError {
        InterpreterError::type_error(format!(
            "Object prototype may only be an Object or null: {}",
            self.value_in_message(None, value)
        ))
    }

    /// Why an object keeps its prototype.
    pub(super) fn refused_prototype_change(
        &self,
        module: Option<&Ir3Module>,
        id: ObjectId,
    ) -> InterpreterError {
        let Some(id) = self.behind_proxies(id, "setPrototypeOf") else {
            return Self::refused_by_trap("setPrototypeOf", "undefined");
        };
        if self.builtin_prototypes.get("Object") == Some(&id) {
            return InterpreterError::type_error(
                "Immutable prototype object 'Object.prototype' cannot have their prototype set",
            );
        }
        let extensible = self
            .heap
            .get(id.0 as usize)
            .is_none_or(|object| object.extensible());
        if extensible {
            return InterpreterError::type_error("Cyclic __proto__ value");
        }
        InterpreterError::type_error(format!(
            "{} is not extensible",
            self.holder_in_message(module, id).1
        ))
    }

    /// An import of a name the module lacks. `process` has the names that
    /// describe the host's process only with the grant to read them: without
    /// it, importing one is refused as reading `process.argv` is.
    pub(super) fn missing_export(
        &self,
        specifier: &str,
        name: &JsString,
    ) -> Result<String, InterpreterError> {
        let process = Self::native_builtin_namespace_specifier(NativeBuiltinModule::Process);
        if specifier == process
            && !self.config.process_shape_read_allowed
            && matches!(name.as_str(), Some("argv" | "execArgv" | "pid"))
        {
            return Err(InterpreterError::CapabilityDenied {
                capability: crate::capability::UTIL_PROCESS_ARGV_CAPABILITY.to_string(),
            });
        }
        let module = specifier
            .strip_prefix("\0franken-engine/native-")
            .and_then(|name| name.strip_suffix("/esm"))
            .map_or_else(|| specifier.to_string(), |name| format!("node:{name}"));
        Ok(format!(
            "The requested module '{module}' does not provide an export named '{name}'"
        ))
    }

    pub(super) fn not_a_constructor(
        &self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> InterpreterError {
        InterpreterError::type_error(format!(
            "{} is not a constructor",
            self.value_in_message(module, value)
        ))
    }

    pub(super) fn not_a_bigint(&self, value: &Value) -> InterpreterError {
        InterpreterError::type_error(format!(
            "Cannot convert {} to a BigInt",
            self.value_in_message(None, value)
        ))
    }

    pub(super) fn refused_executor(
        &self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> InterpreterError {
        InterpreterError::type_error(format!(
            "Promise resolver {} is not a function",
            self.value_in_message(module, value)
        ))
    }

    pub(super) fn invalid_token(&self, value: &Value) -> InterpreterError {
        InterpreterError::type_error(format!(
            "Invalid unregisterToken ('{}')",
            self.value_in_message(None, value)
        ))
    }

    /// A Proxy handler whose `trap` is neither a function nor missing.
    pub(super) fn refused_trap(
        &self,
        module: Option<&Ir3Module>,
        handler: &Value,
        trap: &str,
        found: &Value,
    ) -> InterpreterError {
        if matches!(trap, "apply" | "construct") {
            return InterpreterError::not_a_function(found);
        }
        InterpreterError::type_error(format!(
            "'{}' returned for property '{trap}' of object '{}' is not a function",
            self.value_in_message(module, found),
            self.value_in_message(module, handler)
        ))
    }

    pub(super) fn not_a_property_name(
        &self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> InterpreterError {
        InterpreterError::type_error(format!(
            "{} is not a valid property name",
            self.value_in_message(module, value)
        ))
    }

    /// `value.#name` where the value has no such member.
    pub(super) fn refused_private_access(
        &self,
        action: &str,
        value: &Value,
        name: SymbolId,
    ) -> InterpreterError {
        let name = self.private_name_text(name);
        InterpreterError::type_error(match (value, action) {
            (Value::Undefined | Value::Null, "read") => format!(
                "Cannot read properties of {} (reading '{name}')",
                value.type_name()
            ),
            (Value::Undefined | Value::Null, _) => format!(
                "Cannot set properties of {} (setting '{name}')",
                value.type_name()
            ),
            (_, "read") => format!(
                "Cannot read private member {name} from an object whose class did not declare it"
            ),
            _ => format!(
                "Cannot write private member {name} to an object whose class did not declare it"
            ),
        })
    }

    pub(super) fn refused_comparator(&self, value: &Value) -> InterpreterError {
        InterpreterError::type_error(format!(
            "The comparison function must be either a function or undefined: {}",
            self.value_in_message(None, value)
        ))
    }

    pub(super) fn refused_in(
        &self,
        module: &Ir3Module,
        key: &Value,
        target: &Value,
    ) -> InterpreterError {
        InterpreterError::type_error(format!(
            "Cannot use 'in' operator to search for '{}' in {}",
            self.value_in_message(Some(module), key),
            self.value_in_message(Some(module), target)
        ))
    }

    pub(super) fn not_an_entry(
        &self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> InterpreterError {
        InterpreterError::type_error(format!(
            "Iterator value {} is not an entry object",
            self.value_in_message(module, value)
        ))
    }

    pub(super) fn not_an_iterator_result(
        &self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> InterpreterError {
        InterpreterError::type_error(format!(
            "Iterator result {} is not an object",
            self.value_in_message(module, value)
        ))
    }

    /// Why a function of `Reflect` refuses its target, or the `newTarget` of
    /// `Reflect.construct`.
    fn refused_reflect_target(
        &self,
        module: &Ir3Module,
        expected: &str,
    ) -> Option<InterpreterError> {
        // A call with spread arguments is a host call too, and has a text.
        let (tag, args, spread) = match module.instructions.get(self.ip)? {
            Ir3Instruction::HostCall {
                capability, args, ..
            } => (
                capability.0.clone(),
                *args,
                module.callee_at(self.ip).is_some(),
            ),
            Ir3Instruction::Call { callee, args, .. }
            | Ir3Instruction::CallMethod { callee, args, .. } => {
                match self.read_reg(*callee).ok()? {
                    Value::BuiltinFunction(builtin)
                        if builtin.kind == BuiltinFunctionKind::StaticHostcall =>
                    {
                        (builtin.module_specifier.as_ref().to_string(), *args, false)
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        let function = tag.strip_prefix("builtin:Reflect")?;
        if expected == "object target" {
            let mut letters = function.chars();
            let first = letters.next()?.to_ascii_lowercase();
            return Some(InterpreterError::type_error(format!(
                "Reflect.{first}{} called on non-object",
                letters.as_str()
            )));
        }
        let at = match (function, expected) {
            ("Construct", "constructor") | ("Apply", "callable") if !spread => 0,
            ("Construct", "constructible Reflect.construct newTarget") => 2,
            _ => return None,
        };
        let value = if at < args.count {
            self.read_reg(args.start.checked_add(at)?).ok()?
        } else {
            Value::Undefined
        };
        // The error can also be about something the target itself was given.
        let accepted = if function == "Apply" {
            value.is_callable()
        } else {
            self.is_constructible_value(&value)
        };
        if accepted {
            return None;
        }
        let shown = self.value_in_message(Some(module), &value);
        let kind = value.type_name();
        Some(InterpreterError::type_error(match function {
            "Construct" => format!("{shown} is not a constructor"),
            _ if matches!(value, Value::Undefined | Value::Null) => format!(
                "Function.prototype.apply was called on {shown}, which is {shown} and not a function"
            ),
            _ => {
                let article = if kind == "object" { "an" } else { "a" };
                format!(
                    "Function.prototype.apply was called on {shown}, which is {article} {kind} and not a function"
                )
            }
        }))
    }

    /// Node's error for a timer, a tick or a microtask without a function.
    pub(super) fn refused_callback(&mut self, label: &Label, value: &Value) -> InterpreterError {
        self.key_type_error(label, "\"callback\" argument", "of type function", value)
    }

    /// `next` of the prototype `kind` works on iterators of that kind only.
    pub(super) fn refused_iterator_next(
        &mut self,
        module: &Ir3Module,
        kind: &str,
        receiver: Option<&Value>,
    ) -> InterpreterError {
        let tag = match kind {
            MAP_ITERATOR_PROTOTYPE => "Map Iterator",
            SET_ITERATOR_PROTOTYPE => "Set Iterator",
            STRING_ITERATOR_PROTOTYPE => "String Iterator",
            _ => "Array Iterator",
        };
        let receiver = self.value_in_message(Some(module), receiver.unwrap_or(&Value::Undefined));
        self.throw_js_error(
            "TypeError",
            format!("Method {tag}.prototype.next called on incompatible receiver {receiver}"),
        )
    }

    /// `name_failed_operand` for an outcome that an observation scope is about
    /// to seal: a sealed error keeps the text it has.
    pub(super) fn name_before_sealing<T>(
        &self,
        module: &Ir3Module,
        outcome: Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        outcome.map_err(|error| self.name_failed_operand(module, &error).unwrap_or(error))
    }

    /// Name the operand of an instruction that failed on it, as the source
    /// spells it: `o.list` in "o.list is not iterable". `None` when the error
    /// is about something else, or comes from code the instruction called.
    pub(super) fn name_failed_operand(
        &self,
        module: &Ir3Module,
        error: &InterpreterError,
    ) -> Option<InterpreterError> {
        let InterpreterError::TypeError { expected, got } = error else {
            return None;
        };
        if let Some(refused) = self.refused_receiver(module, expected, got) {
            return Some(refused);
        }
        if expected == "set-like object argument" {
            let (method, _) = self.called_method(module)?;
            return Some(InterpreterError::type_error(format!(
                "Set.prototype.{} argument must be an object",
                method.spec_name()
            )));
        }
        let instruction = module.instructions.get(self.ip)?;
        let capability = match instruction {
            Ir3Instruction::HostCall { capability, .. } => capability.0.as_str(),
            _ => "",
        };
        if let Some(refused) = self.refused_reflect_target(module, expected) {
            return Some(refused);
        }
        let destructures = expected == NULLISH_SOURCE;
        let iterates = matches!(
            instruction,
            Ir3Instruction::ForOfInit { .. } | Ir3Instruction::SpreadIntoArray { .. }
        ) || capability == "builtin:DestructureIteratorInit";
        if !(destructures && capability == "builtin:RequireObjectCoercible")
            && !(iterates && expected.is_empty() && got.ends_with(NOT_ITERABLE))
        {
            return None;
        }
        let from_a_call = self.failure_place.as_deref().is_some_and(|noted| {
            noted.instructions_executed == self.instructions_executed && noted.error == *error
        });
        let text = module.callee_at(self.ip).filter(|_| !from_a_call)?;
        let message = if destructures && text.starts_with("(reading ") {
            format!("Cannot read properties of {got} {text}")
        } else if destructures {
            // `property 'a' of 'o.x'`, with a `?` for a source without a name.
            let source = match text.strip_suffix('?') {
                Some(property) if got == "null" => format!("{property}'object null'"),
                Some(property) => format!("{property}'{got}'"),
                None => text.to_string(),
            };
            format!("Cannot destructure {source} as it is {got}.")
        } else if let Some(argument) = text.strip_prefix("...") {
            // An argument list. V8 words the two cases differently.
            if got.starts_with("undefined ") {
                format!("{argument} is not iterable (cannot read property undefined)")
            } else if got.starts_with("object null ") {
                format!("{argument} is not iterable (cannot read property null)")
            } else {
                "Spread syntax requires ...iterable[Symbol.iterator] to be a function".to_string()
            }
        } else {
            format!("{text} is not iterable")
        };
        Some(InterpreterError::type_error(message))
    }
}
