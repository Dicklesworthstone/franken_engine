//! The errors that Node's own JavaScript throws (bd-s71sk).
//!
//! Such an error has a `code`, and shows it: `String(error)` and the first line
//! of `stack` are `TypeError [ERR_INVALID_ARG_TYPE]: The "path" …`. Node makes a
//! class per code for this, whose `toString` knows the code. The first line of
//! `stack` has the `code` property instead, as it is at the first read.
//! `Error.prototype.toString.call(error)` shows neither.
//!
//! Errors from Node's C++ side have a `code` and the ordinary texts:
//! `Invalid URL`, what zlib and OpenSSL say, system errors.

use std::ops::RangeInclusive;

use super::*;

type ResultOf<T> = Result<T, InterpreterError>;

/// Start of the keys of these prototypes in `builtin_prototypes`; no program
/// can name one.
const PROTOTYPES: &str = "\0franken-engine/node-error/";

/// Codes of `node:crypto` that its C++ side throws.
const NATIVE_CRYPTO_CODES: [&str; 8] = [
    "ERR_CRYPTO_INVALID_AUTH_TAG",
    "ERR_CRYPTO_INVALID_DIGEST",
    "ERR_CRYPTO_INVALID_IV",
    "ERR_CRYPTO_INVALID_KEYLEN",
    "ERR_CRYPTO_INVALID_SCRYPT_PARAMS",
    "ERR_CRYPTO_OPERATION_FAILED",
    "ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH",
    "ERR_CRYPTO_UNKNOWN_CIPHER",
];

/// How the refusal of a wrong `this` begins, whose code is `ERR_INVALID_THIS`.
pub(super) const WRONG_THIS: &str = "Value of \"this\" must be of type ";

/// Whether `node:crypto` throws `code` from its JavaScript side.
pub(super) fn is_shown_crypto_code(code: &str) -> bool {
    !code.starts_with("ERR_OSSL_") && !NATIVE_CRYPTO_CODES.contains(&code)
}

/// `"path" argument`, `"options.signal" property`.
fn subject(name: &str) -> String {
    let kind = if name.contains('.') {
        "property"
    } else {
        "argument"
    };
    format!("\"{name}\" {kind}")
}

/// What is wrong with a value that has to be a whole number of some range.
enum Unfit {
    NoNumber,
    OutOfRange { wanted: String, number: f64 },
}

/// `value` as a whole number, checked in the order of Node's
/// `validateInteger`, `validateInt32` and `validateUint32`.
fn whole_number(value: &Value, range: &RangeInclusive<i64>) -> Result<i64, Unfit> {
    let number = match value {
        Value::Int(number) => *number as f64,
        Value::Float(number) => number.inner(),
        _ => return Err(Unfit::NoNumber),
    };
    let (minimum, maximum) = (range.start(), range.end());
    let wanted = if !number.is_finite() || number.fract() != 0.0 {
        "an integer".to_string()
    } else if number < *minimum as f64 || number > *maximum as f64 {
        format!(">= {minimum} && <= {maximum}")
    } else {
        return Ok(number as i64);
    };
    Err(Unfit::OutOfRange { wanted, number })
}

impl InterpreterCore {
    /// A new error of the class `name` that shows its `code`.
    pub(super) fn construct_node_error(
        &mut self,
        name: &str,
        code: &str,
        message: String,
    ) -> ResultOf<Value> {
        let prototype = self.node_error_prototype(name, code)?;
        let error = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(error, name, message)?;
        self.set_object_property(error, "code".to_string(), Value::str(code))?;
        Ok(Value::Object(error))
    }

    /// A new error of Node's C++ side: it has a `code` that its texts do not
    /// show.
    pub(super) fn construct_native_node_error(
        &mut self,
        name: &str,
        code: &str,
        message: impl Into<String>,
    ) -> ResultOf<Value> {
        let prototype = self.ensure_builtin_prototype(name)?;
        let error = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(error, name, message.into())?;
        self.set_object_property(error, "code".to_string(), Value::str(code))?;
        Ok(Value::Object(error))
    }

    /// Throw it. The call that failed joins the labels of its operands.
    pub(super) fn throw_native_node_error(
        &mut self,
        name: &str,
        code: &str,
        message: impl Into<String>,
    ) -> InterpreterError {
        let made = self.construct_native_node_error(name, code, message);
        self.throw_made_error(made)
    }

    /// Throw an error object that the engine made itself.
    pub(super) fn throw_made_error(&mut self, made: ResultOf<Value>) -> InterpreterError {
        let thrown = match made {
            Ok(thrown) => thrown,
            Err(error) => return error,
        };
        self.pending_exception = Some(thrown.clone());
        self.pending_exception_label = Label::Public;
        InterpreterError::UncaughtException {
            value: self.uncaught_exception_description(&thrown),
        }
    }

    /// `error`, which the program is about to get, with `label` for what it
    /// tells beyond the operands of the call.
    pub(super) fn error_about(
        &mut self,
        label: &Label,
        error: InterpreterError,
    ) -> InterpreterError {
        if !matches!(error, InterpreterError::UncaughtException { .. })
            || self.pending_exception.is_none()
        {
            return error;
        }
        self.join_pending_exception_label(label)
            .err()
            .unwrap_or(error)
    }

    /// `ERR_INVALID_ARG_TYPE`: the argument `name` has to be `wanted`, such as
    /// `of type string`. `options.` and a name stand for an option.
    pub(super) fn argument_type_error(
        &mut self,
        module: Option<&Ir3Module>,
        name: &str,
        wanted: &str,
        value: &Value,
    ) -> InterpreterError {
        let received = self.node_received_description_in(module, value);
        self.throw_buffer_node_error(
            "TypeError",
            "ERR_INVALID_ARG_TYPE",
            format!(
                "The {} must be {wanted}. Received {received}",
                subject(name)
            ),
        )
    }

    /// The argument `name` as a whole number in `range`.
    pub(super) fn integer_argument(
        &mut self,
        name: &str,
        value: &Value,
        range: RangeInclusive<i64>,
    ) -> ResultOf<i64> {
        whole_number(value, &range).map_err(|unfit| match unfit {
            Unfit::NoNumber => self.argument_type_error(None, name, "of type number", value),
            Unfit::OutOfRange { wanted, number } => self.number_out_of_range(name, &wanted, number),
        })
    }

    /// The same in `node:crypto`, whose errors carry the label of what they
    /// tell. `name` is that of an argument, or `options.` and the name of an
    /// option.
    pub(super) fn crypto_integer_argument(
        &mut self,
        name: &str,
        value: &Value,
        range: RangeInclusive<i64>,
        label: &Label,
    ) -> ResultOf<i64> {
        whole_number(value, &range).map_err(|unfit| match unfit {
            Unfit::NoNumber => self.key_type_error(label, &subject(name), "of type number", value),
            Unfit::OutOfRange { wanted, number } => {
                self.crypto_out_of_range(name, &wanted, number, label)
            }
        })
    }

    /// The argument `name` as a bound of `randomInt`.
    pub(super) fn crypto_safe_integer(
        &mut self,
        name: &str,
        value: &Value,
        label: &Label,
    ) -> ResultOf<i64> {
        whole_number(value, &(-CRYPTO_MAX_SAFE_INTEGER..=CRYPTO_MAX_SAFE_INTEGER))
            .map_err(|_| self.key_type_error(label, &subject(name), "a safe integer", value))
    }

    pub(super) fn crypto_out_of_range(
        &mut self,
        name: &str,
        wanted: &str,
        number: f64,
        label: &Label,
    ) -> InterpreterError {
        let received = node_out_of_range_received(number);
        self.key_error(
            label,
            "RangeError",
            "ERR_OUT_OF_RANGE",
            format!(
                "The value of \"{name}\" is out of range. It must be {wanted}. Received {received}"
            ),
        )
    }

    /// Give an error that is complete but for its `code` that property, and
    /// make it show the code. Only Node's own codes are shown, which start with
    /// `ERR_`: not `ABORT_ERR`, `MODULE_NOT_FOUND` or those of the system.
    pub(super) fn show_error_code(&mut self, error: ObjectId, code: &str) -> ResultOf<()> {
        if !code.starts_with("ERR_") {
            return self.set_object_property(error, "code".to_string(), Value::str(code));
        }
        let class = self
            .thrown_builtin_error_name(&Value::Object(error))
            .unwrap_or("Error");
        let prototype = self.node_error_prototype(class, code)?;
        self.store_prototype_link(error, Some(prototype));
        self.set_object_property(error, "code".to_string(), Value::str(code))
    }

    /// `(error, code)`: what `error.code = code` is in the engine's own modules
    /// (`names_an_error_code` in lowering_pipeline/util_module.rs). Gives back
    /// the error.
    pub(super) fn node_error_builtin(&mut self, args: RegRange) -> ResultOf<Value> {
        let error = self.arg_or_undefined(args, 0)?;
        let code = self.arg_or_undefined(args, 1)?;
        let (Value::Object(id), Value::Str(code)) = (&error, &code) else {
            return Err(InterpreterError::InternalError {
                details: "a module of the engine gave no error or no code".to_string(),
            });
        };
        self.show_error_code(*id, code.as_ref())?;
        Ok(error)
    }

    /// `X.prototype` of Node's class for `code`: a `toString` between the error
    /// and the prototype of its public class.
    pub(super) fn node_error_prototype(&mut self, class: &str, code: &str) -> ResultOf<ObjectId> {
        let key = format!("{PROTOTYPES}{class} {code}");
        if let Some(existing) = self.builtin_prototypes.get(&key) {
            return Ok(*existing);
        }
        let parent = self.ensure_builtin_prototype(class)?;
        let prototype = self.alloc_object_with_prototype(Some(parent))?;
        let method = RuntimePropertyKey::from("toString");
        let to_string = Value::BuiltinFunction(BuiltinFunction {
            module_specifier: code.to_string().into(),
            ..BuiltinFunction::new_kind(BuiltinFunctionKind::NodeErrorToString)
        });
        self.set_object_runtime_property(prototype, method.clone(), to_string)?;
        self.set_own_property_attributes(prototype, &method, NON_ENUMERABLE_DATA_ATTRIBUTES)?;
        self.mutate_builtin_prototypes(|prototypes| {
            prototypes.insert(key, prototype);
        });
        Ok(prototype)
    }

    /// The code in the `toString` of an error that shows one.
    pub(super) fn shown_error_code(&self, error: ObjectId) -> Option<&str> {
        match self.chain_data_property(error, "toString")? {
            Value::BuiltinFunction(method)
                if method.kind == BuiltinFunctionKind::NodeErrorToString =>
            {
                Some(&method.module_specifier)
            }
            _ => None,
        }
    }

    /// `${error.name} [${code}]: ${error.message}`, with the error's own `code`
    /// if none is given.
    pub(super) fn node_error_text(
        &mut self,
        module: &Ir3Module,
        error: &Value,
        code: Option<&str>,
    ) -> ResultOf<Value> {
        // Getters and conversion hooks run while native locals hold the parts.
        self.gc_nested_request = None;
        let observation = self.begin_property_observation([])?;
        let mut retained_bytes = 0;
        let mut output = StringOutputBuffer::default();
        let outcome = (|| {
            self.json_charge_work()?;
            for (before, key) in [("", "name"), (" [", "code"), ("]: ", "message")] {
                let text = match code {
                    Some(code) if key == "code" => JsString::from(code),
                    _ => {
                        let value = self.get_v(module, error, &RuntimePropertyKey::from(key))?;
                        self.observe_scoped_callback_result()?;
                        self.conversion_to_string(Some(module), value)?
                    }
                };
                self.check_string_limit(text.len())?;
                let bytes = Self::estimate_js_string_bytes(&text);
                self.json_reserve_temporary(bytes)?;
                retained_bytes += bytes;
                output.push_text(self, before)?;
                output.push(self, &text)?;
            }
            output.finish(self).map(Value::Str)
        })();
        output.release(self);
        self.json_release_temporary(retained_bytes);
        self.finish_property_read_observation(observation, outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "node-errors")
    }

    fn object(error: &Value) -> ObjectId {
        let Value::Object(id) = error else {
            panic!("an error object");
        };
        *id
    }

    #[test]
    fn a_shown_code_has_one_prototype_and_other_codes_have_none() {
        let mut core = core();
        let mut make = |name: &str, code: &str| {
            let error = core
                .construct_node_error(name, code, "text".to_string())
                .unwrap();
            let id = object(&error);
            assert_eq!(core.shown_error_code(id), Some(code));
            core.heap[id.0 as usize].prototype
        };
        let first = make("TypeError", "ERR_INVALID_ARG_TYPE");
        assert_eq!(make("TypeError", "ERR_INVALID_ARG_TYPE"), first);
        assert_ne!(make("RangeError", "ERR_OUT_OF_RANGE"), first);

        let native = core
            .construct_native_node_error("TypeError", "ERR_INVALID_URL", "Invalid URL")
            .unwrap();
        let native = object(&native);
        let plain = core.ensure_builtin_prototype("TypeError").unwrap();
        assert_eq!(core.shown_error_code(native), None);
        assert_eq!(core.heap[native.0 as usize].prototype, Some(plain));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    /// A refused operation gives its objects back. The prototype that its error
    /// needed is one of them and must not stay registered.
    #[test]
    fn a_prototype_that_was_given_back_is_made_again() {
        let mut core = core();
        core.ensure_builtin_prototype("TypeError").unwrap();
        let (length, bytes) = (core.heap.len(), core.estimated_memory_bytes);
        let make = |core: &mut InterpreterCore| {
            let made =
                core.construct_node_error("TypeError", "ERR_INVALID_ARG_TYPE", "text".to_string());
            object(&made.unwrap())
        };
        make(&mut core);
        core.rollback_heap_and_new_prototypes(length, bytes);
        assert_eq!(core.recompute_estimated_memory_bytes(), bytes);
        // Something else takes the place of the prototype.
        core.alloc_object_with_prototype(None).unwrap();

        let error = make(&mut core);
        assert_eq!(core.shown_error_code(error), Some("ERR_INVALID_ARG_TYPE"));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}
