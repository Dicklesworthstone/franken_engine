//! The errors of Fetch, with the texts that Node gives them.

use super::policy::FetchOption;
use super::*;

/// What is made from a converted value, which the text of an error names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FetchOwner {
    Headers,
    Request,
    Response,
}

/// The text of a body that was read, or that a stream has given to a reader.
pub(super) const BODY_WAS_READ: &str = "Body is unusable: Body has already been read";

pub(super) fn fetch_type_error(text: impl Into<String>) -> InterpreterError {
    InterpreterError::type_error(text)
}

/// The method or getter was called on something else.
pub(super) fn illegal_invocation() -> InterpreterError {
    fetch_type_error("Illegal invocation")
}

/// A state that no program can bring about.
pub(super) fn fetch_state_error(details: &str) -> InterpreterError {
    InterpreterError::InternalError {
        details: format!("Fetch state: {details}"),
    }
}

/// Fewer arguments than `function` needs.
pub(super) fn check_argument_count(
    function: &str,
    required: u32,
    given: u32,
) -> Result<(), InterpreterError> {
    if given >= required {
        return Ok(());
    }
    let plural = if required == 1 { "" } else { "s" };
    let only = if given == 0 { "" } else { " only" };
    Err(fetch_type_error(format!(
        "{function}: {required} argument{plural} required, but{only} {given} found."
    )))
}

impl InterpreterCore {
    /// Node 22 names the values of a conversion in its own way.
    pub(super) fn names_fetch_values_as_node_22(&self) -> bool {
        self.config.node_builtins.major() < 24
    }

    /// How Node begins the text about a value that does not convert. Later
    /// releases print the name of a class that they do not pass on.
    pub(super) fn fetch_owner_name(&self, owner: FetchOwner) -> &'static str {
        match owner {
            FetchOwner::Headers if self.names_fetch_values_as_node_22() => "Headers contructor",
            FetchOwner::Headers => "Headers constructor",
            FetchOwner::Request if self.names_fetch_values_as_node_22() => "Request constructor",
            FetchOwner::Request | FetchOwner::Response => "undefined",
        }
    }

    /// How that text names the member `name` of the options, or the whole
    /// argument of `Headers`.
    pub(super) fn fetch_member_name(&self, owner: FetchOwner, name: &str) -> String {
        match owner {
            FetchOwner::Headers => "init".to_string(),
            FetchOwner::Request if self.names_fetch_values_as_node_22() => format!("init.{name}"),
            FetchOwner::Request | FetchOwner::Response => format!("undefined.{name}"),
        }
    }

    /// Refuse a symbol where a string is needed. `subject` tells which value
    /// it is; `kind` is the string type of Web IDL.
    pub(super) fn refuse_fetch_symbol(
        &self,
        value: &Value,
        kind: &str,
        subject: impl FnOnce(&Self) -> String,
    ) -> Result<(), InterpreterError> {
        if !matches!(value, Value::Symbol(_)) {
            return Ok(());
        }
        let kind = if self.names_fetch_values_as_node_22() {
            "DOMString"
        } else {
            kind
        };
        Err(fetch_type_error(format!(
            "{} is a symbol, which cannot be converted to a {kind}.",
            subject(self)
        )))
    }

    pub(super) fn refuse_fetch_member_symbol(
        &self,
        value: &Value,
        kind: &str,
        owner: FetchOwner,
        name: &str,
    ) -> Result<(), InterpreterError> {
        self.refuse_fetch_symbol(value, kind, |core| {
            format!(
                "{}: {}",
                core.fetch_owner_name(owner),
                core.fetch_member_name(owner, name)
            )
        })
    }

    /// Refuse a symbol among the headers of a record: the name `key`, or its
    /// `value`. Node 22 tells neither which name nor which value it is.
    pub(super) fn refuse_fetch_record_symbol(
        &mut self,
        module: &Ir3Module,
        owner: FetchOwner,
        key: &Value,
        value: Option<&Value>,
    ) -> Result<(), InterpreterError> {
        let checked = value.unwrap_or(key);
        if !matches!(checked, Value::Symbol(_)) {
            return Ok(());
        }
        let shown = self.fetch_shown(Some(module), key)?;
        let record = self.fetch_member_name(owner, "headers");
        let place = if self.names_fetch_values_as_node_22() {
            record
        } else if value.is_some() {
            format!("{record}[{shown}]")
        } else {
            format!("Key {shown} in {record}")
        };
        self.refuse_fetch_symbol(checked, "ByteString", |core| {
            format!("{}: {place}", core.fetch_owner_name(owner))
        })
    }

    /// The options of a request or an answer are an object, or left out.
    pub(super) fn check_fetch_dictionary(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        owner: FetchOwner,
    ) -> Result<(), InterpreterError> {
        if matches!(value, Value::Undefined | Value::Null) || value.is_object_like() {
            return Ok(());
        }
        let text = self.conversion_to_string(module, value.clone())?;
        Err(fetch_type_error(format!(
            "{}: Expected {} to be one of: Null, Undefined, Object.",
            self.fetch_owner_name(owner),
            text.as_utf8_projection()
        )))
    }

    /// A value that is none of the choices of `T`.
    pub(super) fn fetch_choice_error<T: FetchOption>(&self, text: &str) -> InterpreterError {
        let choices: Vec<_> = T::CHOICES.iter().map(|(name, _)| *name).collect();
        fetch_type_error(format!(
            "{}: {text} is not an accepted type. Expected one of {}.",
            self.fetch_owner_name(FetchOwner::Request),
            choices.join(", ")
        ))
    }

    /// `value` as Node shows it in the text about a wrong type.
    pub(super) fn fetch_shown(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<String, InterpreterError> {
        Ok(match value {
            Value::Str(text) => format!("\"{}\"", text.as_utf8_projection()),
            Value::BigInt(digits) => format!("{digits}n"),
            value if value.is_object_like() || matches!(value, Value::Symbol(_)) => {
                self.inspect_with_depth(module, value, 2)?
            }
            value => self
                .conversion_to_string(module, value.clone())?
                .as_utf8_projection()
                .to_string(),
        })
    }

    /// The member `signal` is not an `AbortSignal`.
    pub(super) fn fetch_signal_error(
        &mut self,
        module: Option<&Ir3Module>,
        signal: &Value,
    ) -> InterpreterError {
        if self.names_fetch_values_as_node_22() {
            return fetch_type_error(
                "Failed to construct 'Request': member signal is not of type AbortSignal.",
            );
        }
        match self.fetch_shown(module, signal) {
            Ok(shown) => fetch_type_error(format!(
                "RequestInit: Expected signal (\"{shown}\") to be an instance of AbortSignal."
            )),
            Err(error) => error,
        }
    }

    fn fetch_error_object(
        &mut self,
        name: &str,
        text: String,
    ) -> Result<ObjectId, InterpreterError> {
        let prototype = self.ensure_builtin_prototype(name)?;
        let error = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(error, name, text)?;
        Ok(error)
    }

    /// A `TypeError` whose `cause` tells what went wrong.
    fn throw_fetch_error_about(
        &mut self,
        text: String,
        cause: Result<Value, InterpreterError>,
    ) -> InterpreterError {
        let made = cause.and_then(|cause| {
            let error = self.fetch_error_object("TypeError", text)?;
            let label = self.json_parse_context_label()?;
            if label != Label::Public {
                if let Value::Object(cause) = &cause {
                    self.join_object_mutation_label(*cause, &label)?;
                }
                self.join_object_mutation_label(error, &label)?;
            }
            self.set_object_property(error, "cause".to_string(), cause)?;
            self.hide_internal_slots(error, &["cause"])?;
            Ok(Value::Object(error))
        });
        self.throw_made_error(made)
    }

    /// The error of a request that got no answer, for the reason `text`.
    pub(super) fn fetch_failed(&mut self, text: &str) -> InterpreterError {
        let cause = self
            .fetch_error_object("Error", text.to_string())
            .map(Value::Object);
        self.throw_fetch_error_about("fetch failed".to_string(), cause)
    }

    /// The error of a request that was sent on to something that is no URL.
    pub(super) fn fetch_failed_at_url(&mut self, input: &str, base: &str) -> InterpreterError {
        let cause = self.construct_invalid_url_error(input, Some(base));
        self.throw_fetch_error_about("fetch failed".to_string(), cause)
    }

    /// The error about `input`, which is not a URL.
    pub(super) fn fetch_url_error(&mut self, text: String, input: &str) -> InterpreterError {
        let cause = self.construct_invalid_url_error(input, None);
        self.throw_fetch_error_about(text, cause)
    }

    /// The error of `formData()`. Node 22 does not tell the reason.
    pub(super) fn fetch_form_data_error(&mut self, reason: &str) -> InterpreterError {
        const TEXT: &str = "Failed to parse body as FormData.";
        if self.names_fetch_values_as_node_22() {
            return fetch_type_error(TEXT);
        }
        let cause = self
            .fetch_error_object("TypeError", reason.to_string())
            .map(Value::Object);
        self.throw_fetch_error_about(TEXT.to_string(), cause)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_arguments_are_counted_as_in_node() {
        for (required, given, expected) in [
            (
                1,
                0,
                "Headers.get: 1 argument required, but 0 found.".to_string(),
            ),
            (
                2,
                0,
                "Headers.get: 2 arguments required, but 0 found.".to_string(),
            ),
            (
                2,
                1,
                "Headers.get: 2 arguments required, but only 1 found.".to_string(),
            ),
        ] {
            assert_eq!(
                check_argument_count("Headers.get", required, given),
                Err(InterpreterError::type_error(expected))
            );
        }
        assert_eq!(check_argument_count("Headers.get", 1, 1), Ok(()));
        assert_eq!(check_argument_count("Headers.get", 1, 3), Ok(()));
    }
}
