//! What a built-in method says when its `this` is not what it works on, as V8
//! has it: `Method Map.prototype.get called on incompatible receiver #<Object>`.

use super::super::*;

const REFLECT_APPLY: &str = "builtin:ReflectApply";

/// Array methods written in Torque name themselves; the others report the
/// failed conversion of their receiver.
const NAMED_ARRAY_METHODS: [&str; 13] = [
    "concat",
    "every",
    "filter",
    "find",
    "findIndex",
    "findLast",
    "findLastIndex",
    "forEach",
    "indexOf",
    "map",
    "reduce",
    "reduceRight",
    "some",
];

/// Typed array methods that name themselves.
const NAMED_TYPED_ARRAY_METHODS: [&str; 8] = [
    "at",
    "join",
    "slice",
    "sort",
    "subarray",
    "toLocaleString",
    "toReversed",
    "toSorted",
];

/// The method an engine error is about: `Map` and `get size`.
struct Refused<'a> {
    owner: &'a str,
    getter: bool,
    method: &'a str,
}

/// `Map.prototype.get` or `get Map.prototype.size`.
fn named_method(text: &str) -> Option<Refused<'_>> {
    let (getter, text) = match text.strip_prefix("get ") {
        Some(text) => (true, text),
        None => (false, text),
    };
    let (owner, method) = text.split_once(".prototype")?;
    Some(Refused {
        owner: owner.trim_matches('%'),
        getter,
        method: method.strip_prefix('.').unwrap_or(method),
    })
}

impl InterpreterCore {
    /// The message for an error about the receiver of the built-in method that
    /// the current instruction runs. `None` when it is about something else.
    pub(super) fn refused_receiver(
        &self,
        module: &Ir3Module,
        expected: &str,
        got: &str,
    ) -> Option<InterpreterError> {
        let called = self.called_method(module);
        let own_name = called.as_ref().map(|(builtin, _)| builtin.spec_name());
        let refused = if let Some((owner, method)) = expected.split_once(" receiver for ") {
            named_method(method).unwrap_or(Refused {
                owner,
                getter: false,
                method,
            })
        } else {
            let owner = match expected {
                "Boolean receiver (thisBooleanValue)" => "Boolean",
                "Function.prototype.toString receiver that is a function"
                | "callable Function.prototype receiver" => "Function",
                "RegExp receiver or callable exec for RegExp.prototype.test" => "RegExp",
                "WeakMap" | "WeakSet" => expected,
                "generator receiver" => "[Generator]",
                "object-coercible String.prototype receiver"
                | "object-coercible String.prototype.concat receiver" => "String",
                "BigInt receiver" | "Map receiver" | "Number receiver" | "Set receiver"
                | "String receiver" | "Symbol receiver" => expected.strip_suffix(" receiver")?,
                _ => return None,
            };
            let name = own_name?;
            // `[1].map(Map.prototype.keys)`: `map` is not what was refused.
            let own_owner = called
                .as_ref()
                .and_then(|(builtin, _)| builtin.spec_owner());
            if !owner.starts_with('[')
                && own_owner.is_some_and(|own| own.strip_suffix(".prototype") != Some(owner))
            {
                return None;
            }
            Refused {
                owner,
                getter: false,
                method: name.strip_prefix("get ").unwrap_or(name),
            }
        };
        let Refused {
            owner,
            getter,
            method,
        } = refused;
        // Only the receiver of this very method belongs in the message. One
        // that another built-in called has the type that was reported.
        let receiver = called
            .as_ref()
            .filter(|(builtin, _)| {
                let name = builtin.spec_name();
                let name = name.strip_prefix("get ").unwrap_or(name);
                name == method || method.starts_with(['[', ' '])
            })
            .map(|(_, receiver)| receiver);
        let shown = || match (receiver, got) {
            (Some(receiver), _) => self.value_in_message(Some(module), receiver),
            (None, "undefined" | "null") => got.to_string(),
            (None, _) => "#<Object>".to_string(),
        };
        let get = if getter { "get " } else { "" };
        let message = match owner {
            "Array" if NAMED_ARRAY_METHODS.contains(&method) => {
                format!("Array.prototype.{method} called on null or undefined")
            }
            "Array" | "Object" if matches!(got, "undefined" | "null") => {
                "Cannot convert undefined or null to object".to_string()
            }
            "String" if expected.starts_with("object-coercible ") => {
                let method = match method {
                    "trimStart" => "trimLeft",
                    "trimEnd" => "trimRight",
                    method => method,
                };
                if method.starts_with('[') {
                    format!("String.prototype{method} called on null or undefined")
                } else {
                    format!("String.prototype.{method} called on null or undefined")
                }
            }
            "Symbol" if method == "[Symbol.toPrimitive]" => {
                "Symbol.prototype [ @@toPrimitive ] requires that 'this' be a Symbol".to_string()
            }
            "Function" if matches!(method, "call" | "apply") => {
                let kind = match got {
                    "undefined" | "null" => got.to_string(),
                    "object" => "an object".to_string(),
                    kind => format!("a {kind}"),
                };
                format!(
                    "Function.prototype.{method} was called on {}, which is {kind} and not a function",
                    shown()
                )
            }
            "BigInt" | "Boolean" | "Function" | "Number" | "String" | "Symbol" => {
                format!("{owner}.prototype.{method} requires that 'this' be a {owner}")
            }
            "Date" if method == "[Symbol.toPrimitive]" => format!(
                "Method Date.prototype [ @@toPrimitive ] called on incompatible receiver {}",
                shown()
            ),
            "Date" if method == "valueOf" || (method.starts_with("get") && method != "getYear") => {
                "this is not a Date object.".to_string()
            }
            "RegExp" if getter && method == "flags" => format!(
                "RegExp.prototype.flags getter called on non-object {}",
                shown()
            ),
            "RegExp" if getter => {
                format!("RegExp.prototype.{method} getter called on non-RegExp object")
            }
            "RegExp" if expected.contains(" or callable exec ") => format!(
                "Method RegExp.prototype.exec called on incompatible receiver {}",
                shown()
            ),
            "RegExp" if method.starts_with("[@@") => format!(
                "Method RegExp.prototype.{} called on incompatible receiver {}",
                method.trim_matches(['[', ']']),
                shown()
            ),
            "TypedArray" if getter && method != "buffer" => format!(
                "Method get TypedArray.prototype.{method} called on incompatible receiver {}",
                shown()
            ),
            "TypedArray" if getter || NAMED_TYPED_ARRAY_METHODS.contains(&method) => format!(
                "Method {get}%TypedArray%.prototype.{method} called on incompatible receiver {}",
                shown()
            ),
            "TypedArray" => "this is not a typed array.".to_string(),
            // Classes of Node itself.
            "AbortSignal"
            | "Blob"
            | "Event"
            | "EventTarget"
            | "TextDecoder"
            | "URLSearchParams"
            | "branded URLSearchParams" => format!(
                "{}{}",
                node_errors::WRONG_THIS,
                owner.strip_prefix("branded ").unwrap_or(owner)
            ),
            "TextEncoder" if self.config.node_builtins.major() < 26 => {
                format!("{}{owner}", node_errors::WRONG_THIS)
            }
            "AbortController" | "TextEncoder" if getter => format!(
                "Cannot read private member #{method} from an object whose class did not declare it"
            ),
            "TextEncoder" => "Receiver must be an instance of class TextEncoder".to_string(),
            "Request" | "Response" => "Illegal invocation".to_string(),
            "ArrayBuffer"
            | "DataView"
            | "Error"
            | "FinalizationRegistry"
            | "Map"
            | "Promise"
            | "RegExp"
            | "Set"
            | "SharedArrayBuffer"
            | "WeakMap"
            | "WeakRef"
            | "WeakSet"
            | "Date"
            | "[Generator]" => {
                if owner == "Promise" && method == "finally" {
                    "Promise.prototype.finally called on non-object".to_string()
                } else {
                    format!(
                        "Method {get}{owner}.prototype.{method} called on incompatible receiver {}",
                        shown()
                    )
                }
            }
            _ => return None,
        };
        Some(InterpreterError::type_error(message))
    }

    /// The built-in function that the current instruction calls, also through
    /// `call`, `apply` or `Reflect.apply`, and its `this`.
    pub(super) fn called_method(&self, module: &Ir3Module) -> Option<(BuiltinFunction, Value)> {
        use Ir3Instruction as I;
        let argument = |args: &RegRange, at: u32| {
            if at < args.count {
                self.read_reg(args.start.checked_add(at)?).ok()
            } else {
                Some(Value::Undefined)
            }
        };
        let forwards = |callee: &Value| {
            matches!(callee, Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::StaticHostcall
                    && builtin.module_specifier.as_ref() == REFLECT_APPLY)
        };
        let Some(instruction) = module.instructions.get(self.ip) else {
            // Native code calls a function from a call site of its own, whose
            // frame starts with the receiver and the callee.
            let Value::BuiltinFunction(builtin) = self.read_reg(1).ok()? else {
                return None;
            };
            return Some((builtin, self.read_reg(0).ok()?));
        };
        let (callee, receiver) = match instruction {
            I::Call { callee, args, .. } => match self.read_reg(*callee).ok()? {
                callee if forwards(&callee) => (argument(args, 0)?, argument(args, 1)?),
                callee => (callee, Value::Undefined),
            },
            I::CallMethod {
                receiver,
                callee,
                args,
                ..
            } => {
                let receiver = self.read_reg(*receiver).ok()?;
                match self.read_reg(*callee).ok()? {
                    callee if forwards(&callee) => (argument(args, 0)?, argument(args, 1)?),
                    Value::BuiltinFunction(builtin)
                        if matches!(
                            builtin.kind,
                            BuiltinFunctionKind::FunctionPrototypeCall
                                | BuiltinFunctionKind::FunctionPrototypeApply
                        ) && receiver.is_callable() =>
                    {
                        (receiver, argument(args, 0)?)
                    }
                    callee => (callee, receiver),
                }
            }
            I::HostCall {
                capability, args, ..
            } if capability.0 == REFLECT_APPLY => (argument(args, 0)?, argument(args, 1)?),
            _ => return None,
        };
        let Value::BuiltinFunction(builtin) = callee else {
            return None;
        };
        Some((builtin, receiver))
    }
}
