//! RegExp.prototype[@@match], [@@search], [@@replace] and [@@split] as
//! ES2024 22.2.6 specifies them, for a receiver whose reads are observable
//! (bd-9vouw.257).
//!
//! The engine's matcher answers these directly for a pristine RegExp
//! ([`InterpreterCore::regexp_is_pristine`]): every read the algorithms
//! make of it answers what the matcher assumes, so the result is the same.
//! Any other receiver (a user `exec`, own, inherited or a subclass method;
//! an own or prototype override of `flags` or a flag getter; a non-number
//! `lastIndex`; a subclass instance; a plain object) takes the algorithms
//! here, which read what the specification reads, in its order: RegExpExec,
//! `flags`, `lastIndex` gets and sets, and each exec result's `length`,
//! `0`, `index`, captures and `groups`. String.prototype.match, search,
//! replace and split reach them too, through the receiver's builtin
//! @@method.
//!
//! @@matchAll constructs its matcher through @@species with the observable
//! flags and copies `lastIndex` (ES2024 22.2.6.9); its RegExpStringIterator
//! runs one RegExpExec per `next` (bd-9vouw.498).
//!
//! `lastIndex` writes use the same ordinary-property backing and Proxy
//! machinery as Reflect.set, including callable and exotic receivers. The
//! original receiver remains observable to accessors and Proxy traps.

use super::*;

/// The %RegExp.prototype% names the algorithms read. A stored own property
/// of one of these names (a guest assignment or definition) overrides the
/// intrinsic, which is served virtually.
const PROTOCOL_PROTOTYPE_NAMES: [&str; 12] = [
    "exec",
    "flags",
    "global",
    "unicode",
    "unicodeSets",
    "sticky",
    "hasIndices",
    "ignoreCase",
    "multiline",
    "dotAll",
    "source",
    "constructor",
];

/// Inputs to ES2024 `GetSubstitution`, bundled to keep helper arity compact.
struct ProtocolSubstitutionContext<'a> {
    matched: &'a [u16],
    string: &'a [u16],
    position: usize,
    captures: &'a [Option<Vec<u16>>],
    named_captures: Option<&'a Value>,
    template: &'a [u16],
}

impl InterpreterCore {
    /// Whether the matcher may answer for `receiver`: a RegExp whose only
    /// own property is a writable numeric `lastIndex`, whose prototype is
    /// the intrinsic %RegExp.prototype% with no stored override of a name the
    /// algorithms read.
    pub(super) fn regexp_is_pristine(&self, receiver: &Value) -> bool {
        let Value::Object(id) = receiver else {
            return false;
        };
        let Some(object) = self.heap.get(id.0 as usize) else {
            return false;
        };
        if object.brand() != Some("RegExp") || object.regexp().is_none() {
            return false;
        }
        // The search matcher skips the reset/restore writes. They are only
        // unobservable when lastIndex is writable; the generic algorithm
        // preserves the required TypeErrors for read-only properties.
        let last_index_writable = object
            .own_property_attributes(&RuntimePropertyKey::String(JsString::from("lastIndex")))
            .writable;
        if !last_index_writable
            || !matches!(
                object.properties.get("lastIndex"),
                None | Some(Value::Int(_) | Value::Float(_))
            )
            || object
                .properties
                .keys()
                .any(|key| key.as_str() != "lastIndex")
            || object.contains_own_runtime_property(&RuntimePropertyKey::Symbol(
                WellKnownSymbol::Match.id(),
            ))
        {
            return false;
        }
        let Some(prototype) = self.builtin_prototypes.get("RegExp").copied() else {
            return false;
        };
        object.prototype == Some(prototype)
            && self
                .heap
                .get(prototype.0 as usize)
                .is_some_and(|prototype| {
                    prototype.deleted_virtual_keys_is_empty()
                        && !prototype.contains_own_runtime_property(&RuntimePropertyKey::Symbol(
                            WellKnownSymbol::Match.id(),
                        ))
                        && PROTOCOL_PROTOTYPE_NAMES
                            .iter()
                            .all(|name| prototype.properties.get(name).is_none())
                })
    }

    /// Split and matchAll construct a new matcher through SpeciesConstructor.
    /// A pristine instance does not prove that the realm's RegExp constructor
    /// still supplies its intrinsic species. Inspect the own descriptor without
    /// invoking guest code: overridden or inherited getters must run only in
    /// the specification algorithm, after ToString of the input.
    pub(super) fn regexp_has_intrinsic_species(&self, module: &Ir3Module) -> bool {
        let intrinsic = BuiltinFunction::standard_constructor("RegExp");
        let constructor = Value::BuiltinFunction(intrinsic.clone());
        let backing = match self.function_own_property_object(module, &constructor) {
            Ok(None) => return true,
            Ok(Some(backing)) => backing,
            Err(_) => return false,
        };
        let Some(object) = self.heap.get(backing.0 as usize) else {
            return false;
        };
        // Even a descriptor with unchanged identity may carry confidential
        // provenance. Let the ordinary property read observe that metadata.
        if !object.property_labels_is_empty()
            || self
                .object_mutation_labels
                .get(&backing)
                .is_some_and(|label| *label != Label::Public)
        {
            return false;
        }
        match object
            .properties
            .baseline_symbol_property(core_symbol_id(WellKnownSymbol::Species.id()))
        {
            Some(BaselineSymbolProperty::Accessor {
                get: Some(Value::BuiltinFunction(getter)),
                ..
            }) => {
                *getter
                    == BuiltinFunction::prototype_getter(
                        "RegExp",
                        prototype_getters::SPECIES_GETTER_KEY,
                    )
            }
            Some(BaselineSymbolProperty::Data(Value::Undefined | Value::Null)) => true,
            Some(BaselineSymbolProperty::Data(Value::BuiltinFunction(species))) => {
                *species == intrinsic
            }
            // Deletion can expose a getter on Function.prototype or a custom
            // prototype. Do not walk or call it speculatively in a fast guard.
            _ => false,
        }
    }

    /// RegExp.prototype[@@match / @@search / @@replace / @@split] for a
    /// receiver that is not pristine, with `string` not yet converted,
    /// `extra` the method's second argument (replaceValue, limit) and
    /// `label` the join of the arguments' labels, which every guest call
    /// receives and the result carries. `None` for any other method.
    pub(super) fn regexp_symbol_method_generic(
        &mut self,
        module: &Ir3Module,
        method: &str,
        rx: &Value,
        string: Value,
        extra: Value,
        label: &Label,
    ) -> Result<Option<Value>, InterpreterError> {
        if !matches!(
            method,
            "@@match" | "@@matchAll" | "@@search" | "@@replace" | "@@split"
        ) {
            return Ok(None);
        }
        if !rx.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: format!("object receiver for RegExp.prototype[{method}]"),
                got: rx.type_name().to_string(),
            });
        }
        // Guest code runs below while native locals hold values: no
        // collection until this returns.
        self.gc_nested_request = None;
        let mut observed = label.clone();
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        self.observe_pending_protocol_label(&mut observed);
        self.observe_object_protocol_label(rx, &mut observed);
        let input = self.protocol_to_string_observed(module, string, &mut observed)?;
        let result = match method {
            "@@match" => self.regexp_symbol_match_generic(module, rx, &input, &mut observed)?,
            "@@search" => self.regexp_symbol_search_generic(module, rx, &input, &mut observed)?,
            "@@replace" => {
                self.regexp_symbol_replace_generic(module, rx, &input, extra, &mut observed)?
            }
            "@@matchAll" => {
                self.regexp_symbol_match_all_generic(module, rx, &input, &mut observed)?
            }
            _ => self.regexp_symbol_split_generic(module, rx, &input, extra, &mut observed)?,
        };
        self.observe_pending_protocol_label(&mut observed);
        self.replace_pending_hostcall_result_label(Some(observed))?;
        Ok(Some(result))
    }

    /// ES2020 7.2.8 IsRegExp(argument) (bd-9vouw.283): an object's @@match,
    /// when not undefined, decides by ToBoolean (a getter runs and may
    /// throw); otherwise whether it is a RegExp.
    pub(super) fn is_regexp_observable(
        &mut self,
        module: &Ir3Module,
        value: &Value,
    ) -> Result<bool, InterpreterError> {
        if !value.is_object_like() {
            return Ok(false);
        }
        self.gc_nested_request = None;
        let mut observed = Label::Public;
        self.observe_pending_protocol_label(&mut observed);
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::Match.id());
        let matcher = self.protocol_get_runtime_key_observed(module, value, &key, &mut observed)?;
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        if !matches!(matcher, Value::Undefined) {
            return Ok(matcher.is_truthy());
        }
        Ok(self.regexp_source_flags_from_value(value).is_some())
    }

    /// String.prototype.includes / startsWith / endsWith step 4 (ES2020
    /// 21.1.3.7, 21.1.3.20, 21.1.3.6): a search string that IsRegExp is a
    /// TypeError (bd-9vouw.283); it was converted to its source text.
    pub(super) fn string_search_rejects_regexp(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        method: &str,
    ) -> Result<(), InterpreterError> {
        let Some(search) = self.builtin_arg(args, 0)? else {
            return Ok(());
        };
        if self.is_regexp_observable(module, &search)? {
            return Err(InterpreterError::TypeError {
                expected: format!("a search string for String.prototype.{method}"),
                got: "RegExp".to_string(),
            });
        }
        Ok(())
    }

    /// String.prototype.replaceAll / matchAll step 2 (ES2021 22.1.3.19,
    /// ES2020 21.1.3.12) for an argument that IsRegExp and is not a
    /// pristine RegExp: ToString(Get(regexp, "flags")) must contain "g"
    /// (undefined or null flags are a TypeError). IsRegExp asks @@match
    /// first (bd-9vouw.283), so an object with a true @@match is checked
    /// and a RegExp with a false one is not. A pristine RegExp's flags are
    /// checked from its slot by the matcher path.
    pub(super) fn string_global_regexp_observable_flags_check(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        args: RegRange,
        method: &str,
    ) -> Result<(), InterpreterError> {
        if matches!(receiver, Value::Undefined | Value::Null) {
            return Ok(());
        }
        let Some(search) = self.builtin_arg(args, 0)? else {
            return Ok(());
        };
        // A pristine RegExp's flags are its slot, read with no observable
        // step; the non-global TypeError must still precede ToString(this)
        // (a throwing `this` toString ran first on the matcher path).
        // regexp_is_pristine also proves @@match is the intrinsic method:
        // IsRegExp must observe an own or inherited override before flags.
        if self.regexp_is_pristine(&search)
            && let Some((_, flags)) = self.regexp_source_flags_from_value(&search)
        {
            if !flags.contains('g') {
                return Err(InterpreterError::TypeError {
                    expected: format!("global RegExp for String.prototype.{method}"),
                    got: "non-global RegExp".to_string(),
                });
            }
            return Ok(());
        }
        if !search.is_object_like() || !self.is_regexp_observable(module, &search)? {
            return Ok(());
        }
        self.gc_nested_request = None;
        let mut observed = Label::Public;
        self.observe_pending_protocol_label(&mut observed);
        let flags = self.protocol_get_observed(module, &search, "flags", &mut observed)?;
        if matches!(flags, Value::Undefined | Value::Null) {
            if observed != Label::Public {
                self.replace_pending_hostcall_result_label(Some(observed))?;
            }
            return Err(InterpreterError::TypeError {
                expected: format!("RegExp flags for String.prototype.{method}"),
                got: flags.type_name().to_string(),
            });
        }
        let has_global = self
            .protocol_to_string_observed(module, flags, &mut observed)?
            .as_utf8_projection()
            .contains('g');
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        if !has_global {
            return Err(InterpreterError::TypeError {
                expected: format!("global RegExp for String.prototype.{method}"),
                got: "non-global RegExp".to_string(),
            });
        }
        Ok(())
    }

    fn observe_pending_protocol_label(&mut self, observed: &mut Label) {
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            *observed = observed.join(&pending);
        }
    }

    fn observe_object_protocol_label(&self, value: &Value, observed: &mut Label) {
        if let Value::Object(id) = value
            && let Some(mutation_label) = self.object_mutation_labels.get(id)
        {
            *observed = observed.join(mutation_label);
        }
    }

    fn protocol_get_runtime_key_observed(
        &mut self,
        module: &Ir3Module,
        object: &Value,
        key: &RuntimePropertyKey,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        self.observe_pending_protocol_label(observed);
        if let Value::Object(id) = object {
            *observed = observed.join(&self.runtime_property_label(*id, key));
        }
        let value = self.get_v(module, object, key)?;
        self.observe_pending_protocol_label(observed);
        Ok(value)
    }

    fn protocol_get_observed(
        &mut self,
        module: &Ir3Module,
        object: &Value,
        key: &str,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let prop_key = RuntimePropertyKey::String(JsString::from(key));
        self.protocol_get_runtime_key_observed(module, object, &prop_key, observed)
    }

    /// ES2020 7.1.12 ToString, running an object's conversion; a Symbol is
    /// a TypeError.
    fn protocol_to_string(
        &mut self,
        module: &Ir3Module,
        value: Value,
    ) -> Result<JsString, InterpreterError> {
        match self.object_to_string_primitive(Some(module), value)? {
            Value::Symbol(_) => Err(Self::symbol_to_string_error()),
            Value::Str(text) => Ok(text),
            other => Ok(JsString::from(self.value_to_string(&other))),
        }
    }

    fn protocol_to_string_observed(
        &mut self,
        module: &Ir3Module,
        value: Value,
        observed: &mut Label,
    ) -> Result<JsString, InterpreterError> {
        self.observe_pending_protocol_label(observed);
        let text = self.protocol_to_string(module, value)?;
        self.observe_pending_protocol_label(observed);
        Ok(text)
    }

    /// ES2020 7.1.5 ToIntegerOrInfinity, after ToNumber (an object's
    /// conversion runs; a Symbol or BigInt is a TypeError).
    fn protocol_to_integer(
        &mut self,
        module: &Ir3Module,
        value: Value,
    ) -> Result<f64, InterpreterError> {
        let primitive = self.object_to_number_primitive(Some(module), value)?;
        if matches!(primitive, Value::Symbol(_) | Value::BigInt(_)) {
            return Err(InterpreterError::TypeError {
                expected: "value convertible to a number".to_string(),
                got: primitive.type_name().to_string(),
            });
        }
        let number = Self::coerce_to_float(&primitive).unwrap_or(f64::NAN);
        Ok(if number.is_nan() { 0.0 } else { number.trunc() })
    }

    fn protocol_to_integer_observed(
        &mut self,
        module: &Ir3Module,
        value: Value,
        observed: &mut Label,
    ) -> Result<f64, InterpreterError> {
        self.observe_pending_protocol_label(observed);
        let number = self.protocol_to_integer(module, value)?;
        self.observe_pending_protocol_label(observed);
        Ok(number)
    }

    /// ES2020 7.1.20 ToLength.
    fn protocol_to_length_observed(
        &mut self,
        module: &Ir3Module,
        value: Value,
        observed: &mut Label,
    ) -> Result<f64, InterpreterError> {
        Ok(self
            .protocol_to_integer_observed(module, value, observed)?
            .clamp(0.0, MAX_SAFE_INTEGER as f64))
    }

    /// A number as a value: an integer that fits stays an Int.
    fn protocol_number(number: f64) -> Value {
        if number.fract() == 0.0 && number.abs() <= MAX_SAFE_INTEGER as f64 {
            Value::Int(number as i64)
        } else {
            Value::Float(Float64::new(number))
        }
    }

    /// Set(O, key, value, true) (ES2020 7.3.4): a failed set is a
    /// TypeError.
    fn protocol_set_observed(
        &mut self,
        module: &Ir3Module,
        object: &Value,
        key: &str,
        value: Value,
        observed: &mut Label,
    ) -> Result<(), InterpreterError> {
        self.observe_pending_protocol_label(observed);
        // Functions, promises, generators and iterators are objects too.
        // Resolve their ordinary storage without substituting that backing
        // object for the receiver seen by a setter or Proxy trap.
        let Some(id) = self.own_property_holder(Some(module), object, true)? else {
            return Err(InterpreterError::TypeError {
                expected: format!("an object whose {key} can be set"),
                got: object.type_name().to_string(),
            });
        };
        let prop_key = RuntimePropertyKey::String(JsString::from(key));
        let set = self.proxy_aware_set_runtime_property(
            Some(module),
            id,
            &prop_key,
            value,
            object.clone(),
            0,
        )?;
        self.observe_pending_protocol_label(observed);
        if !set {
            return Err(InterpreterError::TypeError {
                expected: format!("a writable {key}"),
                got: "a property that cannot be set".to_string(),
            });
        }
        if *observed != Label::Public {
            self.join_object_mutation_label(id, observed)?;
            if self
                .heap
                .get(id.0 as usize)
                .is_some_and(|stored| stored.contains_own_runtime_property(&prop_key))
            {
                self.set_own_runtime_property_label(id, &prop_key, observed)?;
            }
        }
        Ok(())
    }

    pub(super) fn alloc_protocol_array_with_label(
        &mut self,
        values: &[Value],
        label: &Label,
    ) -> Result<ObjectId, InterpreterError> {
        let array_id = self.alloc_array_from_values(values)?;
        if *label != Label::Public {
            self.join_object_mutation_label(array_id, label)?;
            let length_key = RuntimePropertyKey::String(JsString::from("length"));
            self.set_own_runtime_property_label(array_id, &length_key, label)?;
            for index in 0..values.len() {
                let key = RuntimePropertyKey::String(JsString::from(index.to_string()));
                self.set_own_runtime_property_label(array_id, &key, label)?;
            }
        }
        Ok(array_id)
    }

    /// ES2020 21.2.5.2.1 RegExpExec(R, S): a callable `exec` other than the
    /// intrinsic one runs (its result must be an object or null);
    /// otherwise R must be a RegExp and RegExpBuiltinExec runs.
    fn regexp_exec_generic(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        input: &JsString,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let exec = self.protocol_get_observed(module, rx, "exec", observed)?;
        let intrinsic = matches!(&exec, Value::BuiltinFunction(builtin)
            if builtin.kind == BuiltinFunctionKind::RegExpPrototypeExec);
        let subject = Value::Str(input.clone());
        if exec.is_callable() && !intrinsic {
            let result =
                self.regexp_call_user_exec(module, exec, rx, &subject, Some(observed.clone()))?;
            self.observe_pending_protocol_label(observed);
            return Ok(result);
        }
        let Some((_, flags)) = self.regexp_source_flags_from_value(rx) else {
            return Err(InterpreterError::TypeError {
                expected: "a RegExp, or an object with a callable exec".to_string(),
                got: rx.type_name().to_string(),
            });
        };
        self.observe_object_protocol_label(rx, observed);
        if flags.contains(['g', 'y']) {
            self.raise_for_kept_state(Some(module), observed)?;
        }
        if let Value::Object(rx_id) = rx {
            let last_index_key = RuntimePropertyKey::String(JsString::from("lastIndex"));
            *observed = observed.join(&self.runtime_property_label(*rx_id, &last_index_key));
        }
        let last_index = self.regexp_coerced_last_index(module, rx)?;
        self.observe_pending_protocol_label(observed);
        if *observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
        }
        let result = self.regexp_prototype_exec_from(rx.clone(), &subject, last_index)?;
        self.observe_pending_protocol_label(observed);
        Ok(result)
    }

    /// ES2024 22.2.7.3 AdvanceStringIndex.
    fn advance_string_index(units: &[u16], index: f64, unicode: bool) -> f64 {
        if !unicode || index + 1.0 >= units.len() as f64 {
            return index + 1.0;
        }
        let at = index as usize;
        let surrogate_pair = (0xD800..=0xDBFF).contains(&units[at])
            && units
                .get(at + 1)
                .is_some_and(|trail| (0xDC00..=0xDFFF).contains(trail));
        index + if surrogate_pair { 2.0 } else { 1.0 }
    }

    /// ToString(Get(rx, "flags")).
    fn regexp_protocol_flags(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        observed: &mut Label,
    ) -> Result<String, InterpreterError> {
        let flags = self.protocol_get_observed(module, rx, "flags", observed)?;
        Ok(self
            .protocol_to_string_observed(module, flags, observed)?
            .as_utf8_projection()
            .to_string())
    }

    /// When the matched string of a global match is empty, lastIndex moves
    /// past it (AdvanceStringIndex of ToLength(Get(rx, "lastIndex"))).
    fn regexp_protocol_step_past_empty(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        units: &[u16],
        full_unicode: bool,
        observed: &mut Label,
    ) -> Result<(), InterpreterError> {
        let last_index = self.protocol_get_observed(module, rx, "lastIndex", observed)?;
        let this_index = self.protocol_to_length_observed(module, last_index, observed)?;
        let next = Self::advance_string_index(units, this_index, full_unicode);
        self.protocol_set_observed(
            module,
            rx,
            "lastIndex",
            Self::protocol_number(next),
            observed,
        )
    }

    /// ES2024 22.2.6.8 RegExp.prototype[@@match].
    fn regexp_symbol_match_generic(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        input: &JsString,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let flags = self.regexp_protocol_flags(module, rx, observed)?;
        if !flags.contains('g') {
            return self.regexp_exec_generic(module, rx, input, observed);
        }
        let full_unicode = flags.contains('u') || flags.contains('v');
        self.protocol_set_observed(module, rx, "lastIndex", Value::Int(0), observed)?;
        let units = input.code_units_vec();
        let mut matches = Vec::new();
        loop {
            // A guest exec decides when this ends; each step costs an
            // instruction of the run's budget.
            self.charge_property_copy_work()?;
            let result = self.regexp_exec_generic(module, rx, input, observed)?;
            if matches!(result, Value::Null) {
                if matches.is_empty() {
                    return Ok(Value::Null);
                }
                return Ok(Value::Object(
                    self.alloc_protocol_array_with_label(&matches, observed)?,
                ));
            }
            let matched = self.protocol_get_observed(module, &result, "0", observed)?;
            let matched = self.protocol_to_string_observed(module, matched, observed)?;
            let empty = matched.utf16_len() == 0;
            matches.push(Value::Str(matched));
            if empty {
                self.regexp_protocol_step_past_empty(module, rx, &units, full_unicode, observed)?;
            }
        }
    }

    /// ES2024 22.2.6.12 RegExp.prototype[@@search].
    fn regexp_symbol_search_generic(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        input: &JsString,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let previous = self.protocol_get_observed(module, rx, "lastIndex", observed)?;
        let positive_zero = |value: &Value| match value {
            Value::Int(0) => true,
            Value::Float(number) => number.0 == 0.0 && number.0.is_sign_positive(),
            _ => false,
        };
        if !positive_zero(&previous) {
            self.protocol_set_observed(module, rx, "lastIndex", Value::Int(0), observed)?;
        }
        let result = self.regexp_exec_generic(module, rx, input, observed)?;
        let current = self.protocol_get_observed(module, rx, "lastIndex", observed)?;
        if !Self::same_value(&current, &previous) {
            self.protocol_set_observed(module, rx, "lastIndex", previous, observed)?;
        }
        if matches!(result, Value::Null) {
            return Ok(Value::Int(-1));
        }
        self.protocol_get_observed(module, &result, "index", observed)
    }

    /// ES2024 22.2.6.11 RegExp.prototype[@@replace].
    fn regexp_symbol_replace_generic(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        input: &JsString,
        replace_value: Value,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let units = input.code_units_vec();
        let length = units.len();
        let functional = replace_value.is_callable();
        let template = if functional {
            Vec::new()
        } else {
            self.protocol_to_string_observed(module, replace_value.clone(), observed)?
                .code_units_vec()
        };
        let flags = self.regexp_protocol_flags(module, rx, observed)?;
        let global = flags.contains('g');
        let full_unicode = flags.contains('u') || flags.contains('v');
        if global {
            self.protocol_set_observed(module, rx, "lastIndex", Value::Int(0), observed)?;
        }
        let mut results = Vec::new();
        loop {
            self.charge_property_copy_work()?;
            let result = self.regexp_exec_generic(module, rx, input, observed)?;
            if matches!(result, Value::Null) {
                break;
            }
            results.push(result.clone());
            if !global {
                break;
            }
            let matched = self.protocol_get_observed(module, &result, "0", observed)?;
            if self
                .protocol_to_string_observed(module, matched, observed)?
                .utf16_len()
                == 0
            {
                self.regexp_protocol_step_past_empty(module, rx, &units, full_unicode, observed)?;
            }
        }

        let mut accumulated = Vec::<u16>::new();
        let mut next_source_position = 0usize;
        for result in results {
            let result_length = self.protocol_get_observed(module, &result, "length", observed)?;
            let result_length =
                self.protocol_to_length_observed(module, result_length, observed)?;
            let capture_count = (result_length - 1.0).max(0.0);
            let matched = self.protocol_get_observed(module, &result, "0", observed)?;
            let matched = self
                .protocol_to_string_observed(module, matched, observed)?
                .code_units_vec();
            let position = self.protocol_get_observed(module, &result, "index", observed)?;
            let position = self
                .protocol_to_integer_observed(module, position, observed)?
                .clamp(0.0, length as f64) as usize;
            let mut captures = Vec::<Option<Vec<u16>>>::new();
            let mut index = 1.0;
            while index <= capture_count {
                self.charge_property_copy_work()?;
                let capture = self.protocol_get_observed(
                    module,
                    &result,
                    &(index as u64).to_string(),
                    observed,
                )?;
                captures.push(if matches!(capture, Value::Undefined) {
                    None
                } else {
                    Some(
                        self.protocol_to_string_observed(module, capture, observed)?
                            .code_units_vec(),
                    )
                });
                index += 1.0;
            }
            let named_captures = self.protocol_get_observed(module, &result, "groups", observed)?;
            let replacement = if functional {
                let mut arguments = vec![Value::Str(JsString::from_code_units(&matched))];
                arguments.extend(captures.iter().map(|capture| {
                    capture.as_ref().map_or(Value::Undefined, |units| {
                        Value::Str(JsString::from_code_units(units))
                    })
                }));
                arguments.push(Self::protocol_number(position as f64));
                arguments.push(Value::Str(input.clone()));
                if !matches!(named_captures, Value::Undefined) {
                    arguments.push(named_captures);
                }
                let (value, result_label) = self.invoke_inline_method_call_with_argument_label(
                    Some(module),
                    replace_value.clone(),
                    Value::Undefined,
                    arguments,
                    Some(observed.clone()),
                )?;
                *observed = observed.join(&result_label);
                self.observe_pending_protocol_label(observed);
                self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
                self.observe_scoped_callback_result()?;
                self.protocol_to_string_observed(module, value, observed)?
                    .code_units_vec()
            } else {
                // ES2020 21.2.5.8 step 14.l.i.1: ToObject(namedCaptures):
                // null is a TypeError; primitives box into their wrapper object
                // so string own properties (`length`, indices) and strict-mode
                // prototype getters observe an object receiver.
                let named = match named_captures {
                    Value::Undefined => None,
                    Value::Null => {
                        return Err(InterpreterError::TypeError {
                            expected: "object or undefined exec result groups".to_string(),
                            got: "null".to_string(),
                        });
                    }
                    other if !other.is_object_like() => {
                        Some(Value::Object(self.alloc_primitive_wrapper(other)?))
                    }
                    other => Some(other),
                };
                self.protocol_get_substitution(
                    module,
                    &ProtocolSubstitutionContext {
                        matched: &matched,
                        string: &units,
                        position,
                        captures: &captures,
                        named_captures: named.as_ref(),
                        template: &template,
                    },
                    observed,
                )?
            };
            if position >= next_source_position {
                accumulated.extend_from_slice(&units[next_source_position..position]);
                accumulated.extend_from_slice(&replacement);
                self.check_string_limit(accumulated.len())?;
                next_source_position = position + matched.len();
            }
        }
        if next_source_position < length {
            accumulated.extend_from_slice(&units[next_source_position..]);
            self.check_string_limit(accumulated.len())?;
        }
        Ok(Value::Str(JsString::from_code_units(&accumulated)))
    }

    /// ES2024 22.1.3.19.1 GetSubstitution over UTF-16, with `$<name>` read
    /// from a groups object through [[Get]] and ToString.
    fn protocol_get_substitution(
        &mut self,
        module: &Ir3Module,
        ctx: &ProtocolSubstitutionContext<'_>,
        observed: &mut Label,
    ) -> Result<Vec<u16>, InterpreterError> {
        const DOLLAR: u16 = b'$' as u16;
        let is_digit = |unit: u16| (u16::from(b'0')..=u16::from(b'9')).contains(&unit);
        let tail = (ctx.position + ctx.matched.len()).min(ctx.string.len());
        let capture_count = ctx.captures.len();
        let mut result = Vec::with_capacity(ctx.template.len());
        let mut at = 0usize;
        while at < ctx.template.len() {
            // A template can expand far beyond its own length (`$'`
            // repeated), so the expansion is bounded while it is built.
            self.check_string_limit(result.len())?;
            let unit = ctx.template[at];
            let Some(&next) = ctx.template.get(at + 1).filter(|_| unit == DOLLAR) else {
                result.push(unit);
                at += 1;
                continue;
            };
            match next {
                n if n == DOLLAR => {
                    result.push(DOLLAR);
                    at += 2;
                }
                n if n == u16::from(b'&') => {
                    result.extend_from_slice(ctx.matched);
                    at += 2;
                }
                n if n == u16::from(b'`') => {
                    result.extend_from_slice(&ctx.string[..ctx.position.min(ctx.string.len())]);
                    at += 2;
                }
                n if n == u16::from(b'\'') => {
                    result.extend_from_slice(&ctx.string[tail..]);
                    at += 2;
                }
                n if is_digit(n) => {
                    let first = usize::from(n - u16::from(b'0'));
                    let two_digit = ctx
                        .template
                        .get(at + 2)
                        .copied()
                        .filter(|unit| is_digit(*unit))
                        .map(|unit| first * 10 + usize::from(unit - u16::from(b'0')))
                        .filter(|index| *index <= capture_count);
                    let (index, digits) = match two_digit {
                        Some(index) => (index, 2),
                        None => (first, 1),
                    };
                    if (1..=capture_count).contains(&index) {
                        if let Some(capture) = &ctx.captures[index - 1] {
                            result.extend_from_slice(capture);
                        }
                    } else {
                        result.extend_from_slice(&ctx.template[at..at + 1 + digits]);
                    }
                    at += 1 + digits;
                }
                n if n == u16::from(b'<') => {
                    let Some(groups) = ctx.named_captures else {
                        result.extend_from_slice(&ctx.template[at..at + 2]);
                        at += 2;
                        continue;
                    };
                    let Some(close) = ctx.template[at + 2..]
                        .iter()
                        .position(|unit| *unit == u16::from(b'>'))
                    else {
                        result.extend_from_slice(&ctx.template[at..at + 2]);
                        at += 2;
                        continue;
                    };
                    let name = JsString::from_code_units(&ctx.template[at + 2..at + 2 + close]);
                    let prop_key = RuntimePropertyKey::String(name);
                    let capture = self
                        .protocol_get_runtime_key_observed(module, groups, &prop_key, observed)?;
                    if !matches!(capture, Value::Undefined) {
                        result.extend(
                            self.protocol_to_string_observed(module, capture, observed)?
                                .code_units_vec(),
                        );
                    }
                    at += 3 + close;
                }
                _ => {
                    result.push(DOLLAR);
                    at += 1;
                }
            }
        }
        Ok(result)
    }

    /// SpeciesConstructor(rx, %RegExp%) (ES2020 7.3.20).
    fn regexp_species_constructor(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let intrinsic = Value::BuiltinFunction(BuiltinFunction::standard_constructor("RegExp"));
        let constructor = self.protocol_get_observed(module, rx, "constructor", observed)?;
        if matches!(constructor, Value::Undefined) {
            return Ok(intrinsic);
        }
        if !constructor.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object or undefined RegExp constructor".to_string(),
                got: constructor.type_name().to_string(),
            });
        }
        self.observe_pending_protocol_label(observed);
        let species = self.species_of_constructor(module, &constructor)?;
        self.observe_pending_protocol_label(observed);
        match species {
            Value::Undefined | Value::Null => Ok(intrinsic),
            species if self.is_constructible_value(&species) => Ok(species),
            other => Err(InterpreterError::TypeError {
                expected: "constructor @@species for a RegExp".to_string(),
                got: other.type_name().to_string(),
            }),
        }
    }

    /// Construct(species, « rx, flags »): the matcher or splitter, with the
    /// arguments' label.
    fn regexp_construct_matcher(
        &mut self,
        module: &Ir3Module,
        species: Value,
        rx: &Value,
        flags: String,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let (matcher, matcher_label) = self.invoke_inline_construct_with_labels(
            Some(module),
            species,
            vec![rx.clone(), Value::str(flags)],
            Some(IsolatedCallLabels {
                receiver: Label::Public,
                arguments: IsolatedArgumentLabels::Uniform(observed.clone()),
            }),
            None,
        )?;
        *observed = observed.join(&matcher_label);
        self.observe_pending_protocol_label(observed);
        self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
        self.observe_scoped_callback_result()?;
        Ok(matcher)
    }

    /// ES2024 22.2.6.9 RegExp.prototype[@@matchAll]. The iterator runs
    /// RegExpExec when `next` is called (22.2.9.2.1): the matches were all
    /// collected here, so a guest `exec` ran, and threw, at the @@matchAll
    /// call, and the iterator was an Array Iterator (bd-9vouw.498).
    fn regexp_symbol_match_all_generic(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        input: &JsString,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let species = self.regexp_species_constructor(module, rx, observed)?;
        let flags = self.regexp_protocol_flags(module, rx, observed)?;
        let global = flags.contains('g');
        let full_unicode = flags.contains('u') || flags.contains('v');
        let matcher = self.regexp_construct_matcher(module, species, rx, flags, observed)?;
        let last_index = self.protocol_get_observed(module, rx, "lastIndex", observed)?;
        let last_index = self.protocol_to_length_observed(module, last_index, observed)?;
        self.protocol_set_observed(
            module,
            &matcher,
            "lastIndex",
            Self::protocol_number(last_index),
            observed,
        )?;
        self.create_regexp_string_iterator(matcher, input.clone(), global, full_unicode, observed)
    }

    /// One step of %RegExpStringIteratorPrototype%.next (ES2024 22.2.9.2.1)
    /// for a matcher whose reads are observable: RegExpExec, then, for a
    /// global matcher, ToString(Get(match, "0")) and past an empty match the
    /// `lastIndex` Get, ToLength and Set. `None` once RegExpExec finds no
    /// match. `label` is the matchAll arguments' label, which a guest call
    /// receives and the result carries (bd-9vouw.498).
    pub(super) fn regexp_string_iterator_step_generic(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        input: &JsString,
        global: bool,
        full_unicode: bool,
        label: &Label,
    ) -> Result<Option<Value>, InterpreterError> {
        // Guest code runs below while native locals hold values: no
        // collection until this returns.
        self.gc_nested_request = None;
        let mut observed = label.clone();
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        self.observe_pending_protocol_label(&mut observed);
        self.observe_object_protocol_label(rx, &mut observed);
        let result = self.regexp_exec_generic(module, rx, input, &mut observed)?;
        if !matches!(result, Value::Null) && global {
            let matched = self.protocol_get_observed(module, &result, "0", &mut observed)?;
            if self
                .protocol_to_string_observed(module, matched, &mut observed)?
                .utf16_len()
                == 0
            {
                let last_index =
                    self.protocol_get_observed(module, rx, "lastIndex", &mut observed)?;
                let this_index =
                    self.protocol_to_length_observed(module, last_index, &mut observed)?;
                // AdvanceStringIndex by code unit lookups: the subject's
                // whole code-unit vector per empty match would make a run
                // of empty matches quadratic.
                let surrogate_pair = full_unicode
                    && this_index + 1.0 < input.utf16_len() as f64
                    && input
                        .code_unit_at(this_index as usize)
                        .is_some_and(|unit| (0xD800..=0xDBFF).contains(&unit))
                    && input
                        .code_unit_at(this_index as usize + 1)
                        .is_some_and(|unit| (0xDC00..=0xDFFF).contains(&unit));
                let next = this_index + if surrogate_pair { 2.0 } else { 1.0 };
                self.protocol_set_observed(
                    module,
                    rx,
                    "lastIndex",
                    Self::protocol_number(next),
                    &mut observed,
                )?;
            }
        }
        self.observe_pending_protocol_label(&mut observed);
        if observed != Label::Public
            && let Value::Object(result_id) = result
        {
            self.join_object_mutation_label(result_id, &observed)?;
        }
        self.replace_pending_hostcall_result_label(Some(observed))?;
        Ok((!matches!(result, Value::Null)).then_some(result))
    }

    /// Whether `%RegExp.prototype%` is unmodified for `Invoke(rx, symbol, « S »)`
    /// on a freshly created RegExp: either the prototype has not been
    /// materialized yet, or it has no deleted virtual keys, no own `symbol`
    /// (or `@@match`) override, no override of any `PROTOCOL_PROTOTYPE_NAMES`,
    /// and carries only Public IFC metadata.
    pub(super) fn regexp_prototype_is_pristine_for_symbol(&self, symbol: WellKnownSymbol) -> bool {
        let Some(prototype) = self.builtin_prototypes.get("RegExp").copied() else {
            return true;
        };
        let Some(prototype_obj) = self.heap.get(prototype.0 as usize) else {
            return false;
        };
        if !prototype_obj.deleted_virtual_keys_is_empty()
            || prototype_obj.contains_own_runtime_property(&RuntimePropertyKey::Symbol(symbol.id()))
            || prototype_obj.contains_own_runtime_property(&RuntimePropertyKey::Symbol(
                WellKnownSymbol::Match.id(),
            ))
            || PROTOCOL_PROTOTYPE_NAMES
                .iter()
                .any(|name| prototype_obj.properties.get(name).is_some())
        {
            return false;
        }
        prototype_obj.property_labels_is_empty()
            && self
                .object_mutation_labels
                .get(&prototype)
                .is_none_or(|label| *label == Label::Public)
    }

    /// ES2024 22.1.3.12 `String.prototype.matchAll` fallback for a pattern
    /// that supplied no `@@matchAll` (bd-9vouw.498).
    pub(super) fn string_match_all_created_regexp(
        &mut self,
        module: &Ir3Module,
        input: JsString,
        regexp: Value,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        self.string_created_regexp_symbol_call(
            module,
            input,
            regexp,
            WellKnownSymbol::MatchAll,
            label,
        )
    }

    /// ES2020 21.1.3.11 / 21.1.3.18 / ES2024 22.1.3.12 (`String.prototype.match`,
    /// `search`, `matchAll`) fallback for a pattern that supplied no `symbol`
    /// method (`undefined`, `null`, a primitive, or an object whose `symbol`
    /// property was `undefined` or `null`):
    /// `rx = RegExpCreate(regexp, flags)` (with `ToString(regexp)` or `""` for
    /// `undefined`), then `Invoke(rx, symbol, « S »)`.
    pub(super) fn string_created_regexp_symbol_call(
        &mut self,
        module: &Ir3Module,
        input: JsString,
        regexp: Value,
        symbol: WellKnownSymbol,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        let (flags, method_name, symbol_label) = match symbol {
            WellKnownSymbol::Match => ("", "@@match", "match"),
            WellKnownSymbol::Search => ("", "@@search", "search"),
            WellKnownSymbol::MatchAll => ("g", "@@matchAll", "matchAll"),
            _ => {
                return Err(InterpreterError::InternalError {
                    details: format!("unexpected created-RegExp symbol {}", symbol.name()),
                });
            }
        };
        // Guest code runs below while native locals hold values: no
        // collection until this returns.
        self.gc_nested_request = None;
        let mut observed = label.clone();
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        self.observe_pending_protocol_label(&mut observed);
        let source = match regexp {
            Value::Undefined => String::new(),
            other => {
                let text = self.protocol_to_string_observed(module, other, &mut observed)?;
                regexp_syntax::pattern_text(&text, flags)
            }
        };
        // Fast path: when %RegExp.prototype% is pristine, skip allocating a
        // transient RegExp object for `match`/`search` while preserving exact
        // `RegExpCreate` source compilation and IFC label propagation.
        if matches!(symbol, WellKnownSymbol::Match | WellKnownSymbol::Search)
            && self.regexp_prototype_is_pristine_for_symbol(symbol)
        {
            if observed != Label::Public {
                self.replace_pending_hostcall_result_label(Some(observed))?;
            }
            let source_value = Value::Str(JsString::from(source));
            return match symbol {
                WellKnownSymbol::Match => self.string_match_value(&input, &source_value),
                WellKnownSymbol::Search => self.string_search_value(&input, &source_value),
                _ => unreachable!(),
            };
        }
        let rx = self.alloc_regexp_object(source, flags.to_string())?;
        if observed != Label::Public {
            self.join_object_mutation_label(rx, &observed)?;
        }
        let rx_value = Value::Object(rx);
        let key = RuntimePropertyKey::Symbol(symbol.id());
        if !self.regexp_uses_builtin_symbol_method(rx, &key) {
            let method = self.prototype_chain_get_with_receiver_runtime(
                Some(module),
                rx,
                &key,
                rx_value.clone(),
            )?;
            self.observe_pending_protocol_label(&mut observed);
            match method {
                Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::RegExpSymbolMethod
                        && builtin.display_name() == method_name => {}
                method if method.is_callable() => {
                    let (result, result_label) = self
                        .invoke_inline_method_call_with_argument_label(
                            Some(module),
                            method,
                            rx_value,
                            vec![Value::Str(input)],
                            Some(observed.clone()),
                        )?;
                    self.replace_pending_hostcall_result_label(Some(observed.join(&result_label)))?;
                    return Ok(result);
                }
                other => {
                    return Err(InterpreterError::TypeError {
                        expected: format!("callable RegExp.prototype[Symbol.{symbol_label}]"),
                        got: other.type_name().to_string(),
                    });
                }
            }
        }
        if symbol == WellKnownSymbol::MatchAll
            && self.regexp_is_pristine(&rx_value)
            && self.regexp_has_intrinsic_species(module)
        {
            return self.string_match_all_value(&input, &rx_value, &observed);
        }
        self.regexp_symbol_method_generic(
            module,
            method_name,
            &rx_value,
            Value::Str(input),
            Value::Undefined,
            &observed,
        )?
        .ok_or_else(|| InterpreterError::InternalError {
            details: format!("{method_name} left the RegExp protocol"),
        })
    }

    /// ES2024 22.2.6.14 RegExp.prototype[@@split].
    fn regexp_symbol_split_generic(
        &mut self,
        module: &Ir3Module,
        rx: &Value,
        input: &JsString,
        limit: Value,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let species = self.regexp_species_constructor(module, rx, observed)?;
        let flags = self.regexp_protocol_flags(module, rx, observed)?;
        let unicode_matching = flags.contains('u') || flags.contains('v');
        let new_flags = if flags.contains('y') {
            flags
        } else {
            format!("{flags}y")
        };
        let splitter = self.regexp_construct_matcher(module, species, rx, new_flags, observed)?;
        // ToUint32(limit), 2^32 - 1 for undefined.
        let limit = if matches!(limit, Value::Undefined) {
            u64::from(u32::MAX)
        } else {
            let integer = self.protocol_to_integer_observed(module, limit, observed)?;
            if integer.is_finite() {
                integer.rem_euclid(4_294_967_296.0) as u64
            } else {
                0
            }
        };
        let mut parts = Vec::<Value>::new();
        if limit == 0 {
            return Ok(Value::Object(
                self.alloc_protocol_array_with_label(&parts, observed)?,
            ));
        }
        let units = input.code_units_vec();
        let size = units.len();
        if size == 0 {
            if matches!(
                self.regexp_exec_generic(module, &splitter, input, observed)?,
                Value::Null
            ) {
                parts.push(Value::Str(input.clone()));
            }
            return Ok(Value::Object(
                self.alloc_protocol_array_with_label(&parts, observed)?,
            ));
        }
        let mut start = 0usize;
        let mut at = start;
        while at < size {
            self.charge_property_copy_work()?;
            self.protocol_set_observed(
                module,
                &splitter,
                "lastIndex",
                Self::protocol_number(at as f64),
                observed,
            )?;
            let found = self.regexp_exec_generic(module, &splitter, input, observed)?;
            if matches!(found, Value::Null) {
                at = Self::advance_string_index(&units, at as f64, unicode_matching) as usize;
                continue;
            }
            let last_index =
                self.protocol_get_observed(module, &splitter, "lastIndex", observed)?;
            let end = self
                .protocol_to_length_observed(module, last_index, observed)?
                .min(size as f64) as usize;
            if end == start {
                at = Self::advance_string_index(&units, at as f64, unicode_matching) as usize;
                continue;
            }
            parts.push(Value::Str(JsString::from_code_units(&units[start..at])));
            if parts.len() as u64 == limit {
                return Ok(Value::Object(
                    self.alloc_protocol_array_with_label(&parts, observed)?,
                ));
            }
            start = end;
            let found_length = self.protocol_get_observed(module, &found, "length", observed)?;
            let capture_count =
                (self.protocol_to_length_observed(module, found_length, observed)? - 1.0).max(0.0);
            let mut index = 1.0;
            while index <= capture_count {
                self.charge_property_copy_work()?;
                parts.push(self.protocol_get_observed(
                    module,
                    &found,
                    &(index as u64).to_string(),
                    observed,
                )?);
                if parts.len() as u64 == limit {
                    return Ok(Value::Object(
                        self.alloc_protocol_array_with_label(&parts, observed)?,
                    ));
                }
                index += 1.0;
            }
            at = start;
        }
        parts.push(Value::Str(JsString::from_code_units(&units[start..size])));
        Ok(Value::Object(
            self.alloc_protocol_array_with_label(&parts, observed)?,
        ))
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

    #[test]
    fn symbol_replace_boxes_primitive_groups_via_to_object() {
        let source = r#"
            var r = /./;
            r.exec = function() { return { length: 1, 0: 'b', index: 1, groups: '123' }; };
            var t1 = r[Symbol.replace]('ab', '[$<length>]');
            Object.defineProperty(Number.prototype, 'kind', {
                configurable: true,
                get: function() { 'use strict'; return typeof this; }
            });
            r.exec = function() { return { length: 1, 0: 'b', index: 1, groups: 42 }; };
            var t2 = r[Symbol.replace]('ab', '[$<kind>]');
            delete Number.prototype.kind;
            var t3 = 'no-throw';
            r.exec = function() { return { length: 1, 0: 'b', index: 1, groups: null }; };
            try { r[Symbol.replace]('ab', '[$<x>]'); } catch (e) { t3 = e.name; }
            [t1, t2, t3].join('|');
        "#;
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "regexp-replace-groups.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "regexp-replace-groups.js"),
            &LoweringContext::new("regexp-trace", "regexp-decision", "regexp-policy"),
        )
        .expect("lower")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut interp = InterpreterCore::new(config, "regexp-replace-groups");
        let result = interp.execute(&module).expect("execute");
        assert_eq!(result.value, Value::str("a[3]|a[object]|TypeError"));
    }
}
