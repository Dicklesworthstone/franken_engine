//! Built-in prototype accessors (bd-9vouw.129): `Map.prototype.size`,
//! `ArrayBuffer.prototype.byteLength`, `RegExp.prototype.flags`, ... are
//! accessor properties (ES2020 23.1.3.10, 24.1.4.1, 21.2.5.3, ...). The
//! engine serves the values from each instance, so `map.size` reads, but
//! `Object.getOwnPropertyDescriptor(Map.prototype, 'size')` was undefined.
//! Libraries read these getters to tell built-in types apart; object-inspect
//! takes `Object.getOwnPropertyDescriptor(Map.prototype, 'size').get` and
//! calls it on a candidate Map.
//!
//! Each accessor is described with a getter, a `PrototypeGetter` builtin
//! whose specifier names it (`"Map.size"`). The getter checks its receiver's
//! brand, throwing a TypeError as the spec's internal-slot checks do, and
//! reads the value from the instance.

use super::*;

/// (prototype owner, property key, getter name). A key starting with `@@`
/// names a well-known symbol ([`TYPED_ARRAY_TO_STRING_TAG`]); those accessors
/// are real own properties of the prototype, installed when it is created.
/// The [`SPECIES_GETTER_KEY`] rows are the constructors' own
/// `get [Symbol.species]` (bd-9vouw.278), installed on the constructor.
pub(super) const PROTOTYPE_GETTERS: [(&str, &str, &str); 90] = [
    // Annex B.2.2.1 (bd-9vouw.284): the one accessor here with a setter
    // ([`InterpreterCore::prototype_accessor_setter`]). Ordinary `o.__proto__`
    // reads and writes keep their direct path while they reach it.
    ("Object", "__proto__", "get __proto__"),
    ("Map", "size", "get size"),
    ("Set", "size", "get size"),
    ("ArrayBuffer", "byteLength", "get byteLength"),
    // ES2024 25.1.6 (bd-9vouw.244, bd-9vouw.256); webidl-conversions (under
    // whatwg-url) reads `resizable` when it loads.
    ("ArrayBuffer", "detached", "get detached"),
    ("ArrayBuffer", "maxByteLength", "get maxByteLength"),
    ("ArrayBuffer", "resizable", "get resizable"),
    // ES2020 24.2.4.1, ES2024 25.2.5 (bd-9vouw.244).
    ("SharedArrayBuffer", "byteLength", "get byteLength"),
    ("SharedArrayBuffer", "growable", "get growable"),
    ("SharedArrayBuffer", "maxByteLength", "get maxByteLength"),
    ("DataView", "buffer", "get buffer"),
    ("DataView", "byteLength", "get byteLength"),
    ("DataView", "byteOffset", "get byteOffset"),
    ("TypedArray", "buffer", "get buffer"),
    ("TypedArray", "byteLength", "get byteLength"),
    ("TypedArray", "byteOffset", "get byteOffset"),
    ("TypedArray", "length", "get length"),
    // ES2020 22.2.3.32 (bd-9vouw.155).
    (
        "TypedArray",
        TYPED_ARRAY_TO_STRING_TAG,
        "get [Symbol.toStringTag]",
    ),
    ("RegExp", "dotAll", "get dotAll"),
    ("RegExp", "flags", "get flags"),
    ("RegExp", "global", "get global"),
    ("RegExp", "hasIndices", "get hasIndices"),
    ("RegExp", "ignoreCase", "get ignoreCase"),
    ("RegExp", "multiline", "get multiline"),
    ("RegExp", "source", "get source"),
    ("RegExp", "sticky", "get sticky"),
    ("RegExp", "unicode", "get unicode"),
    ("RegExp", "unicodeSets", "get unicodeSets"),
    ("Symbol", "description", "get description"),
    // ECMA-402's three legacy accessors return stable bound functions;
    // newer Intl methods are ordinary unbound prototype methods.
    ("NumberFormat", "format", "get format"),
    ("DateTimeFormat", "format", "get format"),
    ("Collator", "compare", "get compare"),
    // DOM events and aborting (bd-9vouw.170).
    ("Event", "type", "get type"),
    ("Event", "isTrusted", "get isTrusted"),
    ("Event", "bubbles", "get bubbles"),
    ("Event", "cancelable", "get cancelable"),
    ("Event", "composed", "get composed"),
    ("Event", "defaultPrevented", "get defaultPrevented"),
    ("Event", "eventPhase", "get eventPhase"),
    ("Event", "target", "get target"),
    ("Event", "currentTarget", "get currentTarget"),
    ("Event", "srcElement", "get srcElement"),
    ("Event", "timeStamp", "get timeStamp"),
    ("Event", "returnValue", "get returnValue"),
    ("Event", "cancelBubble", "get cancelBubble"),
    ("CustomEvent", "detail", "get detail"),
    ("AbortController", "signal", "get signal"),
    ("AbortSignal", "aborted", "get aborted"),
    ("AbortSignal", "reason", "get reason"),
    // WHATWG File API (bd-9vouw.226).
    ("Blob", "size", "get size"),
    ("Blob", "type", "get type"),
    ("Response", "status", "get status"),
    ("Response", "statusText", "get statusText"),
    ("Response", "url", "get url"),
    ("Response", "ok", "get ok"),
    ("Response", "headers", "get headers"),
    ("Response", "body", "get body"),
    ("Response", "bodyUsed", "get bodyUsed"),
    ("Response", "redirected", "get redirected"),
    ("Response", "type", "get type"),
    ("Request", "url", "get url"),
    ("Request", "method", "get method"),
    ("Request", "headers", "get headers"),
    ("Request", "body", "get body"),
    ("Request", "bodyUsed", "get bodyUsed"),
    ("Request", "redirect", "get redirect"),
    ("Request", "signal", "get signal"),
    ("Request", "destination", "get destination"),
    ("Request", "referrer", "get referrer"),
    ("Request", "referrerPolicy", "get referrerPolicy"),
    ("Request", "mode", "get mode"),
    ("Request", "credentials", "get credentials"),
    ("Request", "cache", "get cache"),
    ("Request", "integrity", "get integrity"),
    ("Request", "keepalive", "get keepalive"),
    ("Request", "duplex", "get duplex"),
    // WHATWG URL: the number of name-value pairs.
    ("URLSearchParams", "size", "get size"),
    // WHATWG Encoding (bd-3l74k, bd-9vouw.150).
    ("TextEncoder", "encoding", "get encoding"),
    ("TextDecoder", "encoding", "get encoding"),
    ("TextDecoder", "fatal", "get fatal"),
    ("TextDecoder", "ignoreBOM", "get ignoreBOM"),
    // `get [Symbol.species]() { return this }` (ES2020 22.1.2.5, 22.2.2.4,
    // 23.1.2.2, 23.2.2.2, 24.1.3.3, 24.2.3.2, 25.6.4.6, 21.2.4.2), owned by
    // the constructor, not its prototype. The concrete typed array
    // constructors inherit %TypedArray%'s.
    ("Array", SPECIES_GETTER_KEY, "get [Symbol.species]"),
    ("ArrayBuffer", SPECIES_GETTER_KEY, "get [Symbol.species]"),
    ("Buffer", SPECIES_GETTER_KEY, "get [Symbol.species]"),
    ("Map", SPECIES_GETTER_KEY, "get [Symbol.species]"),
    ("Promise", SPECIES_GETTER_KEY, "get [Symbol.species]"),
    ("RegExp", SPECIES_GETTER_KEY, "get [Symbol.species]"),
    ("Set", SPECIES_GETTER_KEY, "get [Symbol.species]"),
    (
        "SharedArrayBuffer",
        SPECIES_GETTER_KEY,
        "get [Symbol.species]",
    ),
    ("TypedArray", SPECIES_GETTER_KEY, "get [Symbol.species]"),
];

/// The key of %TypedArray%.prototype[@@toStringTag] in [`PROTOTYPE_GETTERS`].
pub(super) const TYPED_ARRAY_TO_STRING_TAG: &str = "@@toStringTag";

/// The key of a constructor's own `get [Symbol.species]` in
/// [`PROTOTYPE_GETTERS`] (bd-9vouw.278).
pub(super) const SPECIES_GETTER_KEY: &str = "@@species";

/// The [`PROTOTYPE_GETTERS`] rows of a string `key` (no `@@` rows), in table
/// order (bd-9vouw.504). [[Set]] asks `prototype_getter_at` about every
/// object on the receiver's prototype chain; scanning the 55 rows cost about
/// 300 instructions a call, twice per store into a plain object.
fn prototype_getter_rows(key: &str) -> &'static [usize] {
    static ROWS: std::sync::OnceLock<std::collections::HashMap<&'static str, Vec<usize>>> =
        std::sync::OnceLock::new();
    ROWS.get_or_init(|| {
        let mut rows = std::collections::HashMap::<&'static str, Vec<usize>>::new();
        for (index, (_, key, _)) in PROTOTYPE_GETTERS.iter().enumerate() {
            if !key.starts_with("@@") {
                rows.entry(*key).or_default().push(index);
            }
        }
        rows
    })
    .get(key)
    .map_or(&[], Vec::as_slice)
}

/// The table entry a getter's specifier (`"Map.size"`) names.
pub(super) fn prototype_getter_entry(
    specifier: &str,
) -> Option<&'static (&'static str, &'static str, &'static str)> {
    let (owner, key) = specifier.split_once('.')?;
    PROTOTYPE_GETTERS
        .iter()
        .find(|(entry_owner, entry_key, _)| *entry_owner == owner && *entry_key == key)
}

impl BuiltinFunction {
    pub(super) fn prototype_getter(owner: &str, key: &str) -> Self {
        Self {
            kind: BuiltinFunctionKind::PrototypeGetter,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(&format!("{owner}.{key}")),
            iterator_handle: None,
            bound_object: None,
        }
    }
}

impl InterpreterCore {
    /// The getter of accessor `key` when `object` is the prototype of an
    /// owner in PROTOTYPE_GETTERS: [[Get]] and [[HasProperty]] find these
    /// accessors there (`/a/g.global`, `'global' in re`), bd-9vouw.162.
    /// An accessor `delete` removed is gone (bd-9vouw.249).
    pub(super) fn prototype_getter_at(
        &self,
        object: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Option<BuiltinFunction> {
        if !self.builtin_prototype_ids.may_contain(object)
            || self.virtual_own_property_deleted(object, key)
        {
            return None;
        }
        let RuntimePropertyKey::String(key) = key else {
            return None;
        };
        let key = key.as_str()?;
        prototype_getter_rows(key)
            .iter()
            .map(|&row| &PROTOTYPE_GETTERS[row])
            .find(|(owner, _, _)| self.builtin_prototypes.get(*owner) == Some(&object))
            .map(|(owner, key, _)| BuiltinFunction::prototype_getter(owner, key))
    }

    /// `{ get, set: undefined, enumerable: false, configurable: true }` when
    /// `object` is the prototype of an owner in PROTOTYPE_GETTERS and `key`
    /// one of its accessors, unless `delete` removed it or a stored property
    /// (a redefinition, bd-9vouw.379) shadows it.
    pub(super) fn prototype_getter_descriptor(
        &mut self,
        object: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<Option<Value>, InterpreterError> {
        if !self.builtin_prototype_ids.may_contain(object)
            || self.virtual_own_property_deleted(object, key)
            || self
                .heap
                .get(object.0 as usize)
                .is_some_and(|stored| stored.contains_own_runtime_property(key))
        {
            return Ok(None);
        }
        let RuntimePropertyKey::String(key) = key else {
            return Ok(None);
        };
        let Some(key) = key.as_str() else {
            return Ok(None);
        };
        let Some((owner, key, _)) = prototype_getter_rows(key)
            .iter()
            .map(|&row| &PROTOTYPE_GETTERS[row])
            .find(|(owner, _, _)| self.builtin_prototypes.get(*owner) == Some(&object))
        else {
            return Ok(None);
        };
        let getter = Value::BuiltinFunction(BuiltinFunction::prototype_getter(owner, key));
        let setter = Self::prototype_accessor_setter(owner, key).unwrap_or(Value::Undefined);
        let descriptor = self.alloc_object_with_properties(&[
            ("get", getter),
            ("set", setter),
            (
                "enumerable",
                Value::Bool(matches!(
                    *owner,
                    "TextEncoder" | "TextDecoder" | "URLSearchParams"
                )),
            ),
            ("configurable", Value::Bool(true)),
        ])?;
        Ok(Some(Value::Object(descriptor)))
    }

    /// A `PrototypeGetter` called on `receiver`.
    pub(super) fn call_prototype_getter(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        let Some(&(owner, key, _)) = builtin
            .module_specifier
            .0
            .as_deref()
            .and_then(prototype_getter_entry)
        else {
            return Err(InterpreterError::TypeError {
                expected: "a known built-in accessor".to_string(),
                got: "unknown accessor".to_string(),
            });
        };
        // `get [Symbol.species]() { return this }`, whatever `this` is.
        if key == SPECIES_GETTER_KEY {
            return Ok(receiver);
        }
        if owner == "Object" {
            let prototype = self.object_proto_getter(module, receiver)?;
            return Ok(self.report_prototype_read(prototype));
        }
        // Node's borrowed getter returns false for non-events. Never consult
        // a public property of the receiver to decide native event origin.
        if owner == "Event"
            && key == "isTrusted"
            && !matches!(&receiver, Value::Object(id) if self.has_event_family_brand(*id, owner))
        {
            return Ok(Value::Bool(false));
        }
        if intl::service_name(owner).is_some() {
            return self.intl_bound_method_getter(owner, key, &receiver);
        }
        // ES2020 22.2.3.32: the receiver's [[TypedArrayName]], and undefined
        // (never a TypeError) for anything else (bd-9vouw.155).
        if key == TYPED_ARRAY_TO_STRING_TAG {
            return Ok(match receiver {
                Value::Object(id) => self
                    .heap
                    .get(id.0 as usize)
                    .and_then(|object| object.typed_array.as_deref())
                    .map_or(Value::Undefined, |view| Value::str(view.kind.type_name())),
                _ => Value::Undefined,
            });
        }
        let incompatible = || InterpreterError::TypeError {
            expected: format!("{owner} receiver for get {owner}.prototype.{key}"),
            got: receiver.type_name().to_string(),
        };
        if owner == "Symbol" {
            let symbol = match &receiver {
                Value::Symbol(symbol) => *symbol,
                Value::Object(id) => match self
                    .heap
                    .get(id.0 as usize)
                    .and_then(HeapObject::primitive_value)
                {
                    Some(Value::Symbol(symbol)) => *symbol,
                    _ => return Err(incompatible()),
                },
                _ => return Err(incompatible()),
            };
            return Ok(self
                .symbol_description(symbol)
                .map_or(Value::Undefined, Value::Str));
        }
        // ES2020 21.2.5.3 ff.: on %RegExp.prototype% itself the flag
        // accessors answer undefined, `source` "(?:)" and `flags` "".
        if owner == "RegExp"
            && let Value::Object(id) = &receiver
            && self.builtin_prototypes.get("RegExp") == Some(id)
        {
            return Ok(match key {
                "source" => Value::str("(?:)"),
                "flags" => Value::str(""),
                _ => Value::Undefined,
            });
        }
        let Value::Object(id) = receiver else {
            return Err(incompatible());
        };
        let unbranded =
            self.proxy_record(id)?.is_some() || !self.has_prototype_getter_brand(id, owner);
        // ES2020 21.2.5.4: `flags` is generic. Any object answers through
        // its boolean flag properties, read in this order; the
        // regexp.prototype.flags polyfill (under deep-equal) feature-tests
        // the native getter on a plain object and checks the order
        // (bd-9vouw.208). A RegExp too: an own or prototype override of a
        // flag getter shows in `flags` (bd-9vouw.150 phase 2).
        if owner == "RegExp" && key == "flags" {
            let mut flags = String::new();
            let mut flags_label = self
                .take_pending_hostcall_result_label()
                .unwrap_or(Label::Public);
            if let Some(mutation_label) = self.object_mutation_labels.get(&id) {
                flags_label = flags_label.join(mutation_label);
            }
            if let Some(storage_label) = self.binary_storage_label_ref(id) {
                flags_label = flags_label.join(storage_label);
            }
            let outcome: Result<Value, InterpreterError> = (|| {
                for (letter, name) in [
                    ('d', "hasIndices"),
                    ('g', "global"),
                    ('i', "ignoreCase"),
                    ('m', "multiline"),
                    ('s', "dotAll"),
                    ('u', "unicode"),
                    ('v', "unicodeSets"),
                    ('y', "sticky"),
                ] {
                    let prop_key = RuntimePropertyKey::String(JsString::from(name));
                    flags_label = flags_label.join(&self.runtime_property_label(id, &prop_key));
                    self.clear_pending_hostcall_result_label();
                    let value = self.get_v(module, &Value::Object(id), &prop_key)?;
                    if let Some(pending) = self.take_pending_hostcall_result_label() {
                        flags_label = flags_label.join(&pending);
                    }
                    if value.is_truthy() {
                        flags.push(letter);
                    }
                }
                Ok(Value::str(flags))
            })();
            if flags_label != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(flags_label))?;
                self.observe_scoped_callback_result()?;
            } else if outcome.is_err() && self.pending_hostcall_result_label.is_some() {
                self.observe_scoped_callback_result()?;
            }
            return outcome;
        }
        if unbranded {
            return Err(incompatible());
        }
        // Built-in accessors read private internal slots (`[[MapData]]`,
        // `[[SetData]]`, `[[BlobData]]`, binary backing storage, etc.) whose
        // provenance lives on the receiver's mutation/storage label rather than
        // an own property entry. Publish it so `m.size`, `s.size`, `blob.size`,
        // `blob.type`, and binary-view getters cannot declassify Secret state.
        // Those of a view answer its sizes from private slots, which nothing
        // stored in the view changes.
        if !matches!(owner, "TypedArray" | "DataView")
            && let Some(mutation_label) = self.object_mutation_labels.get(&id).cloned()
            && mutation_label != Label::Public
        {
            self.join_into_pending_hostcall_result_label(Some(mutation_label))?;
        }
        if let Some(size_label) = self.binary_size_label_ref(id).cloned()
            && size_label != Label::Public
        {
            self.join_into_pending_hostcall_result_label(Some(size_label))?;
        }
        // The pairs of a URLSearchParams have a label of their own.
        if owner == "URLSearchParams"
            && let Some(state) = self.url_search_params.get(&id)
        {
            let size = state.pairs.len();
            let label = state.lifecycle_label.clone();
            self.join_into_pending_hostcall_result_label(Some(label))?;
            return Ok(Value::Int(i64::try_from(size).unwrap_or(i64::MAX)));
        }
        // A RegExp keeps `source` and `flags`; each boolean flag getter
        // reads its letter from `flags` (ES2020 21.2.5.4, ...).
        let flag = match key {
            "dotAll" => Some('s'),
            "global" => Some('g'),
            "hasIndices" => Some('d'),
            "ignoreCase" => Some('i'),
            "multiline" => Some('m'),
            "sticky" => Some('y'),
            "unicode" => Some('u'),
            "unicodeSets" => Some('v'),
            _ => None,
        };
        // The pattern and flags are engine-private slots (bd-9vouw.150 phase
        // 2).
        if owner == "RegExp" {
            let (source, flags) = self.regexp_source_flags_from_object(id).unwrap_or_default();
            if let Some(flag) = flag {
                return Ok(Value::Bool(flags.contains(flag)));
            }
            if key == "source" {
                return Ok(Value::str(source));
            }
        }
        // Only live entries in the private backing store contribute to the
        // count. Guest properties (including `size` and `__size`) cannot
        // change [[MapData]] / [[SetData]].
        if matches!(owner, "Map" | "Set") && key == "size" {
            let size = self.collection_size(id, owner).ok_or_else(incompatible)?;
            return Ok(Value::Int(i64::try_from(size).unwrap_or(i64::MAX)));
        }
        if let Some(value) = self.event_family_getter(owner, key, id) {
            let intrinsic = self.join_value_intrinsic_ifc_label(Label::Public, &value)?;
            if intrinsic != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(intrinsic))?;
            }
            return Ok(value);
        }
        if owner == "Blob"
            && let Some(value) = self.blob_getter(id, key)
        {
            return Ok(value);
        }
        if owner == "Response" {
            if matches!(key, "body" | "bodyUsed") {
                return self.fetch_stream_body_getter(module, id, key);
            }
            return self.fetch_response_getter(id, key);
        }
        if owner == "Request" {
            if matches!(key, "body" | "bodyUsed") {
                return self.fetch_stream_body_getter(module, id, key);
            }
            return self.fetch_request_getter(id, key);
        }
        if owner == "TextEncoder" && key == "encoding" {
            return Ok(Value::str("utf-8"));
        }
        if owner == "TextDecoder" {
            let slots = self
                .heap
                .get(id.0 as usize)
                .and_then(HeapObject::text_decoder_slots)
                .ok_or_else(incompatible)?;
            return Ok(match key {
                "encoding" => Value::Str(slots.encoding.clone()),
                "fatal" => Value::Bool(slots.fatal),
                "ignoreBOM" => Value::Bool(slots.ignore_bom),
                _ => return Err(incompatible()),
            });
        }
        // ES2024 25.1.6.2-4, 25.2.5.2-5 (bd-9vouw.256). A detached buffer's
        // byteLength slot reads 0, which maxByteLength then answers too.
        if matches!(owner, "ArrayBuffer" | "SharedArrayBuffer") {
            let backing = self
                .heap
                .get(id.0 as usize)
                .and_then(|object| object.array_buffer.as_ref());
            let detached = backing.is_some_and(|backing| backing.detached);
            let max_byte_length = backing.and_then(|backing| backing.max_byte_length);
            match key {
                "detached" => return Ok(Value::Bool(detached)),
                "resizable" | "growable" => return Ok(Value::Bool(max_byte_length.is_some())),
                "maxByteLength" => {
                    if let Some(max) = max_byte_length.filter(|_| !detached) {
                        return Ok(Value::Int(i64::try_from(max).unwrap_or(i64::MAX)));
                    }
                    return self.prototype_getter_own_slot(module, id, "byteLength", receiver);
                }
                _ => {}
            }
        }
        // ES2024 25.3.4.2-3: an out-of-bounds DataView's byteLength and
        // byteOffset are a TypeError (a typed array's read 0).
        if owner == "DataView"
            && matches!(key, "byteLength" | "byteOffset")
            && let Some(view) = self
                .heap
                .get(id.0 as usize)
                .and_then(|object| object.data_view.as_ref())
        {
            Self::reject_out_of_bounds_data_view(view, key)?;
        }
        if let Some(value) = self.view_internal_slot(id, owner, key) {
            return Ok(value);
        }
        self.prototype_getter_own_slot(module, id, key, receiver)
    }

    /// A typed array's or DataView's [[ViewedArrayBuffer]], [[ByteOffset]],
    /// [[ByteLength]] and [[ArrayLength]], from the view itself: a program
    /// can redefine the own properties of those names, which the getters
    /// read before, so `get buffer.call(view)` returned the redefinition
    /// (bd-9vouw.320). An out-of-bounds typed array reads 0 for the three
    /// numbers (ES2024 23.2.3); an out-of-bounds DataView was refused above.
    pub(super) fn view_internal_slot(&self, id: ObjectId, owner: &str, key: &str) -> Option<Value> {
        let object = self.heap.get(id.0 as usize)?;
        let int = |value: usize| Value::Int(i64::try_from(value).unwrap_or(i64::MAX));
        match owner {
            "TypedArray" => {
                let view = object.typed_array.as_ref()?;
                let in_bounds = !view.bounds.is_some_and(|bounds| bounds.out_of_bounds);
                let number = |value: usize| int(if in_bounds { value } else { 0 });
                match key {
                    "buffer" => Some(Value::Object(view.buffer)),
                    "byteLength" => Some(number(view.byte_length)),
                    "byteOffset" => Some(number(view.byte_offset)),
                    "length" => Some(number(view.length)),
                    _ => None,
                }
            }
            "DataView" => {
                let view = object.data_view.as_ref()?;
                match key {
                    "buffer" => Some(Value::Object(view.buffer)),
                    "byteLength" => Some(int(view.byte_length)),
                    "byteOffset" => Some(int(view.byte_offset)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The receiver's own `key` slot (`flags`, `source`, `byteLength`, ...).
    /// Not its prototype chain: the accessor is found there, so a chain read
    /// of a deleted slot would call this getter again.
    fn prototype_getter_own_slot(
        &mut self,
        module: &Ir3Module,
        id: ObjectId,
        key: &str,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        let slot = self
            .heap
            .get(id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?
            .own_runtime_property_value(&RuntimePropertyKey::String(key.into()));
        match slot {
            Some(value) => self.resolve_accessor_get(Some(module), value, receiver),
            None => Ok(Value::Undefined),
        }
    }

    /// The internal slot each owner's accessors require of their receiver.
    fn has_prototype_getter_brand(&self, id: ObjectId, owner: &str) -> bool {
        let Some(object) = self.heap.get(id.0 as usize) else {
            return false;
        };
        match owner {
            "Map" => self.collection_storage_id(id, "Map").is_some(),
            "Set" => self.collection_storage_id(id, "Set").is_some(),
            "ArrayBuffer" | "SharedArrayBuffer" => {
                object.array_buffer.is_some()
                    && (object.brand() == Some("SharedArrayBuffer"))
                        == (owner == "SharedArrayBuffer")
            }
            "DataView" => object.data_view.is_some(),
            "TypedArray" => object.typed_array.is_some(),
            "RegExp" => self.inspect_internal_type(id).as_deref() == Some("RegExp"),
            "Event" | "CustomEvent" | "AbortController" | "AbortSignal" => {
                self.has_event_family_brand(id, owner)
            }
            "Blob" => object.blob().is_some(),
            "URLSearchParams" => self.url_search_params.contains_key(&id),
            "Response" => object.fetch_response_slots().is_some(),
            "Request" => object.fetch_request_slots().is_some(),
            "TextEncoder" => object.brand() == Some(text_codec::TEXT_ENCODER_TYPE),
            "TextDecoder" => {
                object.brand() == Some(text_codec::TEXT_DECODER_TYPE)
                    && object.text_decoder_slots().is_some()
            }
            _ => false,
        }
    }

    /// The setter of the PROTOTYPE_GETTERS accessor `owner.key`, if it has
    /// one: only `Object.prototype.__proto__` (bd-9vouw.284).
    pub(super) fn prototype_accessor_setter(owner: &str, key: &str) -> Option<Value> {
        (owner == "Object" && key == "__proto__")
            .then(|| Value::BuiltinFunction(BuiltinFunction::object_proto_setter()))
    }

    /// `get Object.prototype.__proto__` (Annex B.2.2.1.1): the
    /// [[GetPrototypeOf]] of ToObject(this). A primitive answers its
    /// intrinsic prototype without allocating a wrapper; undefined and null
    /// are a TypeError (bd-9vouw.284).
    fn object_proto_getter(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        if receiver.is_callable()
            && self
                .iterator_carrier_backing_id(&receiver, "object target")?
                .is_none()
        {
            return self.function_value_prototype(Some(module), &receiver);
        }
        if Self::has_exotic_backing_object(&receiver) {
            let link = self.exotic_prototype_link(Some(module), &receiver)?;
            return Ok(self.prototype_value_for_link(Some(module), link));
        }
        if receiver.is_object_like() {
            let id = self.reflection_target_object(&receiver)?;
            return Ok(match self.object_get_prototype(Some(module), id, 0)? {
                Value::Object(link) => self.prototype_value_for_link(Some(module), Some(link)),
                other => other,
            });
        }
        let name = match receiver {
            Value::Str(_) => "String",
            Value::Int(_) | Value::Float(_) => "Number",
            Value::Bool(_) => "Boolean",
            Value::BigInt(_) => "BigInt",
            Value::Symbol(_) => "Symbol",
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "object-coercible this for Object.prototype.__proto__".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };
        Ok(Value::Object(self.ensure_builtin_prototype(name)?))
    }

    /// `set Object.prototype.__proto__` (Annex B.2.2.1.2): undefined and
    /// null receivers are a TypeError; a proposed value that is neither an
    /// object nor null, or a primitive receiver, changes nothing; otherwise
    /// [[SetPrototypeOf]], whose refusal (a cycle, a non-extensible object,
    /// Object.prototype's immutable prototype) is a TypeError
    /// (bd-9vouw.284).
    pub(super) fn object_proto_setter_call(
        &mut self,
        module: Option<&Ir3Module>,
        receiver: Value,
        proto: Value,
    ) -> Result<Value, InterpreterError> {
        if matches!(receiver, Value::Undefined | Value::Null) {
            return Err(InterpreterError::type_error(
                "set Object.prototype.__proto__ called on null or undefined",
            ));
        }
        let Some(link) = self.prototype_link_for_value(module, &proto)? else {
            return Ok(Value::Undefined);
        };
        if !receiver.is_object_like() {
            return Ok(Value::Undefined);
        }
        let id = if Self::has_exotic_backing_object(&receiver)
            || (receiver.is_callable()
                && self
                    .iterator_carrier_backing_id(&receiver, "object target")?
                    .is_none())
        {
            if self.set_function_value_prototype(module, &receiver, &proto)? {
                return Ok(Value::Undefined);
            }
            self.reflection_target_object(&receiver)?
        } else {
            let id = self.reflection_target_object(&receiver)?;
            if self.object_set_prototype(module, id, link, 0)? {
                return Ok(Value::Undefined);
            }
            id
        };
        Err(self.refused_prototype_change(module, id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bd-9vouw.504: the key index lists, for each string key, exactly the
    /// rows a scan of the table finds, in table order; `@@` rows and unknown
    /// keys have none.
    #[test]
    fn prototype_getter_rows_index_every_string_row_in_table_order() {
        for (_, key, _) in PROTOTYPE_GETTERS.iter() {
            let scanned = PROTOTYPE_GETTERS
                .iter()
                .enumerate()
                .filter(|(_, (_, entry_key, _))| entry_key == key && !entry_key.starts_with("@@"))
                .map(|(row, _)| row)
                .collect::<Vec<_>>();
            assert_eq!(prototype_getter_rows(key), scanned.as_slice(), "{key}");
        }
        assert!(
            prototype_getter_rows("size").len() >= 2,
            "Map and Set share `size`"
        );
        assert!(prototype_getter_rows(TYPED_ARRAY_TO_STRING_TAG).is_empty());
        assert!(prototype_getter_rows(SPECIES_GETTER_KEY).is_empty());
        assert!(prototype_getter_rows("x").is_empty());
    }
}
