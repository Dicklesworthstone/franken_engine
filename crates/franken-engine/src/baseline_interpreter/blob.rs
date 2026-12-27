//! WHATWG File API `Blob` (bd-9vouw.226): a global in Node since v18. A blob
//! is an immutable byte sequence with a MIME type. The engine keeps both in
//! the object's `blob` slot, so no guest-visible property holds them (the
//! bd-9vouw.150 lesson); `size` and `type` are accessors on Blob.prototype
//! (prototype_getters), its streams use the shared Web Streams factory, and
//! its @@toStringTag is "Blob". sqids checks `new Blob([alphabet]).size`
//! against the alphabet's length to refuse multibyte alphabets.

use super::*;

/// The methods of Blob.prototype; a [`BuiltinFunctionKind::BlobMethod`]'s
/// specifier is one of them.
pub(super) const BLOB_METHODS: [&str; 6] = [
    "slice",
    "text",
    "arrayBuffer",
    "bytes",
    "stream",
    "textStream",
];
pub(super) const STREAM_KEY: &str = "\0franken-engine/blob-stream";

/// Private per-interpreter Blob object-URL registry stored in
/// `builtin_prototypes` so it participates in GC root tracing, snapshot
/// save/restore, and incremental memory accounting without exposing a
/// guest-reachable object (bd-cskfd).
const OBJECT_URL_REGISTRY_KEY: &str = "\0franken-engine/object-url-registry";
/// Monotonic counter key inside the private registry; leading NUL ensures it
/// can never collide with any `"blob:nodedata:..."` entry key.
const OBJECT_URL_NEXT_ID_KEY: &str = "\0next";
const OBJECT_URL_PREFIX: &str = "blob:nodedata:";

/// A blob's bytes and its type (already lowercased, File API 4.1 step 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobData {
    pub bytes: Vec<u8>,
    pub content_type: String,
}

impl BuiltinFunction {
    pub(super) fn blob_method(name: &str) -> Option<Self> {
        BLOB_METHODS.contains(&name).then(|| Self {
            kind: BuiltinFunctionKind::BlobMethod,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
            iterator_handle: None,
            bound_object: None,
        })
    }
}

/// The type a blob keeps (File API 4.1 step 3, 4.3.1 step 4.1): the type
/// lowercased when every code unit is printable ASCII, else "".
pub(super) fn normalized_blob_type(text: &str) -> String {
    if text.chars().all(|c| matches!(c, '\u{20}'..='\u{7e}')) {
        text.to_ascii_lowercase()
    } else {
        String::new()
    }
}

/// Exact output sizes of `String::from_utf8_lossy`, without allocating that
/// output. Each invalid UTF-8 chunk contributes one replacement character.
fn lossy_text_lengths(bytes: &[u8]) -> (usize, usize) {
    bytes
        .utf8_chunks()
        .fold((0_usize, 0_usize), |(utf8, utf16), chunk| {
            let replacement = usize::from(!chunk.invalid().is_empty());
            (
                utf8.saturating_add(chunk.valid().len())
                    .saturating_add(3 * replacement),
                utf16
                    .saturating_add(chunk.valid().encode_utf16().count())
                    .saturating_add(replacement),
            )
        })
}

impl InterpreterCore {
    /// `new Blob(blobParts, options)` (File API 4.1): each part is a blob's
    /// bytes, a buffer source's viewed bytes, or a string's UTF-8 (a lone
    /// surrogate becomes U+FFFD); anything else is a string by ToString.
    /// The blob's IFC label joins every argument's.
    pub(super) fn construct_blob(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let parts = self.arg_or_undefined(args, 0)?;
        let mut bytes = Vec::new();
        let mut observed_label = self
            .active_execution_context_label()
            .cloned()
            .unwrap_or(Label::Public);
        match parts {
            Value::Undefined => {}
            parts if parts.is_object_like() => {
                self.append_blob_parts(module, parts, &mut bytes, &mut observed_label)?;
            }
            other => return Err(self.no_blob_parts(module, &other)),
        }
        // The unpublished bytes remain live while option getters and string
        // conversion run guest code, including a reentrant Blob constructor.
        let scratch = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.json_reserve_temporary(scratch)?;
        let content_type = (|| match self.arg_or_undefined(args, 1)? {
            Value::Undefined | Value::Null => Ok(String::new()),
            options if options.is_object_like() => {
                let key = RuntimePropertyKey::String(JsString::from("type"));
                if let Value::Object(options_id) = &options {
                    if let Some(mutation_label) = self.object_mutation_labels.get(options_id) {
                        observed_label = observed_label.join(mutation_label);
                    }
                    observed_label =
                        observed_label.join(&self.runtime_property_label(*options_id, &key));
                }
                if let Some(prior) = self.take_pending_hostcall_result_label() {
                    observed_label = observed_label.join(&prior);
                }
                let value = match self.get_v(module, &options, &key) {
                    Ok(value) => {
                        if let Some(getter_label) = self.take_pending_hostcall_result_label() {
                            observed_label = observed_label.join(&getter_label);
                        }
                        value
                    }
                    Err(error) => {
                        if let Some(getter_label) = self.take_pending_hostcall_result_label() {
                            observed_label = observed_label.join(&getter_label);
                        }
                        if observed_label != Label::Public {
                            self.join_into_pending_hostcall_result_label(Some(
                                observed_label.clone(),
                            ))?;
                        }
                        return Err(error);
                    }
                };
                self.blob_content_type(Some(module), value, &mut observed_label)
            }
            other => Err(self.argument_type_error(Some(module), "options", "a dictionary", &other)),
        })();
        self.json_release_temporary(scratch);
        observed_label = observed_label.join(&self.json_parse_context_label()?);
        let content_type = match content_type {
            Ok(content_type) => content_type,
            Err(error) => {
                if observed_label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(observed_label))?;
                }
                return Err(error);
            }
        };
        let label = self
            .join_arg_range_with_object_mutation_label(args)?
            .join(&observed_label);
        let blob = self.alloc_blob(bytes, content_type)?;
        self.join_object_mutation_label(blob, &label)?;
        if label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        Ok(Value::Object(blob))
    }

    /// BlobPart strings and MIME types use observable ToString, not the
    /// diagnostic value formatter. Capture callback provenance before the
    /// conversion scope unwinds, including when conversion throws.
    fn blob_string_value(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        observed_label: &mut Label,
    ) -> Result<JsString, InterpreterError> {
        let outcome = self.scoped_conversion(|core| {
            let outcome = core.conversion_to_string(module, value);
            *observed_label = observed_label.join(&core.json_parse_context_label()?);
            outcome
        });
        if outcome.is_err() && *observed_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(observed_label.clone()))?;
            if self.pending_exception.is_some() {
                self.join_pending_exception_label(observed_label)?;
            }
        }
        outcome
    }

    fn blob_content_type(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        observed_label: &mut Label,
    ) -> Result<String, InterpreterError> {
        if matches!(value, Value::Undefined) {
            return Ok(String::new());
        }
        let text = self.blob_string_value(module, value, observed_label)?;
        // Admit a rope's projection and the normalized copy before either
        // allocation. The constructor's accumulated bytes are already charged.
        self.check_temporary_memory_budget((text.len() as u64).saturating_mul(2))?;
        Ok(normalized_blob_type(text.as_utf8_projection()))
    }

    fn append_blob_part(
        &mut self,
        module: Option<&Ir3Module>,
        part: &Value,
        bytes: &mut Vec<u8>,
        observed_label: &mut Label,
    ) -> Result<(), InterpreterError> {
        if let Value::Object(id) = part {
            if let Some(part_label) = self.object_mutation_labels.get(id) {
                *observed_label = observed_label.join(part_label);
            }
            if let Some(storage_label) = self.binary_storage_label_ref(*id) {
                *observed_label = observed_label.join(storage_label);
            }
            let object = self
                .heap
                .get(id.0 as usize)
                .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?;
            if let Some(blob) = object.blob() {
                self.check_blob_bytes_headroom(bytes.len(), blob.bytes.len())?;
                bytes.extend_from_slice(&blob.bytes);
                return Ok(());
            }
            if object.array_buffer.is_some()
                || object.typed_array.is_some()
                || object.data_view.is_some()
            {
                let viewed = self.text_codec_input_bytes(part)?;
                self.check_blob_bytes_headroom(bytes.len(), viewed.len())?;
                bytes.extend(viewed);
                return Ok(());
            }
        }
        let text = match part {
            Value::Str(text) => text.clone(),
            other => {
                let scratch = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                self.json_reserve_temporary(scratch)?;
                let converted = self.blob_string_value(module, other.clone(), observed_label);
                self.json_release_temporary(scratch);
                converted?
            }
        };
        // The canonical projection already applies USVString's replacement
        // of lone surrogates. Borrow it instead of allocating a second UTF-8
        // string via a UTF-16 decode/re-encode round trip.
        let utf8 = text.as_utf8_projection().as_bytes();
        self.check_blob_bytes_headroom(bytes.len(), utf8.len())?;
        bytes.extend_from_slice(utf8);
        Ok(())
    }

    /// Refuse to grow a blob under construction past the memory budget
    /// BEFORE copying the next part: the bytes accumulate in a native `Vec`
    /// that `alloc_blob` only charges once every part is in, so repeating one
    /// large blob part could otherwise allocate far past the guest's budget
    /// (`new Blob(Array(1e5).fill(eightMiBBlob))`).
    fn check_blob_bytes_headroom(
        &self,
        accumulated: usize,
        next_part: usize,
    ) -> Result<(), InterpreterError> {
        self.check_temporary_memory_budget(
            u64::try_from(accumulated.saturating_add(next_part)).unwrap_or(u64::MAX),
        )
    }

    /// `parts` are no sequence. The error also tells what reading their
    /// iterator observed.
    fn no_blob_parts(&mut self, module: &Ir3Module, parts: &Value) -> InterpreterError {
        let label = match self.json_parse_context_label() {
            Ok(label) => label,
            Err(error) => return error,
        };
        let error = if self.config.node_builtins.major() >= 24 {
            self.throw_native_node_error(
                "TypeError",
                "ERR_INVALID_ARG_TYPE",
                "Value cannot be converted to sequence.",
            )
        } else {
            self.argument_type_error(Some(module), "sources", "a sequence", parts)
        };
        self.error_about(&label, error)
    }

    /// Node snapshots each yielded binary part before requesting the next.
    /// Eagerly collecting Values both changed those snapshots and retained
    /// one Value per part (even for millions of empty strings). Reuse native
    /// iteration and append immediately; do not duplicate the source list.
    /// Already accumulated bytes remain charged while guest next() executes,
    /// including reentrant constructors. Empty parts still consume work.
    fn append_blob_parts(
        &mut self,
        module: &Ir3Module,
        parts: Value,
        bytes: &mut Vec<u8>,
        observed_label: &mut Label,
    ) -> Result<(), InterpreterError> {
        let web_texts = self.config.node_builtins.major() >= 24;
        let iterator = match self.init_for_of_iterator(Some(module), parts.clone()) {
            Err(error @ InterpreterError::TypeError { .. })
                if web_texts || error == InterpreterError::not_iterable(&parts) =>
            {
                return Err(self.no_blob_parts(module, &parts));
            }
            iterator => iterator?,
        };
        for index in 0u64.. {
            self.json_charge_work()?;
            let scratch = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            self.json_reserve_temporary(scratch)?;
            let next = self.advance_for_of_iterator(Some(module), iterator.clone());
            self.json_release_temporary(scratch);
            let step_label = self.json_parse_context_label()?;
            *observed_label = observed_label.join(&step_label);
            let value = match next {
                Ok(Some(value)) => {
                    let _ = self.take_pending_hostcall_result_label();
                    value
                }
                Ok(None) => {
                    let _ = self.take_pending_hostcall_result_label();
                    break;
                }
                Err(error) => {
                    if *observed_label != Label::Public {
                        self.join_into_pending_hostcall_result_label(Some(observed_label.clone()))?;
                    }
                    return Err(error);
                }
            };
            let appended = if web_texts && matches!(value, Value::Symbol(_)) {
                Err(self.throw_native_node_error(
                    "TypeError",
                    "ERR_INVALID_ARG_TYPE",
                    format!("Value[{index}] is a Symbol and cannot be converted to a string."),
                ))
            } else {
                self.append_blob_part(Some(module), &value, bytes, observed_label)
            };
            if let Err(error) = appended {
                if *observed_label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(observed_label.clone()))?;
                    if self.pending_exception.is_some() {
                        self.join_pending_exception_label(observed_label)?;
                    }
                }
                // Node converts each part in Array.from's mapper. Conversion
                // failure closes the iterator, preserving the original throw.
                // Drop unpublished bytes before return() can reenter the VM.
                // The shared helper never runs cleanup after a host refusal.
                *bytes = Vec::new();
                return self.array_from_close_after_error(Some(module), iterator, error);
            }
        }
        Ok(())
    }

    /// A fresh blob object holding `bytes`, its bytes charged.
    pub(super) fn alloc_blob(
        &mut self,
        bytes: Vec<u8>,
        content_type: String,
    ) -> Result<ObjectId, InterpreterError> {
        let prototype = self.ensure_builtin_prototype("Blob")?;
        let blob = self.alloc_object_with_prototype(Some(prototype))?;
        let index = blob.0 as usize;
        let mut projected = self
            .heap
            .get(index)
            .ok_or(InterpreterError::ObjectNotFound { id: blob.0 })?
            .clone();
        let previous_bytes = Self::estimate_heap_object_bytes(&projected);
        projected.set_blob(BlobData {
            bytes,
            content_type,
        });
        let projected_bytes = Self::estimate_heap_object_bytes(&projected);
        self.apply_memory_component_delta(previous_bytes, projected_bytes)?;
        self.mutate_heap(|heap| heap[index] = projected);
        Ok(blob)
    }

    /// The `blob` slot of `value`, if it is a blob.
    pub(super) fn blob_data(&self, value: &Value) -> Option<&BlobData> {
        match value {
            Value::Object(id) => self.heap.get(id.0 as usize)?.blob(),
            _ => None,
        }
    }

    fn require_blob_data(
        &self,
        value: &Value,
        method: &str,
    ) -> Result<&BlobData, InterpreterError> {
        self.blob_data(value)
            .ok_or_else(|| InterpreterError::TypeError {
                expected: format!("Blob receiver for Blob.prototype.{method}"),
                got: value.type_name().to_string(),
            })
    }

    /// Copy only the requested result, after checking its temporary storage.
    /// The immutable source remains in the heap; a tiny slice must not clone
    /// a potentially much larger blob just to get around a Rust borrow.
    fn copy_blob_range(
        &self,
        receiver: &Value,
        start: usize,
        end: usize,
    ) -> Result<Vec<u8>, InterpreterError> {
        let data = self.require_blob_data(receiver, "slice")?;
        let bytes = data.bytes.get(start..end.max(start)).unwrap_or_default();
        self.check_blob_bytes_headroom(0, bytes.len())?;
        Ok(bytes.to_vec())
    }

    /// File API's UTF-8 decode removes one initial BOM, irrespective of MIME
    /// type. Check both string length and allocation headroom before building
    /// the result, including replacement expansion for malformed input.
    fn decode_blob_text(&self, receiver: &Value) -> Result<String, InterpreterError> {
        let data = self.require_blob_data(receiver, "text")?;
        let bytes = data
            .bytes
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(&data.bytes);
        if let Ok(text) = std::str::from_utf8(bytes) {
            self.check_string_limit(text.encode_utf16().count())?;
            self.check_blob_bytes_headroom(0, text.len())?;
            return Ok(text.to_owned());
        }
        let (utf8_bytes, utf16_units) = lossy_text_lengths(bytes);
        self.check_string_limit(utf16_units)?;
        self.check_blob_bytes_headroom(0, utf8_bytes)?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    /// File API bytes()/arrayBuffer(): each call owns a fresh writable copy.
    /// The staging buffer is charged through the engine's shared native-scratch
    /// accounting, including while the destination and its prototype allocate.
    /// Never clone BlobData (including its MIME type) before budget admission.
    /// Both outcomes release scratch; the source remains immutable and charged.
    fn copy_blob_binary(
        &mut self,
        receiver: &Value,
        typed: bool,
    ) -> Result<ObjectId, InterpreterError> {
        let method = if typed { "bytes" } else { "arrayBuffer" };
        let length = self.require_blob_data(receiver, method)?.bytes.len();
        let scratch = u64::try_from(length).unwrap_or(u64::MAX);
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            let bytes = self.require_blob_data(receiver, method)?.bytes.clone();
            if typed {
                self.alloc_uint8_array_from_bytes(&bytes)
            } else {
                let buffer = self.alloc_array_buffer_object(length)?;
                self.with_array_buffer_bytes_mut(buffer, |backing| {
                    backing[..length].copy_from_slice(&bytes);
                })?;
                Ok(buffer)
            }
        })();
        self.json_release_temporary(scratch);
        result
    }

    /// `get Blob.prototype.size` / `type` on a blob.
    pub(super) fn blob_getter(&self, id: ObjectId, key: &str) -> Option<Value> {
        let blob = self.heap.get(id.0 as usize)?.blob()?;
        match key {
            "size" => Some(Value::Int(
                i64::try_from(blob.bytes.len()).unwrap_or(i64::MAX),
            )),
            "type" => Some(Value::str(blob.content_type.clone())),
            _ => None,
        }
    }

    /// Blob prototype methods. A result
    /// carries the receiver's label, its object label and the arguments'.
    pub(super) fn blob_method(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let method = builtin.display_name();
        let receiver = receiver.unwrap_or(Value::Undefined);
        let len = self.require_blob_data(&receiver, method)?.bytes.len();
        let mut label = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }
        if let Some(register) = receiver_register {
            label = label.join(self.get_register_label(register)?);
        }
        if let Value::Object(id) = &receiver
            && let Some(object_label) = self.object_mutation_labels.get(id)
        {
            label = label.join(object_label);
        }
        match method {
            "stream" | "textStream" => self.scoped_conversion(|core| {
                core.json_observe_label(label)?;
                core.create_blob_stream(module, receiver, method == "textStream")
            }),
            "slice" => {
                if let Some(prior) = self.take_pending_hostcall_result_label() {
                    label = label.join(&prior);
                }
                let start = match self.builtin_number_arg(module, args, 0)? {
                    Some(value) => Self::clamp_relative_index(Self::value_as_integer(&value), len),
                    None => 0,
                };
                if let Some(coercion_label) = self.take_pending_hostcall_result_label() {
                    label = label.join(&coercion_label);
                }
                let end = match self.builtin_number_arg(module, args, 1)? {
                    Some(value) => Self::clamp_relative_index(Self::value_as_integer(&value), len),
                    None => len,
                };
                if let Some(coercion_label) = self.take_pending_hostcall_result_label() {
                    label = label.join(&coercion_label);
                }
                let type_value = self.arg_or_undefined(args, 2)?;
                let content_type = self.blob_content_type(Some(module), type_value, &mut label)?;
                label = label.join(&self.json_parse_context_label()?);
                // Reborrow only after argument conversion. Builtin callbacks
                // do not arm nested GC while their Rust locals are live (see
                // collector.rs), and guest code cannot mutate a blob's bytes.
                let bytes = self.copy_blob_range(&receiver, start, end)?;
                let blob = self.alloc_blob(bytes, content_type)?;
                self.join_object_mutation_label(blob, &label)?;
                if label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(label))?;
                }
                Ok(Value::Object(blob))
            }
            "text" => {
                let text = self.decode_blob_text(&receiver)?;
                let promise = self
                    .create_fulfilled_promise(Self::value_to_js_value(&Value::str(text)), label)?;
                Ok(Value::Promise(promise.0))
            }
            "arrayBuffer" | "bytes" => {
                let buffer = self.copy_blob_binary(&receiver, method == "bytes")?;
                // Preserve provenance on the object AND its backing binary
                // store, rather than relying only on the fulfilled Promise's
                // label.
                self.join_object_mutation_label(buffer, &label)?;
                if label != Label::Public {
                    self.join_binary_storage_label(buffer, &label)?;
                    for prop_name in ["length", "byteLength", "byteOffset"] {
                        let key = RuntimePropertyKey::String(JsString::from(prop_name));
                        if self
                            .heap
                            .get(buffer.0 as usize)
                            .is_some_and(|object| object.contains_own_runtime_property(&key))
                        {
                            self.set_own_runtime_property_label(buffer, &key, &label)?;
                        }
                    }
                }
                let backing = self
                    .heap
                    .get(buffer.0 as usize)
                    .and_then(|object| object.typed_array.as_deref())
                    .map(|view| view.buffer);
                if let Some(backing) = backing {
                    self.join_object_mutation_label(backing, &label)?;
                    if label != Label::Public {
                        let key = RuntimePropertyKey::String(JsString::from("byteLength"));
                        if self
                            .heap
                            .get(backing.0 as usize)
                            .is_some_and(|object| object.contains_own_runtime_property(&key))
                        {
                            self.set_own_runtime_property_label(backing, &key, &label)?;
                        }
                    }
                }
                if method == "bytes" {
                    // Node's async byte-view operation observes completion of
                    // the binary read before resolving its public promise.
                    // Register native adoption while `promise` is still pending
                    // so resolution queues one microtask hop instead of settling
                    // synchronously, without guest-replaceable constructors.
                    let promise = self.create_promise()?;
                    let read = self.create_promise()?;
                    self.resolve_promise_to_native(read, promise, label.clone())?;
                    self.fulfill_promise(
                        promise,
                        Self::value_to_js_value(&Value::Object(buffer)),
                        label,
                    )?;
                    Ok(Value::Promise(read.0))
                } else {
                    let promise = self.create_fulfilled_promise(
                        Self::value_to_js_value(&Value::Object(buffer)),
                        label,
                    )?;
                    Ok(Value::Promise(promise.0))
                }
            }
            _ => Err(InterpreterError::TypeError {
                expected: "a Blob.prototype method".to_string(),
                got: method.to_string(),
            }),
        }
    }

    fn object_url_registry_if_present(&self) -> Option<ObjectId> {
        self.builtin_prototypes
            .get(OBJECT_URL_REGISTRY_KEY)
            .copied()
    }

    fn observe_object_url_registry_label(
        &mut self,
        registry: ObjectId,
    ) -> Result<(), InterpreterError> {
        if let Some(label) = self.object_mutation_labels.get(&registry) {
            let label =
                self.clone_dominant_label_with_temporary_budget(label, &Label::Public, 0)?;
            self.json_observe_label(label)?;
        }
        Ok(())
    }

    /// Resolve the private registry without copying its immutable Blob data.
    /// Membership observations, including misses after revocation, retain the
    /// registry's mutation label. The deterministic URL is not an authority or
    /// a confidentiality boundary: a guessed public URL still observes the
    /// registered entry and Blob labels.
    pub(super) fn registered_blob_url(
        &mut self,
        url: &str,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        if !url.starts_with(OBJECT_URL_PREFIX) {
            return Ok(None);
        }
        let Some(registry) = self.object_url_registry_if_present() else {
            return Ok(None);
        };
        self.observe_object_url_registry_label(registry)?;
        let object = self
            .heap
            .get(registry.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: registry.0 })?;
        let Some(Value::Object(blob_id)) = object.properties.get(url) else {
            return Ok(None);
        };
        let blob_id = *blob_id;
        let mut label = object
            .property_labels()
            .and_then(|labels| labels.get(url))
            .unwrap_or(&Label::Public);
        if let Some(mutation) = self.object_mutation_labels.get(&blob_id)
            && mutation > label
        {
            label = mutation;
        }
        if let Some(storage) = self.binary_storage_label_ref(blob_id)
            && storage > label
        {
            label = storage;
        }
        let label = self.clone_dominant_label_with_temporary_budget(label, &Label::Public, 0)?;
        self.json_observe_label(label)?;
        Ok(self.blob_data(&Value::Object(blob_id)).map(|_| blob_id))
    }

    fn ensure_object_url_registry(&mut self) -> Result<ObjectId, InterpreterError> {
        if let Some(id) = self.object_url_registry_if_present() {
            return Ok(id);
        }
        let object = self.alloc_object_with_prototype(None)?;
        self.mutate_builtin_prototypes(|prototypes| {
            prototypes.insert(OBJECT_URL_REGISTRY_KEY.to_string(), object);
        });
        Ok(object)
    }

    fn format_deterministic_object_url(counter: u64) -> String {
        let hi = (counter >> 48) as u16;
        let lo = counter & 0x0000_ffff_ffff_ffff;
        format!("{OBJECT_URL_PREFIX}00000000-{hi:04x}-4000-8000-{lo:012x}")
    }

    /// Node `URL.createObjectURL(blob)` (bd-cskfd): validates a genuine native
    /// `Blob` (or subclass such as `File`), mints a deterministic UUID-shaped
    /// `blob:nodedata:<uuid>` handle without ambient randomness, and roots the
    /// `Blob` in the per-interpreter registry until revoked.
    pub(super) fn url_create_object_url(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let input_value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let mut input_label = self
            .join_arg_range_label(args)?
            .join(&self.url_argument_state_label(&[Some(&input_value)]));
        if let Value::Object(id) = input_value {
            if let Some(mutation_label) = self.object_mutation_labels.get(&id) {
                input_label = input_label.join(mutation_label);
            }
            if let Some(storage_label) = self.binary_storage_label_ref(id) {
                input_label = input_label.join(storage_label);
            }
        }
        self.url_conversion_scope(input_label, |core| {
            let Value::Object(blob_id) = input_value else {
                let received = core.node_received_description(&input_value);
                return Err(core.throw_legacy_url_type_error(
                    "ERR_INVALID_ARG_TYPE",
                    format!(
                        "The \"obj\" argument must be an instance of Blob. Received {received}"
                    ),
                ));
            };
            if core.blob_data(&Value::Object(blob_id)).is_none() {
                let received = core.node_received_description(&Value::Object(blob_id));
                return Err(core.throw_legacy_url_type_error(
                    "ERR_INVALID_ARG_TYPE",
                    format!(
                        "The \"obj\" argument must be an instance of Blob. Received {received}"
                    ),
                ));
            }
            if let Some(registry) = core.object_url_registry_if_present() {
                // The next deterministic ID also reveals registry history.
                core.observe_object_url_registry_label(registry)?;
            }
            let entry_label = core.json_parse_context_label()?;
            let counter = core
                .object_url_registry_if_present()
                .and_then(|registry| core.heap.get(registry.0 as usize))
                .and_then(|object| object.properties.get(OBJECT_URL_NEXT_ID_KEY))
                .and_then(|value| match value {
                    Value::Int(next) => u64::try_from(*next).ok(),
                    _ => None,
                })
                .unwrap_or(1);
            let next_counter = counter
                .checked_add(1)
                .and_then(|value| i64::try_from(value).ok())
                .ok_or_else(|| InterpreterError::RangeError {
                    message: "object URL counter exhausted".to_string(),
                })?;
            let url = Self::format_deterministic_object_url(counter);
            core.check_string_limit(url.len())?;
            let projected_bytes =
                Self::estimate_property_entry_bytes(&url, &Value::Object(blob_id))
                    .saturating_add(Self::estimate_property_entry_bytes(
                        OBJECT_URL_NEXT_ID_KEY,
                        &Value::Int(next_counter),
                    ))
                    .saturating_add(Self::estimate_label_bytes(&entry_label))
                    .saturating_add(Self::estimate_string_bytes(&url))
                    .saturating_add(if core.object_url_registry_if_present().is_none() {
                        Self::estimate_heap_object_bytes(&HeapObject::new())
                    } else {
                        0
                    });
            core.check_temporary_memory_budget(projected_bytes)?;

            let registry = core.ensure_object_url_registry()?;
            // Admit the membership label before publishing an entry or
            // advancing the counter. Revocation must not erase this history.
            core.join_object_mutation_label(registry, &entry_label)?;
            let url_key = RuntimePropertyKey::String(JsString::from(url.as_str()));
            let counter_key = RuntimePropertyKey::String(JsString::from(OBJECT_URL_NEXT_ID_KEY));
            core.set_object_runtime_property(registry, url_key.clone(), Value::Object(blob_id))?;
            if let Err(error) =
                core.set_own_runtime_property_label(registry, &url_key, &entry_label)
            {
                let _ = core.remove_object_property(registry, &url);
                return Err(error);
            }
            if let Err(error) =
                core.set_object_runtime_property(registry, counter_key, Value::Int(next_counter))
            {
                let _ = core.remove_object_property(registry, &url);
                return Err(error);
            }
            Ok(Value::str(url))
        })
    }

    /// Node `URL.revokeObjectURL(url)` (bd-cskfd): requires at least one
    /// argument (`ERR_MISSING_ARGS` when omitted), coerces via Web IDL
    /// `ToString`, and removes any registered entry so the `Blob` is unrooted
    /// and its registry charge is released. Unknown/non-matching URLs are a
    /// no-op.
    pub(super) fn url_revoke_object_url(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let input_value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let input_label = self
            .join_arg_range_label(args)?
            .join(&self.url_argument_state_label(&[Some(&input_value)]));
        self.url_conversion_scope(input_label, |core| {
            if args.count == 0 {
                return Err(core.throw_legacy_url_type_error(
                    "ERR_MISSING_ARGS",
                    "The \"url\" argument must be specified".to_string(),
                ));
            }
            let url = core.url_input_to_string(module, input_value)?;
            if url.starts_with(OBJECT_URL_PREFIX)
                && let Some(registry) = core.object_url_registry_if_present()
            {
                core.registered_blob_url(&url)?;
                let label = core.json_parse_context_label()?;
                core.join_object_mutation_label(registry, &label)?;
                core.remove_object_property(registry, &url)?;
            }
            Ok(Value::Undefined)
        })
    }

    /// Node `buffer.resolveObjectURL(id)` (bd-cskfd): returns a fresh `Blob`
    /// with the registered payload and MIME type, preserving all IFC labels
    /// from both the lookup argument and the registered `Blob` (preventing
    /// taint laundering even through guessed deterministic URLs), or
    /// `undefined` if unregistered/revoked.
    pub(super) fn buffer_resolve_object_url(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let input_value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let input_label = self
            .join_arg_range_label(args)?
            .join(&self.url_argument_state_label(&[Some(&input_value)]));
        self.url_conversion_scope(input_label, |core| {
            if args.count == 0 || matches!(input_value, Value::Undefined) {
                return Ok(Value::Undefined);
            }
            let url = core.url_input_to_string(module, input_value)?;
            let Some(blob_id) = core.registered_blob_url(&url)? else {
                return Ok(Value::Undefined);
            };

            let Some((byte_len, type_bytes)) =
                core.blob_data(&Value::Object(blob_id)).map(|data| {
                    (
                        data.bytes.len(),
                        Self::estimate_string_bytes(&data.content_type),
                    )
                })
            else {
                return Ok(Value::Undefined);
            };
            let projected_resolved_bytes = Self::estimate_heap_object_bytes(&HeapObject::new())
                .saturating_add(std::mem::size_of::<BlobData>() as u64)
                .saturating_add(type_bytes)
                .saturating_add(u64::try_from(byte_len).unwrap_or(u64::MAX));
            core.check_temporary_memory_budget(projected_resolved_bytes)?;
            let (bytes, content_type) = {
                let data = core
                    .blob_data(&Value::Object(blob_id))
                    .expect("registered blob verified above");
                (data.bytes.clone(), data.content_type.clone())
            };
            let resolved = core.alloc_blob(bytes, content_type)?;
            let label = core.json_parse_context_label()?;
            if label != Label::Public {
                core.join_object_mutation_label(resolved, &label)?;
            }
            Ok(Value::Object(resolved))
        })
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
        InterpreterCore::new(config, "blob-borrowed-reads")
    }

    fn assert_text_lengths(bytes: &[u8]) {
        let expected = String::from_utf8_lossy(bytes);
        assert_eq!(
            lossy_text_lengths(bytes),
            (expected.len(), expected.encode_utf16().count()),
            "bytes={bytes:?}"
        );
    }

    #[test]
    fn replacement_length_scan_matches_all_two_byte_inputs() {
        assert_text_lengths(&[]);
        for first in 0..=u8::MAX {
            assert_text_lengths(&[first]);
            for second in 0..=u8::MAX {
                assert_text_lengths(&[first, second]);
            }
        }
        let mut seed = 0x0b10_b226_u32;
        for length in 0..128 {
            let bytes = (0..length)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect::<Vec<_>>();
            assert_text_lengths(&bytes);
        }
        for bytes in [
            "aé€😀".as_bytes(),
            b"\xf0\x9f\x98\x80\xe2\x82",
            b"\xed\xa0\x80\xf4\x90\x80\x80",
            b"\xef\xbb\xbf\x00\xff",
        ] {
            assert_text_lengths(bytes);
        }
    }

    #[test]
    fn native_text_removes_only_a_leading_utf8_bom() {
        let mut core = core();
        // Expected text was checked against Node v22.16.0 Blob.text().
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"\xef\xbb\xbfA", "A"),
            (b"\xef\xbb\xbf\xef\xbb\xbfA", "\u{feff}A"),
            (b"A\xef\xbb\xbf", "A\u{feff}"),
            (b"\xff\xfeA\x00", "\u{fffd}\u{fffd}A\0"),
            (b"\xe2\x82", "\u{fffd}"),
            (b"\xef\xbb", "\u{fffd}"),
            (b"\xff\x00\xf0\x9f\x98\x80", "\u{fffd}\0😀"),
        ];
        for &(bytes, expected) in cases {
            let id = core
                .alloc_blob(bytes.to_vec(), "text/plain;charset=utf-16le".to_string())
                .unwrap();
            let receiver = Value::Object(id);
            assert_eq!(core.decode_blob_text(&receiver).unwrap(), expected);
            assert_eq!(core.blob_data(&receiver).unwrap().bytes, bytes);
        }
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn native_text_checks_utf16_length_and_exact_replacement_headroom() {
        let mut core = core();
        let id = core
            .alloc_blob(b"\xef\xbb\xbf\xf0\x9f\x98\x80\xff".to_vec(), String::new())
            .unwrap();
        let receiver = Value::Object(id);
        core.config.max_string_size = 2;
        assert!(matches!(
            core.decode_blob_text(&receiver),
            Err(InterpreterError::StringLimitExceeded { length: 3, max: 2 })
        ));
        core.config.max_string_size = 3;
        let baseline = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = baseline + 6;
        assert!(matches!(
            core.decode_blob_text(&receiver),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        core.config.max_total_memory_bytes = baseline + 7;
        assert_eq!(core.decode_blob_text(&receiver).unwrap(), "😀\u{fffd}");
        assert_eq!(core.estimated_memory_bytes(), baseline);
    }

    #[test]
    fn tiny_slices_need_only_result_sized_headroom_and_are_independent() {
        let mut core = core();
        let id = core
            .alloc_blob(vec![0x5a; 1 << 20], "application/octet-stream".to_string())
            .unwrap();
        let receiver = Value::Object(id);
        let baseline = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = baseline + 4;
        for start in [0, 1, 4095, (1 << 20) - 4] {
            let mut result = core.copy_blob_range(&receiver, start, start + 4).unwrap();
            assert_eq!(result, [0x5a; 4]);
            result.fill(0);
            assert_eq!(core.blob_data(&receiver).unwrap().bytes[start], 0x5a);
        }
        core.config.max_total_memory_bytes = baseline;
        assert!(core.copy_blob_range(&receiver, 10, 5).unwrap().is_empty());
        assert!(matches!(
            core.copy_blob_range(&receiver, 0, 1),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn canonical_string_parts_preserve_surrogates_rope_boundaries_and_budget() {
        let mut core = core();
        let high = JsString::from_code_units(&[0xd83d]);
        let low = JsString::from_code_units(&[0xde00]);
        let rope = high.concat(&low);
        let parts = [high, low, rope, JsString::from("aé€\0")];
        let expected = parts
            .iter()
            .flat_map(|text| {
                // Independent standard-library oracle, decoding each Blob part
                // separately so isolated halves cannot pair across parts.
                char::decode_utf16(text.encode_utf16())
                    .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
            })
            .collect::<String>();
        let baseline = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = baseline + expected.len() as u64;
        let mut bytes = Vec::new();
        let mut observed_label = Label::Public;
        for text in parts {
            core.append_blob_part(None, &Value::Str(text), &mut bytes, &mut observed_label)
                .unwrap();
        }
        assert_eq!(bytes, expected.as_bytes());
        assert_eq!(observed_label, Label::Public);
        assert!(matches!(
            core.append_blob_part(None, &Value::str("x"), &mut bytes, &mut observed_label),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(bytes, expected.as_bytes());
    }

    #[test]
    fn string_conversion_releases_only_its_own_scratch_on_error() {
        let mut core = core();
        let baseline = core.estimated_memory_bytes();
        core.json_reserve_temporary(97).unwrap();
        let outer = core.json_parse_temporary_bytes;
        let mut bytes = vec![65; 128];
        let mut observed_label = Label::Public;
        let symbol = Value::Symbol(WellKnownSymbol::Iterator.id());
        assert!(matches!(
            core.append_blob_part(None, &symbol, &mut bytes, &mut observed_label),
            Err(InterpreterError::TypeError { .. })
        ));
        assert_eq!(bytes, vec![65; 128]);
        assert_eq!(core.json_parse_temporary_bytes, outer);
        assert!(core.active_inline_callback_context_label.is_none());
        core.config.max_total_memory_bytes = baseline + outer + 127;
        assert!(matches!(
            core.append_blob_part(None, &Value::Int(7), &mut bytes, &mut observed_label),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(bytes, vec![65; 128]);
        assert_eq!(core.json_parse_temporary_bytes, outer);
        core.json_release_temporary(outer);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn borrowed_blob_helpers_still_reject_unbranded_receivers() {
        let core = core();
        for receiver in [Value::Undefined, Value::Null, Value::str("not a Blob")] {
            assert!(matches!(
                core.decode_blob_text(&receiver),
                Err(InterpreterError::TypeError { .. })
            ));
            assert!(matches!(
                core.copy_blob_range(&receiver, 0, 0),
                Err(InterpreterError::TypeError { .. })
            ));
        }
    }

    #[test]
    fn bytes_method_is_registered_without_changing_existing_methods() {
        for name in ["slice", "text", "arrayBuffer", "bytes"] {
            let method = BuiltinFunction::blob_method(name).unwrap();
            assert_eq!(method.display_name(), name);
        }
        assert!(BuiltinFunction::blob_method("not-a-blob-method").is_none());
    }

    #[test]
    fn binary_reads_keep_exact_bytes_and_independent_writable_backings() {
        let mut core = core();
        for source in [vec![], vec![0, 255, 239, 187, 191, 13, 10, 128]] {
            let blob = core
                .alloc_blob(source.clone(), "text/plain".into())
                .unwrap();
            let receiver = Value::Object(blob);
            let first = core.copy_blob_binary(&receiver, true).unwrap();
            let second = core.copy_blob_binary(&receiver, true).unwrap();
            let raw = core.copy_blob_binary(&receiver, false).unwrap();
            let first_view = core.heap[first.0 as usize]
                .typed_array
                .as_deref()
                .unwrap()
                .clone();
            let second_view = core.heap[second.0 as usize]
                .typed_array
                .as_deref()
                .unwrap()
                .clone();
            assert_eq!(first_view.kind, TypedArrayKind::Uint8);
            assert_eq!(first_view.byte_offset, 0);
            assert_eq!(first_view.byte_length, source.len());
            assert_ne!(first_view.buffer, second_view.buffer);
            assert_ne!(first_view.buffer, raw);
            assert_eq!(
                core.text_codec_input_bytes(&Value::Object(first)).unwrap(),
                source
            );
            assert_eq!(
                core.text_codec_input_bytes(&Value::Object(raw)).unwrap(),
                source
            );
            core.with_array_buffer_bytes_mut(first_view.buffer, |bytes| bytes.fill(7))
                .unwrap();
            assert_eq!(
                core.text_codec_input_bytes(&Value::Object(second)).unwrap(),
                source
            );
            assert_eq!(
                core.text_codec_input_bytes(&Value::Object(raw)).unwrap(),
                source
            );
            assert_eq!(
                core.require_blob_data(&receiver, "bytes").unwrap().bytes,
                source
            );
            assert_eq!(core.json_parse_temporary_bytes, 0);
        }
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn binary_read_refuses_staging_before_allocating_and_releases_failed_scratch() {
        for typed in [false, true] {
            let mut core = core();
            let blob = core.alloc_blob(vec![42; 4096], String::new()).unwrap();
            let receiver = Value::Object(blob);
            let baseline = core.estimated_memory_bytes();
            let objects = core.heap.len();
            core.config.max_total_memory_bytes = baseline + 4095;
            assert!(matches!(
                core.copy_blob_binary(&receiver, typed),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(core.heap.len(), objects);
            assert_eq!(core.estimated_memory_bytes(), baseline);
            assert_eq!(core.json_parse_temporary_bytes, 0);
            // Staging fits but the simultaneously live destination cannot.
            core.config.max_total_memory_bytes = baseline + 4096;
            assert!(matches!(
                core.copy_blob_binary(&receiver, typed),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn binary_reads_do_not_consume_or_release_an_outer_native_scratch_reservation() {
        let mut core = core();
        let blob = core.alloc_blob(vec![1, 2, 3], String::new()).unwrap();
        core.json_reserve_temporary(97).unwrap();
        let outer = core.json_parse_temporary_bytes;
        for typed in [false, true] {
            core.copy_blob_binary(&Value::Object(blob), typed).unwrap();
            assert_eq!(core.json_parse_temporary_bytes, outer);
        }
        core.json_release_temporary(97);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn binary_reads_refuse_unbranded_receivers_before_any_allocation() {
        let mut core = core();
        let baseline = core.estimated_memory_bytes();
        for receiver in [Value::Undefined, Value::Null, Value::str("not a blob")] {
            for typed in [false, true] {
                assert!(matches!(
                    core.copy_blob_binary(&receiver, typed),
                    Err(InterpreterError::TypeError { .. })
                ));
                assert_eq!(core.estimated_memory_bytes(), baseline);
                assert_eq!(core.json_parse_temporary_bytes, 0);
            }
        }
    }

    #[test]
    fn object_url_registry_roots_blob_until_revoked_and_reclaims_cleanly_bd_cskfd() {
        let mut core = core();
        let blob = core
            .alloc_blob(vec![0xab; 4096], "application/octet-stream".to_string())
            .unwrap();
        core.seed_register(0, Value::Object(blob)).unwrap();
        let url_value = core
            .url_create_object_url(RegRange { start: 0, count: 1 })
            .unwrap();
        let Value::Str(url) = url_value.clone() else {
            panic!("expected object URL string, got {url_value:?}");
        };
        assert_eq!(
            url.as_str(),
            Some("blob:nodedata:00000000-0000-4000-8000-000000000001")
        );
        // Drop the guest register reference: the registry must keep the Blob alive across GC.
        core.seed_register(0, Value::Undefined).unwrap();
        core.gc_safe_point();
        assert!(
            core.blob_data(&Value::Object(blob)).is_some(),
            "registered Blob must remain GC-rooted until revoked"
        );
        // Resolve produces a distinct Blob with identical payload.
        core.seed_register(0, Value::Str(url.clone())).unwrap();
        let resolved = core
            .buffer_resolve_object_url(None, RegRange { start: 0, count: 1 })
            .unwrap();
        let Value::Object(resolved_id) = resolved else {
            panic!("expected resolved Blob, got {resolved:?}");
        };
        assert_ne!(resolved_id, blob);
        assert_eq!(core.blob_data(&resolved).unwrap().bytes, vec![0xab; 4096]);
        assert_eq!(
            core.blob_data(&resolved).unwrap().content_type,
            "application/octet-stream"
        );
        // Revoke unroots the Blob and releases registry entry memory.
        core.seed_register(0, Value::Str(url.clone())).unwrap();
        let revoked = core
            .url_revoke_object_url(None, RegRange { start: 0, count: 1 })
            .unwrap();
        assert_eq!(revoked, Value::Undefined);
        core.seed_register(0, Value::Str(url)).unwrap();
        assert_eq!(
            core.buffer_resolve_object_url(None, RegRange { start: 0, count: 1 })
                .unwrap(),
            Value::Undefined
        );
        core.seed_register(0, Value::Undefined).unwrap();
        let before_gc = core.estimated_memory_bytes();
        core.gc_safe_point();
        assert!(
            core.estimated_memory_bytes() < before_gc,
            "revoked Blob and temporary resolved Blob must be reclaimed by GC"
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn object_url_revocation_keeps_classified_membership_on_public_misses() {
        let mut core = core();
        let blob = core.alloc_blob(vec![1, 2, 3], String::new()).unwrap();
        core.seed_register(0, Value::Object(blob)).unwrap();
        let url = core
            .url_create_object_url(RegRange { start: 0, count: 1 })
            .unwrap();
        core.seed_register(0, url.clone()).unwrap();
        core.set_register_label(0, Label::Secret).unwrap();
        core.url_revoke_object_url(None, RegRange { start: 0, count: 1 })
            .unwrap();
        let registry = core.object_url_registry_if_present().unwrap();
        assert_eq!(
            core.object_mutation_labels.get(&registry),
            Some(&Label::Secret)
        );

        // Drop all caller provenance before resolving a public copy. The
        // removed entry's property label no longer exists; the registry's
        // retained membership label must protect both public entry points.
        for direct_lookup in [false, true] {
            core.clear_pending_hostcall_result_label();
            core.set_register_label(0, Label::Public).unwrap();
            assert_eq!(core.json_parse_context_label().unwrap(), Label::Public);
            if direct_lookup {
                let Value::Str(url) = &url else {
                    panic!("native object URL must be a string");
                };
                assert_eq!(
                    core.scoped_conversion(|core| core.registered_blob_url(url.as_ref()))
                        .unwrap(),
                    None
                );
            } else {
                assert_eq!(
                    core.buffer_resolve_object_url(None, RegRange { start: 0, count: 1 })
                        .unwrap(),
                    Value::Undefined
                );
            }
            assert_eq!(core.json_parse_context_label().unwrap(), Label::Secret);
        }
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn deterministic_object_url_counter_retains_classified_registry_history() {
        let mut core = core();
        let first = core.alloc_blob(vec![1], String::new()).unwrap();
        let second = core.alloc_blob(vec![2], String::new()).unwrap();
        core.seed_register(0, Value::Object(first)).unwrap();
        core.set_register_label(0, Label::Secret).unwrap();
        core.url_create_object_url(RegRange { start: 0, count: 1 })
            .unwrap();

        core.clear_pending_hostcall_result_label();
        core.seed_register(0, Value::Object(second)).unwrap();
        core.set_register_label(0, Label::Public).unwrap();
        assert_eq!(core.json_parse_context_label().unwrap(), Label::Public);
        let url = core
            .url_create_object_url(RegRange { start: 0, count: 1 })
            .unwrap();
        assert_eq!(
            url,
            Value::str("blob:nodedata:00000000-0000-4000-8000-000000000002")
        );
        assert_eq!(core.json_parse_context_label().unwrap(), Label::Secret);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn object_url_budget_refusal_leaves_zero_accounting_drift_bd_cskfd() {
        let mut core = core();
        let blob = core
            .alloc_blob(vec![7; 512], "text/plain".to_string())
            .unwrap();
        core.seed_register(0, Value::Object(blob)).unwrap();
        let baseline = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = baseline + 16;
        assert!(matches!(
            core.url_create_object_url(RegRange { start: 0, count: 1 }),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert!(core.object_url_registry_if_present().is_none());
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        // Allow registration, then refuse cloning on resolveObjectURL under a tight cap.
        core.config.max_total_memory_bytes = baseline + 1024 * 64;
        let url = core
            .url_create_object_url(RegRange { start: 0, count: 1 })
            .unwrap();
        core.seed_register(0, url).unwrap();
        let after_create = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = after_create + 128;
        assert!(matches!(
            core.buffer_resolve_object_url(None, RegRange { start: 0, count: 1 }),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}
