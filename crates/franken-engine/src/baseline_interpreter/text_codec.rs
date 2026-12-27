//! WHATWG Encoding: `TextEncoder` and `TextDecoder` (bd-3l74k).
//!
//! Pure builtins with no authority. The encoder produces UTF-8 into a fresh
//! Uint8Array, allocated as `new Uint8Array(n)` is; lone surrogates encode as
//! U+FFFD. The decoder supports utf-8 (with BOM handling and U+FFFD
//! replacement of maximal ill-formed subparts, or a TypeError when `fatal`),
//! utf-16le/be, Shift_JIS, EUC-JP, and all WHATWG legacy single-byte encodings.
//! `latin1`, `ascii`
//! and `iso-8859-1` still name windows-1252, not an identity mapping.
//! Unsupported labels are a RangeError. Streaming decode retains
//! at most three copied bytes and one BOM decision per decoder. An ordinary
//! decode call flushes the stream; a subsequent call starts a fresh stream.

use super::*;

mod decoder;
mod encoder;
mod japanese;
mod single_byte;

#[cfg(test)]
mod prefix_tests;

/// The internal-slot tags of encoder and decoder instances.
pub(super) const TEXT_ENCODER_TYPE: &str = "TextEncoder";
pub(super) const TEXT_DECODER_TYPE: &str = "TextDecoder";

/// What an input without bytes should have been.
const NOT_DECODABLE: &str = "ArrayBuffer, TypedArray or DataView to decode";

/// The canonical encoding name of a TextDecoder label (WHATWG Encoding 4.2,
/// for the encodings supported here), or `None` when it is unsupported.
fn canonical_decoder_encoding(label: &str) -> Option<&'static str> {
    let label = label
        .trim_matches(|ch: char| matches!(ch, '\t' | '\n' | '\u{c}' | '\r' | ' '))
        .to_ascii_lowercase();
    match label.as_str() {
        "unicode-1-1-utf-8" | "unicode11utf8" | "unicode20utf8" | "utf-8" | "utf8"
        | "x-unicode20utf8" => Some("utf-8"),
        "csunicode" | "iso-10646-ucs-2" | "ucs-2" | "unicode" | "unicodefeff" | "utf-16"
        | "utf-16le" => Some("utf-16le"),
        "unicodefffe" | "utf-16be" => Some("utf-16be"),
        "ansi_x3.4-1968" | "ascii" | "cp1252" | "cp819" | "csisolatin1" | "ibm819"
        | "iso-8859-1" | "iso-ir-100" | "iso8859-1" | "iso88591" | "iso_8859-1"
        | "iso_8859-1:1987" | "l1" | "latin1" | "us-ascii" | "windows-1252" | "x-cp1252" => {
            Some("windows-1252")
        }
        _ => {
            single_byte::canonical_encoding(&label).or_else(|| japanese::canonical_encoding(&label))
        }
    }
}

/// windows-1252 bytes 0x80..=0x9F (WHATWG index-windows-1252); the rest map
/// to the code point of the same value.
const WINDOWS_1252_HIGH: [u16; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
];

impl InterpreterCore {
    /// `new TextEncoder()`.
    pub(super) fn construct_text_encoder(&mut self) -> Result<Value, InterpreterError> {
        let prototype = self.ensure_builtin_prototype(TEXT_ENCODER_TYPE)?;
        let encoder = self.alloc_object_with_prototype(Some(prototype))?;
        self.set_object_brand(encoder, TEXT_ENCODER_TYPE)?;
        if let Some(exec_ctx) = self.active_execution_context_label().cloned()
            && exec_ctx != Label::Public
        {
            self.join_object_mutation_label(encoder, &exec_ctx)?;
            self.join_into_pending_hostcall_result_label(Some(exec_ctx))?;
        }
        Ok(Value::Object(encoder))
    }

    /// `new TextDecoder(label = "utf-8", { fatal, ignoreBOM })`.
    pub(super) fn construct_text_decoder(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        let label_arg = self.arg_or_undefined(args, 0)?;
        observed = self.join_value_intrinsic_ifc_label(observed, &label_arg)?;
        let label = match label_arg {
            Value::Undefined => "utf-8".to_string(),
            Value::Str(label) => label.to_string(),
            other => {
                let text = self
                    .scoped_conversion(|core| core.conversion_to_string(module, other))?
                    .to_string();
                if let Some(converted) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&converted);
                }
                text
            }
        };
        let options = self.arg_or_undefined(args, 1)?;
        if !matches!(options, Value::Undefined | Value::Null) && !options.is_object_like() {
            return Err(self.argument_type_error(module, "options", "of type object", &options));
        }
        let Some(encoding) = canonical_decoder_encoding(&label) else {
            let message = format!("The \"{label}\" encoding is not supported");
            let error =
                self.throw_buffer_node_error("RangeError", "ERR_ENCODING_NOT_SUPPORTED", message);
            return Err(self.error_about(&observed, error));
        };
        let (fatal, ignore_bom) = match options {
            Value::Object(options) => {
                if let Some(mutation_label) = self.object_mutation_labels.get(&options) {
                    observed = observed.join(mutation_label);
                }
                let fatal_key = RuntimePropertyKey::String(JsString::from("fatal"));
                observed = observed.join(&self.runtime_property_label(options, &fatal_key));
                self.clear_pending_hostcall_result_label();
                let fatal = self.proxy_aware_get_property(
                    module,
                    options,
                    "fatal",
                    Value::Object(options),
                    0,
                )?;
                if let Some(getter_label) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&getter_label);
                }
                let ignore_bom_key = RuntimePropertyKey::String(JsString::from("ignoreBOM"));
                observed = observed.join(&self.runtime_property_label(options, &ignore_bom_key));
                self.clear_pending_hostcall_result_label();
                let ignore_bom = self.proxy_aware_get_property(
                    module,
                    options,
                    "ignoreBOM",
                    Value::Object(options),
                    0,
                )?;
                if let Some(getter_label) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&getter_label);
                }
                (fatal.is_truthy(), ignore_bom.is_truthy())
            }
            _ => (false, false),
        };
        let prototype = self.ensure_builtin_prototype(TEXT_DECODER_TYPE)?;
        let decoder = self.alloc_object_with_prototype(Some(prototype))?;
        self.set_object_brand(decoder, TEXT_DECODER_TYPE)?;
        self.set_host_slots(
            decoder,
            HostObjectSlots::TextDecoder(TextDecoderSlots {
                encoding: JsString::from(encoding),
                fatal,
                ignore_bom,
                state: 0,
            }),
        )?;
        if observed != Label::Public {
            self.join_object_mutation_label(decoder, &observed)?;
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(Value::Object(decoder))
    }

    /// The receiver of a TextEncoder/TextDecoder method, checked by brand.
    fn text_codec_receiver(
        &self,
        receiver: &Value,
        type_name: &str,
        method: &str,
    ) -> Result<ObjectId, InterpreterError> {
        if let Value::Object(object_id) = receiver
            && self
                .heap
                .get(object_id.0 as usize)
                .is_some_and(|object| object.brand() == Some(type_name))
        {
            return Ok(*object_id);
        }
        Err(InterpreterError::TypeError {
            expected: format!("{type_name} receiver for {method}"),
            got: receiver.type_name().to_string(),
        })
    }

    /// TextEncoder.prototype.encode / encodeInto and
    /// TextDecoder.prototype.decode.
    pub(super) fn text_codec_method(
        &mut self,
        module: Option<&Ir3Module>,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        match method {
            "encode" => {
                let encoder = self.text_codec_receiver(&receiver, TEXT_ENCODER_TYPE, method)?;
                let text = self.text_codec_input_string(args)?;
                let mut label = self.join_arg_range_with_object_mutation_label(args)?;
                if let Some(exec_ctx) = self.active_execution_context_label() {
                    label = label.join(exec_ctx);
                }
                if let Some(encoder_label) = self.object_mutation_labels.get(&encoder) {
                    label = label.join(encoder_label);
                }
                // The canonical projection already implements USVString's
                // lone-surrogate replacement; do not transcode it twice.
                let bytes = text.as_utf8_projection().as_bytes();
                let view = self.alloc_uint8_array_from_bytes(bytes)?;
                if label != Label::Public {
                    self.label_fresh_byte_view(view, &label)?;
                    self.join_into_pending_hostcall_result_label(Some(label))?;
                }
                Ok(Value::Object(view))
            }
            "encodeInto" => {
                let encoder = self.text_codec_receiver(&receiver, TEXT_ENCODER_TYPE, method)?;
                let text = match self.arg_or_undefined(args, 0)? {
                    Value::Str(text) => text,
                    other => {
                        return Err(self.argument_type_error(
                            module,
                            "src",
                            "of type string",
                            &other,
                        ));
                    }
                };
                let destination = self.arg_or_undefined(args, 1)?;
                let bytes = match &destination {
                    Value::Object(object_id) => self
                        .heap
                        .get(object_id.0 as usize)
                        .and_then(|object| object.typed_array.as_deref().cloned())
                        .filter(|view| view.kind == TypedArrayKind::Uint8)
                        .map(|view| (*object_id, view)),
                    _ => None,
                };
                let Some((dest_id, view)) = bytes else {
                    return Err(self.argument_type_error(
                        module,
                        "dest",
                        "an instance of Uint8Array",
                        &destination,
                    ));
                };
                let (encoded, read) = encoder::encoded_prefix(&text, view.byte_length);
                let written = encoded.len();
                let offset = view.byte_offset;
                // A transferred or shrunk buffer leaves the view with length 0
                // but its old byte offset, over a backing that may now be
                // empty: slicing `bytes[offset..offset]` panicked. Nothing to
                // write is a no-op; bytes that no longer fit are a TypeError.
                let stored = self.with_array_buffer_bytes_mut(view.buffer, |bytes| match bytes
                    .get_mut(offset..offset.saturating_add(written))
                {
                    Some(destination) => {
                        destination.copy_from_slice(encoded);
                        true
                    }
                    None => written == 0,
                })?;
                if !stored {
                    return Err(InterpreterError::TypeError {
                        expected:
                            "an attached, in-bounds Uint8Array for TextEncoder.prototype.encodeInto"
                                .to_string(),
                        got: "a detached or out-of-bounds view".to_string(),
                    });
                }
                let mut label = self.join_arg_range_with_object_mutation_label(args)?;
                if let Some(exec_ctx) = self.active_execution_context_label() {
                    label = label.join(exec_ctx);
                }
                if let Some(encoder_label) = self.object_mutation_labels.get(&encoder) {
                    label = label.join(encoder_label);
                }
                label = label.join(&self.binary_storage_label(dest_id));
                if label != Label::Public {
                    self.join_written_bytes_label(dest_id, &label)?;
                }
                let result = self.alloc_object_with_prototype(None)?;
                self.set_object_property(
                    result,
                    "read".to_string(),
                    Value::Int(i64::try_from(read).unwrap_or(i64::MAX)),
                )?;
                self.set_object_property(
                    result,
                    "written".to_string(),
                    Value::Int(i64::try_from(written).unwrap_or(i64::MAX)),
                )?;
                if label != Label::Public {
                    self.join_object_mutation_label(result, &label)?;
                    for prop_name in ["read", "written"] {
                        let key = RuntimePropertyKey::String(JsString::from(prop_name));
                        self.set_own_runtime_property_label(result, &key, &label)?;
                    }
                    self.join_into_pending_hostcall_result_label(Some(label))?;
                }
                Ok(Value::Object(result))
            }
            "decode" => {
                let decoder = self.text_codec_receiver(&receiver, TEXT_DECODER_TYPE, method)?;
                let input = self.arg_or_undefined(args, 0)?;
                let mut observed = self
                    .take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public);
                if let Some(exec_ctx) = self.active_execution_context_label() {
                    observed = observed.join(exec_ctx);
                }
                if let Some(decoder_label) = self.object_mutation_labels.get(&decoder) {
                    observed = observed.join(decoder_label);
                }
                let stream = match self.arg_or_undefined(args, 1)? {
                    Value::Undefined | Value::Null => false,
                    Value::Object(options) => {
                        if let Some(opt_label) = self.object_mutation_labels.get(&options) {
                            observed = observed.join(opt_label);
                        }
                        let stream_key = RuntimePropertyKey::String(JsString::from("stream"));
                        observed =
                            observed.join(&self.runtime_property_label(options, &stream_key));
                        self.clear_pending_hostcall_result_label();
                        let value = self.proxy_aware_get_property(
                            module,
                            options,
                            "stream",
                            Value::Object(options),
                            0,
                        )?;
                        if let Some(getter_label) = self.take_pending_hostcall_result_label() {
                            observed = observed.join(&getter_label);
                        }
                        value.is_truthy()
                    }
                    other if other.is_object_like() => false,
                    other => {
                        return Err(self.argument_type_error(
                            module,
                            "options",
                            "of type object",
                            &other,
                        ));
                    }
                };
                // Input views may carry Secret bytes in their backing
                // ArrayBuffer even when the view register itself is Public
                // (e.g., `buf[0] = secret; decoder.decode(buf)`). Publish
                // storage provenance before validating/decoding so non-streaming
                // output, carried streaming state, and fatal/detached TypeErrors
                // all retain it.
                if let Value::Object(input_id) = &input {
                    observed = observed.join(&self.binary_storage_label(*input_id));
                    if let Some(input_mut_label) = self.object_mutation_labels.get(input_id) {
                        observed = observed.join(input_mut_label);
                    }
                }
                if observed != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(observed.clone()))?;
                }
                // Option accessors may reenter decode or mutate the input.
                // Validate after them, before admitting decoder provenance.
                // This performs no input copy. The second access below holds
                // the backing's existing read guard through native decoding;
                // no guest code runs between validation and that access.
                if let Err(error) = self.with_text_codec_input_bytes(&input, |_| ()) {
                    if !matches!(&error, InterpreterError::TypeError { expected, .. } if expected == NOT_DECODABLE)
                    {
                        return Err(error);
                    }
                    let message = "The \"list\" argument must be an instance of \
                         SharedArrayBuffer, ArrayBuffer or ArrayBufferView.";
                    let error =
                        self.throw_native_node_error("TypeError", "ERR_INVALID_ARG_TYPE", message);
                    return Err(self.error_about(&observed, error));
                }
                let (encoding, fatal, ignore_bom, mut state) = {
                    let Some(slots) = self
                        .heap
                        .get(decoder.0 as usize)
                        .and_then(HeapObject::text_decoder_slots)
                    else {
                        return Err(InterpreterError::TypeError {
                            expected: "TextDecoder receiver for decode".to_string(),
                            got: "object without TextDecoder slots".to_string(),
                        });
                    };
                    (
                        slots.encoding.to_string(),
                        slots.fatal,
                        slots.ignore_bom,
                        DecodeState::unpack(slots.state),
                    )
                };
                // Whether this call finishes what an earlier streaming call
                // left buffered (incomplete bytes, the BOM decision).
                let carried = state.streaming;
                // Incomplete bytes and the BOM decision carry information into
                // later calls. Admit that provenance before publishing state;
                // a public suffix must not declassify a secret prefix, and a
                // secret `options.stream` getter must taint the buffered state.
                if stream || state.streaming {
                    let mut label = self
                        .join_arg_range_with_object_mutation_label(args)?
                        .join(&observed);
                    if let Some(pending) = &self.pending_hostcall_result_label {
                        label = label.join(pending);
                    }
                    self.join_object_mutation_label(decoder, &label)?;
                }
                let decoded = self.with_text_codec_input_bytes(&input, |bytes| {
                    state.decode_slice(&encoding, bytes, fatal, ignore_bom, stream)
                })?;
                let packed_state = state.pack();
                self.mutate_heap(|heap| {
                    if let Some(slots) = heap[decoder.0 as usize].text_decoder_slots_mut() {
                        slots.state = packed_state;
                    }
                });
                // Both the decoded text and any fatal decode TypeError depend on
                // previously buffered bytes or the decoder's construction
                // options (encoding/fatal/ignoreBOM), so publish the decoder's
                // provenance before rejecting invalid data.
                if carried || self.object_mutation_labels.contains_key(&decoder) {
                    let state_label = self.object_mutation_labels.get(&decoder).cloned();
                    self.join_into_pending_hostcall_result_label(state_label)?;
                }
                if let Some(text) = decoded {
                    return Ok(Value::Str(text));
                }
                let label = self.json_parse_context_label()?;
                let error = self.throw_native_node_error(
                    "TypeError",
                    "ERR_ENCODING_INVALID_ENCODED_DATA",
                    format!("The encoded data was not valid for encoding {encoding}"),
                );
                Err(self.error_about(&label, error))
            }
            _ => Err(InterpreterError::TypeError {
                expected: "TextEncoder or TextDecoder method".to_string(),
                got: method.to_string(),
            }),
        }
    }

    /// The string argument of encode/encodeInto: `undefined` is "".
    fn text_codec_input_string(&self, args: RegRange) -> Result<JsString, InterpreterError> {
        Ok(match self.arg_or_undefined(args, 0)? {
            Value::Undefined => JsString::from(""),
            Value::Str(text) => text,
            other => JsString::from(self.value_to_string(&other)),
        })
    }

    /// The bytes of a decode input: an ArrayBuffer, a typed array or a
    /// DataView (their viewed range). `undefined` is empty.
    pub(super) fn text_codec_input_bytes(
        &self,
        input: &Value,
    ) -> Result<Vec<u8>, InterpreterError> {
        self.with_text_codec_input_bytes(input, <[u8]>::to_vec)
    }

    /// Synchronous, non-retaining access through the native backing accessor.
    /// Callers that need a snapshot keep using text_codec_input_bytes. The
    /// decoder retains only its copied three-byte carry, never this view.
    fn with_text_codec_input_bytes<R>(
        &self,
        input: &Value,
        read: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, InterpreterError> {
        let not_a_buffer = || InterpreterError::TypeError {
            expected: NOT_DECODABLE.to_string(),
            got: input.type_name().to_string(),
        };
        let Value::Object(object_id) = input else {
            return match input {
                Value::Undefined => Ok(read(&[])),
                _ => Err(not_a_buffer()),
            };
        };
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        let (buffer, offset, length) = if let Some(view) = &object.typed_array {
            (view.buffer, view.byte_offset, view.byte_length)
        } else if let Some(view) = &object.data_view {
            (view.buffer, view.byte_offset, view.byte_length)
        } else if object.array_buffer.is_some() {
            let length = self.with_array_buffer_bytes(*object_id, <[u8]>::len)?;
            (*object_id, 0, length)
        } else {
            return Err(not_a_buffer());
        };
        self.with_array_buffer_bytes(buffer, |bytes| {
            let viewed = offset
                .checked_add(length)
                .and_then(|end| bytes.get(offset..end))
                .unwrap_or_default();
            read(viewed)
        })
    }

    /// Propagate the input label to the fresh view, the backing and all
    /// projected bounds. Reading the output length also observes the input.
    pub(super) fn label_fresh_byte_view(
        &mut self,
        view: ObjectId,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        self.join_binary_storage_label(view, label)?;
        self.join_object_mutation_label(view, label)?;
        for prop_name in ["length", "byteLength", "byteOffset"] {
            let key = RuntimePropertyKey::String(JsString::from(prop_name));
            if self
                .heap
                .get(view.0 as usize)
                .is_some_and(|object| object.contains_own_runtime_property(&key))
            {
                self.set_own_runtime_property_label(view, &key, label)?;
            }
        }
        if let Some(backing) = self
            .heap
            .get(view.0 as usize)
            .and_then(|object| object.typed_array.as_deref())
            .map(|typed_array| typed_array.buffer)
        {
            self.join_object_mutation_label(backing, label)?;
            let key = RuntimePropertyKey::String(JsString::from("byteLength"));
            if self
                .heap
                .get(backing.0 as usize)
                .is_some_and(|object| object.contains_own_runtime_property(&key))
            {
                self.set_own_runtime_property_label(backing, &key, label)?;
            }
        }
        Ok(())
    }

    /// A fresh Uint8Array holding `bytes`, allocated as `new Uint8Array(n)`.
    pub(super) fn alloc_uint8_array_from_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<ObjectId, InterpreterError> {
        let view = self.alloc_typed_array_with_fresh_buffer(TypedArrayKind::Uint8, bytes.len())?;
        let buffer = self
            .heap
            .get(view.0 as usize)
            .and_then(|object| object.typed_array.as_deref())
            .map(|typed_array| typed_array.buffer)
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "typed-array view".to_string(),
                got: "ordinary object".to_string(),
            })?;
        self.with_array_buffer_bytes_mut(buffer, |backing| {
            backing[..bytes.len()].copy_from_slice(bytes);
        })?;
        Ok(view)
    }
}

/// A UTF-8 prefix is at most three bytes; UTF-16 can retain one high surrogate
/// and one odd byte. No complete input chunk or previously returned text lives
/// here. The packed state uses only 28 bits and remains a fixed-size heap value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DecodeState {
    pending: [u8; 3],
    pending_len: usize,
    bom_seen: bool,
    streaming: bool,
}

impl DecodeState {
    fn pack(self) -> i64 {
        i64::from(self.pending[0])
            | (i64::from(self.pending[1]) << 8)
            | (i64::from(self.pending[2]) << 16)
            | ((self.pending_len as i64) << 24)
            | ((self.bom_seen as i64) << 26)
            | ((self.streaming as i64) << 27)
    }

    fn unpack(packed: i64) -> Self {
        Self {
            pending: [packed as u8, (packed >> 8) as u8, (packed >> 16) as u8],
            pending_len: ((packed >> 24) & 3) as usize,
            bom_seen: packed & (1 << 26) != 0,
            streaming: packed & (1 << 27) != 0,
        }
    }

    // Keep the existing exact-unit assertions on the production state machine
    // and converter. Only tests materialize the output as UTF-16 now.
    #[cfg(test)]
    fn decode(
        &mut self,
        encoding: &str,
        bytes: Vec<u8>,
        fatal: bool,
        ignore_bom: bool,
        stream: bool,
    ) -> Option<Vec<u16>> {
        self.decode_string(encoding, bytes, fatal, ignore_bom, stream)
            .map(|text| text.code_units_vec())
    }
}

/// The longest prefix that does not end in an incomplete character. Malformed
/// complete subparts stay in the prefix: streaming must not postpone a fatal
/// error merely because the same chunk also ends with an incomplete character.
fn complete_prefix(encoding: &str, bytes: &[u8]) -> usize {
    match encoding {
        "utf-16le" | "utf-16be" => {
            let mut end = bytes.len() & !1;
            if end >= 2 {
                let pair = [bytes[end - 2], bytes[end - 1]];
                let last = if encoding == "utf-16be" {
                    u16::from_be_bytes(pair)
                } else {
                    u16::from_le_bytes(pair)
                };
                if (0xD800..=0xDBFF).contains(&last) {
                    end -= 2;
                }
            }
            end
        }
        "windows-1252" => bytes.len(),
        _ if single_byte::index(encoding).is_some() => bytes.len(),
        _ => {
            // Only a valid but incomplete final scalar can be retained. It
            // occupies at most three bytes, so locate its lead from the end
            // rather than validating the whole input a second time. Full
            // validation (and any fatal error) still belongs to the decoder.
            for start in (bytes.len().saturating_sub(3)..bytes.len()).rev() {
                if bytes[start] & 0xC0 == 0x80 {
                    continue;
                }
                // Checking the small suffix also rejects overlong starts,
                // surrogate encodings and scalars above U+10FFFF. Merely
                // counting continuation bytes would incorrectly buffer them.
                return match std::str::from_utf8(&bytes[start..]) {
                    Err(error) if error.error_len().is_none() => start + error.valid_up_to(),
                    _ => bytes.len(),
                };
            }
            bytes.len()
        }
    }
}

/// UTF-16 code units of `bytes` decoded as `encoding`, or `None` when `fatal`
/// and the input is invalid. UTF-16 decoding returns scalar values, never
/// unpaired surrogate code units. An unmatched high surrogate plus one trailing
/// byte is a single end-of-queue error (WHATWG shared UTF-16 decoder).
// Retained pre-optimization oracle for decoder differential tests. Production
// returns runtime strings directly through decoder::decode_string.
#[cfg(test)]
fn decode_bytes(encoding: &str, bytes: &[u8], fatal: bool, ignore_bom: bool) -> Option<Vec<u16>> {
    match encoding {
        "utf-16le" | "utf-16be" => {
            let big_endian = encoding == "utf-16be";
            let read = |offset| {
                let pair = [bytes[offset], bytes[offset + 1]];
                if big_endian {
                    u16::from_be_bytes(pair)
                } else {
                    u16::from_le_bytes(pair)
                }
            };
            let mut units = Vec::new();
            let mut offset = 0;
            while offset < bytes.len() {
                let remaining = bytes.len() - offset;
                if remaining < 2 {
                    if fatal {
                        return None;
                    }
                    units.push(0xFFFD);
                    break;
                }
                let unit = read(offset);
                if offset == 0 && unit == 0xFEFF && !ignore_bom {
                    offset += 2;
                    continue;
                }
                if (0xD800..=0xDBFF).contains(&unit) {
                    if remaining < 4 {
                        if fatal {
                            return None;
                        }
                        units.push(0xFFFD);
                        break;
                    }
                    let low = read(offset + 2);
                    if (0xDC00..=0xDFFF).contains(&low) {
                        units.extend_from_slice(&[unit, low]);
                        offset += 4;
                        continue;
                    }
                    if fatal {
                        return None;
                    }
                    units.push(0xFFFD);
                    // Reprocess the following unit: it may start another pair.
                } else if (0xDC00..=0xDFFF).contains(&unit) {
                    if fatal {
                        return None;
                    }
                    units.push(0xFFFD);
                } else {
                    units.push(unit);
                }
                offset += 2;
            }
            Some(units)
        }
        "windows-1252" => Some(
            bytes
                .iter()
                .map(|&byte| match byte {
                    0x80..=0x9F => WINDOWS_1252_HIGH[usize::from(byte - 0x80)],
                    other => u16::from(other),
                })
                .collect(),
        ),
        _ => {
            let bytes = match bytes {
                [0xEF, 0xBB, 0xBF, rest @ ..] if !ignore_bom => rest,
                _ => bytes,
            };
            let text = if fatal {
                std::str::from_utf8(bytes).ok()?.to_string()
            } else {
                // Maximal ill-formed subparts become U+FFFD, as WHATWG UTF-8
                // decode does.
                String::from_utf8_lossy(bytes).into_owned()
            };
            Some(text.encode_utf16().collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_map_to_supported_encodings() {
        assert_eq!(canonical_decoder_encoding(" UTF8 "), Some("utf-8"));
        assert_eq!(canonical_decoder_encoding("latin1"), Some("windows-1252"));
        assert_eq!(canonical_decoder_encoding("utf-16"), Some("utf-16le"));
        assert_eq!(canonical_decoder_encoding("shift_jis"), Some("shift_jis"));
        assert_eq!(canonical_decoder_encoding("utf-32"), None);
    }

    #[test]
    fn decoding_follows_the_encoding_standard() {
        let decode = |encoding, bytes: &[u8], fatal, ignore_bom| {
            decode_bytes(encoding, bytes, fatal, ignore_bom)
                .map(|units| String::from_utf16_lossy(&units))
        };
        assert_eq!(
            decode("utf-8", &[0xEF, 0xBB, 0xBF, 0x41], false, false).as_deref(),
            Some("A")
        );
        assert_eq!(
            decode("utf-8", &[0xEF, 0xBB, 0xBF, 0x41], false, true).as_deref(),
            Some("\u{FEFF}A")
        );
        assert_eq!(
            decode("utf-8", &[0xE2, 0x82], false, false).as_deref(),
            Some("\u{FFFD}")
        );
        assert_eq!(decode("utf-8", &[0xFF], true, false), None);
        assert_eq!(
            decode("utf-16le", &[0x41, 0x00, 0x42], false, false).as_deref(),
            Some("A\u{FFFD}")
        );
        assert_eq!(
            decode("windows-1252", &[0xE9, 0x80], false, false).as_deref(),
            Some("\u{E9}\u{20AC}")
        );
    }

    #[test]
    fn lone_surrogates_encode_as_replacement_characters() {
        // TextEncoder::encode borrows this canonical USVString projection.
        let text = JsString::from_code_units(&[0xD800, 0x78]);
        assert_eq!(
            text.as_utf8_projection().as_bytes(),
            [0xEF, 0xBF, 0xBD, 0x78]
        );
    }
}

#[cfg(test)]
mod utf16_decoder_tests {
    use super::*;

    #[test]
    fn big_endian_labels_are_canonicalized_without_accepting_unrelated_encodings() {
        for label in ["utf-16be", "\tUTF-16BE\r", "unicodefffe"] {
            assert_eq!(canonical_decoder_encoding(label), Some("utf-16be"));
        }
        assert_eq!(canonical_decoder_encoding("utf-32be"), None);
    }

    #[test]
    fn utf16_invalid_subparts_are_scalar_replacements_in_both_byte_orders() {
        for encoding in ["utf-16le", "utf-16be"] {
            let bytes = |units: &[u16]| {
                units
                    .iter()
                    .flat_map(|unit| {
                        if encoding == "utf-16be" {
                            unit.to_be_bytes()
                        } else {
                            unit.to_le_bytes()
                        }
                    })
                    .collect::<Vec<_>>()
            };
            for (input, expected) in [
                (&[0xD800][..], &[0xFFFD][..]),
                (&[0xDC00][..], &[0xFFFD][..]),
                (&[0xD800, 0x41][..], &[0xFFFD, 0x41][..]),
                (&[0xD800, 0xD801, 0xDC00][..], &[0xFFFD, 0xD801, 0xDC00][..]),
                (&[0xDC00, 0xD800, 0xDC00][..], &[0xFFFD, 0xD800, 0xDC00][..]),
            ] {
                assert_eq!(
                    decode_bytes(encoding, &bytes(input), false, false).as_deref(),
                    Some(expected)
                );
                assert_eq!(decode_bytes(encoding, &bytes(input), true, false), None);
            }
            let mut unmatched = bytes(&[0xD800]);
            unmatched.push(0x41);
            assert_eq!(
                decode_bytes(encoding, &unmatched, false, false),
                Some(vec![0xFFFD])
            );
            assert_eq!(decode_bytes(encoding, &unmatched, true, false), None);
        }
    }

    #[test]
    fn utf16_bom_and_surrogate_pair_are_not_lossily_flattened_by_tests() {
        for (encoding, bytes) in [
            ("utf-16le", [0xFF, 0xFE, 0x3D, 0xD8, 0x00, 0xDE, 0xFF, 0xFE]),
            ("utf-16be", [0xFE, 0xFF, 0xD8, 0x3D, 0xDE, 0x00, 0xFE, 0xFF]),
        ] {
            assert_eq!(
                decode_bytes(encoding, &bytes, true, false),
                Some(vec![0xD83D, 0xDE00, 0xFEFF])
            );
            assert_eq!(
                decode_bytes(encoding, &bytes, true, true),
                Some(vec![0xFEFF, 0xD83D, 0xDE00, 0xFEFF])
            );
        }
    }
}

#[cfg(test)]
mod streaming_decoder_tests {
    use super::*;

    #[test]
    fn packed_state_roundtrips_every_bounded_carry_length() {
        for pending_len in 0..=3 {
            for bom_seen in [false, true] {
                for streaming in [false, true] {
                    let state = DecodeState {
                        pending: [0xEF, 0xBB, 0xBF],
                        pending_len,
                        bom_seen,
                        streaming,
                    };
                    assert_eq!(DecodeState::unpack(state.pack()), state);
                    assert!(state.pack() >= 0 && state.pack() < (1 << 28));
                }
            }
        }
    }

    #[test]
    fn all_two_byte_utf8_streams_equal_one_complete_decode() {
        for first in 0..=u8::MAX {
            for second in 0..=u8::MAX {
                let mut state = DecodeState::default();
                let mut actual = state
                    .decode("utf-8", vec![first], false, false, true)
                    .unwrap();
                actual.extend(
                    state
                        .decode("utf-8", vec![second], false, false, true)
                        .unwrap(),
                );
                actual.extend(state.decode("utf-8", vec![], false, false, false).unwrap());
                let expected: Vec<u16> = String::from_utf8_lossy(&[first, second])
                    .encode_utf16()
                    .collect();
                assert_eq!(actual, expected, "bytes {first:02x} {second:02x}");
                assert_eq!(state.pending_len, 0);
            }
        }
    }

    #[test]
    fn all_single_utf16_units_stream_as_scalars_in_both_byte_orders() {
        for encoding in ["utf-16le", "utf-16be"] {
            for unit in 0..=u16::MAX {
                let bytes = if encoding == "utf-16be" {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                };
                let mut state = DecodeState::default();
                let mut actual = state
                    .decode(encoding, vec![bytes[0]], false, true, true)
                    .unwrap();
                actual.extend(
                    state
                        .decode(encoding, vec![bytes[1]], false, true, true)
                        .unwrap(),
                );
                actual.extend(state.decode(encoding, vec![], false, true, false).unwrap());
                let expected = if (0xD800..=0xDFFF).contains(&unit) {
                    0xFFFD
                } else {
                    unit
                };
                assert_eq!(actual, [expected], "{encoding}: {unit:04x}");
            }
        }
    }

    #[test]
    fn incomplete_utf16_pair_and_odd_byte_share_one_flush_error() {
        let mut state = DecodeState::default();
        assert_eq!(
            state.decode("utf-16le", vec![0, 0xD8, 65], false, false, true),
            Some(vec![])
        );
        assert_eq!(state.pending_len, 3);
        assert_eq!(
            state.decode("utf-16le", vec![], false, false, false),
            Some(vec![0xFFFD])
        );
        assert_eq!(
            state.decode("utf-16le", vec![], false, false, false),
            Some(vec![])
        );
    }

    #[test]
    fn fatal_error_resets_carry_and_bom_state_before_reuse() {
        let mut state = DecodeState::default();
        assert_eq!(
            state.decode("utf-8", vec![0xEF, 0xBB, 0xBF, 0xE2], true, false, true),
            Some(vec![])
        );
        assert!(state.bom_seen);
        assert_eq!(state.decode("utf-8", vec![65], true, false, true), None);
        assert_eq!(state, DecodeState::default());
        assert_eq!(
            state.decode("utf-8", vec![0xEF, 0xBB, 0xBF, 66], true, false, true),
            Some(vec![66])
        );
    }

    #[test]
    fn buffered_input_provenance_remains_on_the_decoder_after_public_suffix_and_flush() {
        let tree = crate::parser_api_stability::parse_script("0;").unwrap();
        let module = crate::lowering_pipeline::lower_ir0_to_ir3(
            &crate::ir_contract::Ir0Module::from_syntax_tree(tree, "decoder-label.js"),
            &crate::lowering_pipeline::LoweringContext::new(
                "decoder-label",
                "carry",
                "builtin-only",
            ),
        )
        .unwrap()
        .ir3;
        // The grants a program's execution has: without HeapAllocate the
        // allocation helpers refuse before the label checks below.
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "decoder-carry-label");
        let decoder = core
            .construct_text_decoder(None, RegRange { start: 0, count: 0 })
            .unwrap();
        let Value::Object(id) = decoder else {
            panic!("decoder object");
        };
        let prefix = core.alloc_uint8_array_from_bytes(&[0xE2, 0x82]).unwrap();
        let options = core
            .alloc_object_with_properties(&[("stream", Value::Bool(true))])
            .unwrap();
        core.seed_register(0, Value::Object(prefix)).unwrap();
        core.seed_register(1, Value::Object(options)).unwrap();
        core.set_register_label(0, Label::Secret).unwrap();
        assert_eq!(
            core.text_codec_method(
                None,
                "decode",
                decoder.clone(),
                RegRange { start: 0, count: 2 }
            )
            .unwrap(),
            Value::str("")
        );
        assert_eq!(core.object_mutation_labels.get(&id), Some(&Label::Secret));
        let suffix = core.alloc_uint8_array_from_bytes(&[0xAC]).unwrap();
        core.seed_register(0, Value::Object(suffix)).unwrap();
        core.set_register_label(0, Label::Public).unwrap();
        let method = core
            .get_v(
                &module,
                &decoder,
                &RuntimePropertyKey::String("decode".into()),
            )
            .unwrap();
        let (value, label) = core
            .invoke_inline_method_call_with_argument_label(
                Some(&module),
                method,
                decoder,
                vec![Value::Object(suffix)],
                None,
            )
            .unwrap();
        assert_eq!(value, Value::str("€"));
        assert!(
            label >= Label::Secret,
            "a public suffix must preserve the prefix's label"
        );
        assert_eq!(
            core.heap
                .get(id.0 as usize)
                .unwrap()
                .text_decoder_slots()
                .map(|slots| slots.state),
            Some(0)
        );
        assert_eq!(core.object_mutation_labels.get(&id), Some(&Label::Secret));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn text_encoder_backing_and_encode_into_preserve_binary_storage_ifc() {
        for expected_label in [Label::Public, Label::Secret] {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, "text-codec-ifc-hardening");
            core.sync_estimated_memory_bytes().unwrap();

            // 1. TextEncoder.encode propagates provenance to both the Uint8Array view
            //    and its backing ArrayBuffer.
            let encoder = core.construct_text_encoder().unwrap();
            core.write_reg_with_label(0, Value::str("hello"), expected_label.clone())
                .unwrap();
            core.clear_pending_hostcall_result_label();
            let Value::Object(view_id) = core
                .text_codec_method(
                    None,
                    "encode",
                    encoder.clone(),
                    RegRange { start: 0, count: 1 },
                )
                .unwrap()
            else {
                panic!("TextEncoder.encode must return a Uint8Array");
            };
            let backing_id = core.heap[view_id.0 as usize]
                .typed_array
                .as_deref()
                .expect("Uint8Array view")
                .buffer;
            assert_eq!(
                core.object_mutation_labels
                    .get(&backing_id)
                    .cloned()
                    .unwrap_or(Label::Public),
                expected_label,
                "TextEncoder.encode must propagate provenance to backing ArrayBuffer"
            );
            assert_eq!(
                core.binary_storage_label(backing_id),
                expected_label,
                "TextEncoder.encode must propagate binary storage provenance"
            );

            // 2. TextEncoder.encodeInto with Public text & Public dest register
            //    whose backing ArrayBuffer carries binary_storage_label == expected_label.
            let dest_id = core.alloc_uint8_array_from_bytes(&[0; 4]).unwrap();
            if expected_label != Label::Public {
                core.join_binary_storage_label(dest_id, &expected_label)
                    .unwrap();
            }
            core.write_reg_with_label(0, Value::str("abc"), Label::Public)
                .unwrap();
            core.write_reg_with_label(1, Value::Object(dest_id), Label::Public)
                .unwrap();
            core.clear_pending_hostcall_result_label();
            let Value::Object(res_id) = core
                .text_codec_method(None, "encodeInto", encoder, RegRange { start: 0, count: 2 })
                .unwrap()
            else {
                panic!("TextEncoder.encodeInto must return an object");
            };
            assert_eq!(
                core.object_mutation_labels
                    .get(&res_id)
                    .cloned()
                    .unwrap_or(Label::Public),
                expected_label,
                "TextEncoder.encodeInto result must reflect destination binary_storage_label"
            );
            assert_eq!(
                core.take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public),
                expected_label,
                "TextEncoder.encodeInto pending label must reflect destination binary_storage_label"
            );

            // 3. TextDecoder constructor preserves intrinsic IFC label of arg 0,
            //    which it converts like the running module would.
            let module = Ir3Module::new(
                crate::hash_tiers::ContentHash::compute(b"decoder-label"),
                "decoder-label",
            );
            let label_obj = core.alloc_primitive_wrapper(Value::str("utf-8")).unwrap();
            if expected_label != Label::Public {
                core.join_object_mutation_label(label_obj, &expected_label)
                    .unwrap();
            }
            core.write_reg_with_label(0, Value::Object(label_obj), Label::Public)
                .unwrap();
            core.clear_pending_hostcall_result_label();
            let Value::Object(decoder_id) = core
                .construct_text_decoder(Some(&module), RegRange { start: 0, count: 1 })
                .unwrap()
            else {
                panic!("TextDecoder constructor must return an object");
            };
            assert_eq!(
                core.object_mutation_labels
                    .get(&decoder_id)
                    .cloned()
                    .unwrap_or(Label::Public),
                expected_label,
                "TextDecoder must preserve intrinsic IFC label of label argument"
            );
            assert_eq!(
                core.take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public),
                expected_label,
                "TextDecoder result label must reflect intrinsic IFC label of label argument"
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }
}
