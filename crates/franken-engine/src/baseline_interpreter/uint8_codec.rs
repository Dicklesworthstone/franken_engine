//! Byte codecs shared by Node Buffer and Uint8Array.
//! Inputs are bounded views. The caller admits the output length first.

use super::*;

/// One lookup and a two-byte store per input byte. The array iterator has
/// an exact length, so even long slices require only one scratch allocation.
/// Flattening reuses that allocation and UTF-8 validation stays in safe Rust.
pub(super) fn lower_hex(bytes: &[u8]) -> Result<JsString, InterpreterError> {
    const PAIRS: [[u8; 2]; 256] = {
        let digits = b"0123456789abcdef";
        let mut table = [[0; 2]; 256];
        let mut i = 0;
        while i < table.len() {
            table[i] = [digits[i >> 4], digits[i & 15]];
            i += 1;
        }
        table
    };
    let pairs: Vec<_> = bytes.iter().map(|&b| PAIRS[usize::from(b)]).collect();
    let digits = pairs.into_flattened();
    let text = std::str::from_utf8(&digits).map_err(|_| InterpreterError::InternalError {
        details: "hex table emitted a non-ASCII digit".to_string(),
    })?;
    Ok(JsString::from_well_formed_ascii(text))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FinalChunk {
    Loose,
    Strict,
    StopBeforePartial,
}

#[derive(Clone, Copy)]
enum Decoder {
    Hex,
    Base64 { url: bool, last: FinalChunk },
}

/// Only complete chunks count towards the progress returned to JavaScript.
/// A syntax error retains its valid prefix for the in-place methods.
#[derive(Debug, Default, PartialEq, Eq)]
struct Prefix {
    read: usize,
    written: usize,
    invalid: bool,
}

impl Prefix {
    fn invalid(self) -> Self {
        Self {
            invalid: true,
            ..self
        }
    }
}

const BAD: u8 = 255;
const fn alphabet(digits: &[u8]) -> [u8; 256] {
    let mut table = [BAD; 256];
    let mut i = 0;
    while i < digits.len() {
        table[digits[i] as usize] = i as u8;
        i += 1;
    }
    table
}

const STANDARD: [u8; 256] =
    alphabet(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
const URL_SAFE: [u8; 256] =
    alphabet(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
const HEX: [u8; 256] = {
    let mut table = alphabet(b"0123456789abcdef");
    let mut i = 0;
    while i < 6 {
        table[b'A' as usize + i] = 10 + i as u8;
        i += 1;
    }
    table
};

/// All valid input is ASCII. Use a single invalid marker for a non-ASCII
/// code unit, including an unpaired surrogate, without flattening ropes.
fn units(text: &JsString) -> impl Iterator<Item = u8> + '_ {
    text.encode_utf16().map(|u| u8::try_from(u).unwrap_or(BAD))
}

/// Older Node Buffer decoders look up the low byte of each UTF-16 unit.
/// The Node 26 decoders reject a wide hex digit and skip a wide base64
/// digit. Uint8Array always uses the full unit for validation.
fn buffer_units(text: &JsString, target: NodeBuiltinTarget) -> impl Iterator<Item = u8> + '_ {
    let truncate = matches!(
        target,
        NodeBuiltinTarget::Node22 | NodeBuiltinTarget::Node24
    );
    text.encode_utf16().map(move |unit| {
        if truncate {
            unit as u8
        } else {
            u8::try_from(unit).unwrap_or(BAD)
        }
    })
}

pub(super) fn buffer_hex(text: &JsString, target: NodeBuiltinTarget) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.utf16_len() / 2);
    if text.is_ascii() && text.concat_parts().nodes == 0 {
        for &[a, b] in text.as_bytes().as_chunks::<2>().0 {
            let high = HEX[usize::from(a)];
            let low = HEX[usize::from(b)];
            if high | low == BAD {
                break;
            }
            out.push((high << 4) | low);
        }
    } else {
        let mut digits = buffer_units(text, target).map(|b| HEX[usize::from(b)]);
        while let (Some(high), Some(low)) = (digits.next(), digits.next()) {
            if high | low == BAD {
                break;
            }
            out.push((high << 4) | low);
        }
    }
    out
}

/// Both Buffer encoding names accept both alphabets. Invalid characters
/// are ignored and the first '=' terminates input, even inside a chunk.
/// Emit each complete byte as soon as its last bit arrives.
fn loose_buffer_base64(input: impl Iterator<Item = u8>, out: &mut Vec<u8>) {
    const BOTH: [u8; 256] = {
        let mut table = STANDARD;
        table[b'-' as usize] = 62;
        table[b'_' as usize] = 63;
        table
    };
    let mut carry = 0u16;
    let mut bits = 0;
    for b in input {
        if b == b'=' {
            break;
        }
        let digit = BOTH[usize::from(b)];
        if digit == BAD {
            continue;
        }
        carry = (carry << 6) | u16::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((carry >> bits) as u8);
        }
    }
}

pub(super) fn buffer_base64(text: &JsString, target: NodeBuiltinTarget, url: bool) -> Vec<u8> {
    use base64::{
        Engine as _,
        engine::general_purpose::{GeneralPurpose, PAD_INDIFFERENT},
    };
    const CONFIG: base64::engine::general_purpose::GeneralPurposeConfig =
        PAD_INDIFFERENT.with_decode_allow_trailing_bits(true);
    const B64: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, CONFIG);
    const URL: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, CONFIG);
    let mut out = Vec::with_capacity(text.utf16_len().div_ceil(4) * 3);
    if text.is_ascii() && text.concat_parts().nodes == 0 {
        let engine = if url { &URL } else { &B64 };
        if engine.decode_vec(text.as_bytes(), &mut out).is_ok() {
            return out;
        }
        // A noncanonical input can still be valid for Buffer. Reuse the
        // output allocation, discarding any partially decoded bytes.
        out.clear();
        loose_buffer_base64(text.bytes(), &mut out);
    } else {
        loose_buffer_base64(buffer_units(text, target), &mut out);
    }
    out
}

impl Decoder {
    fn table(self) -> &'static [u8; 256] {
        match self {
            Self::Hex => &HEX,
            Self::Base64 { url: true, .. } => &URL_SAFE,
            Self::Base64 { url: false, .. } => &STANDARD,
        }
    }

    fn prefix(
        self,
        core: &mut InterpreterCore,
        text: &JsString,
        limit: usize,
    ) -> Result<Prefix, InterpreterError> {
        let length = text.utf16_len();
        if matches!(self, Self::Hex) && !length.is_multiple_of(2) {
            return Ok(Prefix::default().invalid());
        }
        if limit == 0 {
            return Ok(Prefix::default());
        }
        if text.is_ascii() && text.concat_parts().nodes == 0 {
            self.scan(core, text.bytes(), length, limit)
        } else {
            self.scan(core, units(text), length, limit)
        }
    }

    /// Validate and measure exactly the prefix that can be consumed. No
    /// allocation depends on a skipped suffix or on the amount of whitespace.
    fn scan(
        self,
        core: &mut InterpreterCore,
        input: impl Iterator<Item = u8>,
        length: usize,
        limit: usize,
    ) -> Result<Prefix, InterpreterError> {
        let mut result = Prefix::default();
        let Self::Base64 { last, .. } = self else {
            for (i, b) in input.take(limit.saturating_mul(2)).enumerate() {
                if i.is_multiple_of(64) {
                    core.json_charge_work()?;
                }
                if HEX[usize::from(b)] == BAD {
                    return Ok(result.invalid());
                }
                if i % 2 == 1 {
                    result.read = i + 1;
                    result.written += 1;
                }
            }
            return Ok(result);
        };
        let table = self.table();
        let mut count = 0;
        let mut padding = 0;
        let mut tail = 0;
        for (i, b) in input.enumerate() {
            if i.is_multiple_of(64) {
                core.json_charge_work()?;
            }
            if b.is_ascii_whitespace() {
                continue;
            }
            if b == b'=' {
                if count < 2 || count + padding >= 4 {
                    return Ok(result.invalid());
                }
                padding += 1;
                continue;
            }
            tail = table[usize::from(b)];
            if padding != 0 || tail == BAD {
                return Ok(result.invalid());
            }
            // Validate this digit before deciding that a short destination
            // cannot fit the chunk. A full destination already returned.
            if count >= 2 && limit - result.written == count - 1 {
                return Ok(result);
            }
            count += 1;
            if count == 4 {
                result.read = i + 1;
                result.written += 3;
                if result.written == limit {
                    return Ok(result);
                }
                count = 0;
            }
        }
        if count > 0 {
            if count + padding < 4 {
                if last == FinalChunk::StopBeforePartial {
                    return Ok(result);
                }
                if last == FinalChunk::Strict || count == 1 || padding != 0 {
                    return Ok(result.invalid());
                }
            }
            if last == FinalChunk::Strict && tail & (if count == 2 { 15 } else { 3 }) != 0 {
                return Ok(result.invalid());
            }
            result.written += count - 1;
        }
        result.read = length;
        Ok(result)
    }

    /// Between validation and publication the immutable input cannot
    /// change, and there is no further callback. Common full base64 chunks
    /// can go straight to the library decoder in one borrowed slice.
    fn write(
        self,
        text: &JsString,
        read: usize,
        output: &mut [u8],
    ) -> Result<(), InterpreterError> {
        if text.is_ascii() && text.concat_parts().nodes == 0 {
            let prefix = &text.as_bytes()[..read];
            if let Self::Base64 { url, .. } = self
                && read.is_multiple_of(4)
                && read / 4 * 3 == output.len()
            {
                use base64::{Engine as _, engine::general_purpose};
                let engine = if url {
                    &general_purpose::URL_SAFE
                } else {
                    &general_purpose::STANDARD
                };
                return match engine.decode_slice(prefix, output) {
                    Ok(written) if written == output.len() => Ok(()),
                    _ => Err(invalid_prefix()),
                };
            }
            self.write_units(prefix.iter().copied(), output)
        } else {
            self.write_units(units(text).take(read), output)
        }
    }

    fn write_units(
        self,
        input: impl Iterator<Item = u8>,
        output: &mut [u8],
    ) -> Result<(), InterpreterError> {
        let mut dest = output.iter_mut();
        match self {
            Self::Hex => {
                let mut src = input.map(|b| HEX[usize::from(b)]);
                for byte in dest {
                    let high = src.next().ok_or_else(invalid_prefix)?;
                    let low = src.next().ok_or_else(invalid_prefix)?;
                    *byte = (high << 4) | low;
                }
            }
            Self::Base64 { .. } => {
                let table = self.table();
                let mut carry = 0u16;
                let mut bits = 0;
                for b in input {
                    let value = table[usize::from(b)];
                    if value == BAD {
                        // Only whitespace and padding survive validation.
                        continue;
                    }
                    carry = (carry << 6) | u16::from(value);
                    bits += 6;
                    if bits >= 8 {
                        bits -= 8;
                        *dest.next().ok_or_else(invalid_prefix)? = (carry >> bits) as u8;
                    }
                }
                if dest.next().is_some() {
                    return Err(invalid_prefix());
                }
            }
        }
        Ok(())
    }
}

fn invalid_prefix() -> InterpreterError {
    InterpreterError::InternalError {
        details: "inconsistent validated Uint8Array prefix".to_string(),
    }
}

fn wrong_type(expected: &str, value: &Value) -> InterpreterError {
    InterpreterError::TypeError {
        expected: expected.to_string(),
        got: value.type_name().to_string(),
    }
}

impl InterpreterCore {
    /// The retained Buffer module has already constructed an exact Uint8Array
    /// window with the realm's private constructor. Authenticate it here too,
    /// including the backing store. Neither public bounds nor guest callbacks
    /// may redirect a native scan.
    pub(super) fn buffer_validate_bytes(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if args.count != 2 {
            return Err(InterpreterError::TypeError {
                expected: "a byte view and an ASCII flag".to_string(),
                got: format!("{} argument(s)", args.count),
            });
        }
        let last = args
            .start
            .checked_add(1)
            .ok_or(InterpreterError::RegisterOutOfBounds {
                register: args.start,
                max: self.config.max_registers,
            })?;
        let observation = self.begin_property_observation(args.start..=last)?;
        let result = (|| {
            let flag = self.arg_or_undefined(args, 1)?;
            let Value::Bool(ascii) = flag else {
                return Err(wrong_type("a boolean validation flag", &flag));
            };
            let input = self.arg_or_undefined(args, 0)?;
            let (id, view) = self.typed_array_receiver_view(input, "validateBytes")?;
            self.observe_binary_source_object(id)?;
            if self.buffer_resizability(view.buffer)?.1 {
                return Err(InterpreterError::TypeError {
                    expected: "an attached byte view".to_string(),
                    got: "detached storage".to_string(),
                });
            }
            self.validate_byte_window(&view, ascii).map(Value::Bool)
        })();
        self.finish_property_read_observation(observation, result)
    }

    fn validate_byte_window(
        &mut self,
        view: &TypedArrayView,
        ascii: bool,
    ) -> Result<bool, InterpreterError> {
        // Check the whole range and element kind even for empty input. Borrow
        // the backing again after each work charge. No payload-sized copy,
        // decoded string, or unmetered linear lookahead is needed.
        let len = self.typed_array_view_bytes(view)?.len();
        let mut start = 0usize;
        while start < len {
            self.json_charge_work()?;
            let end = start.saturating_add(256).min(len);
            let chunk = &self.typed_array_view_bytes(view)?[start..end];
            if ascii {
                if !chunk.is_ascii() {
                    return Ok(false);
                }
            } else if let Err(error) = std::str::from_utf8(chunk) {
                if error.error_len().is_some() || end == len {
                    return Ok(false);
                }
                // A scalar straddles the work boundary. Its prefix occupies
                // at most three bytes of this full window. Retry from its
                // lead byte only after the next cancellation and fuel check.
                debug_assert!(error.valid_up_to() >= chunk.len() - 3);
                start += error.valid_up_to();
                continue;
            }
            start = end;
        }
        Ok(true)
    }

    pub(super) fn uint8_codec(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let observation =
            self.begin_property_observation(receiver_register.into_iter().chain(args.start..end))?;
        let result =
            self.uint8_codec_inner(module, builtin, args, receiver.unwrap_or(Value::Undefined));
        self.finish_property_read_observation(observation, result)
    }

    fn uint8_option(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        key: &str,
    ) -> Result<Value, InterpreterError> {
        if matches!(options, Value::Undefined) {
            return Ok(Value::Undefined);
        }
        self.json_charge_work()?;
        let value = self.get_v(module, options, &RuntimePropertyKey::String(key.into()))?;
        self.observe_scoped_callback_result()?;
        Ok(value)
    }

    fn uint8_codec_inner(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        use BuiltinFunctionKind as K;
        self.json_charge_work()?;
        let encode = matches!(builtin.kind, K::Uint8ToBase64 | K::Uint8ToHex);
        let fresh = matches!(builtin.kind, K::Uint8FromBase64 | K::Uint8FromHex);
        // Validate the brand before observing the input or options. The
        // view's bounds, on the other hand, are checked after all getters.
        if !fresh {
            let Value::Object(id) = receiver else {
                return Err(wrong_type("a Uint8Array receiver", &receiver));
            };
            if !self
                .typed_array_view_for_object(id)?
                .is_some_and(|view| view.kind == TypedArrayKind::Uint8)
            {
                return Err(wrong_type("a Uint8Array receiver", &receiver));
            }
            self.observe_binary_source_object(id)?;
        }
        let text = if encode {
            None
        } else {
            let value = self.arg_or_undefined(args, 0)?;
            let Value::Str(input) = value else {
                return Err(wrong_type("a string to decode", &value));
            };
            Some(input)
        };
        let mut omit_padding = false;
        let codec = if matches!(
            builtin.kind,
            K::Uint8FromHex | K::Uint8ToHex | K::Uint8SetFromHex
        ) {
            Decoder::Hex
        } else {
            let options = self.arg_or_undefined(args, u32::from(!encode))?;
            if !matches!(options, Value::Undefined) && !options.is_object_like() {
                return Err(wrong_type("a base64 options object", &options));
            }
            let url = match self.uint8_option(module, &options, "alphabet")? {
                Value::Undefined => false,
                Value::Str(value) if value == "base64" => false,
                Value::Str(value) if value == "base64url" => true,
                other => return Err(wrong_type("alphabet base64 or base64url", &other)),
            };
            let last = if encode {
                omit_padding = self
                    .uint8_option(module, &options, "omitPadding")?
                    .is_truthy();
                FinalChunk::Loose
            } else {
                match self.uint8_option(module, &options, "lastChunkHandling")? {
                    Value::Undefined => FinalChunk::Loose,
                    Value::Str(value) if value == "loose" => FinalChunk::Loose,
                    Value::Str(value) if value == "strict" => FinalChunk::Strict,
                    Value::Str(value) if value == "stop-before-partial" => {
                        FinalChunk::StopBeforePartial
                    }
                    other => return Err(wrong_type("a base64 lastChunkHandling mode", &other)),
                }
            };
            Decoder::Base64 { url, last }
        };

        let target = if fresh {
            None
        } else {
            let (id, view) = self.typed_array_receiver_view(receiver, builtin.display_name())?;
            self.observe_binary_source_object(id)?;
            Some((id, view))
        };
        if let Some(text) = text {
            self.uint8_decode(codec, &text, target)
        } else {
            let (_, view) = target.ok_or_else(invalid_prefix)?;
            self.uint8_encode(codec, &view, omit_padding)
        }
    }

    fn uint8_encode(
        &mut self,
        codec: Decoder,
        view: &TypedArrayView,
        omit_padding: bool,
    ) -> Result<Value, InterpreterError> {
        let size = match codec {
            Decoder::Hex => view.byte_length.checked_mul(2),
            Decoder::Base64 { .. } => base64::encoded_len(view.byte_length, !omit_padding),
        }
        .ok_or_else(|| InterpreterError::RangeError {
            message: "Encoded byte string is too long".to_string(),
        })?;
        self.check_string_limit(size)?;
        self.check_temporary_memory_budget(
            MEMORY_ESTIMATE_STRING_BASE_BYTES.saturating_add((size as u64).saturating_mul(2)),
        )?;
        for _ in 0..view.byte_length.div_ceil(64) {
            self.json_charge_work()?;
        }
        let bytes = self.typed_array_view_bytes(view)?;
        match codec {
            Decoder::Hex => lower_hex(bytes).map(Value::Str),
            Decoder::Base64 { url, .. } => {
                use base64::{Engine as _, engine::general_purpose as b64};
                let engine = match (url, omit_padding) {
                    (false, false) => &b64::STANDARD,
                    (false, true) => &b64::STANDARD_NO_PAD,
                    (true, false) => &b64::URL_SAFE,
                    (true, true) => &b64::URL_SAFE_NO_PAD,
                };
                Ok(Value::Str(engine.encode(bytes).into()))
            }
        }
    }

    fn uint8_decode(
        &mut self,
        codec: Decoder,
        text: &JsString,
        target: Option<(ObjectId, TypedArrayView)>,
    ) -> Result<Value, InterpreterError> {
        let limit = target
            .as_ref()
            .map_or(usize::MAX, |(_, view)| view.byte_length);
        let prefix = codec.prefix(self, text, limit)?;
        let syntax_error = |core: &mut Self| {
            let format = match codec {
                Decoder::Hex => "hex",
                Decoder::Base64 { .. } => "base64",
            };
            core.throw_js_error("SyntaxError", format!("Invalid {format} input"))
        };
        if target.is_none() && prefix.invalid {
            return Err(syntax_error(self));
        }
        // Charge the second traversal before touching any existing bytes.
        // A syntax error, unlike a budget refusal, commits completed chunks.
        for _ in 0..prefix.read.div_ceil(64) {
            self.json_charge_work()?;
        }
        let label = self.json_parse_context_label()?;
        let label_bytes = Self::estimate_label_bytes(&label);
        self.json_reserve_temporary(label_bytes)?;
        let result = (|| {
            let fresh = target.is_none();
            let (id, view) = match target {
                Some(target) => target,
                None => {
                    let id = self.alloc_fresh_byte_view(prefix.written, None, 0, false)?;
                    (
                        id,
                        self.typed_array_view_for_object(id)?
                            .ok_or_else(invalid_prefix)?,
                    )
                }
            };
            if label != Label::Public {
                if fresh {
                    self.label_fresh_byte_view(id, &label)?;
                } else if prefix.written != 0 {
                    self.join_binary_storage_label(id, &label)?;
                    self.join_object_mutation_label(id, &label)?;
                }
            }
            if prefix.written != 0 {
                self.with_array_buffer_bytes_mut(view.buffer, |bytes| {
                    let end = view.byte_offset.saturating_add(prefix.written);
                    let out = bytes
                        .get_mut(view.byte_offset..end)
                        .ok_or_else(invalid_prefix)?;
                    codec.write(text, prefix.read, out)
                })??;
            }
            if prefix.invalid {
                return Err(syntax_error(self));
            }
            if fresh {
                return Ok(Value::Object(id));
            }
            let progress = self.alloc_object_with_prototype(None)?;
            for (key, value) in [("read", prefix.read), ("written", prefix.written)] {
                self.create_labeled_data_property_or_throw(
                    progress,
                    key.to_string(),
                    Value::Int(value as i64),
                    &label,
                )?;
            }
            Ok(Value::Object(progress))
        })();
        drop(label);
        self.json_release_temporary(label_bytes);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.node_builtins = NodeBuiltinTarget::Node26;
        config
            .granted_capabilities
            .insert(RuntimeCapability::HeapAllocate);
        InterpreterCore::new(config, "byte-codec")
    }

    #[test]
    fn byte_validation_checks_utf8_at_every_window_split_and_truncated_tail() {
        let mut core = core();
        let samples: &[(&[u8], bool)] = &[
            (b"A", true),
            ("é".as_bytes(), true),
            ("文".as_bytes(), true),
            ("🧩".as_bytes(), true),
            (&[0xf4, 0x8f, 0xbf, 0xbf], true),
            (&[0x80], false),
            (&[0xc0, 0xaf], false),
            (&[0xe0, 0x9f, 0x80], false),
            (&[0xed, 0xa0, 0x80], false),
            (&[0xf0, 0x90, 0x80, 0x40], false),
            (&[0xf4, 0x90, 0x80, 0x80], false),
        ];
        let id = core.alloc_fresh_buffer_object(780, None, 0).unwrap();
        let mut view = core.typed_array_view_for_object(id).unwrap().unwrap();
        view.byte_offset = 3;
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before;
        for &(sample, valid) in samples {
            for offset in (252..=258).chain(508..=514) {
                for n in 0..=sample.len() {
                    core.with_array_buffer_bytes_mut(view.buffer, |data| {
                        data.fill(0xff);
                        data[3..3 + offset].fill(b'x');
                        data[3 + offset..3 + offset + n].copy_from_slice(&sample[..n]);
                    })
                    .unwrap();
                    view.byte_length = offset + n;
                    view.length = view.byte_length;
                    assert_eq!(
                        core.validate_byte_window(&view, false).unwrap(),
                        n == 0 || (valid && n == sample.len()),
                        "UTF-8 at {offset} for {sample:x?} truncated to {n}"
                    );
                    assert_eq!(
                        core.validate_byte_window(&view, true).unwrap(),
                        n == 0 || sample == b"A"
                    );
                }
            }
        }
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn byte_validation_rechecks_cancellation_and_budget_before_every_window() {
        use super::super::json_parse::CANCEL_BEFORE_JSON_WORK;
        use crate::checkpoint::CancellationToken;
        for ascii in [false, true] {
            let mut input = [b'a'; 1024];
            if !ascii {
                input[255..259].copy_from_slice("🧩".as_bytes());
            }
            // In UTF-8 mode the second window starts at 255 so the
            // unfinished lead byte is checked together with its suffix.
            let windows = if ascii { 4 } else { 5 };
            for cut in 0..=windows {
                for cancel in [false, true] {
                    let mut core = core();
                    let id = core
                        .alloc_fresh_buffer_object(input.len(), Some(&input), 0)
                        .unwrap();
                    let view = core.typed_array_view_for_object(id).unwrap().unwrap();
                    let before = core.instructions_executed;
                    let token = CancellationToken::new();
                    core.config.cancellation_token = Some(token.clone());
                    if cancel {
                        CANCEL_BEFORE_JSON_WORK.set(Some(before + cut));
                    } else {
                        core.config.instruction_budget = before + cut;
                    }
                    let result = core.validate_byte_window(&view, ascii);
                    CANCEL_BEFORE_JSON_WORK.set(None);
                    assert_eq!(core.instructions_executed, before + cut);
                    assert_eq!(token.is_cancelled(), cancel && cut < windows);
                    if cut == windows {
                        assert!(result.unwrap());
                    } else if cancel {
                        assert!(matches!(result, Err(InterpreterError::Cancelled)));
                    } else {
                        assert!(matches!(result, Err(InterpreterError::BudgetExhausted {
                            executed, budget,
                        }) if executed == before + cut && budget == executed));
                    }
                }
            }
        }
    }

    #[test]
    fn byte_validation_keeps_storage_labels_and_rejects_non_byte_or_detached_views() {
        let mut core = core();
        let args = RegRange { start: 1, count: 2 };
        let id = core.alloc_fresh_buffer_object(512, None, 0).unwrap();
        let storage = core.array_buffer_id_for_object(id).unwrap();
        let alias = core
            .alloc_typed_array_view_object(TypedArrayKind::Uint8, storage, 7, 300, 300)
            .unwrap();
        let other = core
            .alloc_typed_array_view_object(TypedArrayKind::Int8, storage, 0, 0, 0)
            .unwrap();
        core.write_reg(1, Value::Object(alias)).unwrap();
        core.write_reg(2, Value::Bool(false)).unwrap();
        core.join_binary_storage_label(id, &Label::Secret).unwrap();
        assert_eq!(core.buffer_validate_bytes(args).unwrap(), Value::Bool(true));
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );
        core.with_array_buffer_bytes_mut(storage, |bytes| bytes[306] = 0xff)
            .unwrap();
        assert_eq!(
            core.buffer_validate_bytes(args).unwrap(),
            Value::Bool(false)
        );
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );
        core.write_reg(1, Value::Object(other)).unwrap();
        assert!(matches!(
            core.buffer_validate_bytes(args),
            Err(InterpreterError::TypeError { .. })
        ));
        core.write_reg(1, Value::Object(alias)).unwrap();
        core.detach_array_buffer(storage).unwrap();
        assert!(matches!(
            core.buffer_validate_bytes(args),
            Err(InterpreterError::TypeError { .. })
        ));
    }

    #[test]
    fn static_decoding_without_heap_authority_never_publishes_storage() {
        let mut core = core();
        core.config
            .granted_capabilities
            .remove(&RuntimeCapability::HeapAllocate);
        let before = (core.heap.len(), core.estimated_memory_bytes());
        assert!(matches!(
            core.uint8_decode(Decoder::Hex, &JsString::from("00ff"), None),
            Err(InterpreterError::CapabilityDenied { .. })
        ));
        assert_eq!((core.heap.len(), core.estimated_memory_bytes()), before);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn aligned_and_unaligned_decodes_cover_every_tail_and_both_alphabets() {
        use base64::{Engine as _, engine::general_purpose as b64};
        let mut core = core();
        let data: Vec<u8> = (0..=u8::MAX).map(|v| v.wrapping_mul(127)).collect();
        for n in 0..=data.len() {
            let bytes = &data[..n];
            for (url, engine) in [(false, &b64::STANDARD), (true, &b64::URL_SAFE)] {
                let full = engine.encode(bytes);
                let spaced = full
                    .chars()
                    .flat_map(|c| ['\t', c, '\u{c}'])
                    .collect::<String>();
                let loose = full.trim_end_matches('=');
                let hex = hex::encode_upper(bytes);
                for (codec, encoded) in [
                    (
                        Decoder::Base64 {
                            url,
                            last: FinalChunk::Strict,
                        },
                        full.as_str(),
                    ),
                    (
                        Decoder::Base64 {
                            url,
                            last: FinalChunk::Strict,
                        },
                        spaced.as_str(),
                    ),
                    (
                        Decoder::Base64 {
                            url,
                            last: FinalChunk::Loose,
                        },
                        loose,
                    ),
                    (Decoder::Hex, hex.as_str()),
                ] {
                    let middle = encoded.len() / 2;
                    let text = JsString::from(&encoded[..middle])
                        .concat(&JsString::from(&encoded[middle..]));
                    let prefix = codec.prefix(&mut core, &text, n + 1).unwrap();
                    assert_eq!(
                        prefix,
                        Prefix {
                            read: encoded.len(),
                            written: n,
                            invalid: false
                        }
                    );
                    let mut out = vec![0x5a; n + 2];
                    codec.write(&text, prefix.read, &mut out[1..n + 1]).unwrap();
                    assert_eq!(&out[1..n + 1], bytes);
                    assert_eq!([out[0], out[n + 1]], [0x5a; 2]);
                }
            }
        }
    }

    #[test]
    fn short_destinations_validate_only_the_required_input_prefix() {
        let mut core = core();
        let base64 = Decoder::Base64 {
            url: false,
            last: FinalChunk::Loose,
        };
        for (codec, text, limit, read, written, invalid) in [
            (base64, "!", 0, 0, 0, false),
            (base64, "YWJj!\n", 3, 4, 3, false),
            (base64, "YWJj!\n", 4, 4, 3, true),
            (base64, "YWJj\nZg== ", 4, 10, 4, false),
            (base64, "YWJj\nZg=", 4, 4, 3, true),
            (base64, "YWJj\nZg!", 4, 4, 3, true),
            (base64, "YWJj\nZgA!", 4, 4, 3, false),
            (base64, "YWJj\nZgA!", 5, 4, 3, true),
            (base64, "YWJj\nZgAA!", 5, 4, 3, false),
            (Decoder::Hex, "a", 0, 0, 0, true),
            (Decoder::Hex, "aabbc", 1, 0, 0, true),
            (Decoder::Hex, "aabbZb", 2, 4, 2, false),
            (Decoder::Hex, "aaabZb", 3, 4, 2, true),
        ] {
            assert_eq!(
                codec.prefix(&mut core, &text.into(), limit).unwrap(),
                Prefix {
                    read,
                    written,
                    invalid
                },
                "{text:?} {limit}"
            );
        }
        for unit in [0x0141, 0xd800, 0xdc00, 0x2003, 0xfeff] {
            let text = JsString::from_code_units(&[65, unit, 61, 61]);
            assert!(base64.prefix(&mut core, &text, 3).unwrap().invalid);
            assert!(Decoder::Hex.prefix(&mut core, &text, 2).unwrap().invalid);
        }
    }

    #[test]
    fn metering_and_cancellation_precede_writes_and_zero_capacity_skips_the_suffix() {
        let text = JsString::from("12".repeat(65));
        for budget in 0..=6 {
            let mut core = core();
            let id = core.alloc_uint8_array_from_bytes(&[0x5a; 65]).unwrap();
            let view = core.typed_array_view_for_object(id).unwrap().unwrap();
            core.config.instruction_budget = core.instructions_executed + budget;
            let result = core.uint8_decode(Decoder::Hex, &text, Some((id, view.clone())));
            let bytes = core.typed_array_view_bytes(&view).unwrap();
            if budget < 6 {
                assert!(matches!(
                    result,
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
                assert_eq!(bytes, &[0x5a; 65]);
            } else {
                assert!(result.is_ok(), "{result:?}");
                assert_eq!(bytes, &[0x12; 65]);
            }
            assert_eq!(core.json_parse_temporary_bytes, 0);
        }
        let mut core = core();
        let token = CancellationToken::new();
        token.cancel();
        core.config.cancellation_token = Some(token);
        let before = core.heap.len();
        assert!(matches!(
            core.uint8_decode(Decoder::Hex, &text, None),
            Err(InterpreterError::Cancelled)
        ));
        assert_eq!(core.heap.len(), before);
        let before = core.instructions_executed;
        assert_eq!(
            Decoder::Hex.prefix(&mut core, &text, 0).unwrap(),
            Prefix::default()
        );
        assert_eq!(core.instructions_executed, before);
    }

    #[test]
    fn static_decoding_admits_the_pair_atomically_and_bounds_the_encoded_string() {
        let text = JsString::from("00ff".repeat(8192));
        let mut reference = core();
        let id = reference
            .alloc_typed_array_with_fresh_buffer(TypedArrayKind::Uint8, 16384)
            .unwrap();
        let expected = reference.estimated_memory_bytes();
        let transient = InterpreterCore::estimate_label_bytes(&Label::Public);
        for offset in [0, 1] {
            let mut core = core();
            let before = (
                core.heap.len(),
                core.estimated_memory_bytes(),
                core.builtin_prototypes.clone(),
            );
            core.config.max_total_memory_bytes = expected + transient - offset;
            let result = core.uint8_decode(Decoder::Hex, &text, None);
            assert_eq!(core.json_parse_temporary_bytes, 0);
            if offset == 1 {
                assert!(matches!(
                    result,
                    Err(InterpreterError::MemoryBudgetExceeded { .. })
                ));
                assert_eq!(
                    (
                        core.heap.len(),
                        core.estimated_memory_bytes(),
                        core.builtin_prototypes.clone()
                    ),
                    before
                );
            } else {
                let Value::Object(view_id) = result.unwrap() else {
                    panic!("expected a byte view");
                };
                let view = core.typed_array_view_for_object(view_id).unwrap().unwrap();
                assert!(!view.is_buffer);
                assert_eq!(core.estimated_memory_bytes(), expected);
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
                assert_eq!(
                    core.typed_array_view_bytes(&view).unwrap(),
                    &[0, 255].repeat(8192)
                );
            }
        }
        let view = reference.typed_array_view_for_object(id).unwrap().unwrap();
        reference.config.max_string_size = 32767;
        assert!(matches!(
            reference.uint8_encode(Decoder::Hex, &view, false),
            Err(InterpreterError::StringLimitExceeded { length: 32768, .. })
        ));
        reference.config.max_string_size = 32768;
        reference.config.max_total_memory_bytes =
            expected + MEMORY_ESTIMATE_STRING_BASE_BYTES + 65535;
        assert!(matches!(
            reference.uint8_encode(Decoder::Hex, &view, false),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        reference.config.max_total_memory_bytes += 1;
        assert_eq!(
            reference.uint8_encode(Decoder::Hex, &view, false).unwrap(),
            Value::Str("00".repeat(16384).into())
        );
    }

    #[test]
    fn decoded_bytes_bounds_and_progress_keep_input_and_callee_labels() {
        use BuiltinFunctionKind as K;
        let module = Ir3Module::new(ContentHash::compute(b"codec"), "codec");
        let mut core = core();
        let decode = BuiltinFunction::new_kind(K::Uint8FromHex);
        core.write_reg_with_label(1, Value::str("0102"), Label::Secret)
            .unwrap();
        let Value::Object(id) = core
            .dispatch_builtin_function(
                &module,
                &decode,
                RegRange { start: 1, count: 1 },
                None,
                None,
            )
            .unwrap()
        else {
            panic!("expected a decoded view");
        };
        let buffer = core.array_buffer_id_for_object(id).unwrap();
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_eq!(core.binary_storage_label(id), Label::Secret);
        core.clear_pending_hostcall_result_label();
        let read_label = |core: &mut InterpreterCore, object, key: &str| {
            let observation = core.begin_property_observation([]).unwrap();
            let read = core.get_v(
                &module,
                &Value::Object(object),
                &RuntimePropertyKey::String(key.into()),
            );
            core.finish_property_read_observation(observation, read)
                .unwrap();
            core.take_pending_hostcall_result_label()
                .unwrap_or(Label::Public)
        };
        let open = core.alloc_uint8_array_from_bytes(&[1, 2]).unwrap();
        assert_eq!(read_label(&mut core, open, "length"), Label::Public);
        for (object, key) in [
            (buffer, "byteLength"),
            (id, "length"),
            (id, "byteLength"),
            (id, "byteOffset"),
        ] {
            assert_eq!(
                core.object_mutation_labels.get(&object),
                Some(&Label::Secret)
            );
            assert_eq!(read_label(&mut core, object, key), Label::Secret, "{key}");
        }
        let dest = core.alloc_uint8_array_from_bytes(&[99; 4]).unwrap();
        let buffer = core.array_buffer_id_for_object(dest).unwrap();
        let alias = core.alloc_buffer_view_object(buffer, 1, 2).unwrap();
        let set = BuiltinFunction::new_kind(K::Uint8SetFromBase64);
        core.write_reg(0, Value::Object(alias)).unwrap();
        core.write_reg_with_label(1, Value::str("AQI="), Label::Public)
            .unwrap();
        core.write_reg_with_label(2, Value::BuiltinFunction(set.clone()), Label::Secret)
            .unwrap();
        let Value::Object(result) = core
            .dispatch_builtin_function_with_callee_register(
                &module,
                &set,
                RegRange { start: 1, count: 1 },
                Some(Value::Object(alias)),
                Some(0),
                2,
            )
            .unwrap()
        else {
            panic!("expected a progress object");
        };
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_eq!(core.binary_storage_label(dest), Label::Secret);
        for key in ["read", "written"] {
            assert_eq!(
                core.heap[result.0 as usize]
                    .property_labels()
                    .unwrap()
                    .get(key),
                Some(&Label::Secret)
            );
        }
        core.clear_pending_hostcall_result_label();
        let encode = BuiltinFunction::new_kind(K::Uint8ToHex);
        let text = core
            .dispatch_builtin_function(
                &module,
                &encode,
                RegRange { start: 0, count: 0 },
                Some(Value::Object(dest)),
                None,
            )
            .unwrap();
        assert_eq!(text, Value::str("63010263"));
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert!(core.active_inline_callback_context_label.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn buffer_decode_reserves_one_output_even_for_mixed_or_invalid_input() {
        let mut core = core();
        let baseline = core.estimated_memory_bytes();
        for (name, input, upper, expected) in [
            ("base64", "Zh==", 3, "66"),
            ("base64", "Zm9", 3, "666f"),
            ("base64url", "AA-A_/", 6, "000f80ff"),
            ("base64", "abcde", 6, "69b71d"),
            ("base64url", "YQ=?=aA", 6, "61"),
            ("base64", "AQID Zg==\n ", 9, "01020366"),
            ("base64", "?", 3, ""),
            ("hex", "1", 0, ""),
            ("hex", "1AzzFF", 3, "1a"),
            ("hex", "aa\u{141}f", 2, "aa"),
        ] {
            let text = JsString::from(input);
            if upper > 0 {
                core.config.max_total_memory_bytes = baseline + upper - 1;
                assert!(matches!(
                    core.decode_buffer_string(&text, name),
                    Err(InterpreterError::MemoryBudgetExceeded { .. })
                ));
            }
            core.config.max_total_memory_bytes = baseline + upper;
            let bytes = core.decode_buffer_string(&text, name).unwrap();
            assert_eq!(hex::encode(&bytes), expected, "{input:?}");
            assert!(bytes.capacity() as u64 <= upper);
            assert_eq!(core.estimated_memory_bytes(), baseline);
        }
    }

    #[test]
    fn buffer_hex_uses_only_the_requested_bytes_and_preserves_budget_checks() {
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "hex-view");
        let bytes: Vec<_> = (0..=u8::MAX).cycle().take(65_537).collect();
        for slice in [&bytes[..0], &bytes[..1], &bytes[3..259], &bytes[1..]] {
            let expected = hex::encode(slice);
            let before = core.estimated_memory_bytes();
            let peak = before + MEMORY_ESTIMATE_STRING_BASE_BYTES + expected.len() as u64;
            core.config.max_total_memory_bytes = peak - 1;
            assert!(matches!(
                core.encode_buffer_bytes(slice, "hex"),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            core.config.max_total_memory_bytes = peak;
            let encoded = core.encode_buffer_bytes(slice, "hex").unwrap();
            assert_eq!(encoded.as_str(), Some(expected.as_str()));
            assert_eq!(core.decode_buffer_string(&encoded, "hex").unwrap(), slice);
            assert_eq!(core.estimated_memory_bytes(), before);
        }
    }
}
