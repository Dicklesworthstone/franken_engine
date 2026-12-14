//! Iterative JSON container parsing with an admission-accounted work stack.
//!
//! Heap objects remain unpublished until json_parse_document commits. Frames
//! own only the current container and an unfinished object's key, so neither
//! valid deep input nor a malformed suffix recurses on the Rust stack.

use super::*;

enum Container {
    Array {
        object: ObjectId,
        length: u32,
    },
    Object {
        object: ObjectId,
        key: Option<JsString>,
        key_bytes: u64,
    },
}

impl InterpreterCore {
    /// Direct ASCII `&[u8]` fast parser for `JSON.parse(text)` with no reviver
    /// and strictly `Label::Public` context. Avoids UTF-16 `Vec<u16>` conversion,
    /// per-element array-index string formatting, per-container prototype lookups,
    /// and sparse Public label writes. Returns `Ok(None)` on any syntax error,
    /// `\uXXXX` escape, `"__proto__"` key, or memory limit so the caller rolls
    /// back cleanly and falls through to the canonical UTF-16 parser.
    pub(in crate::baseline_interpreter) fn try_json_parse_ascii_document(
        &mut self,
        text: &str,
        protos: Option<(ObjectId, ObjectId)>,
    ) -> Result<Option<Value>, InterpreterError> {
        use ParsedJsonElement::{InlineText, Ordinary};

        let bytes = text.as_bytes();
        for _ in 0..bytes.len().saturating_sub(1) / 256 {
            self.json_charge_work()?;
        }
        let mut pos = 0usize;
        let max_mem = self.config.max_total_memory_bytes;

        enum AsciiContainer<'a> {
            Array {
                object: ObjectId,
                length: u32,
            },
            Object {
                object: ObjectId,
                key: Option<Cow<'a, str>>,
            },
        }

        let mut frames: Vec<AsciiContainer<'_>> = Vec::new();
        let mut retained = 0_u64;
        let outcome = (|| -> Result<Option<Value>, InterpreterError> {
            loop {
                self.json_charge_work()?;
                while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
                    pos += 1;
                }
                let Some(&byte) = bytes.get(pos) else {
                    return Ok(None);
                };
                let mut value = match byte {
                    b'{' | b'[' => {
                        let Some((object_proto, array_proto)) = protos else {
                            return Ok(None);
                        };
                        pos += 1;
                        let array = byte == b'[';
                        let object = if array {
                            self.alloc_array_with_prototype(Some(array_proto))?
                        } else {
                            self.alloc_object_with_prototype(Some(object_proto))?
                        };
                        while pos < bytes.len()
                            && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r')
                        {
                            pos += 1;
                        }
                        let end = if array { b']' } else { b'}' };
                        if bytes.get(pos) == Some(&end) {
                            pos += 1;
                            if array {
                                let dense_len_desc =
                                    self.shape_table.dense_array_with_length_descriptor();
                                let dense_arr_shape =
                                    self.shape_table.dense_array_with_length_shape_id();
                                let next_mem = self.estimated_memory_bytes.saturating_add(8);
                                if self.memory_request_exceeds_budget(next_mem, max_mem) {
                                    return Ok(None);
                                }
                                let Some(added) = self.heap.value.json_finalize_plain_array_len(
                                    object.0 as usize,
                                    0,
                                    dense_len_desc,
                                    dense_arr_shape,
                                ) else {
                                    return Ok(None);
                                };
                                self.estimated_memory_bytes =
                                    self.estimated_memory_bytes.saturating_add(added);
                            }
                            Ordinary(Value::Object(object))
                        } else {
                            if frames.len() == frames.capacity() {
                                let add = frames.capacity().max(8);
                                let frame_bytes = std::mem::size_of::<AsciiContainer<'_>>() as u64;
                                let bytes_needed = (add as u64).saturating_mul(frame_bytes);
                                self.json_reserve_temporary(bytes_needed)?;
                                retained = retained.saturating_add(bytes_needed);
                                if frames.try_reserve_exact(add).is_err() {
                                    return Ok(None);
                                }
                            }
                            if array {
                                frames.push(AsciiContainer::Array { object, length: 0 });
                            } else {
                                let Some(key) =
                                    Self::json_parse_ascii_member_key(text, bytes, &mut pos)
                                else {
                                    return Ok(None);
                                };
                                if key == "__proto__" {
                                    return Ok(None);
                                }
                                frames.push(AsciiContainer::Object {
                                    object,
                                    key: Some(key),
                                });
                            }
                            continue;
                        }
                    }
                    b'"' => {
                        let Some(raw) = Self::json_parse_ascii_raw_str(text, bytes, &mut pos)
                        else {
                            return Ok(None);
                        };
                        if let Some(AsciiContainer::Array { length, .. }) = frames.last()
                            && *length < dense_elems::DENSE_INDEX_LIMIT
                            && let Some(tag) = TaggedVal::from_inline_str(&raw)
                        {
                            InlineText(tag)
                        } else {
                            Ordinary(Value::str(raw.as_ref()))
                        }
                    }
                    b't' if bytes[pos..].starts_with(b"true") => {
                        pos += 4;
                        Ordinary(Value::Bool(true))
                    }
                    b'f' if bytes[pos..].starts_with(b"false") => {
                        pos += 5;
                        Ordinary(Value::Bool(false))
                    }
                    b'n' if bytes[pos..].starts_with(b"null") => {
                        pos += 4;
                        Ordinary(Value::Null)
                    }
                    b'-' | b'0'..=b'9' => {
                        let Some(number) = Self::json_parse_ascii_number(text, bytes, &mut pos)
                        else {
                            return Ok(None);
                        };
                        Ordinary(number)
                    }
                    _ => return Ok(None),
                };

                loop {
                    let Some(frame) = frames.last_mut() else {
                        while pos < bytes.len()
                            && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r')
                        {
                            pos += 1;
                        }
                        if pos != bytes.len() {
                            return Ok(None);
                        }
                        return Ok(Some(value.into_value()));
                    };
                    self.json_charge_work()?;
                    let (object, end) = match frame {
                        AsciiContainer::Array { object, length } => {
                            let idx = *length;
                            let Some(array) = self.heap.get(object.0 as usize) else {
                                return Ok(None);
                            };
                            let properties = &array.properties;
                            let predicted_delta = match &value {
                                InlineText(_) => {
                                    let Some(bytes) =
                                        properties.dense_elems.predict_inline_text_push(idx)
                                    else {
                                        return Ok(None);
                                    };
                                    bytes
                                }
                                Ordinary(v) => properties
                                    .predict_dense_push_delta(v, false)
                                    .unwrap_or_else(|| {
                                        estimate_index_property_entry_bytes(
                                            idx,
                                            Self::estimate_value_bytes(v),
                                        )
                                    }),
                            };
                            let next_mem =
                                self.estimated_memory_bytes.saturating_add(predicted_delta);
                            if self.memory_request_exceeds_budget(next_mem, max_mem) {
                                return Ok(None);
                            }
                            let Some((old_bytes, new_bytes)) = self
                                .heap
                                .value
                                .json_insert_plain_array_index(object.0 as usize, idx, value)
                            else {
                                return Ok(None);
                            };
                            self.estimated_memory_bytes = self
                                .estimated_memory_bytes
                                .saturating_sub(old_bytes)
                                .saturating_add(new_bytes);
                            let Some(next_len) = idx.checked_add(1) else {
                                return Ok(None);
                            };
                            *length = next_len;
                            (*object, b']')
                        }
                        AsciiContainer::Object { object, key } => {
                            let key = key.take().expect("unfinished ASCII JSON member key");
                            let value = value.into_value();
                            let val_bytes = Self::estimate_value_bytes(&value);
                            let est_delta = 8u64.saturating_add(if val_bytes > 0 {
                                32u64.saturating_add(val_bytes)
                            } else {
                                0
                            });
                            let check_mem = self.estimated_memory_bytes.saturating_add(est_delta);
                            if self.memory_request_exceeds_budget(check_mem, max_mem) {
                                return Ok(None);
                            }
                            let Ok((old_bytes, new_bytes)) =
                                self.heap.value.json_insert_plain_object_property(
                                    object.0 as usize,
                                    key,
                                    value,
                                    &mut self.shape_table,
                                )
                            else {
                                return Ok(None);
                            };
                            let next_mem = self
                                .estimated_memory_bytes
                                .saturating_sub(old_bytes)
                                .saturating_add(new_bytes);
                            self.estimated_memory_bytes = next_mem;
                            if self.memory_request_exceeds_budget(next_mem, max_mem) {
                                return Ok(None);
                            }
                            (*object, b'}')
                        }
                    };
                    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
                        pos += 1;
                    }
                    match bytes.get(pos) {
                        Some(&b',') => {
                            pos += 1;
                            if let AsciiContainer::Object { key, .. } = frame {
                                let Some(next_key) =
                                    Self::json_parse_ascii_member_key(text, bytes, &mut pos)
                                else {
                                    return Ok(None);
                                };
                                if next_key == "__proto__" {
                                    return Ok(None);
                                }
                                *key = Some(next_key);
                            }
                            break;
                        }
                        Some(&b) if b == end => {
                            pos += 1;
                            if let AsciiContainer::Array { length, .. } = frame {
                                let dense_len_desc =
                                    self.shape_table.dense_array_with_length_descriptor();
                                let dense_arr_shape =
                                    self.shape_table.dense_array_with_length_shape_id();
                                let next_mem = self.estimated_memory_bytes.saturating_add(8);
                                if self.memory_request_exceeds_budget(next_mem, max_mem) {
                                    return Ok(None);
                                }
                                let Some(added) = self.heap.value.json_finalize_plain_array_len(
                                    object.0 as usize,
                                    *length,
                                    dense_len_desc,
                                    dense_arr_shape,
                                ) else {
                                    return Ok(None);
                                };
                                self.estimated_memory_bytes =
                                    self.estimated_memory_bytes.saturating_add(added);
                            }
                            frames.pop();
                            value = Ordinary(Value::Object(object));
                        }
                        _ => return Ok(None),
                    }
                }
            }
        })();
        drop(frames);
        self.json_release_temporary(retained);
        outcome
    }

    #[inline]
    fn json_parse_ascii_raw_str<'a>(
        text: &'a str,
        bytes: &[u8],
        pos: &mut usize,
    ) -> Option<std::borrow::Cow<'a, str>> {
        if bytes.get(*pos) != Some(&b'"') {
            return None;
        }
        *pos += 1;
        let start = *pos;
        let mut i = start;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                *pos = i + 1;
                return Some(std::borrow::Cow::Borrowed(&text[start..i]));
            }
            if b == b'\\' {
                let mut out = Vec::with_capacity((i - start).saturating_add(16));
                out.extend_from_slice(&bytes[start..i]);
                while i < bytes.len() {
                    let cur = bytes[i];
                    i += 1;
                    match cur {
                        b'"' => {
                            *pos = i;
                            let s = String::from_utf8(out).ok()?;
                            return Some(std::borrow::Cow::Owned(s));
                        }
                        b'\\' => {
                            let esc = *bytes.get(i)?;
                            i += 1;
                            match esc {
                                b'"' => out.push(b'"'),
                                b'\\' => out.push(b'\\'),
                                b'/' => out.push(b'/'),
                                b'b' => out.push(0x08),
                                b'f' => out.push(0x0c),
                                b'n' => out.push(b'\n'),
                                b'r' => out.push(b'\r'),
                                b't' => out.push(b'\t'),
                                // Bail on `\uXXXX` or invalid escapes so canonical UTF-16 parser handles them.
                                _ => return None,
                            }
                        }
                        0x00..=0x1f => return None,
                        other => out.push(other),
                    }
                }
                return None;
            }
            if b < 0x20 {
                return None;
            }
            i += 1;
        }
        None
    }

    #[inline]
    fn json_parse_ascii_member_key<'a>(
        text: &'a str,
        bytes: &[u8],
        pos: &mut usize,
    ) -> Option<Cow<'a, str>> {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
        // The input outlives every pending container. A repeated shape already
        // owns the unescaped key, even when its value is deeply nested.
        let key = Self::json_parse_ascii_raw_str(text, bytes, pos)?;
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
        if bytes.get(*pos) != Some(&b':') {
            return None;
        }
        *pos += 1;
        Some(key)
    }

    #[inline]
    fn json_parse_ascii_number(text: &str, bytes: &[u8], pos: &mut usize) -> Option<Value> {
        let start = *pos;
        let negative = if bytes.get(*pos) == Some(&b'-') {
            *pos += 1;
            true
        } else {
            false
        };
        let mut int_acc: u64 = 0;
        let mut int_digits: usize;
        match bytes.get(*pos) {
            Some(&b'0') => {
                *pos += 1;
                int_digits = 1;
                if matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                    return None;
                }
            }
            Some(&d @ b'1'..=b'9') => {
                int_acc = u64::from(d - b'0');
                int_digits = 1;
                *pos += 1;
                while let Some(&d @ b'0'..=b'9') = bytes.get(*pos) {
                    if int_digits < 16 {
                        int_acc = int_acc * 10 + u64::from(d - b'0');
                    }
                    int_digits += 1;
                    *pos += 1;
                }
            }
            _ => return None,
        }
        let mut is_float = false;
        if bytes.get(*pos) == Some(&b'.') {
            is_float = true;
            *pos += 1;
            let frac_start = *pos;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
            if *pos == frac_start {
                return None;
            }
        }
        if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
            is_float = true;
            *pos += 1;
            if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
                *pos += 1;
            }
            let exp_start = *pos;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
            if *pos == exp_start {
                return None;
            }
        }
        if !is_float {
            if negative && int_acc == 0 && int_digits == 1 {
                return Some(Value::Float(Float64::new(-0.0)));
            }
            if int_digits <= 16 && int_acc <= MAX_SAFE_INTEGER as u64 {
                let signed = if negative {
                    -(int_acc as i64)
                } else {
                    int_acc as i64
                };
                return Some(Value::Int(signed));
            }
        }
        text[start..*pos]
            .parse::<f64>()
            .ok()
            .map(|value| Value::Float(Float64::new(value)))
    }

    pub(super) fn json_parse_document_value(
        &mut self,
        units: &[u16],
        pos: &mut usize,
    ) -> Result<Option<Value>, InterpreterError> {
        let mut frames = Vec::<Container>::new();
        let mut retained = 0_u64;
        let mut cached_object_proto: Option<ObjectId> = None;
        let mut cached_array_proto: Option<ObjectId> = None;
        let outcome = (|| {
            loop {
                self.json_charge_work()?;
                Self::json_skip_ws(units, pos);
                let Some(&unit) = units.get(*pos) else {
                    return Ok(None);
                };
                let mut value = match unit {
                    0x7B | 0x5B => {
                        *pos += 1;
                        let array = unit == 0x5B;
                        let prototype = if array {
                            match cached_array_proto {
                                Some(proto) => proto,
                                None => {
                                    let proto = self.ensure_builtin_prototype("Array")?;
                                    cached_array_proto = Some(proto);
                                    proto
                                }
                            }
                        } else {
                            match cached_object_proto {
                                Some(proto) => proto,
                                None => {
                                    let proto = self.ensure_builtin_prototype("Object")?;
                                    cached_object_proto = Some(proto);
                                    proto
                                }
                            }
                        };
                        let object = if array {
                            self.alloc_array_with_prototype(Some(prototype))?
                        } else {
                            self.alloc_object_with_prototype(Some(prototype))?
                        };
                        Self::json_skip_ws(units, pos);
                        let end = if array { 0x5D } else { 0x7D };
                        if units.get(*pos) == Some(&end) {
                            *pos += 1;
                            if array {
                                self.json_finalize_array_len(object, 0)?;
                            }
                            Value::Object(object)
                        } else {
                            self.json_grow_parse_frames(&mut frames, &mut retained)?;
                            let frame = if array {
                                Container::Array { object, length: 0 }
                            } else {
                                let Some(key) = Self::json_parse_member_key(units, pos) else {
                                    return Ok(None);
                                };
                                let key_bytes = Self::estimate_js_string_bytes(&key);
                                self.json_reserve_temporary(key_bytes)?;
                                retained += key_bytes;
                                Container::Object {
                                    object,
                                    key: Some(key),
                                    key_bytes,
                                }
                            };
                            frames.push(frame);
                            continue;
                        }
                    }
                    0x22 => {
                        let Some(text) = Self::json_parse_string(units, pos) else {
                            return Ok(None);
                        };
                        Value::str(text)
                    }
                    0x74 if units[*pos..].starts_with(&[0x74, 0x72, 0x75, 0x65]) => {
                        *pos += 4;
                        Value::Bool(true)
                    }
                    0x66 if units[*pos..].starts_with(&[0x66, 0x61, 0x6C, 0x73, 0x65]) => {
                        *pos += 5;
                        Value::Bool(false)
                    }
                    0x6E if units[*pos..].starts_with(&[0x6E, 0x75, 0x6C, 0x6C]) => {
                        *pos += 4;
                        Value::Null
                    }
                    0x2D | 0x30..=0x39 => {
                        let Some(number) = Self::json_parse_number(units, pos) else {
                            return Ok(None);
                        };
                        number
                    }
                    _ => return Ok(None),
                };
                loop {
                    let Some(frame) = frames.last_mut() else {
                        return Ok(Some(value));
                    };
                    // A closing suffix can unwind an arbitrarily deep tree.
                    // Keep it interruptible just like the opening descent.
                    self.json_charge_work()?;
                    let (object, end) = match frame {
                        Container::Array { object, length } => {
                            self.json_store_parsed_property(
                                *object,
                                JsString::from(length.to_string()),
                                value,
                            )?;
                            *length = length.checked_add(1).ok_or_else(|| {
                                InterpreterError::RangeError {
                                    message: "JSON array length exceeds the array-index range"
                                        .to_string(),
                                }
                            })?;
                            (*object, 0x5D)
                        }
                        Container::Object {
                            object,
                            key,
                            key_bytes,
                        } => {
                            let outcome = self.json_store_parsed_property(
                                *object,
                                key.take().expect("unfinished JSON member key"),
                                value,
                            );
                            self.json_release_temporary(*key_bytes);
                            retained -= *key_bytes;
                            *key_bytes = 0;
                            outcome?;
                            (*object, 0x7D)
                        }
                    };
                    Self::json_skip_ws(units, pos);
                    match units.get(*pos) {
                        Some(0x2C) => {
                            *pos += 1;
                            if let Container::Object { key, key_bytes, .. } = frame {
                                let Some(next_key) = Self::json_parse_member_key(units, pos) else {
                                    return Ok(None);
                                };
                                *key_bytes = Self::estimate_js_string_bytes(&next_key);
                                self.json_reserve_temporary(*key_bytes)?;
                                retained += *key_bytes;
                                *key = Some(next_key);
                            }
                            break;
                        }
                        Some(unit) if *unit == end => {
                            *pos += 1;
                            if let Container::Array { length, .. } = frame {
                                self.json_finalize_array_len(object, *length)?;
                            }
                            frames.pop();
                            value = Value::Object(object);
                        }
                        _ => return Ok(None),
                    }
                }
            }
        })();
        drop(frames);
        self.json_release_temporary(retained);
        outcome
    }

    /// Read a required member name and colon. In particular, an object comma
    /// never accepts its closing brace as an empty final member.
    fn json_parse_member_key(units: &[u16], pos: &mut usize) -> Option<JsString> {
        Self::json_skip_ws(units, pos);
        let key = Self::json_parse_string(units, pos)?;
        Self::json_skip_ws(units, pos);
        if units.get(*pos) != Some(&0x3A) {
            return None;
        }
        *pos += 1;
        Some(key)
    }

    fn json_grow_parse_frames(
        &mut self,
        frames: &mut Vec<Container>,
        retained: &mut u64,
    ) -> Result<(), InterpreterError> {
        if frames.len() < frames.capacity() {
            return Ok(());
        }
        let capacity = frames
            .capacity()
            .checked_add(frames.capacity().max(1))
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        let bytes = capacity
            .checked_mul(std::mem::size_of::<Container>())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        // Vec growth can temporarily own both buffers. Reserve the whole new
        // capacity before allocation, and retire the old charge afterwards.
        self.json_reserve_temporary(bytes)?;
        *retained += bytes;
        let old_bytes = (frames.capacity() * std::mem::size_of::<Container>()) as u64;
        frames
            .try_reserve_exact(capacity - frames.len())
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        let actual_bytes = frames
            .capacity()
            .checked_mul(std::mem::size_of::<Container>())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        if actual_bytes > bytes {
            self.json_reserve_temporary(actual_bytes - bytes)?;
            *retained += actual_bytes - bytes;
        }
        self.json_release_temporary(old_bytes);
        *retained -= old_bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_member_key_borrows_the_input_until_decoding_is_needed() {
        let input = r#"  "name" :[0]"#;
        let mut pos = 0;
        let key = InterpreterCore::json_parse_ascii_member_key(input, input.as_bytes(), &mut pos);
        assert!(matches!(key, Some(Cow::Borrowed("name"))));
        assert_eq!(&input[pos..], "[0]");
        let escaped = r#""a\tb":false"#;
        let mut pos = 0;
        let key =
            InterpreterCore::json_parse_ascii_member_key(escaped, escaped.as_bytes(), &mut pos);
        assert!(matches!(key, Some(Cow::Owned(text)) if text == "a\tb"));
        assert_eq!(&escaped[pos..], "false");
        for invalid in [r#""a" false"#, r#""unclosed"#, r#""bad\q":0"#] {
            assert!(
                InterpreterCore::json_parse_ascii_member_key(invalid, invalid.as_bytes(), &mut 0)
                    .is_none()
            );
        }
    }

    fn ascii_parser(trace: &'static str) -> (InterpreterCore, ObjectId, ObjectId) {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities.extend([
            RuntimeCapability::Builtin,
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]);
        let mut core = InterpreterCore::new(config, trace);
        let object = core.ensure_builtin_prototype("Object").unwrap();
        let array = core.ensure_builtin_prototype("Array").unwrap();
        (core, object, array)
    }

    #[test]
    fn ascii_array_text_preserves_escapes_mixed_values_and_each_work_charge() {
        let (mut core, object, array) = ascii_parser("ascii-array-strings");
        let input = r#"[7,2,"a","",false,"a\"b",["x\tz",null],"abcdef","abcdefg",{"q":"t"}]"#;
        // One visit per value including the root and a charge to attach
        // each non-root value to its container. No input-size polls.
        let budget = core.instructions_executed + 1 + 2 * (10 + 2 + 1);
        core.config.instruction_budget = budget;
        let Some(Value::Object(root)) = core
            .try_json_parse_ascii_document(input, Some((object, array)))
            .unwrap()
        else {
            panic!("expected direct ASCII parse");
        };
        assert_eq!(core.instructions_executed, budget);
        let properties = &core.heap[root.0 as usize].properties;
        assert_eq!(properties.get_index_value(0), Some(Value::Int(7)));
        assert_eq!(properties.get_index_value(4), Some(Value::Bool(false)));
        for (i, text) in [
            (2, "a"),
            (3, ""),
            (5, "a\"b"),
            (7, "abcdef"),
            (8, "abcdefg"),
        ] {
            assert_eq!(properties.get_index_value(i), Some(Value::str(text)));
            let tag = properties.get_index_tagged(i).unwrap();
            assert_eq!(tag.is_inline_str(), text.len() <= 6);
        }
        let Some(Value::Object(child)) = properties.get_index_value(6) else {
            panic!("expected child array");
        };
        assert_eq!(
            core.heap[child.0 as usize].properties.get_index_value(0),
            Some(Value::str("x\tz"))
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        let (mut limited, object, array) = ascii_parser("ascii-array-one-short");
        limited.config.instruction_budget = limited.instructions_executed + 26;
        assert!(matches!(
            limited.try_json_parse_ascii_document(input, Some((object, array))),
            Err(InterpreterError::BudgetExhausted { executed, budget })
                if executed == budget
        ));
        assert_eq!(limited.json_parse_temporary_bytes, 0);
        assert_eq!(
            limited.estimated_memory_bytes(),
            limited.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn ascii_member_keys_follow_wide_branches_and_preserve_duplicate_slots() {
        let (mut core, object, array) = ascii_parser("wide-branch-members");
        let prefix = (0..78)
            .map(|i| format!(r#""col{i}":{i}"#))
            .collect::<Vec<_>>()
            .join(",");
        let mut shapes = Vec::new();
        let mut charges = Vec::new();
        for (i, branch) in ["left", "right", "left", "right"].iter().enumerate() {
            let input = format!(
                r#"{{{prefix},"{branch}":true,"col8":"a longer value","col8":{i},"01":0}}"#
            );
            let before = core.instructions_executed;
            let Some(Value::Object(id)) = core
                .try_json_parse_ascii_document(&input, Some((object, array)))
                .unwrap()
            else {
                panic!("expected direct ASCII parse");
            };
            charges.push(core.instructions_executed - before);
            let props = &core.heap[id.0 as usize].properties;
            let shape = props.shape_descriptor().unwrap();
            assert_eq!(shape.len(), 80);
            for col in 0..78 {
                assert_eq!(shape.key_at(col), Some(format!("col{col}").as_str()));
                let expected = if col == 8 { i } else { col };
                assert_eq!(
                    props.get_ordinary_slot_value(col),
                    Some(Value::Int(expected as i64))
                );
            }
            assert_eq!(shape.key_at(78), Some(*branch));
            assert_eq!(shape.key_at(79), Some("01"));
            assert_eq!(props.get_value(branch), Some(Value::Bool(true)));
            shapes.push(std::sync::Arc::clone(shape));
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
        assert!(std::sync::Arc::ptr_eq(&shapes[0], &shapes[2]));
        assert!(std::sync::Arc::ptr_eq(&shapes[1], &shapes[3]));
        assert!(!std::sync::Arc::ptr_eq(&shapes[0], &shapes[1]));
        assert_eq!(charges[..2], charges[2..]);
    }

    #[test]
    fn ascii_member_key_extension_rejects_recycled_shape_ids() {
        let (mut core, object, array) = ascii_parser("stale-member-id");
        let Some(Value::Object(id)) = core
            .try_json_parse_ascii_document(r#"{"live":11}"#, Some((object, array)))
            .unwrap()
        else {
            panic!("expected a plain object");
        };
        let index = id.0 as usize;
        // Simulate an ID reused for a different one-field layout. Both
        // the cached and cold paths would accept its width alone.
        core.shape_table.clear();
        let root = core.shape_table.empty_plain_shape_id();
        let flags = dense_elems::SHAPE_FLAG_DEFAULT_DATA;
        let (stale, _, _) = core
            .shape_table
            .transition_add_property(root, "unrelated", flags)
            .unwrap();
        core.shape_table
            .transition_add_property(stale, "next", flags)
            .unwrap();
        core.heap.value.set_slot_shape_id(index, stale);
        let (old, new) = core
            .heap
            .value
            .json_insert_plain_object_property(
                index,
                Cow::Borrowed("next"),
                Value::Int(42),
                &mut core.shape_table,
            )
            .unwrap();
        core.estimated_memory_bytes = core.estimated_memory_bytes - old + new;
        let props = &core.heap[index].properties;
        assert_eq!(props.get_value("live"), Some(Value::Int(11)));
        assert_eq!(props.get_value("next"), Some(Value::Int(42)));
        assert_eq!(props.get_value("unrelated"), None);
        assert_eq!(
            core.heap.value.slot_shape_id(index),
            Some(shape_ic::SHAPE_ID_UNVERIFIED)
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn ascii_member_keys_survive_nested_frames_duplicate_writes_and_index_fallback() {
        let (mut core, object, array) = ascii_parser("nested-member-keys");
        let root = {
            let input = String::from(
                r#"[{"first":[{"a\tb":1}],"next":2,"next":3},{"first":[],"next":4},{"11":"old","0":8,"11":7,"01":5}]"#,
            );
            let Some(Value::Object(root)) = core
                .try_json_parse_ascii_document(&input, Some((object, array)))
                .unwrap()
            else {
                panic!("expected direct ASCII parse");
            };
            root
        };
        let row = |index| {
            let Some(Value::Object(id)) =
                core.heap[root.0 as usize].properties.get_index_value(index)
            else {
                panic!("expected row {index}");
            };
            &core.heap[id.0 as usize].properties
        };
        assert_eq!(row(0).get_value("next"), Some(Value::Int(3)));
        assert_eq!(row(1).get_value("next"), Some(Value::Int(4)));
        assert_eq!(row(2).get_value("11"), Some(Value::Int(7)));
        assert_eq!(row(2).get_value("0"), Some(Value::Int(8)));
        assert_eq!(row(2).get_value("01"), Some(Value::Int(5)));
        let Some(Value::Object(inner)) = row(0).get_value("first") else {
            panic!("expected nested array");
        };
        let Some(Value::Object(nested)) = core.heap[inner.0 as usize].properties.get_index_value(0)
        else {
            panic!("expected nested object");
        };
        assert_eq!(
            core.heap[nested.0 as usize].properties.get_value("a\tb"),
            Some(Value::Int(1))
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}
