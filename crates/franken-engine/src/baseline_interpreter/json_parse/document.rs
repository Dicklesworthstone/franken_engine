//! Iterative JSON container parsing with an admission-accounted work stack.
//!
//! Heap objects remain unpublished until json_parse_document commits. Frames
//! own only the current container and an unfinished object's key, so neither
//! valid deep input nor a malformed suffix recurses on the Rust stack.

use super::*;
use dense_elems::ShapeSlotsOverflow;

// Bound speculative work even when a row ends in a long string or number.
const INLINE_RECORD_FIELDS: usize = 8;
const INLINE_RECORD_BYTES: usize = 1024;

fn json_member_admission_bytes(value_bytes: u64) -> u64 {
    // A word in the shape plus a possible 32-byte overflow entry.
    if value_bytes == 0 {
        8
    } else {
        40_u64.saturating_add(value_bytes)
    }
}

#[cfg(test)]
thread_local! {
    static INLINE_RECORDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INLINE_ARRAYS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(Some(0)) };
    static DIRECT_ARRAYS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(Some(0)) };
    static RUN_ROWS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(Some(0)) };
    static MIXED_RECORDS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(Some(0)) };
    static MIXED_SCALARS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(Some(0)) };
    static MIXED_CHILD_ARRAYS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(Some(0)) };
    static LITERAL_KEYS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(Some(0)) };
}

/// A descriptor may have come from escaped input. Its decoded keys are
/// safe literal tokens only after checking that none can close a string,
/// introduce an escape, or contain an unescaped control. Bound the total
/// work when learning a new descriptor just like a speculative row.
struct JsonRecordShape {
    descriptor: Arc<ShapeDescriptor>,
    literal: bool,
}

impl JsonRecordShape {
    fn learn(descriptor: Arc<ShapeDescriptor>) -> Self {
        let mut budget = INLINE_RECORD_BYTES;
        let literal = descriptor.keys.iter().all(|key| {
            let Some(left) = budget.checked_sub(key.len().saturating_add(3)) else {
                return false;
            };
            budget = left;
            key.as_str() != "__proto__"
                && !key
                    .bytes()
                    .any(|b| !b.is_ascii() || json_stringify::json_needs_escape(b))
        });
        Self {
            descriptor,
            literal,
        }
    }

    #[inline]
    fn literal_keys(&self) -> Option<&ShapeDescriptor> {
        self.literal.then_some(self.descriptor.as_ref())
    }
}

/// Return a borrow of the current input, never a borrow of the descriptor.
/// A mismatch leaves the cursor for the regular key parser, including its
/// whitespace, decoded-key allocation and syntax-error paths.
#[inline]
fn match_literal_json_key<'a>(text: &'a str, pos: &mut usize, key: &str) -> Option<&'a str> {
    #[cfg(test)]
    LITERAL_KEYS.get()?;
    let start = *pos;
    let len = key.len();
    let token = text.get(start..)?.get(..len + 3)?.as_bytes();
    if token[0] != b'"' || &token[len + 1..] != b"\":" || &token[1..len + 1] != key.as_bytes() {
        return None;
    }
    #[cfg(test)]
    LITERAL_KEYS.set(LITERAL_KEYS.get().map(|n| n + 1));
    *pos = start + len + 3;
    Some(&text[start + 1..*pos - 2])
}

// Only one unpublished row can hold a batch, regardless of nesting depth.
// Descendants other than complete short arrays use regular frames.
type MixedRecord = (ObjectId, ShapeSlotsOverflow);

struct MemberPrediction<'a> {
    literal_keys: Option<&'a ShapeDescriptor>,
    // Absent when a child would have to grow the ordinary frame stack.
    array_proto: Option<ObjectId>,
}

#[cfg(test)]
fn count_short_array(direct: bool, values: &[TaggedVal]) {
    if direct {
        DIRECT_ARRAYS.set(DIRECT_ARRAYS.get().map(|n| n + 1));
    }
    if !values.iter().any(|tag| tag.is_smi() || tag.is_f64()) {
        INLINE_ARRAYS.set(INLINE_ARRAYS.get().map(|n| n + 1));
    }
}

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
    /// and sparse Public label writes. Unsupported inputs, including lone
    /// surrogates and decoded `"__proto__"` keys, roll back and fall through
    /// to the canonical UTF-16 parser.
    pub(in crate::baseline_interpreter) fn try_json_parse_ascii_document(
        &mut self,
        text: &str,
        protos: Option<(ObjectId, ObjectId)>,
    ) -> Result<Option<Value>, InterpreterError> {
        use ParsedJsonElement::{Inline, Ordinary};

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
        let mut record_shape: Option<(JsonRecordShape, bool)> = None;
        let mut mixed: Option<MixedRecord> = None;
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
                        while pos < bytes.len()
                            && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r')
                        {
                            pos += 1;
                        }
                        // When the traversal stack already fits, validate
                        // this row in scratch and build its final heap slot
                        // once. At a growth boundary the ordinary object
                        // must be admitted before reserving another frame.
                        let grows = frames.len() == frames.capacity();
                        let mut fields = [TaggedVal::UNDEFINED; INLINE_RECORD_FIELDS];
                        let array_run = if array {
                            Self::match_inline_json_array(text, pos, &mut fields)
                        } else {
                            None
                        };
                        let direct_array = !grows;
                        #[cfg(test)]
                        let direct_array = direct_array && DIRECT_ARRAYS.get().is_some();
                        let (object, ready) = if direct_array
                            && let Some((next, len)) = array_run
                            && let Some(id) =
                                self.try_alloc_short_json_array(array_proto, &fields[..len], false)?
                        {
                            (id, Some(next))
                        } else if array {
                            (self.alloc_array_with_prototype(Some(array_proto))?, None)
                        } else if !grows
                            && let Some((shape, false)) = record_shape.as_ref()
                            && let Some(next) = self.match_inline_json_record(
                                text,
                                pos,
                                shape,
                                MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES,
                                &mut fields,
                            )
                        {
                            let id = self.alloc_json_record(
                                object_proto,
                                &shape.descriptor,
                                &fields[..shape.descriptor.len()],
                            )?;
                            (id, Some(next))
                        } else {
                            (self.alloc_object_with_prototype(Some(object_proto))?, None)
                        };
                        let end = if array { b']' } else { b'}' };
                        if bytes.get(pos) == Some(&end) {
                            pos += 1;
                            if array && self.finish_ascii_json_array(object, 0).is_none() {
                                return Ok(None);
                            }
                            Inline(TaggedVal::from_object_id(object))
                        } else {
                            if grows {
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
                                let Some((next, len)) = array_run else {
                                    frames.push(AsciiContainer::Array { object, length: 0 });
                                    continue;
                                };
                                let Some(values) = fields.get(..len) else {
                                    return Ok(None);
                                };
                                // The older post-allocation batch accepts
                                // only nonnumeric tags. Tight budgets and
                                // cold numeric arrays use ordinary pushes.
                                if ready.is_none()
                                    && (values.iter().any(|tag| tag.is_smi() || tag.is_f64())
                                        || self.memory_request_exceeds_budget(
                                            self.estimated_memory_bytes
                                                .saturating_add(8 * len as u64),
                                            max_mem,
                                        ))
                                {
                                    frames.push(AsciiContainer::Array { object, length: 0 });
                                    continue;
                                }
                                // Keep the frame reservation and both polls per
                                // element even though only one heap edit is needed.
                                for _ in 0..len {
                                    self.json_charge_work()?;
                                    self.json_charge_work()?;
                                }
                                if ready.is_none() {
                                    let Some((_, added)) = self
                                        .heap
                                        .value
                                        .json_extend_plain_array(object.0 as usize, |props| {
                                            props.init_inline_json_array(values)
                                        })
                                    else {
                                        return Ok(None);
                                    };
                                    self.estimated_memory_bytes =
                                        self.estimated_memory_bytes.saturating_add(added);
                                    if self.finish_ascii_json_array(object, len as u32).is_none() {
                                        return Ok(None);
                                    }
                                }
                                #[cfg(test)]
                                count_short_array(ready.is_some(), values);
                                pos = next;
                                Inline(TaggedVal::from_object_id(object))
                            } else if let Some((shape, false)) = record_shape.as_ref()
                                && let Some(next) = if grows {
                                    self.try_inline_json_record(text, pos, object, shape)
                                } else {
                                    ready
                                }
                            {
                                #[cfg(test)]
                                INLINE_RECORDS.set(INLINE_RECORDS.get() + 1);
                                // The row lives only in the unpublished parse
                                // transaction. Preserve the value and member
                                // cancellation checks, and roll back the whole
                                // document on either failure as usual.
                                for _ in 0..shape.descriptor.len() {
                                    self.json_charge_work()?;
                                    self.json_charge_work()?;
                                }
                                pos = next;
                                Inline(TaggedVal::from_object_id(object))
                            } else {
                                let literal_keys = record_shape
                                    .as_ref()
                                    .and_then(|(shape, _)| shape.literal_keys());
                                let Some(mut key) = self.json_parse_ascii_member_key(
                                    text,
                                    &mut pos,
                                    &mut retained,
                                    literal_keys.and_then(|shape| shape.key_at(0)),
                                )?
                                else {
                                    return Ok(None);
                                };
                                if mixed.is_none()
                                    && let Some((shape, true)) = record_shape.as_ref()
                                    && shape.descriptor.key_at(0) == Some(key.as_ref())
                                {
                                    let mut fields = ShapeSlotsOverflow::for_batch(Arc::clone(
                                        &shape.descriptor,
                                    ));
                                    // The row itself has reserved but not yet
                                    // pushed its frame. A child needs one more.
                                    let spare = frames.len() + 1 < frames.capacity();
                                    let Some(pending) = self.consume_mixed_json_members(
                                        text,
                                        &mut pos,
                                        &mut retained,
                                        key,
                                        &mut fields,
                                        MemberPrediction {
                                            literal_keys,
                                            array_proto: spare.then_some(array_proto),
                                        },
                                    )?
                                    else {
                                        return Ok(None);
                                    };
                                    key = pending;
                                    mixed = Some((object, fields));
                                }
                                frames.push(AsciiContainer::Object {
                                    object,
                                    key: Some(key),
                                });
                                continue;
                            }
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
                            Inline(tag)
                        } else {
                            Ordinary(Value::str(raw.as_ref()))
                        }
                    }
                    _ => {
                        let Some(value) = Self::json_parse_ascii_atom(text, bytes, &mut pos) else {
                            return Ok(None);
                        };
                        match value {
                            Value::Bool(flag) => Inline(TaggedVal::from_bool(flag)),
                            Value::Null => Inline(TaggedVal::NULL),
                            other => Ordinary(other),
                        }
                    }
                };

                loop {
                    let room_for_child = frames.len() < frames.capacity();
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
                                Inline(_) => {
                                    let Some(bytes) =
                                        properties.dense_elems.predict_inline_json_push(idx)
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
                            if room_for_child
                                && bytes.get(pos) == Some(&b',')
                                && let Some((shape, false)) = record_shape.as_ref()
                                && let Some((prototype, _)) = protos
                                && let Some((end, len)) = self
                                    .append_inline_json_rows(
                                        text, pos, *object, next_len, prototype, shape,
                                    )
                                    .transpose()?
                            {
                                pos = end;
                                *length = len;
                            }
                            (*object, b']')
                        }
                        AsciiContainer::Object { object, key } => {
                            let key = key.take().expect("unfinished ASCII JSON member key");
                            let key_bytes = match &key {
                                Cow::Borrowed(_) => 0,
                                Cow::Owned(decoded) => Self::estimate_string_bytes(decoded),
                            };
                            let value = value.into_value();
                            let est_delta =
                                json_member_admission_bytes(Self::estimate_value_bytes(&value));
                            let check_mem = self.estimated_memory_bytes.saturating_add(est_delta);
                            if self.memory_request_exceeds_budget(check_mem, max_mem) {
                                return Ok(None);
                            }
                            let Some((old_bytes, new_bytes)) =
                                self.json_store_ascii_member(*object, key, value, &mut mixed)
                            else {
                                return Ok(None);
                            };
                            if key_bytes != 0 {
                                self.json_release_temporary(key_bytes);
                                retained -= key_bytes;
                            }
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
                            if let AsciiContainer::Object { object, key } = frame {
                                // A nested object can replace the last learned
                                // shape while its parent is still unfinished.
                                let active = mixed.as_mut().filter(|(owner, _)| *owner == *object);
                                let literal_keys = active.as_ref().and_then(|(_, fields)| {
                                    let (shape, _) = record_shape.as_ref()?;
                                    if !Arc::ptr_eq(&fields.shape, &shape.descriptor) {
                                        return None;
                                    }
                                    shape.literal_keys()
                                });
                                let Some(mut next_key) = self.json_parse_ascii_member_key(
                                    text,
                                    &mut pos,
                                    &mut retained,
                                    active.as_ref().and_then(|(_, fields)| {
                                        literal_keys?.key_at(fields.slots.len())
                                    }),
                                )?
                                else {
                                    return Ok(None);
                                };
                                if let Some((_, fields)) = active {
                                    let Some(pending) = self.consume_mixed_json_members(
                                        text,
                                        &mut pos,
                                        &mut retained,
                                        next_key,
                                        fields,
                                        MemberPrediction {
                                            literal_keys,
                                            array_proto: protos
                                                .filter(|_| room_for_child)
                                                .map(|p| p.1),
                                        },
                                    )?
                                    else {
                                        return Ok(None);
                                    };
                                    next_key = pending;
                                }
                                *key = Some(next_key);
                            }
                            break;
                        }
                        Some(&b) if b == end => {
                            pos += 1;
                            if let AsciiContainer::Array { length, .. } = frame
                                && self.finish_ascii_json_array(object, *length).is_none()
                            {
                                return Ok(None);
                            }
                            if b == b'}' {
                                if self.finish_mixed_json_record(object, &mut mixed).is_none() {
                                    return Ok(None);
                                }
                                record_shape = self.json_record_shape(object, record_shape);
                            }
                            frames.pop();
                            value = Inline(TaggedVal::from_object_id(object));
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

    fn finish_ascii_json_array(&mut self, object: ObjectId, length: u32) -> Option<()> {
        let desc = self.shape_table.dense_array_with_length_descriptor();
        let shape = self.shape_table.dense_array_with_length_shape_id();
        let next_mem = self.estimated_memory_bytes.saturating_add(8);
        if self.memory_request_exceeds_budget(next_mem, self.config.max_total_memory_bytes) {
            return None;
        }
        let added = self.heap.value.json_finalize_plain_array_len(
            object.0 as usize,
            length,
            desc,
            shape,
        )?;
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_add(added);
        Some(())
    }

    /// Probe at most eight compact literals without moving the real cursor.
    /// Only numeric values that round-trip through the ordinary dense
    /// representation and short literal strings can join boolean/null tags.
    /// A truncated token, escape or nested value leaves the cursor alone.
    fn match_inline_json_array(
        text: &str,
        mut pos: usize,
        fields: &mut [TaggedVal; INLINE_RECORD_FIELDS],
    ) -> Option<(usize, usize)> {
        #[cfg(test)]
        INLINE_ARRAYS.get()?;
        let bytes = text.as_bytes();
        for (i, field) in fields.iter_mut().enumerate() {
            *field = match *bytes.get(pos)? {
                b'-' | b'0'..=b'9' => {
                    // Bound speculative number conversion, including a sign,
                    // fraction and exponent. The full input supplies the
                    // delimiter so a cut inside a number cannot be accepted.
                    let probe = &bytes[..pos.saturating_add(24).min(bytes.len())];
                    match Self::json_parse_ascii_number(text, probe, &mut pos)? {
                        Value::Int(n) => TaggedVal::from_js_int(n),
                        Value::Float(value) => {
                            let number = value.inner();
                            // E.g. 1.0 is a Float, which PackedF64 would
                            // read as Int(1). Keep its ordinary storage.
                            if !matches!(dense_elems::decode_packed_f64(number), Value::Float(_)) {
                                return None;
                            }
                            TaggedVal::from_f64(number)
                        }
                        _ => return None,
                    }
                }
                b'"' => {
                    let start = pos + 1;
                    let width = bytes[start..]
                        .iter()
                        .take(7)
                        .position(|&b| matches!(b, b'"' | b'\\' | 0..=0x1f))?;
                    let end = start + width;
                    if bytes[end] != b'"' {
                        return None;
                    }
                    pos = end + 1;
                    TaggedVal::from_inline_str(&text[start..end])?
                }
                b't' | b'f' | b'n' => match Self::json_parse_ascii_atom(text, bytes, &mut pos)? {
                    Value::Bool(flag) => TaggedVal::from_bool(flag),
                    Value::Null => TaggedVal::NULL,
                    _ => return None,
                },
                _ => return None,
            };
            match bytes.get(pos)? {
                b',' => pos += 1,
                b']' => return Some((pos + 1, i + 1)),
                _ => return None,
            }
        }
        None
    }

    /// Only learn a shape that the ordinary parser has just built on
    /// this exact heap slot. Never carry the descriptor between parses.
    fn json_record_shape(
        &self,
        object: ObjectId,
        previous: Option<(JsonRecordShape, bool)>,
    ) -> Option<(JsonRecordShape, bool)> {
        let (id, row) = self.heap.get_with_shape(object.0 as usize)?;
        let shape = self.shape_table.descriptor(id)?;
        if !(1..=INLINE_RECORD_FIELDS).contains(&shape.len())
            || shape.is_array
            || shape.is_frozen
            || shape.is_builtin_prototype
            || !Arc::ptr_eq(shape, row.properties.shape_descriptor()?)
            || shape
                .flags
                .iter()
                .any(|&flags| flags != dense_elems::SHAPE_FLAG_DEFAULT_DATA)
        {
            return None;
        }
        // Avoid speculatively parsing a scalar prefix twice when the previous
        // row needed a child container or an out-of-line value. This is only
        // a prediction. Every key and value comes from the current input.
        let mixed = match &row.properties.ordinary {
            dense_elems::OrdinaryProps::ShapedOverflow(_) => true,
            dense_elems::OrdinaryProps::ShapedInline { slots, .. } => {
                slots.iter().any(|tag| tag.as_object_id().is_some())
            }
            _ => return None,
        };
        #[cfg(test)]
        if mixed && MIXED_RECORDS.get().is_none() {
            return None;
        }
        if let Some((known, _)) = previous
            && Arc::ptr_eq(&known.descriptor, shape)
        {
            return Some((known, mixed));
        }
        Some((JsonRecordShape::learn(Arc::clone(shape)), mixed))
    }

    /// Keep adjacent primitives and complete short arrays in the unpublished
    /// row. Leave the last member, unrecognized children, decoded keys and
    /// layout changes at the pending key for ordinary frame traversal.
    fn consume_mixed_json_members<'a>(
        &mut self,
        text: &'a str,
        pos: &mut usize,
        retained: &mut u64,
        mut key: Cow<'a, str>,
        fields: &mut ShapeSlotsOverflow,
        prediction: MemberPrediction<'_>,
    ) -> Result<Option<Cow<'a, str>>, InterpreterError> {
        #[cfg(test)]
        if MIXED_SCALARS.get().is_none() {
            return Ok(Some(key));
        }
        let max_mem = self.config.max_total_memory_bytes;
        // A failed prediction cannot scan an arbitrarily large value twice.
        // Require the comma inside this same window before committing a field.
        let Some(window) = text.get(..pos.saturating_add(INLINE_RECORD_BYTES).min(text.len()))
        else {
            return Ok(Some(key));
        };
        let probe = window.as_bytes();
        while let Cow::Borrowed(name) = key {
            let index = fields.slots.len();
            if index + 1 >= fields.shape.len() || fields.shape.key_at(index) != Some(name) {
                break;
            }
            let mut end = *pos;
            let value = match probe.get(end) {
                Some(b'[') => {
                    #[cfg(test)]
                    if MIXED_CHILD_ARRAYS.get().is_none() || DIRECT_ARRAYS.get().is_none() {
                        break;
                    }
                    let Some(prototype) = prediction.array_proto else {
                        break;
                    };
                    let mut tags = [TaggedVal::UNDEFINED; INLINE_RECORD_FIELDS];
                    let Some((next, len)) =
                        Self::match_inline_json_array(window, end + 1, &mut tags)
                    else {
                        break;
                    };
                    if probe.get(next) != Some(&b',') {
                        break;
                    }
                    let Some(values) = tags.get(..len) else {
                        break;
                    };
                    let Some(child) = self.try_alloc_short_json_array(prototype, values, true)?
                    else {
                        break;
                    };
                    for _ in 0..len {
                        self.json_charge_work()?;
                        self.json_charge_work()?;
                    }
                    #[cfg(test)]
                    count_short_array(true, values);
                    end = next;
                    Value::Object(child)
                }
                Some(b'"') => {
                    let Some(raw) = Self::json_parse_ascii_raw_str(text, probe, &mut end) else {
                        break;
                    };
                    if probe.get(end) != Some(&b',') {
                        break;
                    }
                    Value::str(raw.as_ref())
                }
                Some(b'-' | b'0'..=b'9' | b'n' | b't' | b'f') => {
                    let Some(atom) = Self::json_parse_ascii_atom(text, probe, &mut end) else {
                        break;
                    };
                    if probe.get(end) != Some(&b',') {
                        break;
                    }
                    atom
                }
                _ => break,
            };
            // The array path already charged its visit before allocation.
            // Its attachment still belongs to this record, just like a scalar.
            let scalar = !matches!(value, Value::Object(_));
            if scalar {
                self.json_charge_work()?;
            }
            self.json_charge_work()?;
            let peak = json_member_admission_bytes(Self::estimate_value_bytes(&value));
            if self.memory_request_exceeds_budget(
                self.estimated_memory_bytes.saturating_add(peak),
                max_mem,
            ) {
                return Ok(None);
            }
            let Ok(added) = fields.append_field(name, value) else {
                return Ok(None);
            };
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_add(added);
            if self.memory_request_exceeds_budget(self.estimated_memory_bytes, max_mem) {
                return Ok(None);
            }
            #[cfg(test)]
            if scalar {
                MIXED_SCALARS.set(MIXED_SCALARS.get().map(|n| n + 1));
            } else {
                MIXED_CHILD_ARRAYS.set(MIXED_CHILD_ARRAYS.get().map(|n| n + 1));
            }
            *pos = end + 1;
            let expected = prediction
                .literal_keys
                .and_then(|shape| shape.key_at(fields.slots.len()));
            let Some(next) = self.json_parse_ascii_member_key(text, pos, retained, expected)?
            else {
                return Ok(None);
            };
            key = next;
        }
        Ok(Some(key))
    }

    #[inline]
    fn json_store_ascii_member(
        &mut self,
        object: ObjectId,
        key: Cow<'_, str>,
        value: Value,
        mixed: &mut Option<MixedRecord>,
    ) -> Option<(u64, u64)> {
        let value = if let Some((owner, fields)) = mixed.as_mut()
            && *owner == object
        {
            match fields.append_field(&key, value) {
                // Charge each word and its side cell *now*, before the next
                // child allocation. The heap slot is still unpublished.
                Ok(added) => return Some((0, added)),
                Err(value) => {
                    self.finish_mixed_json_record(object, mixed)?;
                    value
                }
            }
        } else {
            value
        };
        self.heap
            .value
            .json_insert_plain_object_property(object.0 as usize, key, value, &mut self.shape_table)
            .ok()
    }

    /// Publish once when the complete descriptor matched. For a shorter row,
    /// reordered key or duplicate, restore the already paid prefix through
    /// ordinary property insertion before consuming the next value.
    fn finish_mixed_json_record(
        &mut self,
        object: ObjectId,
        mixed: &mut Option<MixedRecord>,
    ) -> Option<()> {
        let Some((_, fields)) = mixed.take_if(|(owner, _)| *owner == object) else {
            return Some(());
        };
        let index = object.0 as usize;
        let id = fields.shape.id;
        let charged = (fields.slots.len() as u64 * 8).checked_add(fields.overflow_bytes)?;
        let measured = if fields.shape.len() == fields.slots.len()
            && self
                .shape_table
                .descriptor(id)
                .is_some_and(|shape| Arc::ptr_eq(shape, &fields.shape))
        {
            let added = self
                .heap
                .value
                .json_install_record(index, id, |properties| properties.init_json_batch(fields))?;
            #[cfg(test)]
            MIXED_RECORDS.set(MIXED_RECORDS.get().map(|n| n + 1));
            added
        } else {
            let mut size = 0u64;
            for (key, &tag) in fields.shape.keys.iter().zip(fields.slots.iter()) {
                let value = dense_elems::decode_tagged_with_overflow(tag, &fields.overflow);
                let (released, added) = self
                    .heap
                    .value
                    .json_insert_plain_object_property(
                        index,
                        Cow::Borrowed(key.as_str()),
                        value,
                        &mut self.shape_table,
                    )
                    .ok()?;
                size = size.checked_sub(released)?.checked_add(added)?;
            }
            size
        };
        (measured == charged).then_some(())
    }

    /// Match an entire compact record before advancing the input or
    /// writing a property. A prefix, duplicate, reordered key, nested
    /// container or overflow value resumes at the first key.
    fn match_inline_json_record(
        &self,
        text: &str,
        pos: usize,
        layout: &JsonRecordShape,
        pending: u64,
        fields: &mut [TaggedVal; INLINE_RECORD_FIELDS],
    ) -> Option<usize> {
        let shape = &layout.descriptor;
        if self
            .config
            .instruction_budget
            .saturating_sub(self.instructions_executed)
            < 2 * shape.len() as u64
            || !Arc::ptr_eq(self.shape_table.descriptor(shape.id)?, shape)
        {
            return None;
        }
        let (end, peak) =
            Self::decode_inline_json_record(text, pos, layout, fields.get_mut(..shape.len())?)?;
        if self.memory_request_exceeds_budget(
            self.estimated_memory_bytes
                .saturating_add(pending)
                .saturating_add(peak),
            self.config.max_total_memory_bytes,
        ) {
            return None;
        }
        Some(end)
    }

    /// Decode only the current row. A cached shape describes keys, never
    /// values. The second result includes the peak admission of every field.
    fn decode_inline_json_record(
        text: &str,
        mut pos: usize,
        layout: &JsonRecordShape,
        fields: &mut [TaggedVal],
    ) -> Option<(usize, u64)> {
        let shape = &layout.descriptor;
        debug_assert_eq!(fields.len(), shape.len());
        let text = text.get(..pos.saturating_add(INLINE_RECORD_BYTES).min(text.len()))?;
        let bytes = text.as_bytes();
        let mut peak = 0;
        let literal = layout.literal;
        #[cfg(test)]
        let literal = literal && LITERAL_KEYS.get().is_some();
        for (i, (tag, key)) in fields.iter_mut().zip(shape.keys.iter()).enumerate() {
            if literal {
                // This probe only accepts unescaped tokens immediately followed
                // by a colon. A mismatch goes back to the full member parser.
                match_literal_json_key(text, &mut pos, key)?;
            } else {
                let Cow::Borrowed(candidate) =
                    Self::json_parse_ascii_raw_str(text, bytes, &mut pos)?
                else {
                    return None;
                };
                if candidate != key.as_str() || bytes.get(pos) != Some(&b':') {
                    return None;
                }
                pos += 1;
            }
            // Even inline strings undergo the ordinary parser's conservative
            // side-table admission check before their actual tag is known.
            *tag = if bytes.get(pos) == Some(&b'"') {
                let Cow::Borrowed(raw) = Self::json_parse_ascii_raw_str(text, bytes, &mut pos)?
                else {
                    return None;
                };
                let tag = TaggedVal::from_inline_str(raw)?;
                peak = peak.max(
                    i as u64 * 8 + json_member_admission_bytes(Self::estimate_string_bytes(raw)),
                );
                tag
            } else {
                // The ASCII parser only returns Int inside the safe JS
                // interval. Keep Float(-0) and overflow cases on the
                // lossless tag check rather than canonicalizing them.
                match Self::json_parse_ascii_atom(text, bytes, &mut pos)? {
                    Value::Int(n) => TaggedVal::from_js_int(n),
                    Value::Bool(flag) => TaggedVal::from_bool(flag),
                    Value::Null => TaggedVal::NULL,
                    other => dense_elems::try_encode_lossless_inline_tagged(&other)?,
                }
            };
            let end = if i + 1 == shape.len() { b'}' } else { b',' };
            if bytes.get(pos) != Some(&end) {
                return None;
            }
            pos += 1;
        }
        Some((pos, peak.max(std::mem::size_of_val(fields) as u64)))
    }

    /// Consume a prefix of adjacent records in an unpublished JSON array.
    /// Leave the cursor before the first unadmitted comma so the ordinary
    /// parser still owns every partial row, error and layout transition.
    /// A refusal is side-effect free. Once committed, a cancellation must
    /// abort the entire parse, never retry it as an ordinary row.
    fn append_inline_json_rows(
        &mut self,
        text: &str,
        mut pos: usize,
        array: ObjectId,
        index: u32,
        prototype: ObjectId,
        layout: &JsonRecordShape,
    ) -> Option<Result<(usize, u32), InterpreterError>> {
        let shape = &layout.descriptor;
        const WORDS: usize = 128;
        const SCRATCH: u64 = size_of::<[TaggedVal; WORDS]>() as u64;
        #[cfg(test)]
        RUN_ROWS.get()?;
        if self.profiling_data.is_some()
            || !self.pending_lazy_seeds.is_empty()
            || !text.as_bytes().get(pos..)?.starts_with(b",{")
            || !matches!(
                &self.heap.get(array.0 as usize)?.properties.dense_elems,
                dense_elems::DenseElems::PackedVal(_)
            )
            || !Arc::ptr_eq(self.shape_table.descriptor(shape.id)?, shape)
        {
            return None;
        }
        self.ensure_heap_allocation_allowed().ok()?;
        let width = shape.len();
        let work = 2 * (width as u64 + 1);
        let base = MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES;
        let stride = base + (width as u64 + 1) * size_of::<TaggedVal>() as u64;
        let first = u32::try_from(self.heap.len()).ok()?;
        let available = self
            .fast_quantum_max_base_mem(self.config.max_total_memory_bytes)?
            .checked_sub(self.estimated_memory_bytes)?
            .checked_sub(SCRATCH)?;
        let remaining = self
            .config
            .instruction_budget
            .checked_sub(self.instructions_executed)?;
        let slots = self
            .config
            .max_heap_objects
            .checked_sub(self.heap_object_count_u32())?
            .min(u32::MAX - first)
            .min(dense_elems::DENSE_INDEX_LIMIT.checked_sub(index)?);
        let limit = (WORDS.checked_div(width)? as u64)
            .min(u64::from(slots))
            .min(available / stride)
            .min(remaining / work);
        if limit < 2 {
            return None;
        }
        // Normal CLI execution carries a token even when no cancellation
        // is pending. Bound lookahead between polls by the same byte limit
        // as a single speculative record. A cut through a key, scalar or
        // delimiter leaves that entire record to the next iteration.
        let poll = self.config.cancellation_token.is_some();
        let text = if poll {
            text.get(..pos.saturating_add(INLINE_RECORD_BYTES).min(text.len()))?
        } else {
            text
        };
        let mut words = [TaggedVal::UNDEFINED; WORDS];
        let mut count = 0_u64;
        for fields in words.chunks_exact_mut(width).take(limit as usize) {
            if !text.as_bytes().get(pos..)?.starts_with(b",{") {
                break;
            }
            let Some((end, peak)) = Self::decode_inline_json_record(text, pos + 2, layout, fields)
            else {
                break;
            };
            if count * stride + base + peak > available {
                break;
            }
            count += 1;
            pos = end;
        }
        if count < 2 {
            return None;
        }

        // These edges and their targets are in the same unpublished suffix.
        // No callback, seed capture or collection can see an unfilled slot.
        // On cancellation the outer transaction truncates the whole suffix.
        let ids = first..first + count as u32;
        self.heap
            .value
            .json_extend_plain_array(array.0 as usize, |props| {
                props.append_json_objects(index, ids)
            })?;
        for fields in words.chunks_exact(width).take(count as usize) {
            // Match the single-row order: visit, allocate, then two checks
            // per field and one for the attach. Keep the allocation between
            // the same polls so even a partial run has the same seed epoch.
            if poll && let Err(error) = self.json_charge_work() {
                return Some(Err(error));
            }
            self.mutate_heap(|heap| {
                heap.push_plain_literal(Some(prototype), Arc::clone(shape), fields);
            });
            if poll {
                for _ in 1..work {
                    if let Err(error) = self.json_charge_work() {
                        return Some(Err(error));
                    }
                }
            }
        }
        self.estimated_memory_bytes += count * stride;
        if !poll {
            self.instructions_executed += count * work;
        }
        #[cfg(test)]
        {
            INLINE_RECORDS.set(INLINE_RECORDS.get() + count as usize);
            RUN_ROWS.set(RUN_ROWS.get().map(|n| n + count as usize));
        }
        Some(Ok((pos, index + count as u32)))
    }

    fn try_inline_json_record(
        &mut self,
        text: &str,
        pos: usize,
        object: ObjectId,
        layout: &JsonRecordShape,
    ) -> Option<usize> {
        let shape = &layout.descriptor;
        let mut fields = [TaggedVal::UNDEFINED; INLINE_RECORD_FIELDS];
        let pos = self.match_inline_json_record(text, pos, layout, 0, &mut fields)?;
        let fields = &fields[..shape.len()];
        let added =
            self.heap
                .value
                .json_install_record(object.0 as usize, shape.id, |properties| {
                    properties.init_inline_json_fields(shape, fields)
                })?;
        debug_assert_eq!(added, std::mem::size_of_val(fields) as u64);
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_add(added);
        Some(pos)
    }

    #[inline]
    fn json_parse_ascii_atom(text: &str, bytes: &[u8], pos: &mut usize) -> Option<Value> {
        let rest = bytes.get(*pos..)?;
        let (width, value) = match rest.first()? {
            b't' if rest.starts_with(b"true") => (4, Value::Bool(true)),
            b'f' if rest.starts_with(b"false") => (5, Value::Bool(false)),
            b'n' if rest.starts_with(b"null") => (4, Value::Null),
            b'-' | b'0'..=b'9' => return Self::json_parse_ascii_number(text, bytes, pos),
            _ => return None,
        };
        *pos += width;
        Some(value)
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
        let mut i = start + json_stringify::json_string_run_len(&bytes[start..]);
        match *bytes.get(i)? {
            b'"' => {
                *pos = i + 1;
                return Some(Cow::Borrowed(&text[start..i]));
            }
            b'\\' => {}
            _ => return None,
        }

        let mut out = Vec::with_capacity((i - start).saturating_add(16));
        out.extend_from_slice(&bytes[start..i]);
        loop {
            // The previous run stopped exactly at a backslash. Decode one
            // escape, then copy everything up to the next delimiter at once.
            i += 1;
            let esc = *bytes.get(i)?;
            i += 1;
            match esc {
                b'"' | b'\\' | b'/' => out.push(esc),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'u' => {
                    let scalar = Self::json_unicode_escape(bytes, &mut i)?;
                    out.extend_from_slice(scalar.encode_utf8(&mut [0; 4]).as_bytes());
                }
                _ => return None,
            }
            let run = json_stringify::json_string_run_len(&bytes[i..]);
            if run != 0 {
                out.extend_from_slice(&bytes[i..i + run]);
                i += run;
            }
            match *bytes.get(i)? {
                b'"' => {
                    *pos = i + 1;
                    return Some(Cow::Owned(String::from_utf8(out).ok()?));
                }
                b'\\' => {}
                _ => return None,
            }
        }
    }

    /// Decode exactly four ASCII hex digits after `\u`. A high surrogate
    /// requires an adjacent escaped low surrogate. Never repair an unpaired
    /// unit with U+FFFD: the UTF-16 reader preserves such strings losslessly.
    fn json_unicode_escape(bytes: &[u8], pos: &mut usize) -> Option<char> {
        fn quad(bytes: &[u8]) -> Option<u16> {
            let mut value = 0_u16;
            for &digit in bytes.get(..4)? {
                let nibble = match digit {
                    b'0'..=b'9' => digit - b'0',
                    b'a'..=b'f' => digit - b'a' + 10,
                    b'A'..=b'F' => digit - b'A' + 10,
                    _ => return None,
                };
                value = (value << 4) | u16::from(nibble);
            }
            Some(value)
        }

        let rest = bytes.get(*pos..)?;
        let first = quad(rest)?;
        if (0xd800..=0xdbff).contains(&first) {
            let second = quad(rest[4..].strip_prefix(br"\u")?)?;
            let scalar = char::decode_utf16([first, second]).next()?.ok()?;
            *pos += 10;
            Some(scalar)
        } else {
            let scalar = char::from_u32(u32::from(first))?;
            *pos += 4;
            Some(scalar)
        }
    }

    #[inline]
    fn json_parse_ascii_member_key<'a>(
        &mut self,
        text: &'a str,
        pos: &mut usize,
        retained: &mut u64,
        expected_literal: Option<&str>,
    ) -> Result<Option<Cow<'a, str>>, InterpreterError> {
        if let Some(expected) = expected_literal
            && let Some(raw) = match_literal_json_key(text, pos, expected)
        {
            return Ok(Some(Cow::Borrowed(raw)));
        }
        let bytes = text.as_bytes();
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
        let Some(key) = Self::json_parse_ascii_raw_str(text, bytes, pos) else {
            return Ok(None);
        };
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
        if bytes.get(*pos) != Some(&b':') || key == "__proto__" {
            return Ok(None);
        }
        // Raw keys borrow the input. A decoded key stays owned across
        // arbitrary child frames until insertion or document rollback.
        if let Cow::Owned(decoded) = &key {
            let bytes = Self::estimate_string_bytes(decoded);
            self.json_reserve_temporary(bytes)?;
            *retained += bytes;
        }
        *pos += 1;
        Ok(Some(key))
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
        let (mut core, _, _) = ascii_parser("ascii-key");
        let mut retained = 0;
        let input = r#"  "name" :[0]"#;
        let mut pos = 0;
        let key = core
            .json_parse_ascii_member_key(input, &mut pos, &mut retained, None)
            .unwrap();
        assert!(matches!(key, Some(Cow::Borrowed("name"))));
        assert_eq!(retained, 0);
        assert_eq!(&input[pos..], "[0]");
        let escaped = r#""a\tb":false"#;
        let mut pos = 0;
        let key = core
            .json_parse_ascii_member_key(escaped, &mut pos, &mut retained, None)
            .unwrap();
        assert!(matches!(key, Some(Cow::Owned(text)) if text == "a\tb"));
        assert_eq!(&escaped[pos..], "false");
        assert_eq!(retained, InterpreterCore::estimate_string_bytes("a\tb"));
        assert_eq!(core.json_parse_temporary_bytes, retained);
        core.json_release_temporary(retained);
        retained = 0;
        for invalid in [
            r#""a" false"#,
            r#""unclosed"#,
            r#""bad\q":0"#,
            r#""\u005f_proto__":1"#,
        ] {
            assert!(
                core.json_parse_ascii_member_key(invalid, &mut 0, &mut retained, None)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(retained, 0);
        }
    }

    #[test]
    fn ascii_string_runs_preserve_decoding_and_bounded_lookahead() {
        for len in [0, 7, 8, 31, 32, 39, 40, 41, 71, 72, 255, 256, 1024] {
            let pad = "a".repeat(len);
            let raw = format!(r#""{pad}\n{pad}\uD83C\uDF0D{pad}\\\"{pad}","tail""#);
            let end = raw.find(',').unwrap();
            for cut in 0..end {
                let mut pos = 0;
                assert!(
                    InterpreterCore::json_parse_ascii_raw_str(
                        &raw,
                        &raw.as_bytes()[..cut],
                        &mut pos
                    )
                    .is_none(),
                    "read beyond {cut} of {end}"
                );
            }
            let mut pos = 0;
            let decoded = InterpreterCore::json_parse_ascii_raw_str(&raw, raw.as_bytes(), &mut pos);
            assert_eq!(pos, end);
            assert_eq!(
                decoded,
                Some(Cow::<str>::Owned(format!("{pad}\n{pad}🌍{pad}\\\"{pad}")))
            );
            for ctrl in 0u8..=31 {
                let bad = format!(r#""{pad}\t{pad}{}""#, char::from(ctrl));
                assert!(
                    InterpreterCore::json_parse_ascii_raw_str(&bad, bad.as_bytes(), &mut 0)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn escaped_scalars_match_the_utf16_reader_without_replacing_lone_units() {
        let compare = |text: &str| {
            let mut end = 0;
            let units: Vec<_> = text.encode_utf16().collect();
            let expected = InterpreterCore::json_parse_string(&units, &mut end).unwrap();
            let mut pos = 0;
            let decoded =
                InterpreterCore::json_parse_ascii_raw_str(text, text.as_bytes(), &mut pos);
            assert_eq!(decoded.as_deref(), expected.as_str(), "{text}");
            if decoded.is_some() {
                assert_eq!(pos, end);
                assert_eq!(&text[pos..], ",");
            }
        };
        for unit in 0..=u16::MAX {
            compare(&format!(r#""\u{unit:04x}","#));
        }
        for text in [
            r#""\uD800\uDC00","#,
            r#""x\uD83D\uDe80\u00ff\n\u0000y","#,
            r#""\uDBff\udFfF","#,
            r#""\uD800\u0041","#,
            r#""\ud800\ud800\udc00","#,
            r#""\uDC00\uD800","#,
            r#""\uD800\\uDC00","#,
            r#""\u0022\u005c\\u0061","#,
        ] {
            compare(text);
        }
        for bad in [
            r#""\u""#,
            r#""\u+123""#,
            r#""\uabc"#,
            r#""\uDeZ0""#,
            r#""\uD800\u-123""#,
            r#""\ud800\udf"#,
        ] {
            assert!(
                InterpreterCore::json_parse_ascii_raw_str(bad, bad.as_bytes(), &mut 0).is_none()
            );
            assert!(
                InterpreterCore::json_parse_string(&bad.encode_utf16().collect::<Vec<_>>(), &mut 0)
                    .is_none()
            );
        }
    }

    #[test]
    fn unicode_member_names_keep_ordered_writes_and_charge_the_pending_key() {
        let text =
            r#"{"\u0061":1,"\u0030":"\u20ac","a":2,"\ud83d\ude80":{"\u0000":"\uD83C\uDF0D"}}"#;
        let (mut core, object, array) = ascii_parser("unicode-keys");
        let before = core.instructions_executed;
        let Some(Value::Object(root)) = core
            .try_json_parse_ascii_document(text, Some((object, array)))
            .unwrap()
        else {
            panic!("valid escaped keys should stay on the direct path");
        };
        assert_eq!(core.instructions_executed - before, 11);
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        let props = &core.heap[root.0 as usize].properties;
        assert_eq!(props.get_value("a"), Some(Value::Int(2)));
        assert_eq!(props.get_index_value(0), Some(Value::str("€")));
        let Some(Value::Object(nested)) = props.get_value("🚀") else {
            panic!("missing decoded key");
        };
        assert_eq!(
            core.heap[nested.0 as usize].properties.get_value("\0"),
            Some(Value::str("🌍"))
        );

        let escaped = r#""\u00e9\u20ac":null"#;
        let bytes = InterpreterCore::estimate_string_bytes("é€");
        let (mut limited, _, _) = ascii_parser("unicode-budget");
        limited.config.max_total_memory_bytes = limited.estimated_memory_bytes() + bytes - 1;
        let mut retained = 0;
        assert!(matches!(
            limited.json_parse_ascii_member_key(escaped, &mut 0, &mut retained, None),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(retained, 0);
        assert_eq!(limited.json_parse_temporary_bytes, 0);
        limited.config.max_total_memory_bytes += 1;
        let key = limited
            .json_parse_ascii_member_key(escaped, &mut 0, &mut retained, None)
            .unwrap();
        assert_eq!(key.as_deref(), Some("é€"));
        assert_eq!(retained, bytes);
        limited.json_release_temporary(retained);
    }

    #[test]
    fn escaped_keys_release_temporary_bytes_on_cancel_rollback_or_utf16_fallback() {
        let text = r#"{"\u0061":{"\u0062":"\uD83D\uDE80"}}"#;
        for cut in 0..=6 {
            let (mut core, _, _) = ascii_parser("unicode-cancel");
            let objects = core.heap.len();
            let bytes = core.estimated_memory_bytes();
            core.config.cancellation_token = Some(CancellationToken::new());
            CANCEL_BEFORE_JSON_WORK.set(Some(core.instructions_executed + cut));
            let result = core.json_parse_builtin_inner(None, Value::str(text), Value::Undefined);
            CANCEL_BEFORE_JSON_WORK.set(None);
            assert_eq!(core.json_parse_temporary_bytes, 0);
            if cut < 6 {
                assert_eq!(result, Err(InterpreterError::Cancelled));
                assert_eq!(core.heap.len(), objects);
                assert_eq!(core.estimated_memory_bytes(), bytes);
            } else {
                assert!(result.is_ok());
            }
        }
        let (mut core, _, _) = ascii_parser("unicode-fallback");
        let escaped = r#"{"\u0061":{"\u0062":"\ud800"}}"#;
        let objects = core.heap.len();
        let Value::Object(root) = core
            .json_parse_builtin_inner(None, Value::str(escaped), Value::Undefined)
            .unwrap()
        else {
            panic!("expected outer object");
        };
        assert_eq!(core.heap.len(), objects + 2);
        assert_eq!(core.json_parse_temporary_bytes, 0);
        let Some(Value::Object(child)) = core.heap[root.0 as usize].properties.get_value("a")
        else {
            panic!("expected nested object");
        };
        let Some(Value::Str(lone)) = core.heap[child.0 as usize].properties.get_value("b") else {
            panic!("expected lone high surrogate");
        };
        assert_eq!(lone.code_units_vec(), [0xd800]);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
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
    fn ascii_inline_records_reconstruct_distinct_rows_with_exact_charges() {
        let compact = r#"[{"id":10,"qty":2,"name":"part","open":true,"due":null},{"id":11,"qty":-0,"name":"washer","open":false,"due":0.125},{"id":12,"qty":-2,"name":"","open":true,"due":1e4}]"#;
        // Whitespace after ':' takes the ordinary parser for every field.
        // Both inputs are below the first 256-byte work boundary.
        let ordinary = compact.replace(':', ": ");
        assert!(ordinary.len() <= 256);
        let parse = |text: &str, hits| {
            let (mut core, object, array) = ascii_parser("invoice-lines");
            let before = core.instructions_executed;
            INLINE_RECORDS.set(0);
            let Some(Value::Object(root)) = core
                .try_json_parse_ascii_document(text, Some((object, array)))
                .unwrap()
            else {
                panic!("expected direct ASCII parse");
            };
            assert_eq!(INLINE_RECORDS.get(), hits);
            assert_eq!(core.instructions_executed - before, 1 + 2 * (3 + 15));
            let rows = &core.heap[root.0 as usize].properties;
            let [first, second, third] = [0, 1, 2].map(|i| {
                let Some(Value::Object(row)) = rows.get_index_value(i) else {
                    panic!("expected a row");
                };
                row
            });
            assert!(first != second && second != third && first != third);
            let fields = |row: ObjectId| &core.heap[row.0 as usize].properties;
            assert!(Arc::ptr_eq(
                fields(first).shape_descriptor().unwrap(),
                fields(second).shape_descriptor().unwrap()
            ));
            assert_eq!(fields(first).get_value("name"), Some(Value::str("part")));
            assert_eq!(fields(second).get_value("name"), Some(Value::str("washer")));
            assert_eq!(fields(second).get_value("open"), Some(Value::Bool(false)));
            let Some(Value::Float(quantity)) = fields(second).get_value("qty") else {
                panic!("expected negative zero");
            };
            assert_eq!(quantity.inner().to_bits(), (-0.0f64).to_bits());
            assert_eq!(fields(third).get_value("id"), Some(Value::Int(12)));
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            core
        };
        let compact = parse(compact, 2);
        let ordinary = parse(&ordinary, 0);
        assert_eq!(compact.heap.value, ordinary.heap.value);
        assert_eq!(
            compact.estimated_memory_bytes(),
            ordinary.estimated_memory_bytes()
        );
    }

    #[test]
    fn ascii_inline_records_preflight_the_new_slot_and_each_peak_byte() {
        let (mut core, object, array) = ascii_parser("record-slot");
        let Some(Value::Object(first)) = core
            .try_json_parse_ascii_document(r#"{"num":1,"key":"abc"}"#, Some((object, array)))
            .unwrap()
        else {
            panic!("expected an object")
        };
        let (shape, mixed) = core.json_record_shape(first, None).unwrap();
        assert!(!mixed);
        let text = r#"{"num":4294967297,"key":"abcd"}"#;
        let base = MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES;
        let before = core.estimated_memory_bytes();
        let objects = core.heap.len();
        let peak = before
            + base
            + 8
            + json_member_admission_bytes(InterpreterCore::estimate_string_bytes("abcd"));
        let mut fields = [TaggedVal::UNDEFINED; INLINE_RECORD_FIELDS];
        core.config.max_total_memory_bytes = peak - 1;
        assert!(
            core.match_inline_json_record(text, 1, &shape, base, &mut fields)
                .is_none()
        );
        assert_eq!(core.heap.len(), objects);
        assert_eq!(core.estimated_memory_bytes(), before);
        core.config.max_total_memory_bytes = peak;
        assert_eq!(
            core.match_inline_json_record(text, 1, &shape, base, &mut fields),
            Some(text.len())
        );
        // A byte admission cannot overrule the independent object ceiling.
        core.config.max_heap_objects = core.heap_object_count_u32();
        assert!(matches!(
            core.alloc_json_record(object, &shape.descriptor, &fields[..2]),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.heap.len(), objects);
        assert_eq!(core.estimated_memory_bytes(), before);
        core.config.max_heap_objects += 1;
        let next = core
            .alloc_json_record(object, &shape.descriptor, &fields[..2])
            .unwrap();
        assert_eq!(next.0 as usize, objects);
        let (id, row) = core.heap.get_with_shape(objects).unwrap();
        assert_eq!(id, shape.descriptor.id);
        assert_eq!(row.prototype, Some(object));
        assert_eq!(
            row.properties.get_value("num"),
            Some(Value::Int(4_294_967_297))
        );
        assert_eq!(row.properties.get_value("key"), Some(Value::str("abcd")));
        assert_eq!(core.estimated_memory_bytes(), before + base + 16);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn ascii_inline_records_match_at_frame_growth_and_in_the_next_slot() {
        let text = format!(
            r#"[{{"x":1}},{}{{"x":2}}{},{{"x":3}}]"#,
            "[".repeat(7),
            "]".repeat(7)
        );
        let run = |text: &str, hits| {
            let (mut core, object, array) = ascii_parser("rows-at-depth");
            INLINE_RECORDS.set(0);
            let result = core
                .try_json_parse_ascii_document(text, Some((object, array)))
                .unwrap();
            assert!(matches!(result, Some(Value::Object(_))));
            assert_eq!(INLINE_RECORDS.get(), hits);
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            core
        };
        let direct = run(&text, 2);
        let ordinary = run(&text.replace(':', ": "), 0);
        assert_eq!(direct.heap.value, ordinary.heap.value);
        assert_eq!(direct.instructions_executed, ordinary.instructions_executed);
        assert_eq!(
            direct.estimated_memory_bytes(),
            ordinary.estimated_memory_bytes()
        );
    }

    #[test]
    fn ascii_mixed_records_keep_nested_identities_and_live_fields() {
        let text = r#"[{"data":[true,"fresh"],"label":"extended","load":0},{"data":[false,"next"],"label":"different","load":-0},{"data":{"site":3},"label":null,"load":2.5}]"#;
        let (core, result, hits) = compare_mixed_records(text, u64::MAX, u64::MAX, None);
        assert_eq!(hits, 2);
        let Value::Object(root) = result.unwrap() else {
            panic!("expected an array");
        };
        let rows = &core.heap[root.0 as usize].properties;
        let [first, second, third] = [0, 1, 2].map(|i| {
            let Some(Value::Object(row)) = rows.get_index_value(i) else {
                panic!("expected a row");
            };
            row
        });
        let fields = |row: ObjectId| &core.heap[row.0 as usize].properties;
        let [a, b, c] = [first, second, third].map(|row| {
            let Some(Value::Object(child)) = fields(row).get_value("data") else {
                panic!("expected a child");
            };
            child
        });
        assert!(a != b && b != c && a != c);
        assert_eq!(fields(a).get_index_value(0), Some(Value::Bool(true)));
        assert_eq!(fields(b).get_index_value(1), Some(Value::str("next")));
        assert_eq!(fields(c).get_value("site"), Some(Value::Int(3)));
        assert_eq!(
            fields(second).get_value("label"),
            Some(Value::str("different"))
        );
        assert_eq!(fields(third).get_value("label"), Some(Value::Null));
        let Some(Value::Float(load)) = fields(second).get_value("load") else {
            panic!("expected negative zero");
        };
        assert_eq!(load.inner().to_bits(), (-0.0_f64).to_bits());
    }

    fn compare_mixed_records(
        text: &str,
        work: u64,
        memory: u64,
        syntax_at: Option<usize>,
    ) -> (InterpreterCore, Result<Value, InterpreterError>, usize) {
        compare_records(&MIXED_RECORDS, text, work, memory, syntax_at, |_| {})
    }

    // Both sides run the real parser with the same input and limits.
    // Disable just the selected prediction on the comparison side.
    fn compare_records(
        counter: &'static std::thread::LocalKey<std::cell::Cell<Option<usize>>>,
        text: &str,
        work: u64,
        memory: u64,
        syntax_at: Option<usize>,
        configure: impl Fn(&mut InterpreterCore),
    ) -> (InterpreterCore, Result<Value, InterpreterError>, usize) {
        let run = |batch: bool| {
            let (mut core, _, _) = ascii_parser("mixed-record");
            let initial_objects = core.heap.len();
            let initial_memory = core.estimated_memory_bytes();
            core.config.instruction_budget = core.instructions_executed.saturating_add(work);
            core.config.max_total_memory_bytes = initial_memory.saturating_add(memory);
            configure(&mut core);
            counter.set(batch.then_some(0));
            let result = core.json_parse_builtin_inner(None, Value::str(text), Value::Undefined);
            let hits = counter.replace(Some(0)).unwrap_or_default();
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            if let Some(position) = syntax_at {
                // Syntax rollback precedes the guest throw. Only the error
                // and its intrinsics may survive, with the exact source
                // position. Construct them without parsing any rows.
                let (mut reference, _, _) = ascii_parser("mixed-record");
                let units: Vec<u16> = text.encode_utf16().collect();
                let (refused_at, message) =
                    syntax_error::refusal(&units).expect("a text that is not JSON");
                assert_eq!(refused_at, position, "{text}");
                assert_eq!(result, reference.json_syntax_error(message), "{text}");
                let Some(Value::Object(error)) = core.pending_exception.as_ref() else {
                    panic!("expected a catchable syntax error for {text}");
                };
                assert_eq!(
                    core.chain_data_property(*error, "name"),
                    Some(&Value::str("SyntaxError"))
                );
                assert_eq!(core.pending_exception, reference.pending_exception);
                assert_eq!(core.pending_exception_label, Label::Public);
                assert_eq!(core.heap.value, reference.heap.value, "{text}");
                assert_eq!(
                    core.estimated_memory_bytes(),
                    reference.estimated_memory_bytes()
                );
            } else if result.is_err() {
                assert!(core.pending_exception.is_none());
                assert_eq!(core.heap.len(), initial_objects);
                assert_eq!(core.estimated_memory_bytes(), initial_memory);
            }
            (core, result, hits)
        };
        let (ordinary, expected, _) = run(false);
        let (actual, result, hits) = run(true);
        assert_eq!(result, expected, "{text}");
        assert_eq!(actual.instructions_executed, ordinary.instructions_executed);
        assert_eq!(actual.seed_epoch, ordinary.seed_epoch);
        assert_eq!(actual.heap.value, ordinary.heap.value);
        assert_eq!(
            actual.estimated_memory_bytes(),
            ordinary.estimated_memory_bytes()
        );
        (actual, result, hits)
    }

    #[test]
    fn short_arrays_preserve_identity_tags_and_unmatched_input() {
        let text = r#"[["a"],[true,null,false],["abc","","abcdef","a"],["a"],[null,false,"x","y",true,"z","c","d"]]"#;
        let (core, result, hits) =
            compare_records(&INLINE_ARRAYS, text, u64::MAX, u64::MAX, None, |_| {});
        assert_eq!(hits, 5);
        let Value::Object(root) = result.unwrap() else {
            panic!("expected array");
        };
        let outer = &core.heap[root.0 as usize].properties;
        let child = |i| {
            let Some(Value::Object(id)) = outer.get_index_value(i) else {
                panic!("expected child {i}");
            };
            id
        };
        assert_ne!(child(0), child(3));
        for (i, len) in [(0, 1), (1, 3), (2, 4), (3, 1), (4, 8)] {
            let array = &core.heap[child(i).0 as usize];
            assert_eq!(array.cached_dense_length, Some(len));
            assert_eq!(
                array.properties.get_value("length"),
                Some(Value::Int(i64::from(len)))
            );
        }
        let strings = &core.heap[child(2).0 as usize].properties;
        assert_eq!(strings.get_index_value(1), Some(Value::str("")));
        assert_eq!(strings.get_index_value(2), Some(Value::str("abcdef")));
        assert!(strings.get_index_tagged(2).unwrap().is_inline_str());

        for text in [
            "[]",
            r#"["a","b",0]"#,
            r#"[null,-0]"#,
            r#"[true, false]"#,
            r#"["abc","1234567"]"#,
            r#"["a","b","c","d","e","f","g","h","i"]"#,
            r#"["a","b","c","d","e","f","g","h",{}]"#,
            r#"["a","b",{"nested":"value"}]"#,
            r#"["x\tz",null]"#,
            r#"["a\"b"]"#,
        ] {
            let (_, result, hits) =
                compare_records(&INLINE_ARRAYS, text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{text}");
            assert_eq!(hits, 0, "{text}");
        }
        let bad = r#"[["a","b"],@]"#;
        let (_, result, hits) = compare_records(
            &INLINE_ARRAYS,
            bad,
            u64::MAX,
            u64::MAX,
            Some(bad.len() - 2),
            |_| {},
        );
        assert!(result.is_err());
        assert_eq!(hits, 1);
    }

    #[test]
    fn short_array_allocation_preserves_integer_storage_shape_and_profile() {
        let text = r#"[[],[-2147483648,0,2147483647],[2,4,8],["a",null,true,false],[-2147483648,0,2147483647]]"#;
        let (core, result, hits) =
            compare_records(&DIRECT_ARRAYS, text, u64::MAX, u64::MAX, None, |core| {
                core.profiling_data = Some(crate::profiling::Profiler::new(Default::default()));
            });
        assert_eq!(hits, 4);
        let Value::Object(root) = result.unwrap() else {
            panic!("expected an array");
        };
        let rows = &core.heap[root.0 as usize].properties;
        let row = |index| {
            let Some(Value::Object(id)) = rows.get_index_value(index) else {
                panic!("expected a row at {index}");
            };
            id
        };
        assert_ne!(row(1), row(4));
        let shape = core.shape_table.cached_dense_array_with_length().unwrap();
        for index in 0..=4 {
            let (shape_id, array) = core.heap.get_with_shape(row(index).0 as usize).unwrap();
            assert_eq!(shape_id, shape.id);
            assert!(Arc::ptr_eq(
                array.properties.shape_descriptor().unwrap(),
                shape
            ));
            let expected = [0, 3, 3, 4, 3][index as usize];
            assert_eq!(array.cached_dense_length, Some(expected));
            assert_eq!(
                array.properties.get_value("length"),
                Some(Value::Int(i64::from(expected)))
            );
        }
        let integers = &core.heap[row(1).0 as usize].properties;
        assert_eq!(
            integers.dense_elems.packed_smi_slice(),
            Some([i32::MIN, 0, i32::MAX].as_slice())
        );
        assert_eq!(integers.estimated_bytes(), 8 + 3 * 4);
        let tags = &core.heap[row(3).0 as usize].properties;
        assert_eq!(tags.estimated_bytes(), 8 + 4 * 8);
        assert_eq!(tags.get_index_value(2), Some(Value::Bool(true)));
        let profile = core
            .profiling_data
            .as_ref()
            .unwrap()
            .generate_report("nested arrays".into());
        assert_eq!(profile.memory_stats.arrays_allocated, 6);
        assert_eq!(profile.memory_stats.objects_allocated, 0);
        assert_eq!(
            profile.memory_stats.total_bytes_allocated,
            6 * MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES
        );
    }

    #[test]
    fn short_array_allocation_uses_original_checkpoints_and_rollback() {
        let text = r#"[[],[1,2],["a",null,false],[-2147483648,2147483647]]"#;
        assert_json_scalar_limits(&DIRECT_ARRAYS, text, 2 + 2 + 6 + 8 + 6, 3);
        for additional in 0..=5 {
            let (_, result, _) =
                compare_records(&DIRECT_ARRAYS, text, u64::MAX, u64::MAX, None, |core| {
                    core.config.max_heap_objects = core.heap_object_count_u32() + additional;
                });
            if additional < 5 {
                assert!(matches!(
                    result,
                    Err(InterpreterError::MemoryBudgetExceeded { .. })
                ));
            } else {
                assert!(result.is_ok());
            }
        }
        let bad = r#"[[],[1,2],["a",null,false],@]"#;
        let (_, result, hits) = compare_records(
            &DIRECT_ARRAYS,
            bad,
            u64::MAX,
            u64::MAX,
            Some(bad.len() - 2),
            |_| {},
        );
        assert!(result.is_err());
        assert_eq!(hits, 2);
    }

    #[test]
    fn short_array_prediction_requires_exact_numbers_and_complete_words() {
        for row in [
            "[-0,1]",
            "[0.5,2]",
            "[2147483648]",
            "[-2147483649]",
            "[12345678901234567]",
            "[1e300,0]",
            "[1,true]",
            "[null,1]",
            "[21474836470]",
            r#"["a","b",0]"#,
            "[null,-0]",
            "[1,2,3,false,0.5,-0,2147483648,null]",
            "[1e309,-1e-300,9007199254740991,1e-308]",
        ] {
            let text = format!("[[],{row}]");
            let (_, result, hits) =
                compare_records(&DIRECT_ARRAYS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{row}");
            assert_eq!(hits, 1, "{row}");
            // Growth at the root and a cold shape still require ordinary pushes.
            let (_, result, hits) =
                compare_records(&DIRECT_ARRAYS, row, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{row}");
            assert_eq!(hits, 0, "{row}");
        }
        for row in [
            "[1.0,2]",
            "[2147483648.0,2]",
            "[1e0,true]",
            "[-1.0,null]",
            "[1234567890123456789012345]",
            "[null,1.0000000000000000000000000001]",
            r#"[0,"too long"]"#,
            r#"[1,"\u0032"]"#,
            "[2, 3]",
            "[1,2,3,4,5,6,7,8,9]",
        ] {
            let text = format!("[[],{row}]");
            let (_, result, hits) =
                compare_records(&DIRECT_ARRAYS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{row}");
            assert_eq!(hits, 0, "{row}");
        }
        let mut words = [TaggedVal::UNDEFINED; INLINE_RECORD_FIELDS];
        assert_eq!(
            InterpreterCore::match_inline_json_array("21474836470]", 0, &mut words),
            Some((12, 1))
        );
        assert_eq!(
            words[0].try_to_scalar_value(),
            Some(Value::Int(21_474_836_470))
        );
        for tail in [
            "1",
            "1,",
            "1,-]",
            "1,2,]",
            "0,01]",
            "1e-]",
            "true,1e+]",
            "0,1.]",
            "0,1234567890123456789012345]",
        ] {
            assert!(InterpreterCore::match_inline_json_array(tail, 0, &mut words).is_none());
        }
        for (depth, expected) in [(7, 1), (8, 0), (9, 1)] {
            let text = format!(
                "[[],{}[1,2]{}]",
                "[".repeat(depth - 1),
                "]".repeat(depth - 1)
            );
            let (_, result, hits) =
                compare_records(&DIRECT_ARRAYS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok());
            assert_eq!(hits, expected, "{depth}");
        }
    }

    #[test]
    fn short_array_mixed_rows_preserve_storage_charges_and_negative_zero() {
        let text = r#"[[],[1,2,-0],[0.5,3,2147483648],[1,2,"kg"],["x",-0,null,true],[1,2,"kg"]]"#;
        let (core, result, hits) =
            compare_records(&DIRECT_ARRAYS, text, u64::MAX, u64::MAX, None, |core| {
                core.profiling_data = Some(crate::profiling::Profiler::new(Default::default()));
            });
        assert_eq!(hits, 5);
        let Value::Object(root) = result.unwrap() else {
            panic!("expected array");
        };
        let rows = &core.heap[root.0 as usize].properties;
        let row_id = |index| {
            let Some(Value::Object(id)) = rows.get_index_value(index) else {
                panic!("expected row {index}");
            };
            id
        };
        assert_ne!(row_id(3), row_id(5));
        let row = |index| &core.heap[row_id(index).0 as usize].properties;
        for index in 1..=5 {
            let len = if index == 4 { 4 } else { 3 };
            assert_eq!(row(index).estimated_bytes(), 8 + len * 8);
            assert_eq!(row(index).get_value("length"), Some(Value::Int(len as i64)));
        }
        assert!(matches!(
            row(1).dense_elems,
            dense_elems::DenseElems::PackedF64(_, 0)
        ));
        assert!(matches!(
            row(2).dense_elems,
            dense_elems::DenseElems::PackedF64(_, 0)
        ));
        assert!(matches!(
            row(3).dense_elems,
            dense_elems::DenseElems::InlineVal { len: 3, .. }
        ));
        assert!(matches!(
            row(4).dense_elems,
            dense_elems::DenseElems::PackedVal(_)
        ));
        assert_eq!(row(1).get_index_value(0), Some(Value::Int(1)));
        assert_eq!(row(2).get_index_value(2), Some(Value::Int(2_147_483_648)));
        assert_eq!(row(3).get_index_value(2), Some(Value::str("kg")));
        for (index, slot) in [(1, 2), (4, 1)] {
            let Some(Value::Float(value)) = row(index).get_index_value(slot) else {
                panic!("expected negative zero");
            };
            assert!(value.is_negative_zero());
        }
        let profile = core
            .profiling_data
            .as_ref()
            .unwrap()
            .generate_report("mixed arrays".into());
        assert_eq!(profile.memory_stats.arrays_allocated, 7);
        assert_eq!(
            profile.memory_stats.total_bytes_allocated,
            7 * MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES
        );
    }

    #[test]
    fn short_array_mixed_rows_observe_each_poll_and_failure_boundary() {
        let text = r#"[[],[0.5,-0,7],[1,2,"kg"],["A",0,2147483648,true]]"#;
        assert_json_scalar_limits(&DIRECT_ARRAYS, text, 2 + 2 + 8 + 8 + 10, 3);
        let bad = r#"[[],[1,2,"kg"],[0.5,true],@]"#;
        let (_, result, hits) = compare_records(
            &DIRECT_ARRAYS,
            bad,
            u64::MAX,
            u64::MAX,
            Some(bad.len() - 2),
            |_| {},
        );
        assert!(result.is_err());
        assert_eq!(hits, 2);
    }

    #[test]
    fn short_arrays_poll_every_visit_and_attachment_and_roll_back_at_limits() {
        let text = r#"[true,false,null,"a","b","abcdef","c",""]"#;
        assert_json_scalar_limits(&INLINE_ARRAYS, text, 2 + 2 * 8, 1);
    }

    #[test]
    fn mixed_child_arrays_preserve_visits_and_allocation_order() {
        let text =
            r#"[{"x":[1,2],"y":false,"z":[0],"q":9},{"x":[2,1],"y":null,"z":["b",-0],"q":true}]"#;
        // Two row allocations, four members per row, seven array elements.
        assert_json_scalar_limits(&MIXED_CHILD_ARRAYS, text, 2 + 2 * (2 + 8) + 2 * 7, 2);
        for additional in 0..=7 {
            let (core, result, hits) = compare_records(
                &MIXED_CHILD_ARRAYS,
                text,
                u64::MAX,
                u64::MAX,
                None,
                |core| {
                    core.config.max_heap_objects = core.heap_object_count_u32() + additional;
                    core.profiling_data = Some(crate::profiling::Profiler::new(Default::default()));
                },
            );
            let stats = core
                .profiling_data
                .as_ref()
                .unwrap()
                .generate_report("nested members".into())
                .memory_stats;
            assert_eq!(
                stats.total_bytes_allocated,
                u64::from(additional) * MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES
            );
            if additional < 7 {
                assert!(matches!(
                    result,
                    Err(InterpreterError::MemoryBudgetExceeded { .. })
                ));
            } else {
                assert!(result.is_ok());
                assert_eq!(hits, 2);
                assert_eq!(stats.objects_allocated, 2);
                assert_eq!(stats.arrays_allocated, 5);
            }
        }
    }

    #[test]
    fn mixed_child_arrays_keep_distinct_mutable_slots_and_overflow_fields() {
        let text = r#"[{"name":"first item","a":[1],"b":[2],"n":1},{"name":"second item","a":[0.5,-0],"b":[0.5,-0],"n":2}]"#;
        let (mut core, result, hits) =
            compare_records(&MIXED_CHILD_ARRAYS, text, u64::MAX, u64::MAX, None, |_| {});
        assert_eq!(hits, 2);
        let Value::Object(root) = result.unwrap() else {
            panic!("expected rows");
        };
        let rows = &core.heap[root.0 as usize].properties;
        let Some(Value::Object(second)) = rows.get_index_value(1) else {
            panic!("expected second row");
        };
        let row = &core.heap[second.0 as usize].properties;
        assert_eq!(row.get_value("name"), Some(Value::str("second item")));
        assert_eq!(row.get_value("n"), Some(Value::Int(2)));
        let (Some(Value::Object(a)), Some(Value::Object(b))) =
            (row.get_value("a"), row.get_value("b"))
        else {
            panic!("missing array members");
        };
        assert_eq!(a.0, second.0 + 1);
        assert_eq!(b.0, a.0 + 1);
        core.set_object_property(a, "1".into(), Value::Int(5))
            .unwrap();
        assert_eq!(
            core.heap[a.0 as usize].properties.get_index_value(1),
            Some(Value::Int(5))
        );
        let sibling = &core.heap[b.0 as usize].properties;
        assert_eq!(sibling.get_value("length"), Some(Value::Int(2)));
        let Some(Value::Float(value)) = sibling.get_index_value(1) else {
            panic!("mutation leaked to sibling");
        };
        assert!(value.is_negative_zero());
    }

    #[test]
    fn mixed_child_arrays_resume_on_growth_and_noncompact_values() {
        let first = r#"{"x":[0],"y":1}"#;
        for (next, expected) in [
            (r#"{"x":[1,2],"y":2}"#, 1),
            (r#"{"x":[1,2],"x":7,"y":false}"#, 1),
            (r#"{"x":[],"y":true}"#, 0),
            (r#"{"x":[1.0,3],"y":null}"#, 0),
            (r#"{"x":[1, 2],"y":3}"#, 0),
            (r#"{"x":[1] ,"y":3}"#, 0),
            (r#"{"x":["\u0031"],"y":2}"#, 0),
            (r#"{"x":[[1]],"y":2}"#, 0),
            (r#"{"x":[1,2,3,4,5,6,7,8,9],"y":3}"#, 0),
            (r#"{"x":[1]}"#, 0),
        ] {
            let text = format!("[{first},{next}]");
            let (_, result, hits) =
                compare_records(&MIXED_CHILD_ARRAYS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{text}: {result:?}");
            assert_eq!(hits, expected, "{text}");
        }
        // With six additional frames the child needs slot nine. Its visits
        // must stay on the ordinary path until frame growth is admitted.
        for (depth, expected) in [(5, 1), (6, 0), (7, 1)] {
            let text = format!(
                "[{first},{}{first}{}]",
                "[".repeat(depth),
                "]".repeat(depth)
            );
            let (_, result, hits) =
                compare_records(&MIXED_CHILD_ARRAYS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{text}");
            assert_eq!(hits, expected, "{text}");
        }
        for (tail, from_end, hits) in [("[2,]", 3, 0), ("[2]x", 3, 0), ("[2],\"y\":", 2, 1)] {
            let text = format!("[{first},{{\"x\":{tail}}}]");
            let (_, result, actual) = compare_records(
                &MIXED_CHILD_ARRAYS,
                &text,
                u64::MAX,
                u64::MAX,
                Some(text.len() - from_end),
                |_| {},
            );
            assert!(result.is_err());
            assert_eq!(actual, hits, "{text}");
        }
    }

    #[test]
    fn ascii_mixed_scalars_poll_before_and_after_a_nested_array() {
        let text = r#"[{"p":"first one","q":1,"r":false,"t":[1],"x":true,"z":0},{"p":"second two","q":-0,"r":true,"t":[2],"x":null,"z":3}]"#;
        // Two objects with six members and one nested array element each.
        // The second row consumes p, q and r together, then x after the array.
        assert_json_scalar_limits(&MIXED_SCALARS, text, 2 + 2 * (2 + 12 + 2), 4);
    }

    #[test]
    fn learned_keys_keep_each_members_limits_and_poll_across_children() {
        let text = r#"[{"sku":"copper22","open":true,"ids":[1],"n":8},{"sku":"silver99","open":false,"ids":[2],"n":4}]"#;
        assert_json_scalar_limits(&LITERAL_KEYS, text, 2 + 2 * (2 + 8 + 2), 4);
    }

    #[test]
    fn learned_keys_are_tokens_in_the_current_input() {
        let text = r#"[{"":"","units":0},{"":"x","units":7},{"":"y","units":8}]"#;
        let (core, result, hits) =
            compare_records(&LITERAL_KEYS, text, u64::MAX, u64::MAX, None, |_| {});
        assert!(hits >= 4);
        let Value::Object(root) = result.unwrap() else {
            panic!("expected an array");
        };
        let Some(Value::Object(last)) = core.heap[root.0 as usize].properties.get_index_value(2)
        else {
            panic!("expected a third row");
        };
        let fields = &core.heap[last.0 as usize].properties;
        assert_eq!(fields.get_value(""), Some(Value::str("y")));
        assert_eq!(fields.get_value("units"), Some(Value::Int(8)));

        for next in [
            r#"{"store" :2,"no":33}"#,
            r#"{"st\u006fre":2,"no":34}"#,
            r#"{"no":35,"store":2}"#,
            r#"{"store":2,"store":36}"#,
            r#"{"store":{"no":3},"no":37}"#,
            r#"{"store":2,"__proto__":38}"#,
            r#"{"stock":2,"no":39}"#,
        ] {
            let text = format!(r#"[{{"store":"paperback","no":1}},{next}]"#);
            let (_, result, _) =
                compare_records(&LITERAL_KEYS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{text}: {result:?}");
        }
        for text in [
            r#""stock":2"#,
            r#""store" :2"#,
            r#""store""#,
            r#""stor"#,
            "",
        ] {
            let mut cursor = 0;
            assert_eq!(match_literal_json_key(text, &mut cursor, "store"), None);
            assert_eq!(cursor, 0);
        }
    }

    #[test]
    fn decoded_keys_cannot_inject_quotes_escapes_or_controls_into_predictions() {
        let bad = r#"[{"a\"b":1},{"a"b":2}]"#;
        let (_, result, hits) = compare_records(
            &LITERAL_KEYS,
            bad,
            u64::MAX,
            u64::MAX,
            Some(bad.rfind('b').unwrap()),
            |_| {},
        );
        assert!(result.is_err());
        assert_eq!(hits, 0);
        let long = "k".repeat(INLINE_RECORD_BYTES);
        for text in [
            r#"[{"a\\n":1},{"a\n":2}]"#.to_owned(),
            r#"[{"a\u0000":1},{"a\u0000":2}]"#.to_owned(),
            format!(r#"[{{"{long}":1}},{{"{long}":2}}]"#),
        ] {
            let (_, result, hits) =
                compare_records(&LITERAL_KEYS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{text}: {result:?}");
            assert_eq!(hits, 0);
        }
    }

    fn assert_json_scalar_limits(
        counter: &'static std::thread::LocalKey<std::cell::Cell<Option<usize>>>,
        text: &str,
        total: u64,
        expected_hits: usize,
    ) {
        for cut in 0..=total {
            let (_, result, hits) = compare_records(counter, text, cut, u64::MAX, None, |_| {});
            if cut < total {
                assert!(matches!(
                    result,
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
            } else {
                assert!(result.is_ok());
                assert_eq!(hits, expected_hits);
            }
            let (core, result, hits) =
                compare_records(counter, text, u64::MAX, u64::MAX, None, |core| {
                    core.config.cancellation_token = Some(CancellationToken::new());
                    CANCEL_BEFORE_JSON_WORK.set(Some(core.instructions_executed + cut));
                });
            CANCEL_BEFORE_JSON_WORK.set(None);
            assert_eq!(core.instructions_executed, cut);
            if cut < total {
                assert_eq!(result, Err(InterpreterError::Cancelled));
            } else {
                assert!(result.is_ok());
                assert_eq!(hits, expected_hits);
            }
        }

        let parse = |extra| compare_records(counter, text, u64::MAX, extra, None, |_| {});
        let smallest = |wanted_hits: usize| {
            let (mut low, mut high) = (0, 64 * 1024);
            while low + 1 < high {
                let mid = low + (high - low) / 2;
                let (_, result, hits) = parse(mid);
                if result.is_ok() && hits >= wanted_hits {
                    high = mid;
                } else {
                    low = mid;
                }
            }
            high
        };
        let least = smallest(0);
        assert!(matches!(
            parse(least - 1).1,
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        // This parser reserves eight traversal frames at once, the ordinary
        // one a single frame first. A small document that has too little
        // memory for the eight is rolled back and parsed by the ordinary one:
        // `compare_records` checks that nothing of the first attempt is left.
        let batched = smallest(expected_hits);
        let (_, result, hits) = parse(batched);
        assert!(result.is_ok());
        assert_eq!(hits, expected_hits);
        if batched > least {
            assert!(parse(batched - 1).1.is_ok());
        }
    }

    #[test]
    fn ascii_row_runs_keep_fresh_ids_and_resume_at_the_first_unmatched_row() {
        let rows = (0..137)
            .map(|n| {
                format!(
                    r#"{{"id":{n},"code":"p{n}","ok":{},"due":null,"qty":-0}}"#,
                    n % 2 == 0
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        for last in [
            r#"{"id":138,"code":"longer string","ok":true,"due":null,"qty":0.5}"#,
            r#"{"id":7,"id":2,"code":"\u0065","ok":true,"due":null,"qty":0}"#,
            r#"{"id":7,"code":"a\nb","ok":false,"due":[],"qty":9}"#,
            r#"{"id":8,"code":"four","ok":false,"due":{},"qty":1e16}"#,
            r#"{"code":"two","id":9}"#,
        ] {
            let text = format!("[[{rows},{last}]]");
            let (core, result, hits) =
                compare_records(&RUN_ROWS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(hits >= 120, "{hits} rows");
            let Value::Object(root) = result.unwrap() else {
                panic!("root")
            };
            let Some(Value::Object(array)) =
                core.heap[root.0 as usize].properties.get_index_value(0)
            else {
                panic!("array");
            };
            let elements = &core.heap[array.0 as usize].properties;
            assert_eq!(elements.get_value("length"), Some(Value::Int(138)));
            for n in 0..137 {
                let Some(Value::Object(id)) = elements.get_index_value(n) else {
                    panic!("row {n}");
                };
                assert_eq!(id.0, array.0 + n + 1);
                let fields = &core.heap[id.0 as usize].properties;
                assert_eq!(fields.get_value("id"), Some(Value::Int(i64::from(n))));
                let Some(Value::Float(qty)) = fields.get_value("qty") else {
                    panic!("qty")
                };
                assert_eq!(qty.inner().to_bits(), (-0.0_f64).to_bits());
            }
        }
        let broken = format!(r#"[{rows},{{"id":3,"code":}}]"#);
        let (_, result, hits) = compare_records(
            &RUN_ROWS,
            &broken,
            u64::MAX,
            u64::MAX,
            Some(broken.len() - 2),
            |_| {},
        );
        assert!(hits >= 120);
        assert!(matches!(
            result,
            Err(InterpreterError::UncaughtException { .. })
        ));
    }

    #[test]
    fn ascii_row_runs_honor_work_object_and_memory_boundaries() {
        let text = format!("[{}]", [r#"{"a":1,"b":"abcdef"}"#; 32].join(","));
        let total = 2 + 32 * 6 + (text.len() as u64 - 1) / 256;
        for work in 0..=total {
            let (_, result, hits) = compare_records(&RUN_ROWS, &text, work, u64::MAX, None, |_| {});
            if work == total {
                assert!(result.is_ok() && hits >= 24);
            } else {
                assert!(matches!(
                    result,
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
            }
        }
        for slots in [5, 6, 31, 32, 33] {
            let (_, result, hits) =
                compare_records(&RUN_ROWS, &text, u64::MAX, u64::MAX, None, |core| {
                    core.config.max_heap_objects = core.heap_object_count_u32() + slots
                });
            if slots == 33 {
                assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(InterpreterError::MemoryBudgetExceeded { .. })
                ));
            }
            if slots >= 31 {
                assert!(hits >= 24);
            }
        }
        let parse = |extra| compare_records(&RUN_ROWS, &text, u64::MAX, extra, None, |_| {});
        let (mut low, mut high) = (0, 64 * 1024);
        while low + 1 < high {
            let mid = low + (high - low) / 2;
            if parse(mid).1.is_ok() {
                high = mid;
            } else {
                low = mid;
            }
        }
        assert!(matches!(
            parse(low).1,
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        let (_, result, hits) = parse(high);
        assert!(result.is_ok() && hits > 0);
        let (_, result, hits) =
            compare_records(&RUN_ROWS, &text, u64::MAX, u64::MAX, None, |core| {
                core.config.cancellation_token = Some(CancellationToken::new())
            });
        assert!(result.is_ok());
        assert!(hits >= 24);
    }

    #[test]
    fn ascii_row_runs_cancel_at_every_visit_and_attachment() {
        // Span multiple lookahead windows and end one in the middle of
        // a value. Include a signed zero and a six-byte inline string.
        let rows = 77;
        let text = format!("[{}]", vec![r#"{"a":-0,"b":"abcdef"}"#; rows].join(","));
        let total = 2 + rows as u64 * 6 + (text.len() as u64 - 1) / 256;
        for cut in 0..=total {
            let (core, result, hits) =
                compare_records(&RUN_ROWS, &text, u64::MAX, u64::MAX, None, |core| {
                    core.config.cancellation_token = Some(CancellationToken::new());
                    CANCEL_BEFORE_JSON_WORK.set(Some(core.instructions_executed + cut));
                });
            CANCEL_BEFORE_JSON_WORK.set(None);
            assert_eq!(core.instructions_executed, cut);
            if cut < total {
                assert_eq!(result, Err(InterpreterError::Cancelled), "poll {cut}");
                assert!(
                    core.config
                        .cancellation_token
                        .as_ref()
                        .unwrap()
                        .is_cancelled()
                );
                if cut == 0 {
                    assert_eq!(hits, 0);
                }
            } else {
                assert!(result.is_ok());
                assert!(hits >= 70, "batched {hits} rows");
            }
            if cut > total - 10 {
                assert!(hits > 30, "first batch must be complete before poll {cut}");
            }
        }
    }

    #[test]
    fn ascii_mixed_scalars_preserve_live_values_and_unfinished_keys() {
        let first = r#"{"p":"one long string","q":123,"r":false,"s":null}"#;
        for (next, expected) in [
            (r#"{"p":"short","q":-0,"r":1.5,"s":true}"#, 3),
            (r#"{"p":"longer \uD83C\uDF32","q":null,"r":[],"s":3}"#, 2),
            (r#"{"p":2,"q":{"p":7,"q":4},"r":false,"s":1}"#, 2),
            (r#"{"p":2,"q":8,"p":"overwrite","s":2}"#, 2),
            (r#"{"p":2,"r":1,"q":0,"s":3}"#, 1),
            (r#"{"p":2,"q":0}"#, 1),
            (r#"{"p":2,"q":   -18,"r":false,"s":3}"#, 2),
            (r#"{"p":2,"\u0071":25,"r":false,"s":3}"#, 2),
            (r#"{"p":-0,"q":4294967296.0,"r":1e999,"s":0}"#, 3),
        ] {
            let text = format!("[{first},{next}]");
            let (_, result, hits) =
                compare_records(&MIXED_SCALARS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok(), "{text}: {result:?}");
            assert_eq!(hits, expected, "{text}");
        }
        let invalid = format!(r#"[{first},{{"p":2,"q":false,"r":}}]"#);
        let position = invalid.len() - 2;
        let (_, result, hits) = compare_records(
            &MIXED_SCALARS,
            &invalid,
            u64::MAX,
            u64::MAX,
            Some(position),
            |_| {},
        );
        assert!(matches!(
            result,
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(hits, 2);
    }

    #[test]
    fn ascii_mixed_scalars_leave_long_or_truncated_values_at_the_original_cursor() {
        for len in [INLINE_RECORD_BYTES - 3, INLINE_RECORD_BYTES - 2, 8192] {
            let value = "t".repeat(len);
            let text = format!(r#"[{{"a":"first record","b":1}},{{"a":"{value}","b":2}}]"#);
            let (_, result, hits) =
                compare_records(&MIXED_SCALARS, &text, u64::MAX, u64::MAX, None, |_| {});
            assert!(result.is_ok());
            assert_eq!(hits, usize::from(len + 3 <= INLINE_RECORD_BYTES));
        }
    }

    #[test]
    fn ascii_mixed_records_restore_prefix_before_layout_changes() {
        for suffix in [
            r#"{"p":"a long value"}"#,
            r#"{"p":[1],"p":42,"q":"back","r":[]}"#,
            r#"{"p":{},"r":false,"q":"reordered"}"#,
            r#"{"p":[true],"q":8,"2":"index","r":2}"#,
            r#"{"p":"changed","q":null,"r":1,"more":3}"#,
            r#"{"p":0,"q":"changed","r":1,"q":-2}"#,
            r#"{"p":1.0,"q":true,"__proto__":[4]}"#,
            r#"{"p":"escaped\n","q":"\u0065","r":3}"#,
            r#"{"p":-0,"q":9223372036854775808,"r":0.1}"#,
        ] {
            let text = format!(r#"[{{"p":[1],"q":"first one","r":3}},{suffix}]"#);
            let (_, result, _) = compare_mixed_records(&text, u64::MAX, u64::MAX, None);
            assert!(result.is_ok(), "{text}: {result:?}");
        }
        // The unexpected token is the final ']' or the preceding '}'.
        for (suffix, from_end) in [
            (r#"{"p":[3]"#, 1),
            (r#"{"p":{},"q":}"#, 2),
            (r#"{"p":2,"q":[],"r":2,}"#, 2),
        ] {
            let text = format!(r#"[{{"p":[1],"q":"first one","r":3}},{suffix}]"#);
            let position = text.encode_utf16().count() - from_end;
            let (_, result, _) = compare_mixed_records(&text, u64::MAX, u64::MAX, Some(position));
            assert!(matches!(
                result,
                Err(InterpreterError::UncaughtException { .. })
            ));
        }
    }

    #[test]
    fn ascii_mixed_records_match_every_work_boundary_and_memory_refusals() {
        let text = r#"[{"key":"abcdefgh","list":[1,2],"flag":true},{"key":"ijklmnop","list":[3,4],"flag":false}]"#;
        // Coercion, root and twelve children visited and attached once.
        let total = 2 + 2 * (2 + 6 + 4);
        for work in 0..=total {
            let (_, result, hits) = compare_mixed_records(text, work, u64::MAX, None);
            if work == total {
                assert!(result.is_ok());
                assert_eq!(hits, 1);
            } else {
                assert!(matches!(
                    result,
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
            }
        }
        let mut refused = false;
        let mut admitted = false;
        for extra in (0..=8192).step_by(59) {
            let (_, result, hits) = compare_mixed_records(text, u64::MAX, extra, None);
            refused |= result.is_err();
            admitted |= result.is_ok() && hits == 1;
            if admitted {
                break;
            }
        }
        assert!(refused && admitted);
    }

    #[test]
    fn ascii_inline_records_decline_altered_layouts_before_writing() {
        let (mut core, object, array) = ascii_parser("record-guard");
        let Some(Value::Object(row)) = core
            .try_json_parse_ascii_document(r#"{"units":2,"name":"ring"}"#, Some((object, array)))
            .unwrap()
        else {
            panic!("expected an object")
        };
        let (shape, _) = core.json_record_shape(row, None).unwrap();
        let next = core.alloc_object_with_prototype(Some(object)).unwrap();
        let before = core.estimated_memory_bytes();
        let ticks = core.instructions_executed;
        let assert_blank = |core: &InterpreterCore| {
            assert!(core.heap[next.0 as usize].properties.is_plain_empty());
            assert_eq!(core.estimated_memory_bytes(), before);
            assert_eq!(core.instructions_executed, ticks);
        };
        for text in [
            r#"{"name":"clip","units":7}"#,
            r#"{"units":4}"#,
            r#"{"units":4,"units":7}"#,
            r#"{"units":4,"name":"clip","name":null}"#,
            r#"{"units":4,"name":{"unit":1}}"#,
            r#"{"units":4,"name":"elastic"}"#,
            r#"{"units":4,"name":"na\tme"}"#,
            r#"{"units":4,"name":"\u0065"}"#,
            r#"{"units":4,"__proto__":9}"#,
            r#"{"units":04,"name":"clip"}"#,
            r#"{"units":4,"name":"clip""#,
            r#"{"units":4,"name":true,}"#,
        ] {
            assert!(
                core.try_inline_json_record(text, 1, next, &shape).is_none(),
                "{text}"
            );
            assert_blank(&core);
        }
        let text = r#"{"units":4,"name":"clip"}"#;
        let max = core.config.max_total_memory_bytes;
        // Enough room for the final tags but not the conservative
        // preflight for a possible overflow string at the second key.
        core.config.max_total_memory_bytes = before + 16;
        assert!(core.try_inline_json_record(text, 1, next, &shape).is_none());
        assert_blank(&core);
        core.config.max_total_memory_bytes = max;
        core.shape_table.clear();
        assert!(core.try_inline_json_record(text, 1, next, &shape).is_none());
        assert_blank(&core);
    }

    #[test]
    fn ascii_inline_record_failure_preserves_work_boundary_and_rolls_back() {
        let compact = r#"[{"units":2,"name":"ring"},{"units":7,"name":"clip"}]"#;
        let ordinary = compact.replace(':', ": ");
        // One coercion, one root visit, two rows and four fields, each
        // visited once and attached once.
        let total = 2 + 2 * (2 + 4);
        for text in [compact, ordinary.as_str()] {
            for allowed in 0..=total {
                let (mut core, _, _) = ascii_parser("record-budget");
                let before = core.heap.len();
                let bytes = core.estimated_memory_bytes();
                let budget = core.instructions_executed + allowed;
                core.config.instruction_budget = budget;
                let result =
                    core.json_parse_builtin_inner(None, Value::str(text), Value::Undefined);
                if allowed < total {
                    assert!(
                        matches!(result, Err(InterpreterError::BudgetExhausted {
                        executed, budget: actual
                    }) if executed == budget && actual == budget),
                        "{allowed} {result:?}"
                    );
                    assert_eq!(core.heap.len(), before);
                    assert_eq!(core.estimated_memory_bytes(), bytes);
                } else {
                    assert!(matches!(result, Ok(Value::Object(_))));
                    assert_eq!(core.heap.len(), before + 3);
                }
                assert_eq!(core.instructions_executed, budget);
                assert_eq!(core.json_parse_temporary_bytes, 0);
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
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

    #[test]
    fn an_object_with_many_keys_is_not_measured_again_for_each_key() {
        // Past 128 keys an object is a dictionary. All of it was measured, and
        // its keys sorted, for every key: 12,000 keys took 7 s in a release
        // build. This test would take minutes.
        let (mut core, object, array) = ascii_parser("many-member-keys");
        core.config.instruction_budget = 100_000_000;
        let mut text = String::from("{");
        for i in 0..20_000 {
            text.push_str(&format!("\"k{i}\":{i},"));
        }
        text.push_str(
            r#""k7":"again","5":50,"0":null,"1":[1],"a\tb":{"c":2},"k7":77,"k8":"a longer text"}"#,
        );
        let Some(Value::Object(root)) = core
            .try_json_parse_ascii_document(&text, Some((object, array)))
            .unwrap()
        else {
            panic!("expected direct ASCII parse");
        };
        let properties = &core.heap[root.0 as usize].properties;
        assert_eq!(properties.len(), 20_004);
        for (key, value) in [
            ("k0", Value::Int(0)),
            ("k7", Value::Int(77)),
            ("k8", Value::str("a longer text")),
            ("k19999", Value::Int(19_999)),
            ("0", Value::Null),
            ("5", Value::Int(50)),
        ] {
            assert_eq!(properties.get_value(key), Some(value), "{key}");
        }
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}
