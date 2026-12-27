//! FormData's private realm entry list meets the native buffered Fetch body.
//!
//! Public iterators, constructors and File metadata are replaceable JavaScript
//! properties. The native module carrier supplies authenticated snapshots and
//! an intrinsic result factory; only native Blob slots supply uploaded bytes.

use super::form_data_codec::{self as codec, FormEntryRef, FormValueRef};
use super::*;

struct NativeFormEntry {
    name: String,
    value: NativeFormValue,
}

enum NativeFormValue {
    Text(String),
    File { blob: ObjectId, filename: String },
}

const NO_FORM: &str = "Content-Type was not one of \"multipart/form-data\" or \
                       \"application/x-www-form-urlencoded\".";

fn invalid_form_snapshot() -> InterpreterError {
    InterpreterError::InternalError {
        details: "private FormData intrinsic returned an invalid entry snapshot".to_string(),
    }
}

impl InterpreterCore {
    pub(in crate::baseline_interpreter) fn is_authenticated_form_data(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<bool, InterpreterError> {
        if !value.is_object_like() || self.cached_form_data_intrinsics()?.is_none() {
            return Ok(false);
        }
        match self.call_form_data_intrinsic(module, "isFormData", vec![value.clone()])? {
            Value::Bool(branded) => Ok(branded),
            _ => Err(invalid_form_snapshot()),
        }
    }

    fn form_snapshot_property(&self, id: ObjectId, name: &str) -> Result<Value, InterpreterError> {
        self.heap
            .get(id.0 as usize)
            .and_then(|object| object.properties.get(name))
            .cloned()
            .ok_or_else(invalid_form_snapshot)
    }

    fn form_snapshot_string(
        &mut self,
        value: Value,
        scratch: &mut u64,
    ) -> Result<String, InterpreterError> {
        if !matches!(value, Value::Str(_)) {
            return Err(invalid_form_snapshot());
        }
        // Snapshot strings have already undergone Web IDL USVString
        // conversion. This path only projects an authentic primitive string.
        self.fetch_string(None, value, scratch)
    }

    fn borrow_form_entries<'a>(
        &'a self,
        entries: &'a [NativeFormEntry],
    ) -> Result<Vec<FormEntryRef<'a>>, InterpreterError> {
        entries
            .iter()
            .map(|entry| {
                let value = match &entry.value {
                    NativeFormValue::Text(text) => FormValueRef::Text(text),
                    NativeFormValue::File { blob, filename } => {
                        let blob = self.heap[blob.0 as usize]
                            .blob()
                            .ok_or_else(invalid_form_snapshot)?;
                        FormValueRef::File {
                            filename,
                            content_type: &blob.content_type,
                            bytes: &blob.bytes,
                        }
                    }
                };
                Ok(FormEntryRef {
                    name: &entry.name,
                    value,
                })
            })
            .collect()
    }

    pub(super) fn extract_fetch_form_data(
        &mut self,
        module: Option<&Ir3Module>,
        input: &Value,
        scratch: &mut u64,
    ) -> Result<Option<(Vec<u8>, String)>, InterpreterError> {
        if !input.is_object_like() || self.cached_form_data_intrinsics()?.is_none() {
            return Ok(None);
        }
        let snapshot = self.call_form_data_intrinsic(module, "snapshot", vec![input.clone()])?;
        if snapshot == Value::Null {
            return Ok(None);
        }
        let Value::Object(snapshot_id) = snapshot else {
            return Err(invalid_form_snapshot());
        };
        let pins = self.gc_pin_network_values([Value::Object(snapshot_id)]);
        let outcome = (|| {
            self.json_observe_reachable_value(&Value::Object(snapshot_id))?;
            let Value::Int(count) = self.form_snapshot_property(snapshot_id, "length")? else {
                return Err(invalid_form_snapshot());
            };
            let count = usize::try_from(count).map_err(|_| invalid_form_snapshot())?;
            self.fetch_reserve(
                scratch,
                (count as u64)
                    .saturating_mul(
                        (std::mem::size_of::<NativeFormEntry>()
                            + std::mem::size_of::<FormEntryRef<'_>>())
                            as u64,
                    )
                    .saturating_add(4096),
            )?;
            let mut entries = Vec::with_capacity(count);
            for index in 0..count {
                self.json_charge_work()?;
                let Value::Object(row) =
                    self.form_snapshot_property(snapshot_id, &index.to_string())?
                else {
                    return Err(invalid_form_snapshot());
                };
                let name_value = self.form_snapshot_property(row, "0")?;
                let name = self.form_snapshot_string(name_value, scratch)?;
                let value = self.form_snapshot_property(row, "1")?;
                let value = match value {
                    Value::Str(_) => {
                        NativeFormValue::Text(self.form_snapshot_string(value, scratch)?)
                    }
                    Value::Object(blob) if self.heap[blob.0 as usize].blob().is_some() => {
                        let filename = self.form_snapshot_property(row, "2")?;
                        NativeFormValue::File {
                            blob,
                            filename: self.form_snapshot_string(filename, scratch)?,
                        }
                    }
                    _ => return Err(invalid_form_snapshot()),
                };
                entries.push(NativeFormEntry { name, value });
            }

            let input_bytes =
                self.borrow_form_entries(&entries)?
                    .iter()
                    .fold(0usize, |total, entry| {
                        let value_bytes = match entry.value {
                            FormValueRef::Text(text) => text.len(),
                            FormValueRef::File {
                                filename,
                                content_type,
                                bytes,
                            } => filename
                                .len()
                                .saturating_add(content_type.len())
                                .saturating_add(bytes.len()),
                        };
                        total
                            .saturating_add(entry.name.len())
                            .saturating_add(value_bytes)
                            .saturating_add(1)
                    });
            self.fetch_charge_bytes(input_bytes)?;
            let digest = {
                let mut hash = Sha256::new();
                for entry in self.borrow_form_entries(&entries)? {
                    hash.update(entry.name.as_bytes());
                    match entry.value {
                        FormValueRef::Text(text) => hash.update(text.as_bytes()),
                        FormValueRef::File {
                            filename,
                            content_type,
                            bytes,
                        } => {
                            hash.update(filename.as_bytes());
                            hash.update(content_type.as_bytes());
                            hash.update(bytes);
                        }
                    }
                }
                hash.finalize()
            };
            // Deterministic execution must replay the same wire bytes. Hash
            // the authentic input, then explicitly reject delimiter collisions;
            // correctness does not depend on a probabilistic uniqueness claim.
            // Every retry is metered, including adversarial binary payloads.
            let mut attempt = 0u64;
            let boundary = loop {
                self.fetch_charge_bytes(input_bytes.saturating_add(256))?;
                let mut hash = Sha256::new();
                hash.update(digest);
                hash.update(attempt.to_le_bytes());
                let candidate = format!("----franken-form-{}", hex::encode(&hash.finalize()[..16]));
                if !codec::boundary_collides(&self.borrow_form_entries(&entries)?, &candidate) {
                    break candidate;
                }
                attempt =
                    attempt
                        .checked_add(1)
                        .ok_or_else(|| InterpreterError::InternalError {
                            details: "multipart boundary retry counter exhausted".to_string(),
                        })?;
            };
            self.fetch_charge_bytes(input_bytes.saturating_mul(3))?;
            let size = codec::encoded_size(&self.borrow_form_entries(&entries)?, &boundary)
                .ok_or_else(|| InterpreterError::MemoryBudgetExceeded {
                    requested_bytes: u64::MAX,
                    max_bytes: self.config.max_total_memory_bytes,
                    requested_heap_objects: self.heap_object_count_u32(),
                    max_heap_objects: self.config.max_heap_objects,
                })?;
            self.fetch_reserve(scratch, (size as u64).saturating_add(256))?;
            self.fetch_charge_bytes(size.saturating_mul(3))?;
            let bytes = codec::encode(&self.borrow_form_entries(&entries)?, &boundary);
            Ok(Some((
                bytes,
                format!("multipart/form-data; boundary={boundary}"),
            )))
        })();
        self.gc_unpin_network_values(pins);
        outcome
    }

    fn form_decoded_string(&self, value: &str) -> Result<Value, InterpreterError> {
        self.check_string_limit(value.encode_utf16().count())?;
        Ok(Value::str(value))
    }

    fn append_decoded_form_row(
        &mut self,
        rows: ObjectId,
        index: usize,
        values: &[Value],
        label: &Label,
    ) -> Result<(), InterpreterError> {
        self.json_charge_work()?;
        let pins = self.gc_pin_network_values(values.iter().cloned());
        let outcome = (|| {
            let row = self.alloc_array_from_values(values)?;
            self.gc_pin_network_values([Value::Object(row)]);
            self.join_object_mutation_label(row, label)?;
            self.set_object_property(rows, index.to_string(), Value::Object(row))?;
            self.set_object_property(rows, "length".to_string(), Value::Int((index + 1) as i64))?;
            Ok(())
        })();
        self.gc_unpin_network_values(pins);
        outcome
    }

    pub(super) fn parse_fetch_form_data(
        &mut self,
        module: Option<&Ir3Module>,
        source: ObjectId,
        bytes: &[u8],
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        let mut scratch = 0;
        let pins = self.gc_pin_network_values([Value::Object(source)]);
        let outcome = (|| {
            let content_type = self.fetch_body_mime_type(source, &mut scratch)?;
            let mime =
                mime::parse_mime_type(&content_type).ok_or_else(|| fetch_type_error(NO_FORM))?;
            let observed = self.json_parse_context_label()?;
            let label = label.join(&observed);
            // Covers parameter/header strings, delimiter match tables, part
            // descriptors and decoded UTF-8 replacements. Part payloads stay
            // borrowed until a native Blob or string is admitted to the heap.
            self.fetch_reserve(
                &mut scratch,
                (bytes.len() as u64).saturating_mul(16).saturating_add(4096),
            )?;
            self.fetch_charge_bytes(bytes.len().saturating_mul(8))?;
            let rows = self.alloc_array_from_values(&[])?;
            self.gc_pin_network_values([Value::Object(rows)]);
            self.join_object_mutation_label(rows, &label)?;
            match mime.essence.as_str() {
                "application/x-www-form-urlencoded" => {
                    // Parse raw bytes. Unlike URLSearchParams(string), a Body
                    // does not remove '?' or strip an initial UTF-8 BOM.
                    for (index, (name, value)) in form_urlencoded::parse(bytes).enumerate() {
                        let values = [
                            self.form_decoded_string(&name)?,
                            self.form_decoded_string(&value)?,
                        ];
                        self.append_decoded_form_row(rows, index, &values, &label)?;
                    }
                }
                "multipart/form-data" => {
                    let boundary = mime
                        .parameters
                        .iter()
                        .find(|(name, _)| name == "boundary")
                        .map(|(_, value)| value.as_str());
                    let Some(boundary) = boundary else {
                        return Err(
                            self.fetch_form_data_error("missing boundary in content-type header")
                        );
                    };
                    let parts = match codec::parse_multipart(bytes, boundary) {
                        Ok(parts) => parts,
                        Err(error) => {
                            return Err(self.fetch_form_data_error(&error.to_string()));
                        }
                    };
                    for (index, part) in parts.into_iter().enumerate() {
                        let name = self.form_decoded_string(&part.name)?;
                        if let Some(filename) = part.filename {
                            let filename = self.form_decoded_string(&filename)?;
                            let content_type = blob::normalized_blob_type(
                                part.content_type.as_deref().unwrap_or("text/plain"),
                            );
                            let blob = self.alloc_blob(part.bytes.to_vec(), content_type)?;
                            self.gc_pin_network_values([Value::Object(blob)]);
                            self.join_object_mutation_label(blob, &label)?;
                            self.append_decoded_form_row(
                                rows,
                                index,
                                &[name, Value::Object(blob), filename],
                                &label,
                            )?;
                        } else {
                            // UTF-8 decode without BOM removal, regardless of
                            // a part's charset parameter or a _charset_ field.
                            let text = String::from_utf8_lossy(part.bytes);
                            let value = self.form_decoded_string(&text)?;
                            self.append_decoded_form_row(rows, index, &[name, value], &label)?;
                        }
                    }
                }
                _ => return Err(fetch_type_error(NO_FORM)),
            }
            let result =
                self.call_form_data_intrinsic(module, "fromEntries", vec![Value::Object(rows)])?;
            let Value::Object(form) = result else {
                return Err(invalid_form_snapshot());
            };
            self.join_object_mutation_label(form, &label)?;
            Ok(Value::Object(form))
        })();
        self.gc_unpin_network_values(pins);
        self.json_release_temporary(scratch);
        outcome
    }
}
