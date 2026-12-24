//! Resizable ArrayBuffers, growable SharedArrayBuffers and ArrayBuffer
//! transfer (ES2024 25.1, 25.2; bd-9vouw.256).
//!
//! A buffer made with `{ maxByteLength }` keeps that maximum and resizes
//! (ArrayBuffer `resize`) or grows (SharedArrayBuffer `grow`) in place up to
//! it. `transfer` and `transferToFixedLength` move the bytes into a new
//! buffer and detach the original, whose byte length reads 0.
//!
//! A typed array caches its length in [`TypedArrayView`]. The prototype
//! getters read that view, so changing the bounds leaves any shadowing
//! guest properties intact. A view over a resizable buffer carries [`ViewBounds`] and is
//! registered on the buffer, and every resize recomputes the registered
//! views. A length-tracking view (made without an explicit length) follows
//! the buffer. A fixed-length one is out of bounds while the buffer ends
//! before it (its lengths and offset read 0, element reads are undefined and
//! writes ignored, its methods throw a TypeError) and comes back when the
//! buffer grows again. Detaching recomputes every view of the buffer,
//! registered or not.
//!
//! Only a buffer's current bytes are allocated, so `maxByteLength` is
//! bounded by what Node accepts on this host, and a resize past the
//! per-buffer cap (`MAX_ARRAY_BUFFER_BYTE_LENGTH`) is a RangeError, as an
//! allocation past it is.

use super::*;

mod registry;
mod transfer;

/// The largest `maxByteLength` accepted: Node v22.2.0 accepts 2^45 and
/// refuses 2^46 ("Array buffer allocation failed") on this host.
const MAX_RESIZABLE_BYTE_LENGTH: u64 = 1 << 45;

/// The `ArrayBuffer.prototype` methods served by
/// [`BuiltinFunctionKind::ArrayBufferMethod`].
pub(super) const ARRAY_BUFFER_METHODS: [&str; 3] = ["resize", "transfer", "transferToFixedLength"];

/// Recompute one view's cached lengths over its buffer's `buffer_len` bytes.
/// False when `object` is not a view of `buffer` (a collected one).
fn refresh_view_object(
    object: &mut HeapObject,
    buffer: ObjectId,
    buffer_len: usize,
    detached: bool,
) -> bool {
    let (byte_offset, element_size, bounds) = if let Some(view) = object
        .typed_array
        .as_mut()
        .filter(|view| view.buffer == buffer)
    {
        // A view that registered none (over a fixed-length buffer being
        // detached) keeps its length as [[ArrayLength]].
        let bounds = *view.bounds.get_or_insert(ViewBounds {
            fixed_length: Some(view.length),
            out_of_bounds: false,
        });
        (view.byte_offset, view.kind.element_size(), bounds)
    } else if let Some(view) = object
        .data_view
        .as_mut()
        .filter(|view| view.buffer == buffer)
    {
        let bounds = *view.bounds.get_or_insert(ViewBounds {
            fixed_length: Some(view.byte_length),
            out_of_bounds: false,
        });
        (view.byte_offset, 1, bounds)
    } else {
        return false;
    };
    let current = bounds.current_length(byte_offset, element_size, buffer_len, detached);
    let length = current.unwrap_or(0);
    let bounds = Some(ViewBounds {
        out_of_bounds: current.is_none(),
        ..bounds
    });
    // ES2024 23.2.3.3-5: an out-of-bounds view reads 0 for all three.
    let offset_slot = if current.is_some() { byte_offset } else { 0 };
    let int = |value: usize| Value::Int(i64::try_from(value).unwrap_or(i64::MAX));
    if let Some(view) = object.typed_array.as_mut() {
        view.length = length;
        view.byte_length = length * element_size;
        view.bounds = bounds;
        return true;
    } else if let Some(view) = object.data_view.as_mut() {
        view.byte_length = length;
        view.bounds = bounds;
        // ES2024 25.3.4.2-3: an out-of-bounds DataView's byteLength and
        // byteOffset are TypeErrors, which the prototype getters raise; its
        // slots are dropped so a read reaches them, and come back with the
        // bounds.
        if current.is_none() {
            object.properties.remove("byteLength");
            object.properties.remove("byteOffset");
            return true;
        }
    }
    object
        .properties
        .insert("byteLength".to_string(), int(length * element_size));
    object
        .properties
        .insert("byteOffset".to_string(), int(offset_slot));
    true
}

#[derive(Debug, Clone)]
pub(super) struct PreparedArrayBuffer {
    byte_length: u64,
    max_byte_length: Option<u64>,
    label: Label,
}

const RESIZE_LENGTH: &str = "newLength of ArrayBuffer.prototype.resize";
const GROW_LENGTH: &str = "newLength of SharedArrayBuffer.prototype.grow";

impl InterpreterCore {
    /// ES2024 25.1.4.1 steps 2-3 & 25.1.2.1 step 3a (`AllocateArrayBuffer`):
    /// coerce `length` and `options.maxByteLength` and check `byteLength <= maxByteLength`
    /// BEFORE `OrdinaryCreateFromConstructor(NewTarget, ...)`.
    pub(super) fn prepare_array_buffer_arguments(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<PreparedArrayBuffer, InterpreterError> {
        let prior_pending = self.take_pending_hostcall_result_label();
        let mut label = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }
        let outcome: Result<(u64, Option<u64>), InterpreterError> = (|| {
            self.clear_pending_hostcall_result_label();
            let byte_length = self.array_buffer_byte_length_from_args(module, args)?;
            if let Some(len_label) = self.take_pending_hostcall_result_label() {
                label = label.join(&len_label);
            }
            let max_byte_length = self.array_buffer_max_byte_length_option(module, args)?;
            if let Some(max_label) = self.take_pending_hostcall_result_label() {
                label = label.join(&max_label);
            }
            if let Some(max) = max_byte_length
                && byte_length > max
            {
                return Err(InterpreterError::RangeError {
                    message: "Invalid array buffer max length".to_string(),
                });
            }
            Ok((byte_length, max_byte_length))
        })();
        let restored = match prior_pending {
            Some(prev) => prev.join(&label),
            None => label.clone(),
        };
        if restored != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(restored))?;
            self.observe_scoped_callback_result()?;
        } else if outcome.is_err() && self.pending_hostcall_result_label.is_some() {
            self.observe_scoped_callback_result()?;
        }
        let (byte_length, max_byte_length) = outcome?;
        Ok(PreparedArrayBuffer {
            byte_length,
            max_byte_length,
            label,
        })
    }

    fn finish_prepared_array_buffer(
        &mut self,
        prepared: PreparedArrayBuffer,
        shared: bool,
    ) -> Result<ObjectId, InterpreterError> {
        let prior_pending = self.take_pending_hostcall_result_label();
        let PreparedArrayBuffer {
            byte_length,
            max_byte_length,
            label,
        } = prepared;
        let outcome: Result<ObjectId, InterpreterError> = (|| {
            // Both indices and their relative order have already been
            // validated. An abrupt prototype read wins over an allocation
            // failure, including a reservation beyond the host limit.
            let byte_length = self.array_buffer_allocation_length(byte_length)?;
            let max_byte_length = max_byte_length
                .map(|max| {
                    usize::try_from(max)
                        .ok()
                        .filter(|_| max <= MAX_RESIZABLE_BYTE_LENGTH)
                        .ok_or_else(|| InterpreterError::RangeError {
                            message: format!("Array buffer allocation failed: maxByteLength {max}"),
                        })
                })
                .transpose()?;
            let buffer = self.alloc_buffer_object(byte_length, shared)?;
            if max_byte_length.is_some() {
                self.mutate_heap(|heap| {
                    if let Some(backing) = heap
                        .get_mut(buffer.0 as usize)
                        .and_then(|object| object.array_buffer.as_deref_mut())
                    {
                        backing.max_byte_length = max_byte_length;
                    }
                });
            }
            if label != Label::Public {
                self.join_binary_storage_label(buffer, &label)?;
                self.join_object_mutation_label(buffer, &label)?;
                self.set_own_runtime_property_label(
                    buffer,
                    &RuntimePropertyKey::String(JsString::from("byteLength")),
                    &label,
                )?;
            }
            Ok(buffer)
        })();
        let restored = match prior_pending {
            Some(prev) => prev.join(&label),
            None => label,
        };
        if restored != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(restored))?;
            self.observe_scoped_callback_result()?;
        } else if outcome.is_err() && self.pending_hostcall_result_label.is_some() {
            self.observe_scoped_callback_result()?;
        }
        outcome
    }

    /// Complete an `ArrayBuffer` or `SharedArrayBuffer` construction whose
    /// arguments were already validated before `GetPrototypeFromConstructor`,
    /// preserving GC nesting, telemetry, and any label carried by `newTarget.prototype`.
    pub(super) fn dispatch_prepared_array_buffer_hostcall(
        &mut self,
        cap: &str,
        args: RegRange,
        prepared: PreparedArrayBuffer,
        shared: bool,
    ) -> Result<Value, InterpreterError> {
        let proto_pending = self.take_pending_hostcall_result_label();
        self.builtin_dispatch_hit_unknown_member = false;
        let telemetry = !is_language_operation_tag(cap);
        let args_hash = (telemetry && self.telemetry_recorder.remaining_capacity() > 0)
            .then(|| self.hostcall_arguments_hash(args));
        if let Some(proto_label) = proto_pending {
            self.join_into_pending_hostcall_result_label(Some(proto_label))?;
        }
        self.gc_enter_builtin();
        let outcome = self
            .finish_prepared_array_buffer(prepared, shared)
            .map(Value::Object);
        self.gc_exit_builtin();
        if telemetry {
            let timestamp_ns = self.instructions_executed;
            match args_hash {
                Some(args_hash) => {
                    self.record_hostcall_telemetry(cap, args, timestamp_ns, args_hash, &outcome);
                }
                None => {
                    self.telemetry_recorder.refuse_while_full(timestamp_ns);
                }
            }
        }
        outcome
    }

    /// ES2024 25.1.4.1 ArrayBuffer(length, options) and 25.2.3.1
    /// SharedArrayBuffer(length, options), after the NewTarget check: a
    /// `maxByteLength` option makes the buffer resizable (growable).
    pub(super) fn construct_array_buffer(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        shared: bool,
    ) -> Result<ObjectId, InterpreterError> {
        let prepared = self.prepare_array_buffer_arguments(module, args)?;
        self.finish_prepared_array_buffer(prepared, shared)
    }

    /// ES2024 25.1.3.7 GetArrayBufferMaxByteLengthOption(options).
    fn array_buffer_max_byte_length_option(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Option<u64>, InterpreterError> {
        let Some(options) = self.builtin_arg(args, 1)? else {
            return Ok(None);
        };
        if !options.is_object_like() {
            return Ok(None);
        }
        let prior_pending = self.take_pending_hostcall_result_label();
        let key = RuntimePropertyKey::String(JsString::from("maxByteLength"));
        let mut opt_label = Label::Public;
        if let Value::Object(options_id) = options {
            opt_label = opt_label.join(&self.runtime_property_label(options_id, &key));
        }
        let outcome: Result<Option<u64>, InterpreterError> = (|| {
            self.clear_pending_hostcall_result_label();
            let value = match (module, &options) {
                (Some(module), _) => self.get_v(module, &options, &key)?,
                (None, Value::Object(object_id)) => self.proxy_aware_get_runtime_property(
                    None,
                    *object_id,
                    &key,
                    options.clone(),
                    0,
                )?,
                (None, _) => Value::Undefined,
            };
            if let Some(get_label) = self.take_pending_hostcall_result_label() {
                opt_label = opt_label.join(&get_label);
            }
            if matches!(value, Value::Undefined) {
                return Ok(None);
            }
            let max = self.buffer_byte_count(module, value, "maxByteLength")?;
            if let Some(coerce_label) = self.take_pending_hostcall_result_label() {
                opt_label = opt_label.join(&coerce_label);
            }
            Ok(Some(max))
        })();
        let restored = match prior_pending {
            Some(prev) => prev.join(&opt_label),
            None => opt_label,
        };
        if restored != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(restored))?;
            self.observe_scoped_callback_result()?;
        } else if outcome.is_err() && self.pending_hostcall_result_label.is_some() {
            self.observe_scoped_callback_result()?;
        }
        outcome
    }

    /// ES2020 7.1.22 ToIndex of a buffer length argument.
    fn buffer_byte_count(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        what: &str,
    ) -> Result<u64, InterpreterError> {
        let number = self.object_to_number_primitive(module, value)?;
        Self::to_index_value(&number)?.ok_or_else(|| InterpreterError::RangeError {
            message: match what {
                "maxByteLength" => "Invalid array buffer max length",
                RESIZE_LENGTH => "ArrayBuffer.prototype.resize: Invalid length parameter",
                GROW_LENGTH => "SharedArrayBuffer.prototype.grow: Invalid length parameter",
                _ => "Invalid array buffer length",
            }
            .to_string(),
        })
    }

    fn buffer_byte_index(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        what: &str,
    ) -> Result<usize, InterpreterError> {
        let count = self.buffer_byte_count(module, value, what)?;
        usize::try_from(count).map_err(|_| InterpreterError::RangeError {
            message: format!("{what} {count} exceeds host addressable size"),
        })
    }

    /// The buffer's backing store.
    pub(super) fn buffer_backing(
        &self,
        buffer: ObjectId,
    ) -> Result<&ArrayBufferBacking, InterpreterError> {
        self.heap
            .get(buffer.0 as usize)
            .and_then(|object| object.array_buffer.as_deref())
            .ok_or(InterpreterError::ObjectNotFound { id: buffer.0 })
    }

    /// Set the byte length of a resizable (growable) buffer: growth zero
    /// fills, and every registered view's cached lengths follow.
    pub(super) fn resize_buffer_bytes(
        &mut self,
        buffer: ObjectId,
        new_len: usize,
    ) -> Result<(), InterpreterError> {
        self.resize_buffer_bytes_with_label(buffer, new_len, &Label::Public)
    }

    pub(super) fn resize_buffer_bytes_with_label(
        &mut self,
        buffer: ObjectId,
        new_len: usize,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        if new_len as u64 > MAX_ARRAY_BUFFER_BYTE_LENGTH {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Array buffer allocation failed: byteLength {new_len} exceeds the per-buffer cap of {MAX_ARRAY_BUFFER_BYTE_LENGTH} bytes"
                ),
            });
        }
        let object = self
            .heap
            .get(buffer.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: buffer.0 })?;
        let old_len = self.buffer_backing(buffer)?.bytes.len();
        let previous = Self::estimate_heap_object_bytes(object);
        let next = previous
            .saturating_sub(old_len as u64)
            .saturating_add(new_len as u64);
        self.apply_memory_component_delta(previous, next)?;
        self.mutate_heap(|heap| {
            if let Some(object) = heap.get_mut(buffer.0 as usize) {
                if let Some(backing) = object.array_buffer.as_mut() {
                    backing.bytes.resize(new_len, 0);
                }
                object.properties.insert(
                    "byteLength".to_string(),
                    Value::Int(i64::try_from(new_len).unwrap_or(i64::MAX)),
                );
            }
        });
        if label != &Label::Public {
            self.join_binary_storage_label(buffer, label)?;
            self.join_object_mutation_label(buffer, label)?;
            let key = RuntimePropertyKey::String(JsString::from("byteLength"));
            let next_prop = self
                .own_stored_runtime_property_label(buffer, &key)
                .join(label);
            self.set_own_runtime_property_label(buffer, &key, &next_prop)?;
        }
        self.refresh_buffer_views(buffer)
    }

    /// ES2024 25.1.3.5 DetachArrayBuffer: the bytes are released, the byte
    /// length reads 0, and every view of the buffer goes out of bounds.
    pub(super) fn detach_array_buffer(&mut self, buffer: ObjectId) -> Result<(), InterpreterError> {
        self.detach_array_buffer_storage(buffer)?;
        self.refresh_buffer_views(buffer)
    }

    /// Operation-local candidate list proved complete after the final guest
    /// callback. The caller must not run guest code or collect between taking
    /// that snapshot and detaching. This shares the ordinary detacher's byte
    /// release, view refresh and accounting; only repeated discovery is absent.
    pub(super) fn detach_array_buffer_with_known_views(
        &mut self,
        buffer: ObjectId,
        candidates: impl Iterator<Item = ObjectId>,
    ) -> Result<(), InterpreterError> {
        debug_assert!(self.buffer_backing(buffer)?.max_byte_length.is_none());
        self.detach_array_buffer_storage(buffer)?;
        self.refresh_buffer_view_candidates(buffer, candidates)
    }

    fn detach_array_buffer_storage(&mut self, buffer: ObjectId) -> Result<(), InterpreterError> {
        let object = self
            .heap
            .get(buffer.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: buffer.0 })?;
        let old_len = self.buffer_backing(buffer)?.bytes.len();
        let previous = Self::estimate_heap_object_bytes(object);
        self.apply_memory_component_delta(previous, previous.saturating_sub(old_len as u64))?;
        self.mutate_heap(|heap| {
            if let Some(object) = heap.get_mut(buffer.0 as usize) {
                if let Some(backing) = object.array_buffer.as_mut() {
                    backing.bytes = Vec::new();
                    backing.detached = true;
                }
                object
                    .properties
                    .insert("byteLength".to_string(), Value::Int(0));
            }
        });
        Ok(())
    }

    /// Recompute the cached lengths of `buffer`'s views after it resized or
    /// was detached, and drop collected views from its registry.
    fn refresh_buffer_views(&mut self, buffer: ObjectId) -> Result<(), InterpreterError> {
        let backing = self.buffer_backing(buffer)?;
        if backing.max_byte_length.is_some() {
            return self.refresh_registered_buffer_views(buffer);
        }
        // Fixed-length buffers still need complete discovery: registration is
        // guaranteed only for resizable/growable buffers. Keep that fallback.
        let candidates: Vec<ObjectId> = self
            .heap
            .iter_live()
            .filter(|(_, object)| {
                object
                    .typed_array
                    .as_ref()
                    .is_some_and(|view| view.buffer == buffer)
                    || object
                        .data_view
                        .as_ref()
                        .is_some_and(|view| view.buffer == buffer)
            })
            .filter_map(|(index, _)| u32::try_from(index).ok().map(ObjectId))
            .collect();
        self.refresh_buffer_view_candidates(buffer, candidates.into_iter())
    }

    fn refresh_buffer_view_candidates(
        &mut self,
        buffer: ObjectId,
        candidates: impl Iterator<Item = ObjectId>,
    ) -> Result<(), InterpreterError> {
        let backing = self.buffer_backing(buffer)?;
        let (buffer_len, detached) = (backing.bytes.len(), backing.detached);
        let registered = backing.max_byte_length.is_some();
        // Fixed buffers have no registry to rewrite. Do not allocate a second
        // list merely to discard it after refreshing their known candidates.
        let mut live = if registered {
            Vec::with_capacity(candidates.size_hint().0)
        } else {
            Vec::new()
        };
        let buffer_label = self.binary_storage_label(buffer).join(
            self.object_mutation_labels
                .get(&buffer)
                .unwrap_or(&Label::Public),
        );
        for view_id in candidates {
            // A DataView's dropped or restored slots change its estimate.
            let sizes = self.mutate_heap(|heap| {
                let object = heap.get_mut(view_id.0 as usize)?;
                let before = Self::estimate_heap_object_bytes(object);
                refresh_view_object(object, buffer, buffer_len, detached)
                    .then(|| (before, Self::estimate_heap_object_bytes(object)))
            });
            if let Some((before, after)) = sizes {
                if before != after {
                    self.apply_memory_component_delta(before, after)?;
                }
                if buffer_label != Label::Public {
                    self.join_object_mutation_label(view_id, &buffer_label)?;
                    if self
                        .heap
                        .get(view_id.0 as usize)
                        .is_some_and(|object| object.typed_array.is_some())
                    {
                        // TypedArray accessors observe the view and backing
                        // labels directly. A shadowing property was untouched.
                        continue;
                    }
                    for prop_name in ["length", "byteLength", "byteOffset"] {
                        let key = RuntimePropertyKey::String(JsString::from(prop_name));
                        if self
                            .heap
                            .get(view_id.0 as usize)
                            .is_some_and(|object| object.contains_own_runtime_property(&key))
                        {
                            let next_prop = self
                                .own_stored_runtime_property_label(view_id, &key)
                                .join(&buffer_label);
                            self.set_own_runtime_property_label(view_id, &key, &next_prop)?;
                        }
                    }
                }
                if registered {
                    live.push(view_id);
                }
            }
        }
        if registered && live.len() != self.buffer_backing(buffer)?.views.len() {
            self.set_buffer_view_registry(buffer, live)?;
        }
        Ok(())
    }

    /// Replace a buffer's registered views, charging the registry's bytes.
    fn set_buffer_view_registry(
        &mut self,
        buffer: ObjectId,
        views: Vec<ObjectId>,
    ) -> Result<(), InterpreterError> {
        let object = self
            .heap
            .get(buffer.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: buffer.0 })?;
        let previous = Self::estimate_heap_object_bytes(object);
        let old_count = self.buffer_backing(buffer)?.views.len();
        let entry = std::mem::size_of::<ObjectId>() as u64;
        let next = previous
            .saturating_sub(old_count as u64 * entry)
            .saturating_add(views.len() as u64 * entry);
        self.apply_memory_component_delta(previous, next)?;
        self.mutate_heap(|heap| {
            if let Some(backing) = heap
                .get_mut(buffer.0 as usize)
                .and_then(|object| object.array_buffer.as_deref_mut())
            {
                backing.views = views;
            }
        });
        Ok(())
    }

    /// A new view over a resizable buffer: record its bounds and register it
    /// on the buffer so resizes refresh it. A view over a fixed-length
    /// buffer is left alone.
    pub(super) fn register_buffer_view(
        &mut self,
        view_id: ObjectId,
        bounds: Option<ViewBounds>,
    ) -> Result<(), InterpreterError> {
        let Some(bounds) = bounds else {
            return Ok(());
        };
        let buffer = self.mutate_heap(|heap| {
            let object = heap.get_mut(view_id.0 as usize)?;
            if let Some(view) = object.typed_array.as_mut() {
                view.bounds = Some(bounds);
                Some(view.buffer)
            } else if let Some(view) = object.data_view.as_mut() {
                view.bounds = Some(bounds);
                Some(view.buffer)
            } else {
                None
            }
        });
        let Some(buffer) = buffer else {
            return Ok(());
        };
        let object = self
            .heap
            .get(buffer.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: buffer.0 })?;
        let previous = Self::estimate_heap_object_bytes(object);
        let entry = std::mem::size_of::<ObjectId>() as u64;
        self.apply_memory_component_delta(previous, previous.saturating_add(entry))?;
        self.mutate_heap(|heap| {
            if let Some(backing) = heap
                .get_mut(buffer.0 as usize)
                .and_then(|object| object.array_buffer.as_deref_mut())
            {
                backing.views.push(view_id);
            }
        });
        Ok(())
    }

    /// The bounds a new view over `buffer` takes: `None` over a fixed-length
    /// buffer, otherwise its fixed length (`None`: length-tracking).
    pub(super) fn new_view_bounds(
        &self,
        buffer: ObjectId,
        fixed_length: Option<usize>,
    ) -> Result<Option<ViewBounds>, InterpreterError> {
        Ok(self
            .buffer_backing(buffer)?
            .max_byte_length
            .map(|_| ViewBounds {
                fixed_length,
                out_of_bounds: false,
            }))
    }

    /// Whether the buffer is resizable (growable) and whether it is detached.
    pub(super) fn buffer_resizability(
        &self,
        buffer: ObjectId,
    ) -> Result<(bool, bool), InterpreterError> {
        let backing = self.buffer_backing(buffer)?;
        Ok((backing.max_byte_length.is_some(), backing.detached))
    }

    /// `ArrayBuffer.prototype.resize`, `transfer` and `transferToFixedLength`
    /// (ES2024 25.1.6.6, 25.1.6.8, 25.1.6.9).
    pub(super) fn array_buffer_method(
        &mut self,
        module: &Ir3Module,
        method: &str,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let buffer = self.plain_buffer_receiver(&receiver, false, method)?;
        let argument = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let prior_pending = self.take_pending_hostcall_result_label();
        let mut op_label = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            op_label = op_label.join(exec_ctx);
        }
        let byte_length_key = RuntimePropertyKey::String(JsString::from("byteLength"));
        let mut error_observed = op_label
            .join(&self.stream_state_label(buffer))
            .join(&self.binary_storage_label(buffer))
            .join(&self.own_stored_runtime_property_label(buffer, &byte_length_key));
        let outcome: Result<Value, InterpreterError> = (|| {
            if method == "resize" {
                let Some(max) = self.buffer_backing(buffer)?.max_byte_length else {
                    return Err(InterpreterError::TypeError {
                        expected: "a resizable ArrayBuffer for ArrayBuffer.prototype.resize"
                            .to_string(),
                        got: "a fixed-length ArrayBuffer".to_string(),
                    });
                };
                self.clear_pending_hostcall_result_label();
                let new_len = self.buffer_byte_index(Some(module), argument, RESIZE_LENGTH)?;
                if let Some(coerce_label) = self.take_pending_hostcall_result_label() {
                    op_label = op_label.join(&coerce_label);
                    error_observed = error_observed.join(&coerce_label);
                }
                if self.buffer_backing(buffer)?.detached {
                    return Err(InterpreterError::TypeError {
                        expected: "an attached ArrayBuffer for ArrayBuffer.prototype.resize"
                            .to_string(),
                        got: "a detached ArrayBuffer".to_string(),
                    });
                }
                if new_len > max {
                    return Err(InterpreterError::RangeError {
                        message: "ArrayBuffer.prototype.resize: Invalid length parameter"
                            .to_string(),
                    });
                }
                self.resize_buffer_bytes_with_label(buffer, new_len, &op_label)?;
                return Ok(Value::Undefined);
            }

            // ES2024 25.1.3.3 ArrayBufferCopyAndDetach.
            self.clear_pending_hostcall_result_label();
            let new_len = if matches!(argument, Value::Undefined) {
                self.buffer_backing(buffer)?.bytes.len()
            } else {
                self.buffer_byte_index(Some(module), argument, "newLength")?
            };
            if let Some(coerce_label) = self.take_pending_hostcall_result_label() {
                op_label = op_label.join(&coerce_label);
                error_observed = error_observed.join(&coerce_label);
            }
            let backing = self.buffer_backing(buffer)?;
            if backing.detached {
                return Err(InterpreterError::TypeError {
                    expected: format!("an attached ArrayBuffer for ArrayBuffer.prototype.{method}"),
                    got: "a detached ArrayBuffer".to_string(),
                });
            }
            let max_byte_length = if method == "transfer" {
                backing.max_byte_length
            } else {
                None
            };
            if let Some(max) = max_byte_length
                && new_len > max
            {
                return Err(InterpreterError::RangeError {
                    message: "Invalid array buffer length".to_string(),
                });
            }
            if new_len as u64 > MAX_ARRAY_BUFFER_BYTE_LENGTH {
                return Err(InterpreterError::RangeError {
                    message: format!(
                        "Array buffer allocation failed: byteLength {new_len} exceeds the per-buffer cap of {MAX_ARRAY_BUFFER_BYTE_LENGTH} bytes"
                    ),
                });
            }
            let source_label = self
                .stream_state_label(buffer)
                .join(&self.binary_storage_label(buffer))
                .join(&self.own_stored_runtime_property_label(buffer, &byte_length_key))
                .join(&op_label);
            error_observed = error_observed.join(&source_label);
            if op_label != Label::Public {
                self.join_binary_storage_label(buffer, &op_label)?;
                self.join_object_mutation_label(buffer, &op_label)?;
                let next_src_prop = self
                    .own_stored_runtime_property_label(buffer, &byte_length_key)
                    .join(&op_label);
                self.set_own_runtime_property_label(buffer, &byte_length_key, &next_src_prop)?;
            }
            let created =
                self.array_buffer_copy_and_detach_storage(buffer, new_len, max_byte_length)?;
            if source_label != Label::Public {
                self.join_binary_storage_label(created, &source_label)?;
                self.join_object_mutation_label(created, &source_label)?;
                self.set_own_runtime_property_label(created, &byte_length_key, &source_label)?;
                self.join_into_pending_hostcall_result_label(Some(source_label))?;
            }
            Ok(Value::Object(created))
        })();
        let restored_base = if outcome.is_ok() {
            op_label
        } else {
            error_observed
        };
        let restored = match prior_pending {
            Some(prev) => prev.join(&restored_base),
            None => restored_base,
        };
        if restored != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(restored))?;
            self.observe_scoped_callback_result()?;
        } else if outcome.is_err() && self.pending_hostcall_result_label.is_some() {
            self.observe_scoped_callback_result()?;
        }
        outcome
    }

    /// ES2024 25.2.5.3 SharedArrayBuffer.prototype.grow(newLength).
    pub(super) fn shared_array_buffer_grow(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let buffer = self.plain_buffer_receiver(&receiver, true, "grow")?;
        let prior_pending = self.take_pending_hostcall_result_label();
        let mut op_label = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            op_label = op_label.join(exec_ctx);
        }
        let byte_length_key = RuntimePropertyKey::String(JsString::from("byteLength"));
        let mut error_observed = op_label
            .join(&self.stream_state_label(buffer))
            .join(&self.binary_storage_label(buffer))
            .join(&self.own_stored_runtime_property_label(buffer, &byte_length_key));
        let argument = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let outcome: Result<Value, InterpreterError> = (|| {
            let Some(max) = self.buffer_backing(buffer)?.max_byte_length else {
                return Err(InterpreterError::TypeError {
                    expected: "a growable SharedArrayBuffer for SharedArrayBuffer.prototype.grow"
                        .to_string(),
                    got: "a fixed-length SharedArrayBuffer".to_string(),
                });
            };
            self.clear_pending_hostcall_result_label();
            let new_len = self.buffer_byte_index(Some(module), argument, GROW_LENGTH)?;
            if let Some(coerce_label) = self.take_pending_hostcall_result_label() {
                op_label = op_label.join(&coerce_label);
                error_observed = error_observed.join(&coerce_label);
            }
            let current = self.buffer_backing(buffer)?.bytes.len();
            if new_len < current || new_len > max {
                return Err(InterpreterError::RangeError {
                    message: "SharedArrayBuffer.prototype.grow: Invalid length parameter"
                        .to_string(),
                });
            }
            self.resize_buffer_bytes_with_label(buffer, new_len, &op_label)?;
            Ok(Value::Undefined)
        })();
        let restored_base = if outcome.is_ok() {
            op_label
        } else {
            error_observed
        };
        let restored = match prior_pending {
            Some(prev) => prev.join(&restored_base),
            None => restored_base,
        };
        if restored != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(restored))?;
            self.observe_scoped_callback_result()?;
        } else if outcome.is_err() && self.pending_hostcall_result_label.is_some() {
            self.observe_scoped_callback_result()?;
        }
        outcome
    }

    /// ES2024 23.2.4.4 ValidateTypedArray's out-of-bounds step: a TypeError
    /// for a typed array whose buffer shrank below it or was detached.
    pub(super) fn reject_out_of_bounds_typed_array(
        view: &TypedArrayView,
        method: &str,
    ) -> Result<(), InterpreterError> {
        if view.bounds.is_some_and(|bounds| bounds.out_of_bounds) {
            return Err(InterpreterError::TypeError {
                expected: format!("an in-bounds typed array for %TypedArray%.prototype.{method}"),
                got: format!("an out-of-bounds or detached {}", view.kind.type_name()),
            });
        }
        Ok(())
    }

    /// ES2024 25.3.1.3 IsViewOutOfBounds checks in the DataView accessors and
    /// get/set methods.
    pub(super) fn reject_out_of_bounds_data_view(
        view: &DataViewView,
        method: &str,
    ) -> Result<(), InterpreterError> {
        if view.bounds.is_some_and(|bounds| bounds.out_of_bounds) {
            return Err(InterpreterError::TypeError {
                expected: format!("an in-bounds DataView for DataView.prototype.{method}"),
                got: "an out-of-bounds or detached DataView".to_string(),
            });
        }
        Ok(())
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
    fn array_buffer_allocation_limits_follow_prototype_and_options() {
        run_buffer_order_script(
            r#"
            const huge = 7 * 1125899906842624;
            function check(C) {
                let log = '';
                const target = Object.defineProperty(function() {}.bind(null), 'prototype', {
                    get() { log += 'p'; throw new Error('prototype'); }
                });
                function attempt(n, options) {
                    log = '';
                    const length = { valueOf() { log += 'l'; return n; } };
                    try { Reflect.construct(C, [length, options], target); }
                    catch (e) { return log + ':' + e.name; }
                    return 'unexpected success';
                }
                const large = { get maxByteLength() {
                    log += 'm';
                    return { valueOf() { log += 'c'; return huge; } };
                }};
                const fail = { get maxByteLength() { log += 'm'; throw new TypeError('max'); } };
                const small = { get maxByteLength() { log += 'm'; return 1; } };
                if (attempt(huge) !== 'lp:Error' ||
                    attempt(huge, large) !== 'lmcp:Error' ||
                    attempt(0, large) !== 'lmcp:Error' ||
                    attempt(huge, fail) !== 'lm:TypeError' ||
                    attempt(huge, small) !== 'lm:RangeError' ||
                    attempt(-1, large) !== 'l:RangeError' ||
                    attempt(1, { maxByteLength: -1 }) !== 'l:RangeError') return false;
                try { new C(huge); return false; }
                catch (e) { if (e.name !== 'RangeError') return false; }
                try { new C(0, { maxByteLength: huge }); return false; }
                catch (e) { return e.name === 'RangeError'; }
            }
            check(ArrayBuffer) && check(SharedArrayBuffer);
            "#,
        );
    }

    #[test]
    fn get_function_realm_revoked_proxy_and_array_buffer_validation_order() {
        let source = r#"
            // 1. Proxy get trap revokes and returns undefined -> GetFunctionRealm throws TypeError.
            const h1 = Proxy.revocable(function() {}, { get() { h1.revoke(); } });
            let r1 = 'no-throw';
            try { new h1.proxy(); } catch (e) { r1 = e.name; }

            // 2. Proxy get trap revokes but returns an Object -> GetFunctionRealm NOT called.
            const custom = { tag: 42 };
            const h2 = Proxy.revocable(function() {}, { get() { h2.revoke(); return custom; } });
            const r2 = Object.getPrototypeOf(new h2.proxy()) === custom;

            // 3. Builtin constructor Reflect.construct(Array, [], revoked-on-get proxy) -> TypeError.
            const h3 = Proxy.revocable(function() {}, { get() { h3.revoke(); return 123; } });
            let r3 = 'no-throw';
            try { Reflect.construct(Array, [], h3.proxy); } catch (e) { r3 = e.name; }

            // 4. Bound function over revoked proxy as newTarget -> GetFunctionRealm unwraps BoundFunction -> TypeError.
            const h3b = Proxy.revocable(function() {}, {});
            const b3b = h3b.proxy.bind(null);
            h3b.revoke();
            let r3b = 'no-throw';
            try { Reflect.construct(function() {}, [], b3b); } catch (e) { r3b = e.name; }

            // 5. ArrayBuffer and SharedArrayBuffer validate byteLength <= maxByteLength BEFORE reading newTarget.prototype.
            let r4 = 'no-throw';
            let r4s = 'no-throw';
            const nt = Object.defineProperty(function(){}.bind(null), 'prototype', {
                get() { throw new Error('proto-getter'); }
            });
            try { Reflect.construct(ArrayBuffer, [10, { maxByteLength: 0 }], nt); }
            catch (e) { r4 = e.name; }
            try { Reflect.construct(SharedArrayBuffer, [10, { maxByteLength: 0 }], nt); }
            catch (e) { r4s = e.name; }

            // 6. Valid resizable ArrayBuffer reads args once and is reentrant-safe across prototype getter.
            const customAbProto = Object.create(ArrayBuffer.prototype);
            let getterCalls = 0, lenCalls = 0, maxCalls = 0;
            const nt2 = Object.defineProperty(function(){}.bind(null), 'prototype', {
                get() { getterCalls++; new ArrayBuffer(2); return customAbProto; }
            });
            const ab = Reflect.construct(
                ArrayBuffer,
                [{ valueOf() { lenCalls++; return 8; } }, { get maxByteLength() { maxCalls++; return 16; } }],
                nt2
            );

            r1 === 'TypeError' && r2 && r3 === 'TypeError' && r3b === 'TypeError' &&
                r4 === 'RangeError' && r4s === 'RangeError' &&
                Object.getPrototypeOf(ab) === customAbProto &&
                ab.byteLength === 8 && ab.maxByteLength === 16 &&
                getterCalls === 1 && lenCalls === 1 && maxCalls === 1;
        "#;
        run_buffer_order_script(source);
    }

    fn run_buffer_order_script(source: &str) {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "ab-order-and-realm.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "ab-order-and-realm.js"),
            &LoweringContext::new("ab-realm-trace", "ab-realm-decision", "ab-realm-policy"),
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
        let mut interp = InterpreterCore::new(config, "ab-order-and-realm");
        let result = interp.execute(&module).expect("execute");
        assert_eq!(result.value, Value::Bool(true));
    }
}
