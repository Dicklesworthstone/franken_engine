//! HTML `structuredClone(value)` (bd-9vouw.96).
//!
//! StructuredSerialize and StructuredDeserialize done as one walk: a memory
//! map from source objects to their clones keeps shared references shared
//! and cycles closed. Supported, as in Node:
//! - primitives, including -0, NaN and BigInt;
//! - plain objects and arrays: own enumerable string-keyed properties, read
//!   with [[Get]] (getters run), become data properties; the prototype is
//!   not kept, so a class instance clones to a plain object, and holes stay
//!   holes;
//! - Boolean/Number/String/BigInt wrapper objects;
//! - Date, RegExp (`lastIndex` restarts at 0), Map, Set;
//! - ArrayBuffer (bytes copied), typed arrays and DataView over a cloned
//!   buffer (a Node Buffer clones to a plain Uint8Array);
//! - Blob and File: exact immutable bytes, MIME type, and authenticated File
//!   metadata, without invoking public constructors or metadata getters;
//! - Error objects: the standard constructor named by `name` (else Error),
//!   an own `message`, `stack` and `cause`.
//!
//! Functions, symbols, Promises, WeakMap/WeakSet, generators, iterators,
//! proxies and other engine objects throw a DOMException named DataCloneError
//! with Node's message. `options.transfer`
//! accepts iterable lists of ArrayBuffers. Validation precedes the graph
//! walk; bytes are read after its getters finish, and sources are detached
//! only after successful serialization and result preparation.
//!
//! The walk keeps its own task stack instead of recursing natively, so
//! nesting depth is bounded by the instruction and memory budgets, not by the
//! Rust stack. Each object's properties are read in the HTML algorithm's
//! depth-first order: a property's value is cloned completely before the next
//! property is read, so getters run in Node's order.

use super::*;

mod buffer_copy;
mod transfer;

/// Error constructors a cloned error keeps (HTML serializable errors).
const SERIALIZABLE_ERROR_NAMES: [&str; 7] = [
    "Error",
    "EvalError",
    "RangeError",
    "ReferenceError",
    "SyntaxError",
    "TypeError",
    "URIError",
];

struct CloneState {
    /// Source object -> its clone, so identity and cycles survive.
    memory: BTreeMap<ObjectId, ObjectId>,
    /// Source buffers whose bytes remain live until the transfer phase.
    transfer_sources: BTreeSet<ObjectId>,
    /// Join of every object and property label read, carried to the result.
    label: Label,
    /// Live snapshot/binary-copy charges and conservative memo-entry charges.
    /// The shared native scratch counter survives reentrant accounting syncs.
    charged: u64,
}

impl CloneState {
    fn reserve(&mut self, core: &mut InterpreterCore, bytes: u64) -> Result<(), InterpreterError> {
        let total = self
            .charged
            .checked_add(bytes)
            .ok_or_else(|| core.memory_budget_error(u64::MAX, core.heap_object_count_u32()))?;
        core.json_reserve_temporary(bytes)?;
        self.charged = total;
        Ok(())
    }

    fn release(&mut self, core: &mut InterpreterCore, bytes: u64) {
        debug_assert!(bytes <= self.charged);
        core.json_release_temporary(bytes);
        self.charged = self.charged.saturating_sub(bytes);
    }
}

/// A traversal snapshot owns its scratch charge until its last entry is used.
struct CloneSnapshot<T> {
    values: Vec<T>,
    charged: u64,
}

// Use the existing reachable-walk estimate for a BTree node, not a new quota.
const CLONE_MEMO_ENTRY_BYTES: u64 = 64;

/// One step of the walk. `Clone` pushes exactly one value onto the results
/// stack; the steps after it pop what they need.
enum CloneTask {
    Clone(Value),
    /// Copy own enumerable string-keyed properties of `source`, from `next`.
    Properties {
        source: ObjectId,
        target: ObjectId,
        keys: CloneSnapshot<Value>,
        next: usize,
    },
    /// Pop a cloned value and define it on `target`.
    Define {
        target: ObjectId,
        key: RuntimePropertyKey,
        label: Label,
    },
    MapEntries {
        target: ObjectId,
        entries: CloneSnapshot<(Value, Value)>,
        next: usize,
    },
    /// Pop a cloned value, then its cloned key, into the Map.
    MapSet {
        target: ObjectId,
    },
    SetValues {
        target: ObjectId,
        values: CloneSnapshot<(Value, Value)>,
        next: usize,
    },
    SetAdd {
        target: ObjectId,
    },
    /// Pop the cloned buffer and make the clone of view `source` over it.
    View {
        source: ObjectId,
    },
    /// Pop a cloned `cause` and define it on the error clone.
    Cause {
        target: ObjectId,
        label: Label,
    },
}

impl InterpreterCore {
    pub(super) fn structured_clone_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if args.count == 0 {
            return Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_MISSING_ARGS",
                // Node's text: the name it puts between the quotes is a sentence.
                "The \"The value argument must be specified\" argument must be specified"
                    .to_string(),
            ));
        }
        let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let options = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let mut initial_label = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            initial_label = initial_label.join(exec_ctx);
        }
        let mut state = CloneState {
            memory: BTreeMap::new(),
            transfer_sources: BTreeSet::new(),
            label: initial_label,
            charged: 0,
        };
        let mut outcome = self.structured_clone_with_transfer(module, value, options, &mut state);
        if matches!(outcome, Err(InterpreterError::UncaughtException { .. }))
            && let Err(error) = self.join_pending_exception_label(&state.label)
        {
            outcome = Err(error);
        }
        // Tasks and their snapshots have dropped on either return path. Drop
        // memo nodes too before releasing this invocation's remaining charge;
        // a caller's reentrant scratch reservation must remain untouched.
        state.memory.clear();
        state.transfer_sources.clear();
        self.json_release_temporary(state.charged);
        outcome
    }

    fn structured_clone_walk(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        state: &mut CloneState,
    ) -> Result<Value, InterpreterError> {
        let context_label = state.label.clone();
        let mut tasks = vec![CloneTask::Clone(value)];
        let mut results: Vec<Value> = Vec::new();
        while let Some(task) = tasks.pop() {
            // Every edge costs work, including primitive values and references
            // already in memory. A large Map/Set must not hide an unbounded
            // native loop behind a single guest instruction. This shared check
            // also observes host cancellation; neither refusal becomes a guest
            // DataCloneError.
            self.json_charge_work()?;
            match task {
                CloneTask::Clone(value) => {
                    let clone = self.structured_clone_step(
                        module,
                        value,
                        &context_label,
                        state,
                        &mut tasks,
                    )?;
                    if let Some(clone) = clone {
                        results.push(clone);
                    }
                }
                CloneTask::Properties {
                    source,
                    target,
                    keys,
                    next,
                } => {
                    let Some(key_value) = keys.values.get(next).cloned() else {
                        let charged = keys.charged;
                        drop(keys);
                        state.release(self, charged);
                        continue;
                    };
                    tasks.push(CloneTask::Properties {
                        source,
                        target,
                        keys,
                        next: next + 1,
                    });
                    self.charge_property_copy_work()?;
                    let key = self.executable_property_key_from_value(&key_value);
                    // EnumerableOwnProperties is snapshotted before any value
                    // getter runs. Later deletion skips the key, but changing
                    // enumerability must not change that snapshot. Do not read
                    // an inherited replacement for a deleted own property.
                    let present = self
                        .heap
                        .get(source.0 as usize)
                        .ok_or(InterpreterError::ObjectNotFound { id: source.0 })?
                        .own_runtime_property_value(&key)
                        .is_some();
                    if !present {
                        continue;
                    }
                    if let Some(prior) = self.take_pending_hostcall_result_label() {
                        state.label = state.label.join(&prior);
                    }
                    let mut label = self
                        .runtime_property_label(source, &key)
                        .join(&context_label);
                    let value = self.proxy_aware_get_runtime_property(
                        module,
                        source,
                        &key,
                        Value::Object(source),
                        0,
                    )?;
                    if let Some(getter_label) = self.take_pending_hostcall_result_label() {
                        label = label.join(&getter_label);
                    }
                    state.label = state.label.join(&label);
                    tasks.push(CloneTask::Define { target, key, label });
                    tasks.push(CloneTask::Clone(value));
                }
                CloneTask::Define { target, key, label } => {
                    let value = Self::structured_clone_pop(&mut results)?;
                    self.copy_data_property_write(module, target, key, value, false, label)?;
                }
                CloneTask::MapEntries {
                    target,
                    entries,
                    next,
                } => {
                    let Some((key, value)) = entries.values.get(next).cloned() else {
                        let charged = entries.charged;
                        drop(entries);
                        state.release(self, charged);
                        continue;
                    };
                    tasks.push(CloneTask::MapEntries {
                        target,
                        entries,
                        next: next + 1,
                    });
                    tasks.push(CloneTask::MapSet { target });
                    tasks.push(CloneTask::Clone(value));
                    tasks.push(CloneTask::Clone(key));
                }
                CloneTask::MapSet { target } => {
                    let value = Self::structured_clone_pop(&mut results)?;
                    let key = Self::structured_clone_pop(&mut results)?;
                    self.map_collection_set(target, key, value)?;
                }
                CloneTask::SetValues {
                    target,
                    values,
                    next,
                } => {
                    let Some((_, value)) = values.values.get(next).cloned() else {
                        let charged = values.charged;
                        drop(values);
                        state.release(self, charged);
                        continue;
                    };
                    tasks.push(CloneTask::SetValues {
                        target,
                        values,
                        next: next + 1,
                    });
                    tasks.push(CloneTask::SetAdd { target });
                    tasks.push(CloneTask::Clone(value));
                }
                CloneTask::SetAdd { target } => {
                    let value = Self::structured_clone_pop(&mut results)?;
                    self.set_collection_add(target, value)?;
                }
                CloneTask::View { source } => {
                    let Value::Object(buffer) = Self::structured_clone_pop(&mut results)? else {
                        return Err(InterpreterError::InternalError {
                            details: "cloned view buffer is not an object".to_string(),
                        });
                    };
                    let source_buffer = self
                        .heap
                        .get(source.0 as usize)
                        .and_then(|object| {
                            object
                                .typed_array
                                .as_ref()
                                .map(|view| view.buffer)
                                .or_else(|| object.data_view.as_ref().map(|view| view.buffer))
                        })
                        .ok_or(InterpreterError::ObjectNotFound { id: source.0 })?;
                    if state.transfer_sources.contains(&source_buffer) {
                        // A preceding getter may have grown a transferred RAB
                        // before this view was reached. Ordinary copied buffers
                        // retain their earlier snapshot instead.
                        let length = self.buffer_backing(source_buffer)?.bytes.len();
                        if self.buffer_backing(buffer)?.bytes.len() != length {
                            let buf_label =
                                self.binary_storage_label(source_buffer).join(&state.label);
                            self.resize_buffer_bytes_with_label(buffer, length, &buf_label)?;
                        }
                    }
                    let source_view_label = self
                        .structured_clone_object_label(source)
                        .join(&self.binary_storage_label(buffer))
                        .join(&context_label);
                    let object = self
                        .heap
                        .get(source.0 as usize)
                        .ok_or(InterpreterError::ObjectNotFound { id: source.0 })?;
                    let (clone, bounds) = match (
                        object.typed_array.as_deref().cloned(),
                        object.data_view.as_deref().cloned(),
                    ) {
                        (Some(view), _) => (
                            self.alloc_typed_array_view_object(
                                view.kind,
                                buffer,
                                view.byte_offset,
                                view.byte_length,
                                view.length,
                            )?,
                            view.bounds,
                        ),
                        (None, Some(view)) => (
                            self.alloc_data_view_object(
                                buffer,
                                view.byte_offset,
                                view.byte_length,
                            )?,
                            view.bounds,
                        ),
                        (None, None) => {
                            return Err(InterpreterError::InternalError {
                                details: "cloned view source is not a view".to_string(),
                            });
                        }
                    };
                    self.register_buffer_view(clone, bounds)?;
                    if source_view_label != Label::Public {
                        self.join_object_mutation_label(clone, &source_view_label)?;
                        for prop_name in ["length", "byteLength", "byteOffset"] {
                            let key = RuntimePropertyKey::String(JsString::from(prop_name));
                            if self
                                .heap
                                .get(clone.0 as usize)
                                .is_some_and(|object| object.contains_own_runtime_property(&key))
                            {
                                self.set_own_runtime_property_label(
                                    clone,
                                    &key,
                                    &source_view_label,
                                )?;
                            }
                        }
                    }
                    state.memory.insert(source, clone);
                    results.push(Value::Object(clone));
                }
                CloneTask::Cause { target, label } => {
                    let cause = Self::structured_clone_pop(&mut results)?;
                    let cause_key = RuntimePropertyKey::String(JsString::from("cause"));
                    self.set_object_property(target, "cause".to_string(), cause)?;
                    self.set_own_property_attributes(
                        target,
                        &cause_key,
                        NON_ENUMERABLE_DATA_ATTRIBUTES,
                    )?;
                    if label != Label::Public {
                        self.set_own_runtime_property_label(target, &cause_key, &label)?;
                    }
                }
            }
        }
        match (results.pop(), results.is_empty()) {
            (Some(clone), true) => Ok(clone),
            _ => Err(InterpreterError::InternalError {
                details: "structuredClone walk left an unbalanced result stack".to_string(),
            }),
        }
    }

    fn structured_clone_pop(results: &mut Vec<Value>) -> Result<Value, InterpreterError> {
        results
            .pop()
            .ok_or_else(|| InterpreterError::InternalError {
                details: "structuredClone walk popped an empty result stack".to_string(),
            })
    }

    /// Clone one value: a primitive or a remembered object directly, a leaf
    /// object (Date, RegExp, wrapper, ArrayBuffer) at once, a container as an
    /// empty shell whose contents `tasks` fills next. Returns `None` only for
    /// a view, whose `View` task pushes the clone once its buffer is cloned.
    fn structured_clone_step(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        context_label: &Label,
        state: &mut CloneState,
        tasks: &mut Vec<CloneTask>,
    ) -> Result<Option<Value>, InterpreterError> {
        let id = match &value {
            Value::Undefined
            | Value::Null
            | Value::Bool(_)
            | Value::Int(_)
            | Value::Float(_)
            | Value::Str(_)
            | Value::BigInt(_) => return Ok(Some(value)),
            // Only a property's stored accessor pair has this shape; reads
            // through [[Get]] never return it.
            Value::Accessor { .. } => return Ok(Some(Value::Undefined)),
            Value::Object(id) => *id,
            Value::Symbol(symbol) => {
                let text = self.symbol_display_string(*symbol);
                return Err(self.throw_data_clone_error(&text, &state.label));
            }
            Value::Promise(_) | Value::AsyncFunctionObject(_) => {
                return Err(self.throw_data_clone_error("#<Promise>", &state.label));
            }
            Value::Generator(_) => {
                return Err(self.throw_data_clone_error("[object Generator]", &state.label));
            }
            Value::AsyncGeneratorObject(_) => {
                return Err(self.throw_data_clone_error("[object AsyncGenerator]", &state.label));
            }
            Value::Iterator(handle) => {
                let tag = match self.iterator_intrinsic_prototype_name(*handle) {
                    MAP_ITERATOR_PROTOTYPE => "[object Map Iterator]",
                    SET_ITERATOR_PROTOTYPE => "[object Set Iterator]",
                    STRING_ITERATOR_PROTOTYPE => "[object String Iterator]",
                    _ => "[object Array Iterator]",
                };
                return Err(self.throw_data_clone_error(tag, &state.label));
            }
            Value::Function(_)
            | Value::Closure(_)
            | Value::GeneratorFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncGeneratorFunction(_)
            | Value::BuiltinFunction(_) => {
                let text = self.function_native_source_text(module, &value);
                return Err(self.throw_data_clone_error(&text, &state.label));
            }
        };
        if let Some(clone) = state.memory.get(&id) {
            return Ok(Some(Value::Object(*clone)));
        }
        self.charge_property_copy_work()?;
        if self.proxy_record(id)?.is_some() {
            return Err(self.throw_data_clone_error("#<Object>", &state.label));
        }
        let object_label = self.structured_clone_object_label(id);
        state.label = state.label.join(&object_label);
        state.reserve(self, CLONE_MEMO_ENTRY_BYTES)?;
        let object = self
            .heap
            .get(id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?;
        let is_array = object.is_array;
        // HTML serializes an array's length before traversing its properties.
        // A getter may grow or shrink the source, but not the clone's shape.
        let array_length = if is_array {
            object.properties.get("length").cloned()
        } else {
            None
        };
        let view_buffer = object
            .typed_array
            .as_ref()
            .map(|view| view.buffer)
            .or_else(|| object.data_view.as_ref().map(|view| view.buffer));
        let array_buffer = object.array_buffer.is_some();
        let data_view = object.data_view.is_some();
        let detached = self
            .heap
            .get(view_buffer.unwrap_or(id).0 as usize)
            .and_then(|object| object.array_buffer.as_ref())
            .is_some_and(|backing| backing.detached);
        let out_of_bounds = object
            .typed_array
            .as_ref()
            .and_then(|view| view.bounds)
            .or_else(|| object.data_view.as_ref().and_then(|view| view.bounds))
            .is_some_and(|bounds| bounds.out_of_bounds);
        let max_byte_length = object
            .array_buffer
            .as_ref()
            .and_then(|backing| backing.max_byte_length);
        let primitive = object.primitive_value().cloned();
        let blob = object.blob().is_some();

        if detached || out_of_bounds {
            let what = if detached {
                "An ArrayBuffer is detached and"
            } else if data_view {
                "#<DataView>"
            } else {
                "[object Object]"
            };
            return Err(self.throw_data_clone_error(what, &state.label));
        }

        let item_label = object_label.join(context_label);
        if matches!(
            self.crypto_objects.get(&id),
            Some(CryptoObjectState::WebCryptoKey { .. })
        ) {
            let clone = self.clone_web_crypto_key(id, &item_label)?;
            state.memory.insert(id, clone);
            return Ok(Some(Value::Object(clone)));
        }
        if let Some(clone) = self.clone_key_object(id, &item_label)? {
            state.memory.insert(id, clone);
            return Ok(Some(Value::Object(clone)));
        }
        if blob {
            let clone = self.structured_clone_blob(module, id, &item_label, state)?;
            state.memory.insert(id, clone);
            return Ok(Some(Value::Object(clone)));
        }
        if let Some(primitive) = primitive {
            if matches!(primitive, Value::Symbol(_)) {
                return Err(self.throw_data_clone_error("[object Symbol]", &state.label));
            }
            let clone = self.alloc_primitive_wrapper(primitive)?;
            if item_label != Label::Public {
                self.join_object_mutation_label(clone, &item_label)?;
            }
            state.memory.insert(id, clone);
            return Ok(Some(Value::Object(clone)));
        }
        if let Some(buffer) = view_buffer {
            tasks.push(CloneTask::View { source: id });
            tasks.push(CloneTask::Clone(Value::Object(buffer)));
            return Ok(None);
        }
        if array_buffer {
            let clone = self.structured_clone_array_buffer(id, max_byte_length)?;
            if item_label != Label::Public {
                self.join_binary_storage_label(clone, &item_label)?;
                self.join_object_mutation_label(clone, &item_label)?;
                let byte_length_key = RuntimePropertyKey::String(JsString::from("byteLength"));
                if self
                    .heap
                    .get(clone.0 as usize)
                    .is_some_and(|object| object.contains_own_runtime_property(&byte_length_key))
                {
                    self.set_own_runtime_property_label(clone, &byte_length_key, &item_label)?;
                }
            }
            state.memory.insert(id, clone);
            return Ok(Some(Value::Object(clone)));
        }
        match self.inspect_internal_type(id).as_deref() {
            Some("Date") => {
                let time = self
                    .heap
                    .get(id.0 as usize)
                    .and_then(HeapObject::date_time)
                    .expect("Date brand inspection requires its private time slot");
                let prototype = self.ensure_builtin_prototype("Date")?;
                let clone = self.alloc_object_with_prototype(Some(prototype))?;
                self.set_object_brand(clone, "Date")?;
                if item_label != Label::Public {
                    self.join_object_mutation_label(clone, &item_label)?;
                }
                self.set_date_value(clone, time)?;
                state.memory.insert(id, clone);
                return Ok(Some(Value::Object(clone)));
            }
            Some("RegExp") => {
                let (source, flags) = self.regexp_source_flags_from_object(id).unwrap_or_default();
                let clone = self.alloc_regexp_object(source, flags)?;
                if item_label != Label::Public {
                    self.join_object_mutation_label(clone, &item_label)?;
                }
                state.memory.insert(id, clone);
                return Ok(Some(Value::Object(clone)));
            }
            Some("Map") => {
                let (clone, clone_storage) = self.alloc_empty_map()?;
                state.memory.insert(id, clone);
                let storage_label = self
                    .collection_storage_id(id, "Map")
                    .map(|storage_id| self.structured_clone_object_label(storage_id))
                    .unwrap_or(Label::Public);
                let entries = self.structured_clone_collection_entries(id, "Map", state)?;
                let collection_label = item_label.join(&storage_label);
                if collection_label != Label::Public {
                    self.join_object_mutation_label(clone, &collection_label)?;
                    self.join_object_mutation_label(clone_storage, &collection_label)?;
                }
                tasks.push(CloneTask::MapEntries {
                    target: clone,
                    entries,
                    next: 0,
                });
                return Ok(Some(Value::Object(clone)));
            }
            Some("Set") => {
                let clone = self.alloc_empty_set()?;
                state.memory.insert(id, clone);
                let storage_label = self
                    .collection_storage_id(id, "Set")
                    .map(|storage_id| self.structured_clone_object_label(storage_id))
                    .unwrap_or(Label::Public);
                let values = self.structured_clone_collection_entries(id, "Set", state)?;
                let collection_label = item_label.join(&storage_label);
                if collection_label != Label::Public {
                    self.join_object_mutation_label(clone, &collection_label)?;
                    if let Some(clone_storage) = self.collection_storage_id(clone, "Set") {
                        self.join_object_mutation_label(clone_storage, &collection_label)?;
                    }
                }
                tasks.push(CloneTask::SetValues {
                    target: clone,
                    values,
                    next: 0,
                });
                return Ok(Some(Value::Object(clone)));
            }
            Some(other) => {
                let name = if other == PROXY_TYPE_TAG {
                    "Object"
                } else {
                    other
                };
                return Err(self.throw_data_clone_error(&format!("#<{name}>"), &state.label));
            }
            None => {}
        }
        let object = self.heap.get(id.0 as usize);
        if object.is_some_and(|object| object.weak_ref_target().is_some()) {
            return Err(self.throw_data_clone_error("#<WeakRef>", &state.label));
        }
        let class = match object.and_then(HeapObject::brand) {
            Some("FinalizationRegistry") => Some("FinalizationRegistry"),
            // The class of what `segment` returns has no name.
            Some("Intl.Segments") => Some("Object"),
            Some(brand) => brand.strip_prefix("Intl.").and_then(intl::service_name),
            None => None,
        };
        if let Some(class) = class {
            return Err(self.throw_data_clone_error(&format!("#<{class}>"), &state.label));
        }
        // Web classes that Node does not clone. (A clone would be an empty
        // object: what makes them is in slots of the engine.)
        let fetch_class = object
            .and_then(HeapObject::host_slots)
            .is_some_and(|slots| {
                matches!(
                    slots,
                    HostObjectSlots::FetchHeaders(_)
                        | HostObjectSlots::FetchRequest(_)
                        | HostObjectSlots::FetchResponse(_)
                )
            });
        if self.url_objects.contains_key(&id)
            || self.url_search_params.contains_key(&id)
            || fetch_class
            || (self.has_form_data_tag(id)?
                && self.is_authenticated_form_data(module, &Value::Object(id))?)
        {
            return Err(self.throw_dom_exception(
                "Cannot clone object of unsupported type.",
                "DataCloneError",
                state.label.clone(),
            ));
        }
        if self.inspect_is_error(id) {
            return self
                .structured_clone_error(module, id, context_label, state, tasks)
                .map(Some);
        }

        let clone = if is_array {
            self.alloc_array_with_prototype(None)?
        } else {
            self.alloc_object_with_prototype(None)?
        };
        if item_label != Label::Public {
            self.join_object_mutation_label(clone, &item_label)?;
        }
        if let Some(length) = array_length {
            self.set_object_property(clone, "length".to_string(), length)?;
            let length_key = RuntimePropertyKey::String(JsString::from("length"));
            let length_label = self
                .runtime_property_label(id, &length_key)
                .join(&item_label);
            if length_label != Label::Public {
                self.set_own_runtime_property_label(clone, &length_key, &length_label)?;
                self.join_object_mutation_label(clone, &length_label)?;
            }
        }
        state.memory.insert(id, clone);
        let mut keys = self.proxy_aware_own_property_keys(module, id, 0)?;
        let key_bytes = Self::estimate_value_vec_bytes(&keys);
        state.reserve(self, key_bytes)?;
        // Snapshot enumerable string keys, without reading their values. Use
        // the existing vector so filtering does not allocate a second list.
        let mut kept = 0;
        for index in 0..keys.len() {
            self.json_charge_work()?;
            let key = self.executable_property_key_from_value(&keys[index]);
            if !matches!(key, RuntimePropertyKey::Symbol(_))
                && self.copy_own_key_is_enumerable(module, id, &key, 0)?
            {
                keys.swap(kept, index);
                kept += 1;
            }
        }
        keys.truncate(kept);
        tasks.push(CloneTask::Properties {
            source: id,
            target: clone,
            keys: CloneSnapshot {
                values: keys,
                charged: key_bytes,
            },
            next: 0,
        });
        Ok(Some(Value::Object(clone)))
    }

    /// Preserve native Blob payloads and the private File metadata layered on
    /// them. These serializable platform objects do not enumerate expandos or
    /// consult a guest-visible constructor, prototype, size, type or filename.
    fn structured_clone_blob(
        &mut self,
        module: Option<&Ir3Module>,
        source: ObjectId,
        item_label: &Label,
        state: &mut CloneState,
    ) -> Result<ObjectId, InterpreterError> {
        let data = self.heap[source.0 as usize]
            .blob()
            .expect("structured clone authenticated its Blob source");
        let bytes = (data.bytes.len() as u64)
            .saturating_add(Self::estimate_string_bytes(&data.content_type));
        let work = data.bytes.len().saturating_add(data.content_type.len());
        // Admit and charge the complete copy before cloning either allocation.
        // The temporary reservation survives alloc_blob's retained-state gate.
        for _ in 0..work.div_ceil(64).max(1) {
            self.json_charge_work()?;
        }
        state.reserve(self, bytes)?;
        let (payload, content_type) = {
            let data = self.heap[source.0 as usize]
                .blob()
                .expect("Blob source remains live during native admission");
            (data.bytes.clone(), data.content_type.clone())
        };
        let outcome = self.alloc_blob(payload, content_type);
        state.release(self, bytes);
        let clone = outcome?;
        let mut label = item_label.clone();
        if self.cached_form_data_intrinsics()?.is_some() {
            // Every authentic File already owns this realm's retained private
            // factory. Plain Blob cloning must not initialize it or resolve a
            // module. The walk's snapshots/results live in Rust locals, so
            // retain its conservative nested-GC guard during this helper.
            self.gc_enter_builtin();
            let outcome = self.scoped_conversion(|core| {
                core.json_observe_label(item_label.clone())?;
                core.call_form_data_intrinsic(
                    module,
                    "cloneFile",
                    vec![Value::Object(source), Value::Object(clone)],
                )
            });
            self.gc_exit_builtin();
            if let Some(observed) = self.take_pending_hostcall_result_label() {
                label = label.join(&observed);
                state.label = state.label.join(&observed);
            }
            if outcome? != Value::Object(clone) {
                return Err(InterpreterError::InternalError {
                    details: "private File clone replaced its native Blob destination".to_string(),
                });
            }
        }
        if label != Label::Public {
            self.join_object_mutation_label(clone, &label)?;
        }
        Ok(clone)
    }

    /// What an object's own storage carries: its mutation label and, for
    /// binary data and opaque keys, their retained material's label.
    fn structured_clone_object_label(&self, id: ObjectId) -> Label {
        self.object_mutation_labels
            .get(&id)
            .cloned()
            .unwrap_or(Label::Public)
            .join(&self.binary_storage_label(id))
            .join(
                self.crypto_objects
                    .get(&id)
                    .map_or(&Label::Public, CryptoObjectState::lifecycle_label),
            )
    }

    /// Snapshot collection entries before visiting getters. Admission precedes
    /// decoding storage keys or copying values; sizing itself consumes work.
    /// Set keys are unused and need not be decoded or copied a second time.
    fn structured_clone_collection_entries(
        &mut self,
        id: ObjectId,
        type_tag: &str,
        state: &mut CloneState,
    ) -> Result<CloneSnapshot<(Value, Value)>, InterpreterError> {
        let Some(storage_id) = self.collection_storage_id(id, type_tag) else {
            return Ok(CloneSnapshot {
                values: Vec::new(),
                charged: 0,
            });
        };
        state.label = state
            .label
            .join(&self.structured_clone_object_label(storage_id));
        let count = self
            .heap
            .get(storage_id.0 as usize)
            .map_or(0, |storage| storage.properties.len());
        for _ in 0..count {
            self.json_charge_work()?;
        }
        let is_map = type_tag == "Map";
        let charged = self.heap.get(storage_id.0 as usize).map_or(0, |storage| {
            storage
                .properties
                .iter()
                .fold(0_u64, |bytes, (repr, value)| {
                    // A decoded key's UTF-16 payload fits within twice its stored
                    // representation length. The pair includes its Value headers.
                    let key_bytes = if is_map {
                        (repr.len() as u64).saturating_mul(2)
                    } else {
                        0
                    };
                    bytes
                        .saturating_add(std::mem::size_of::<(Value, Value)>() as u64)
                        .saturating_add(key_bytes)
                        .saturating_add(Self::estimate_value_bytes(value))
                })
        });
        state.reserve(self, charged)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        if let Some(storage) = self.heap.get(storage_id.0 as usize) {
            for (repr, value) in storage.properties.iter() {
                let key = if is_map {
                    Self::collection_key_from_repr(repr)
                } else {
                    Value::Undefined
                };
                entries.push((key, value.clone()));
            }
        }
        Ok(CloneSnapshot {
            values: entries,
            charged,
        })
    }

    /// V8's error serialization: the prototype of the standard constructor
    /// that `name` names (else Error), then an own `message`, `stack` and
    /// `cause`. Other own properties are not kept.
    fn structured_clone_error(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        context_label: &Label,
        state: &mut CloneState,
        tasks: &mut Vec<CloneTask>,
    ) -> Result<Value, InterpreterError> {
        let dom_exception = match self.builtin_prototypes.get("DOMException").copied() {
            Some(prototype) => self.prototype_chain_contains(id, prototype)?,
            None => false,
        };
        let name = match self.chain_data_property(id, "name") {
            Some(Value::Str(name)) => SERIALIZABLE_ERROR_NAMES
                .into_iter()
                .find(|candidate| name.as_ref() == *candidate)
                .unwrap_or("Error"),
            _ => "Error",
        };
        let own = |core: &Self, key: &str| {
            core.heap
                .get(id.0 as usize)
                .and_then(|object| object.properties.get(key).cloned())
                .filter(|value| !matches!(value, Value::Accessor { .. }))
        };
        let (message, text_label) = match own(self, "message") {
            Some(message) => {
                let (text, label) = self.text_and_label_of(module, message)?;
                (Some(text), label)
            }
            None => (None, Label::Public),
        };
        // Serializing an error reads its `stack`, which settles it, unless
        // protected data chose the error: that would show later on.
        if state.label == Label::Public {
            self.settle_copied_stack(id)?;
        }
        let stack = self.shown_stack(id);
        // HTML serializes the name, message and stack of a DOMException.
        let cause = own(self, "cause").filter(|_| !dom_exception);
        let message_key = RuntimePropertyKey::String(JsString::from("message"));
        let stack_key = RuntimePropertyKey::String(JsString::from("stack"));
        let cause_key = RuntimePropertyKey::String(JsString::from("cause"));
        let message_label = self
            .runtime_property_label(id, &message_key)
            .join(&text_label)
            .join(context_label);
        let stack_label = self
            .runtime_property_label(id, &stack_key)
            .join(stack.as_ref().map_or(&Label::Public, |(_, label)| label))
            .join(context_label);
        let cause_label = self
            .runtime_property_label(id, &cause_key)
            .join(context_label);
        let name_key = RuntimePropertyKey::String(JsString::from("name"));
        let name_label = if dom_exception {
            self.runtime_property_label(id, &name_key)
                .join(context_label)
        } else {
            Label::Public
        };
        let error_label = self
            .structured_clone_object_label(id)
            .join(context_label)
            .join(&name_label)
            .join(&message_label)
            .join(&stack_label)
            .join(&cause_label);
        state.label = state.label.join(&error_label);
        let clone = if dom_exception {
            let message = message.map(|text| text.to_string()).unwrap_or_default();
            let name = match self.chain_data_property(id, "name") {
                Some(Value::Str(name)) => name.to_string(),
                _ => String::new(),
            };
            let clone = self.alloc_dom_exception(&message, &name)?;
            state.memory.insert(id, clone);
            clone
        } else {
            let prototype = self.ensure_builtin_prototype(name)?;
            let clone = self.alloc_object_with_prototype(Some(prototype))?;
            state.memory.insert(id, clone);
            self.initialize_error_object(
                clone,
                NativeErrorKind::from_intrinsic_name(name),
                message,
                None,
            )?;
            clone
        };
        if name_label != Label::Public {
            self.set_own_runtime_property_label(clone, &name_key, &name_label)?;
        }
        if message_label != Label::Public {
            self.set_own_runtime_property_label(clone, &message_key, &message_label)?;
        }
        if let Some((stack @ Value::Str(_), _)) = stack {
            self.settle_error_stack(clone, stack, &stack_label)?;
        }
        if error_label != Label::Public {
            self.join_object_mutation_label(clone, &error_label)?;
        }
        if let Some(cause) = cause {
            tasks.push(CloneTask::Cause {
                target: clone,
                label: cause_label,
            });
            tasks.push(CloneTask::Clone(cause));
        }
        Ok(Value::Object(clone))
    }

    /// A new empty Set: the object and its value storage, as `new Set()`
    /// makes them.
    pub(super) fn alloc_empty_set(&mut self) -> Result<ObjectId, InterpreterError> {
        let prototype = self.ensure_builtin_prototype("Set")?;
        let set_id = self.alloc_object_with_prototype(Some(prototype))?;
        let values_id = self.alloc_object_with_prototype(None)?;
        self.set_object_brand(set_id, "Set")?;
        self.set_collection_storage(set_id, values_id)?;
        Ok(set_id)
    }

    /// Whether a prototype of the object has the tag of `FormData`, which a
    /// program can't take away from it. Asking for the brand itself runs the
    /// module that has it.
    fn has_form_data_tag(&mut self, id: ObjectId) -> Result<bool, InterpreterError> {
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
        let mut next = self.observable_prototype_of(id);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some(prototype) = next else { break };
            let tag = self
                .heap
                .get(prototype.0 as usize)
                .and_then(|object| object.own_runtime_property_value(&key));
            if matches!(&tag, Some(Value::Str(tag)) if tag.as_str() == Some("FormData")) {
                return Ok(true);
            }
            next = self.observable_prototype_of(prototype);
            if next.is_some() {
                self.json_charge_work()?;
            }
        }
        Ok(false)
    }

    /// The message can quote the value (a function's source, a symbol's
    /// description), so the exception carries the walk's label.
    fn throw_data_clone_error(&mut self, what: &str, label: &Label) -> InterpreterError {
        let message = format!("{what} could not be cloned.");
        self.throw_dom_exception(&message, "DataCloneError", label.clone())
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    fn runtime() -> InterpreterCore {
        InterpreterCore::new(heap_test_config(), "clone-resource")
    }

    /// The grants a program's execution has: without HeapAllocate every
    /// allocation helper refuses, and these tests never reached their checks.
    fn heap_test_config() -> InterpreterConfig {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        config
    }

    fn state() -> CloneState {
        CloneState {
            memory: BTreeMap::new(),
            transfer_sources: BTreeSet::new(),
            label: Label::Public,
            charged: 0,
        }
    }

    #[test]
    fn error_construction_kind_survives_heap_serialization_and_clone() {
        let mut core = runtime();
        let args = RegRange { start: 0, count: 0 };
        let native = core
            .construct_error_object(None, "TypeError", args)
            .unwrap();
        let Value::Object(id) = native else {
            panic!("expected an error object");
        };
        let wire = serde_json::to_value(&core.heap[id.0 as usize]).unwrap();
        let restored: HeapObject = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(restored.error_data(), Some(NativeErrorKind::TypeError));
        let mut legacy = wire;
        legacy.as_object_mut().unwrap().remove("error_data");
        let unbranded: HeapObject = serde_json::from_value(legacy).unwrap();
        assert_eq!(unbranded.error_data(), None);

        let cloned = clone_value(&mut core, native.clone()).unwrap();
        assert_eq!(core.thrown_builtin_error_name(&cloned), Some("TypeError"));
        core.set_object_property(id, "name".into(), Value::str("RangeError"))
            .unwrap();
        assert_eq!(core.thrown_builtin_error_name(&native), Some("TypeError"));
        let renamed_clone = clone_value(&mut core, native).unwrap();
        assert_eq!(
            core.thrown_builtin_error_name(&renamed_clone),
            Some("RangeError")
        );
        assert_eq!(
            core.thrown_builtin_error_name(&Value::str("TypeError")),
            None
        );
    }

    fn collection(core: &mut InterpreterCore, is_map: bool, count: i64) -> ObjectId {
        let target = if is_map {
            core.alloc_empty_map().unwrap().0
        } else {
            core.alloc_empty_set().unwrap()
        };
        for value in 0..count {
            if is_map {
                core.map_collection_set(target, Value::Int(value), Value::Int(value + 1))
                    .unwrap();
            } else {
                core.set_collection_add(target, Value::Int(value)).unwrap();
            }
        }
        target
    }

    fn clone_value(core: &mut InterpreterCore, value: Value) -> Result<Value, InterpreterError> {
        core.set_register(0, value).unwrap();
        core.structured_clone_builtin(None, RegRange { start: 0, count: 1 })
    }

    #[test]
    fn primitive_collections_cannot_bypass_the_instruction_budget() {
        for is_map in [false, true] {
            let mut core = runtime();
            let source = collection(&mut core, is_map, 128);
            // Construction is not part of the budget under test. The native
            // clone gets only eight more work units, far less than 128 edges.
            core.config.instruction_budget = core.instructions_executed + 8;
            assert!(matches!(
                clone_value(&mut core, Value::Object(source)),
                Err(InterpreterError::BudgetExhausted { .. })
            ));
            assert!(core.pending_exception.is_none(), "not a guest clone error");
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            core.config.instruction_budget = 1_000_000;
            assert!(matches!(
                clone_value(&mut core, Value::Object(source)),
                Ok(Value::Object(_))
            ));
            assert_eq!(core.json_parse_temporary_bytes, 0);
        }
    }

    #[test]
    fn collection_snapshot_is_admitted_before_allocation() {
        for is_map in [false, true] {
            let mut core = runtime();
            let source = collection(&mut core, is_map, 32);
            let before = core.estimated_memory_bytes();
            core.config.max_total_memory_bytes = before;
            let mut state = state();
            let tag = if is_map { "Map" } else { "Set" };
            let result = core.structured_clone_collection_entries(source, tag, &mut state);
            assert!(matches!(
                result,
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(state.charged, 0, "a refused snapshot owns no charge");
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(core.estimated_memory_bytes(), before);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn snapshot_charge_survives_resynchronization_and_preserves_caller_scratch() {
        let mut core = runtime();
        let source = collection(&mut core, true, 16);
        core.json_reserve_temporary(37).unwrap();
        let mut state = state();
        let snapshot = core
            .structured_clone_collection_entries(source, "Map", &mut state)
            .unwrap();
        assert_eq!(snapshot.values.len(), 16);
        assert!(snapshot.charged >= 16 * std::mem::size_of::<(Value, Value)>() as u64);
        assert_eq!(core.json_parse_temporary_bytes, snapshot.charged + 37);
        let expected_memory = core.estimated_memory_bytes();
        assert_eq!(core.sync_estimated_memory_bytes().unwrap(), expected_memory);
        let charged = snapshot.charged;
        drop(snapshot);
        state.release(&mut core, charged);
        assert_eq!(state.charged, 0);
        assert_eq!(core.json_parse_temporary_bytes, 37);
        assert!(clone_value(&mut core, Value::Object(source)).is_ok());
        assert_eq!(core.json_parse_temporary_bytes, 37);
        core.json_release_temporary(37);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn completed_snapshots_are_released_before_memo_entries() {
        let mut core = runtime();
        let map = collection(&mut core, true, 64);
        let set = collection(&mut core, false, 64);
        let source = core
            .alloc_array_from_values(&[Value::Object(map), Value::Object(set)])
            .unwrap();
        let mut state = state();
        assert!(
            core.structured_clone_walk(None, Value::Object(source), &mut state)
                .is_ok()
        );
        assert_eq!(state.memory.len(), 3);
        assert_eq!(state.charged, 3 * CLONE_MEMO_ENTRY_BYTES);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        state.memory.clear();
        let charged = state.charged;
        state.release(&mut core, charged);
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn shared_objects_are_memoized_and_charged_once() {
        let mut core = runtime();
        let shared = core
            .alloc_object_with_properties(&[("n", Value::Int(7))])
            .unwrap();
        let source = core.alloc_empty_map().unwrap().0;
        for n in 0..32 {
            core.map_collection_set(source, Value::Int(n), Value::Object(shared))
                .unwrap();
        }
        let mut state = state();
        assert!(
            core.structured_clone_walk(None, Value::Object(source), &mut state)
                .is_ok()
        );
        assert_eq!(state.memory.len(), 2);
        assert_eq!(state.charged, 2 * CLONE_MEMO_ENTRY_BYTES);
        state.memory.clear();
        let charged = state.charged;
        state.release(&mut core, charged);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn binary_copy_refusal_does_not_allocate_an_unbudgeted_payload() {
        let mut core = runtime();
        let source = core.alloc_array_buffer_object(1024).unwrap();
        core.with_array_buffer_bytes_mut(source, |bytes| bytes.fill(0xA5))
            .unwrap();
        core.set_register(0, Value::Object(source)).unwrap();
        let heap_before = core.heap_size();
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before + CLONE_MEMO_ENTRY_BYTES + 1023;
        assert!(matches!(
            core.structured_clone_builtin(None, RegRange { start: 0, count: 1 }),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.heap_size(), heap_before);
        assert!(
            core.with_array_buffer_bytes(source, |bytes| bytes.iter().all(|byte| *byte == 0xA5))
                .unwrap()
        );
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn blob_clones_keep_native_payload_and_do_not_initialize_the_file_factory() {
        for payload in [Vec::new(), vec![0, 255, 65], vec![0xA5; 4097]] {
            let mut core = runtime();
            let source = core
                .alloc_blob(payload.clone(), "application/x-test".to_string())
                .unwrap();
            let Value::Object(clone) = clone_value(&mut core, Value::Object(source)).unwrap()
            else {
                panic!("Blob clone must remain an object");
            };
            assert_ne!(clone, source);
            let original = core.heap[source.0 as usize].blob().unwrap();
            let copied = core.heap[clone.0 as usize].blob().unwrap();
            assert_eq!(copied.bytes, payload);
            assert_eq!(copied.content_type, "application/x-test");
            assert_eq!(original.bytes, payload);
            if !payload.is_empty() {
                assert_ne!(original.bytes.as_ptr(), copied.bytes.as_ptr());
            }
            assert_eq!(
                core.heap[clone.0 as usize].prototype,
                core.heap[source.0 as usize].prototype
            );
            assert_eq!(core.cached_form_data_intrinsics().unwrap(), None);
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn blob_copy_admission_preserves_source_and_caller_scratch_on_refusal() {
        let mut core = runtime();
        let source = core.alloc_blob(vec![0xA5; 1024], String::new()).unwrap();
        core.set_register(0, Value::Object(source)).unwrap();
        core.json_reserve_temporary(37).unwrap();
        let heap_before = core.heap_size();
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before + CLONE_MEMO_ENTRY_BYTES + 1023;
        assert!(matches!(
            core.structured_clone_builtin(None, RegRange { start: 0, count: 1 }),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.heap_size(), heap_before);
        assert_eq!(
            core.heap[source.0 as usize].blob().unwrap().bytes,
            vec![0xA5; 1024]
        );
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 37);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        core.json_release_temporary(37);
    }

    #[test]
    fn blob_copy_charges_work_before_allocating_its_payload() {
        let mut core = runtime();
        let source = core.alloc_blob(vec![37; 16_384], String::new()).unwrap();
        core.set_register(0, Value::Object(source)).unwrap();
        let heap_before = core.heap_size();
        let before = core.estimated_memory_bytes();
        core.config.instruction_budget = core.instructions_executed + 8;
        assert!(matches!(
            core.structured_clone_builtin(None, RegRange { start: 0, count: 1 }),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(core.heap_size(), heap_before);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.heap[source.0 as usize].blob().unwrap().bytes.len(),
            16_384
        );
        core.config.instruction_budget = 1_000_000;
        assert!(matches!(
            clone_value(&mut core, Value::Object(source)),
            Ok(Value::Object(_))
        ));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn blob_copy_budget_failure_does_not_detach_an_admitted_transfer() {
        let mut core = runtime();
        let blob = core.alloc_blob(vec![37; 16_384], String::new()).unwrap();
        let buffer = core.alloc_array_buffer_object(4).unwrap();
        core.with_array_buffer_bytes_mut(buffer, |bytes| bytes[0] = 19)
            .unwrap();
        let graph = core
            .alloc_object_with_properties(&[
                ("blob", Value::Object(blob)),
                ("buffer", Value::Object(buffer)),
            ])
            .unwrap();
        let transfers = core
            .alloc_array_from_values(&[Value::Object(buffer)])
            .unwrap();
        let options = core
            .alloc_object_with_properties(&[("transfer", Value::Object(transfers))])
            .unwrap();
        core.set_register(0, Value::Object(graph)).unwrap();
        core.set_register(1, Value::Object(options)).unwrap();
        core.json_reserve_temporary(37).unwrap();
        core.config.instruction_budget = core.instructions_executed + 64;
        assert!(matches!(
            core.structured_clone_builtin(None, RegRange { start: 0, count: 2 }),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        let backing = core.buffer_backing(buffer).unwrap();
        assert!(!backing.detached);
        assert_eq!(backing.bytes, [19, 0, 0, 0]);
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 37);
        core.json_release_temporary(37);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn blob_storage_provenance_survives_a_public_register_alias() {
        let mut core = runtime();
        let source = core
            .alloc_blob(vec![0, 255, 65], "application/x-secret".to_string())
            .unwrap();
        core.join_object_mutation_label(source, &Label::Secret)
            .unwrap();
        core.set_register(0, Value::Object(source)).unwrap();
        core.set_register_label(0, Label::Public).unwrap();
        core.clear_pending_hostcall_result_label();
        let Value::Object(clone) = core
            .structured_clone_builtin(None, RegRange { start: 0, count: 1 })
            .unwrap()
        else {
            panic!("secret Blob clone must remain an object");
        };
        assert_eq!(core.structured_clone_object_label(clone), Label::Secret);
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );
        assert_eq!(
            core.heap[clone.0 as usize].blob().unwrap().bytes,
            [0, 255, 65]
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn file_private_metadata_provenance_reaches_the_clone_and_its_new_metadata() {
        use crate::ast::ParseGoal;
        use crate::ir_contract::Ir0Module;
        use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
        use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "file-clone-labels.js".into(),
                    text: "new File(['bytes'], 'private.txt', { lastModified: 17 })".into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .unwrap();
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "file-clone-labels.js"),
            &LoweringContext::new("file-clone", "labels", "builtin-only"),
        )
        .unwrap()
        .ir3;
        let mut core = runtime();
        let Value::Object(source) = core.execute(&module).unwrap().value else {
            panic!("File fixture must construct its native object");
        };
        // Seed only the authentic private metadata, leaving the public File
        // object and the argument register Public. A source-label-only copy
        // would lose this provenance even if the cloned bytes were correct.
        let (owner, metadata) = core
            .weakmap_storage
            .iter()
            .find_map(|(owner, storage)| match storage.get(source.0) {
                Some(Value::Object(metadata)) => Some((*owner, *metadata)),
                _ => None,
            })
            .expect("native File owns private WeakMap metadata");
        core.set_own_property_label(metadata, "name", &Label::Secret)
            .unwrap();
        assert_eq!(core.structured_clone_object_label(source), Label::Public);
        core.set_register(0, Value::Object(source)).unwrap();
        core.set_register_label(0, Label::Public).unwrap();
        core.clear_pending_hostcall_result_label();
        let Value::Object(clone) = core
            .structured_clone_builtin(Some(&module), RegRange { start: 0, count: 1 })
            .unwrap()
        else {
            panic!("File clone must remain an object");
        };
        assert_ne!(clone, source);
        // The copied name carries its label (below). The new File itself, its
        // size and its bytes say nothing about it.
        assert_eq!(core.structured_clone_object_label(clone), Label::Public);
        assert_eq!(
            core.take_pending_hostcall_result_label()
                .unwrap_or(Label::Public),
            Label::Public
        );
        let Some(Value::Object(copied_metadata)) =
            core.weakmap_storage[&owner].get(clone.0).cloned()
        else {
            panic!("cloned File must own a separate metadata entry");
        };
        assert_ne!(copied_metadata, metadata);
        assert_eq!(
            core.runtime_property_label(
                copied_metadata,
                &RuntimePropertyKey::String(JsString::from("name")),
            ),
            Label::Secret
        );
        assert_eq!(
            core.heap[copied_metadata.0 as usize].properties.get("name"),
            Some(&Value::str("private.txt"))
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn failed_clone_drops_snapshots_without_releasing_an_outer_reservation() {
        let mut core = runtime();
        let source = core.alloc_empty_map().unwrap().0;
        core.map_collection_set(source, Value::Int(1), Value::Symbol(SymbolId(1)))
            .unwrap();
        core.json_reserve_temporary(37).unwrap();
        assert!(matches!(
            clone_value(&mut core, Value::Object(source)),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert!(core.pending_exception.is_some());
        assert_eq!(core.json_parse_temporary_bytes, 37);
        core.json_release_temporary(37);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn cancellation_stops_native_clone_before_allocating_output() {
        let mut core = runtime();
        let source = collection(&mut core, true, 32);
        let token = CancellationToken::new();
        token.cancel();
        core.config.cancellation_token = Some(token);
        let before = core.heap_size();
        assert_eq!(
            clone_value(&mut core, Value::Object(source)),
            Err(InterpreterError::Cancelled)
        );
        assert_eq!(core.heap_size(), before);
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}
