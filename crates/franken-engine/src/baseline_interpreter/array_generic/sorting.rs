//! Callback-safe stable sorting with fixed, metered native scratch storage.
//!
//! Sort indices, not Value payloads. The top-down split and merge decisions
//! intentionally match the previous allocating merge sort, including equality
//! and the point where a comparator throws. No comparison result is cached:
//! callbacks may mutate the objects held by later comparisons. Only default
//! sorting of immutable primitive keys may discover and merge natural runs.

use super::*;

mod adaptive;
mod primitive;
mod sparse;

impl InterpreterCore {
    /// The caller has separated undefined and ruled out observable conversion.
    /// Integer decimal strings sort by sign character, then by digits padded
    /// on the right with zeroes. If only trailing zeroes differ, the shorter
    /// string is the prefix and comes first. The largest padded magnitude
    /// is 10^19 - 1, which fits u64 even for the magnitude of i64::MIN.
    pub(in crate::baseline_interpreter) fn sort_storage_values(
        mut elements: Vec<Value>,
    ) -> Vec<Value> {
        if elements.iter().all(|v| matches!(v, Value::Int(_))) {
            // Equal keys here imply identical integer values. No additional
            // allocation is needed to preserve an observable order of ties.
            elements.sort_unstable_by_key(|value| {
                let Value::Int(n) = *value else {
                    unreachable!("only integers enter the decimal sort")
                };
                let magnitude = n.unsigned_abs();
                let exponent = magnitude.checked_ilog10().unwrap_or(0);
                (n >= 0, magnitude * 10_u64.pow(18 - exponent), exponent)
            });
            return elements;
        }
        // Distinct types can compare equal. Preserve their input order, the
        // sign of zero, and the exact code units of non-scalar strings.
        let mut keyed = elements
            .into_iter()
            .map(|element| (Self::sort_utf16_key(&element), element))
            .collect::<Vec<_>>();
        keyed.sort_by(|(a, _), (b, _)| a.cmp(b));
        keyed.into_iter().map(|(_, element)| element).collect()
    }

    /// Sort keys are JavaScript strings, not their lossy UTF-8 display. Keep
    /// lone surrogates and reuse the canonical rope-aware UTF-16 comparator.
    /// The left conversion must stay live and charged while the right one
    /// runs arbitrary guest code. Neither conversion result is cached across
    /// comparisons: a later ToString may legitimately return something else.
    pub(super) fn compare_sort_strings(
        &mut self,
        module: Option<&Ir3Module>,
        left: Value,
        right: Value,
    ) -> Result<Ordering, InterpreterError> {
        // Immutable flat primitives need no new heap-backed sort keys. Rope
        // traversal and every observable conversion retain the admitted path
        // below. CompareArrayElements still owns undefined ordering and fuel.
        if let Some(ordering) = primitive::compare(&left, &right) {
            self.observe_scoped_callback_result()?;
            return Ok(ordering);
        }
        let left = self.sort_string_key_coerced(module, left)?;
        let left_bytes = Self::estimate_value_bytes(&Value::Str(left.clone()));
        self.json_reserve_temporary(left_bytes)?;
        let outcome = (|| {
            let right = self.sort_string_key_coerced(module, right)?;
            let right_bytes = Self::estimate_value_bytes(&Value::Str(right.clone()));
            self.json_reserve_temporary(right_bytes)?;
            let ordering = left.utf16_cmp(&right);
            drop(right);
            self.json_release_temporary(right_bytes);
            Ok(ordering)
        })();
        drop(left);
        self.json_release_temporary(left_bytes);
        outcome
    }

    fn sort_string_key_coerced(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
    ) -> Result<JsString, InterpreterError> {
        let primitive = if value.is_object_like() {
            self.coerce_runtime_primitive(module, value, true)?
        } else {
            value
        };
        self.observe_scoped_callback_result()?;
        match primitive {
            Value::Symbol(_) => Err(Self::symbol_to_string_error()),
            Value::Str(text) => Ok(text),
            other => Ok(JsString::from(self.value_to_string(&other))),
        }
    }

    /// Between guest calls, every index of these arrays is an own numeric
    /// data property. A later comparator can change anything about the array,
    /// so the capture and write phases establish this fact independently.
    fn packed_sort_kind(&self, id: ObjectId, length: u64) -> Option<DenseElementKind> {
        let n = u32::try_from(length).ok()?;
        let object = self.heap.get(id.0 as usize)?;
        let kind = object.properties.dense_kind();
        if !matches!(
            kind,
            DenseElementKind::PackedSmi | DenseElementKind::PackedF64
        ) || n == 0
            || !self.array_cache_matches_visible_length(id, n as usize)
            || object.properties.dense_elems_len() != n
            || object.is_frozen
            || object.brand() == Some(PROXY_TYPE_TAG)
            || object.is_import_meta
            || object.typed_array.is_some()
            || object.array_buffer.is_some()
            || object.data_view.is_some()
            || object.primitive_value().is_some()
            || object.properties.has_exact_only_keys()
            || !object.property_labels_exact_empty()
            || object.property_attributes().is_some_and(|attrs| {
                attrs
                    .iter()
                    .any(|(key, a)| !a.writable && key.as_str() != Some("length"))
            })
            || self.is_module_namespace(id)
            || self.generic_object_value(id) != Value::Object(id)
            || !self.mapped_argument_bindings.is_empty()
            || self.object_mutation_labels.contains_key(&id)
            || !matches!(
                self.active_inline_callback_context_label,
                Some(Label::Public)
            )
            || !matches!(self.active_execution_context_label(), Some(Label::Public))
            || !matches!(
                self.pending_hostcall_result_label,
                None | Some(Label::Public)
            )
            || self.check_temporary_memory_budget(0).is_err()
        {
            return None;
        }
        Some(kind)
    }

    fn packed_sort_read(
        &mut self,
        object: ObjectId,
        index: u32,
        has: bool,
    ) -> Result<Option<Value>, InterpreterError> {
        let Some(value) = self
            .heap
            .get(object.0 as usize)
            .and_then(|object| object.properties.get_index_value(index))
        else {
            return Ok(None);
        };
        // Each [[HasProperty]] and [[Get]] observes exactly one owner.
        if has {
            self.json_charge_work()?;
        }
        self.json_charge_work()?;
        // Generic Get resolves decimal array indices with the same compact and
        // canonical witness digest as `fold_own_index_property_found_mode`.
        shape_ic::fold_own_index_property_found_mode(
            self.config.witness_mode,
            &mut self.nondeterminism_trace.deterministic_witness,
            index,
            object,
        );
        Ok(Some(value))
    }

    /// Public mutation admission still advances the execution seed, even
    /// when joining Public into an empty label map does not add an entry.
    #[inline]
    fn admit_packed_sort_mutation(&mut self) -> Result<(), InterpreterError> {
        self.json_charge_work()?;
        self.before_seed_surface_write();
        Ok(())
    }

    fn packed_sort_write(
        &mut self,
        object: ObjectId,
        index: u32,
        value: &Value,
    ) -> Result<(), InterpreterError> {
        // The species guard admits the receiver and its property. As in
        // generic_species_output_write, run its post-check even when [[Set]]
        // ran out of fuel. In particular a refusal AFTER the write leaves
        // the written prefix visible.
        self.admit_packed_sort_mutation()?;
        self.json_charge_work()?;
        let write: Result<(), InterpreterError> = (|| {
            self.json_charge_work()?; // select the receiver's own property
            // Admitted target, original receiver and resolved receiver.
            self.admit_packed_sort_mutation()?;
            self.admit_packed_sort_mutation()?;
            self.admit_packed_sort_mutation()?;
            // Every value was captured from this same numeric representation.
            // Reordering them leaves both storage width and array length
            // invariant. Use the normal heap mutation for dirtiness and ICs.
            self.mutate_heap(|heap| {
                let props = &mut heap[object.0 as usize].properties;
                if !props.overwrite_dense_index_ref_same_kind(index, value) {
                    props.insert_index(index, value.clone());
                }
            });
            self.gc_write_barrier(object);
            // maintain_array_index_assignment mutates the heap to check the
            // cached length even on an in-bounds overwrite.
            self.before_seed_surface_write();
            Ok(())
        })();
        self.admit_packed_sort_mutation()?;
        self.json_charge_work()?;
        write
    }

    pub(super) fn sort_comparator(&self, args: RegRange) -> Result<Value, InterpreterError> {
        let comparator = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if !matches!(comparator, Value::Undefined) && !comparator.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "undefined or callable comparator".to_string(),
                got: comparator.type_name().to_string(),
            });
        }
        Ok(comparator)
    }

    pub(super) fn generic_sort_properties(
        &mut self,
        m: Option<&Ir3Module>,
        kind: BuiltinFunctionKind,
        object: ObjectId,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let comparator = self.sort_comparator(args)?;
        let len = self.generic_length(m, object)?;
        // Retain a length getter's observations before an element getter can
        // replace the pending-result slot with a different callback result.
        self.observe_scoped_callback_result()?;
        let in_place = kind == BuiltinFunctionKind::ArraySort;
        if in_place
            && !matches!(comparator, Value::Undefined)
            && let Some(module) = m
            && let Some(sorted) =
                self.try_fast_generic_sort_dense_leaf(module, object, len, &comparator)?
        {
            return Ok(sorted);
        }
        if !in_place {
            Self::generic_array_create_length(len)?;
        }
        // sort skips holes: logical length is not an allocation request.
        // In particular, do not reject a huge sparse/proxy length before its
        // first HasProperty/Get can throw. toSorted materializes every index
        // and keeps its existing ArrayCreate/resource preflight.
        let mut items = if in_place {
            Vec::new()
        } else {
            self.generic_buffer(len)?
        };
        let mut retained = buffer_bytes::<Value>(items.capacity());
        self.json_reserve_temporary(retained)?;
        let outcome = (|| {
            let indices = if in_place {
                self.sparse_sort_indices(object, 0, len, true, &mut retained)?
            } else {
                None
            };
            let reads = indices.as_ref().map_or(len, |indices| indices.len() as u64);
            let mut packed = self.packed_sort_kind(object, len);
            for step in 0..reads {
                let index = indices
                    .as_ref()
                    .map_or(step, |indices| u64::from(indices[step as usize]));
                self.charge_native_hole_read()?;
                let value = if packed.is_some()
                    && let Some(value) = self.packed_sort_read(object, index as u32, in_place)?
                {
                    Some(value)
                } else {
                    // A generic lookup may invoke a getter. Never retain the
                    // storage proof across a call to guest code.
                    packed = None;
                    let key = Self::generic_index_key(index);
                    let present = !in_place || self.generic_has(m, object, &key)?;
                    self.observe_scoped_callback_result()?;
                    if present {
                        let value = self.generic_get(m, object, &key)?;
                        self.observe_scoped_callback_result()?;
                        Some(value)
                    } else {
                        None
                    }
                };
                if let Some(value) = value {
                    // A getter can return a fresh string, then a later getter
                    // can overwrite the last heap/register reference to it.
                    // The retained snapshot must remain charged independently.
                    let bytes = Self::estimate_value_bytes(&value);
                    let next = retained.checked_add(bytes).ok_or_else(|| {
                        self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
                    })?;
                    self.json_reserve_temporary(bytes)?;
                    retained = next;
                    self.reserve_sort_slot(&mut items, &mut retained)?;
                    items.push(value);
                }
            }
            if let Some(indices) = indices {
                let bytes = buffer_bytes::<u32>(indices.capacity());
                drop(indices);
                self.json_release_temporary(bytes);
                retained -= bytes;
            }
            self.sort_captured_values(m, &mut items, &comparator)?;
            if in_place {
                // A comparator may have redefined indices or length, raised
                // the IFC floor, or replaced the entire backing store.
                let packed_writes = packed.is_some()
                    && items.len() as u64 == len
                    && self.pending_lazy_seeds.is_empty()
                    && self.packed_sort_kind(object, len) == packed;
                for (index, value) in items.iter().enumerate() {
                    self.charge_native_hole_read()?;
                    if packed_writes {
                        self.packed_sort_write(object, index as u32, value)?;
                        continue;
                    }
                    let key = Self::generic_index_key(index as u64);
                    // Comparators and setters can expose public aliases. Use
                    // the existing admission/observation machinery on writes.
                    self.generic_species_output_write(object, &key, |core| {
                        core.generic_set(m, object, &key, value.clone())
                    })?;
                }
                // A comparator or prefix setter may have added tail properties.
                // Enumerate AFTER every write, never from the capture snapshot.
                let from = items.len() as u64;
                let indices = self.sparse_sort_indices(object, from, len, false, &mut retained)?;
                let deletes = indices
                    .as_ref()
                    .map_or(len.saturating_sub(from), |indices| indices.len() as u64);
                for step in 0..deletes {
                    let index = indices
                        .as_ref()
                        .map_or(from + step, |indices| u64::from(indices[step as usize]));
                    self.charge_native_hole_read()?;
                    self.reflect_admit_mutation_label(object)?;
                    self.generic_delete(m, object, &Self::generic_index_key(index))?;
                    self.observe_scoped_callback_result()?;
                }
                Ok(self.generic_object_value(object))
            } else {
                let result = self.alloc_array_from_values(&items)?;
                self.reflect_admit_mutation_label(result)?;
                Ok(Value::Object(result))
            }
        })();
        // Cleanup performs no guest calls and runs on every Result exit,
        // including comparator throws, refused setters and resource failures.
        drop(items);
        self.json_release_temporary(retained);
        outcome
    }

    /// Fast in-place sort for a plain Public dense array of static primitive
    /// values (`Int`/`Float`/`Bool`/`Null`/`Undefined`) with a verified pure
    /// scope-inert leaf comparator (e.g. `(a, b) => a - b`). Avoids per-element
    /// `generic_index_key` formatting, `generic_has`/`generic_get`/`generic_set`
    /// dispatch, and per-comparison callback trampoline overhead while keeping
    /// exact budget, memory, GC-barrier, and stability invariants.
    fn try_fast_generic_sort_dense_leaf(
        &mut self,
        module: &Ir3Module,
        object: ObjectId,
        len: u64,
        comparator: &Value,
    ) -> Result<Option<Value>, InterpreterError> {
        let Ok(len_u32) = u32::try_from(len) else {
            return Ok(None);
        };
        if len_u32 < 2
            || !self.all_register_labels_public
            || self
                .active_execution_context_label()
                .is_some_and(|label| *label != Label::Public)
            || self
                .active_inline_callback_context_label
                .as_ref()
                .is_some_and(|label| *label != Label::Public)
            || self
                .pending_hostcall_result_label
                .as_ref()
                .is_some_and(|label| *label != Label::Public)
            || !self.object_mutation_labels.is_empty()
            || !self.mapped_argument_bindings.is_empty()
            || self.profiling_data.is_some()
            || self.state_capture_tick.is_some()
            || self.active_generated_function_artifact.is_some()
            || self.effective_call_depth() >= self.config.max_call_depth
            || self.hook.as_ref().is_some_and(|hook| {
                hook.instruction_hooks_enabled()
                    || hook.call_hooks_enabled()
                    || hook.allocation_hooks_enabled()
            })
        {
            return Ok(None);
        }
        // Capture and write work must fit before selecting this path. Comparator
        // calls spend the same instruction budget, so each read and write still
        // needs admission at its actual execution point below.
        let hole_reads_needed = u64::from(len_u32).saturating_mul(2);
        let projected_reads = self
            .native_hole_reads
            .get()
            .saturating_add(hole_reads_needed);
        if self.instructions_executed.saturating_add(projected_reads)
            > self.config.instruction_budget
        {
            return Ok(None);
        }
        if !self.is_pure_leaf_sort_comparator(module, comparator) {
            return Ok(None);
        }
        let is_plain_dense_static = self.heap.get(object.0 as usize).is_some_and(|obj| {
            obj.is_array
                && !obj.is_frozen
                && obj.brand() != Some(PROXY_TYPE_TAG)
                && obj.typed_array.is_none()
                && obj.cached_dense_length == Some(len_u32)
                && obj.properties.exact_len() == obj.properties.len()
                && obj.property_labels_exact_empty()
                && obj.property_attributes().is_none_or(|attrs| {
                    attrs
                        .iter()
                        .all(|(k, attrs)| attrs.writable || k.as_str() == Some("length"))
                })
                && ((obj.properties.dense_elems_len() == len_u32
                    && matches!(
                        obj.properties.dense_kind(),
                        DenseElementKind::PackedSmi | DenseElementKind::PackedF64
                    ))
                    || (0..len_u32).all(|idx| {
                        obj.properties.get_index_value(idx).is_some_and(|val| {
                            matches!(
                                val,
                                Value::Int(_)
                                    | Value::Float(_)
                                    | Value::Bool(_)
                                    | Value::Null
                                    | Value::Undefined
                            )
                        })
                    }))
        });
        if !is_plain_dense_static {
            return Ok(None);
        }

        let len_usize = len_u32 as usize;
        let reserved = buffer_bytes::<Value>(len_usize);
        self.json_reserve_temporary(reserved)?;
        let mut non_undefined = Vec::new();
        let outcome = (|| -> Result<Option<Value>, InterpreterError> {
            non_undefined
                .try_reserve_exact(len_usize)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            let mut undefined_count = 0usize;
            if let Some(obj) = self.heap.get(object.0 as usize) {
                for idx in 0..len_u32 {
                    self.charge_native_hole_read()?;
                    match obj.properties.get_index_value(idx) {
                        Some(Value::Undefined) => undefined_count += 1,
                        Some(val) => non_undefined.push(val),
                        None => return Ok(None),
                    }
                }
            } else {
                return Ok(None);
            }
            let sorted = if non_undefined.len() >= 2 {
                match self.try_fast_merge_sort_with_leaf_comparator(
                    module,
                    comparator,
                    std::mem::take(&mut non_undefined),
                    &Label::Public,
                )? {
                    Ok(sorted) => sorted,
                    Err(returned) => {
                        non_undefined = returned;
                        return Ok(None);
                    }
                }
            } else {
                std::mem::take(&mut non_undefined)
            };
            non_undefined = sorted;
            for _ in 0..undefined_count {
                non_undefined.push(Value::Undefined);
            }
            if non_undefined.len() != len_usize {
                return Ok(None);
            }
            // Re-verify the target array remained plain writable dense (pure
            // leaf comparators cannot mutate it, and fallback comparators might).
            let still_plain = self.heap.get(object.0 as usize).is_some_and(|obj| {
                obj.is_array
                    && !obj.is_frozen
                    && obj.brand() != Some(PROXY_TYPE_TAG)
                    && obj.typed_array.is_none()
                    && obj.cached_dense_length == Some(len_u32)
                    && obj.properties.exact_len() == obj.properties.len()
                    && obj.property_labels_exact_empty()
                    && obj.property_attributes().is_none_or(|attrs| {
                        attrs
                            .iter()
                            .all(|(k, attrs)| attrs.writable || k.as_str() == Some("length"))
                    })
            });
            if !still_plain {
                return Ok(None);
            }
            for (idx, value) in non_undefined.drain(..).enumerate() {
                // A comparator may have spent the headroom seen by the entry
                // preflight. Refuse before this write, retaining only the
                // successfully committed prefix, just as the generic setters do.
                self.charge_native_hole_read()?;
                self.before_seed_surface_write();
                if !self.heap.value.overwrite_plain_dense_index(
                    object.0 as usize,
                    idx as u32,
                    value,
                ) {
                    // Never reached for verified static primitives on plain dense arrays.
                    return Ok(None);
                }
                // A later write can be refused; every committed prefix must
                // already be visible to the collector on that error exit.
                self.gc_write_barrier(object);
            }
            Ok(Some(self.generic_object_value(object)))
        })();
        drop(non_undefined);
        self.json_release_temporary(reserved);
        outcome
    }

    /// Grow a capture buffer from the values actually observed, never from a
    /// guest-supplied logical length. Keep both capacity and payload charges
    /// owned by the caller until its common cleanup, including failed growth.
    fn reserve_sort_slot<T>(
        &mut self,
        buffer: &mut Vec<T>,
        retained: &mut u64,
    ) -> Result<(), InterpreterError> {
        if buffer.len() < buffer.capacity() {
            return Ok(());
        }
        let minimum = buffer
            .len()
            .checked_add(1)
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        let capacity = buffer
            .capacity()
            .checked_mul(2)
            .unwrap_or(minimum)
            .max(minimum)
            .max(8);
        let old_bytes = buffer_bytes::<T>(buffer.capacity());
        let requested = buffer_bytes::<T>(capacity).saturating_sub(old_bytes);
        let next = retained
            .checked_add(requested)
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        self.json_reserve_temporary(requested)?;
        *retained = next;
        buffer
            .try_reserve_exact(capacity - buffer.len())
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        // The allocator may grant more capacity than requested. Admit that
        // surplus before a later getter or comparator can reenter the engine.
        let surplus = buffer_bytes::<T>(buffer.capacity())
            .saturating_sub(old_bytes.saturating_add(requested));
        if surplus != 0 {
            let next = retained
                .checked_add(surplus)
                .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            self.json_reserve_temporary(surplus)?;
            *retained = next;
        }
        Ok(())
    }

    fn sort_captured_values(
        &mut self,
        module: Option<&Ir3Module>,
        items: &mut [Value],
        comparator: &Value,
    ) -> Result<(), InterpreterError> {
        if items.len() < 2 {
            return Ok(());
        }
        // Half-size scratch suffices: the callback path saves its left half,
        // and the adaptive path saves the smaller adjacent run. The
        // destination permutation needs no inverse buffer.
        let scratch_len = items.len() / 2;
        let mut reserved =
            buffer_bytes::<usize>(items.len()).saturating_add(buffer_bytes::<usize>(scratch_len));
        self.json_reserve_temporary(reserved)?;
        let mut order = Vec::new();
        let mut scratch = Vec::new();
        let outcome = (|| {
            order
                .try_reserve_exact(items.len())
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            scratch
                .try_reserve_exact(scratch_len)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            let actual =
                buffer_bytes::<usize>(order.capacity())
                    .saturating_add(buffer_bytes::<usize>(scratch.capacity()));
            if actual > reserved {
                self.json_reserve_temporary(actual - reserved)?;
                reserved = actual;
            }
            // Classify while doing the already-metered index initialization.
            // A late object/Symbol/rope must veto the entire probe: even an
            // early comparison can invoke observable conversion on fallback.
            let mut primitive_only = matches!(comparator, Value::Undefined);
            // On a 64-bit target the permutation word can carry both a
            // signed Smi and its original index. Read each key once while
            // initializing the already charged buffer. Keep the index even
            // for ties, since applying the permutation has its own meter.
            let index_mask = sort_index_mask(items.len());
            let mut keyed = index_mask != usize::MAX
                && matches!(comparator, Value::Function(_) | Value::Closure(_));
            for (index, value) in items.iter().enumerate() {
                self.charge_native_hole_read()?;
                primitive_only = primitive_only && immutable_sort_primitive(value);
                let mut entry = index;
                if keyed {
                    if let Value::Int(n) = value
                        && i32::try_from(*n).is_ok()
                    {
                        entry |= ((*n as u64) << 32) as usize;
                    } else {
                        // Mixed inputs use only the index bits, including
                        // entries already carrying a key in the upper half.
                        keyed = false;
                    }
                }
                order.push(entry);
                if index < scratch_len {
                    scratch.push(0);
                }
            }
            {
                let mut compare_values = self.sort_comparisons(module, comparator);
                if keyed {
                    // The callback still owns comparison, cancellation and
                    // all effects. Only the two operand loads change.
                    stable_order(&mut order, &mut scratch, &mut |left, right| {
                        compare_values(
                            &Value::Int((left as i64) >> 32),
                            &Value::Int((right as i64) >> 32),
                        )
                    })?;
                } else {
                    let mut compare = |left: usize, right: usize| {
                        compare_values(&items[left & index_mask], &items[right & index_mask])
                    };
                    if primitive_only {
                        adaptive::sort(&mut order, &mut scratch, &mut compare)?;
                    } else {
                        stable_order(&mut order, &mut scratch, &mut compare)?;
                    }
                }
            }
            apply_order(items, &mut order, &mut || self.charge_native_hole_read())?;
            Ok(())
        })();
        drop(order);
        drop(scratch);
        self.json_release_temporary(reserved);
        outcome
    }
}

/// These keys cannot execute guest code or change between comparisons. Keep
/// the same flat-string boundary as primitive::compare: ropes retain their
/// general scratch admission, and Symbols retain their observable throw point.
/// In particular, an object that usually converts to a number is not eligible.
fn immutable_sort_primitive(value: &Value) -> bool {
    match value {
        Value::Str(text) => text.concat_parts().nodes == 0,
        Value::Undefined
        | Value::Null
        | Value::Bool(_)
        | Value::Int(_)
        | Value::Float(_)
        | Value::BigInt(_) => true,
        _ => false,
    }
}

/// Prove one whole monotone run using n-1 metered comparisons. The caller
/// must first prove that comparisons have no guest-observable side effects.
/// Nondecreasing runs preserve ties as-is; descending runs must be STRICT,
/// since reversing a run containing equal keys would violate sort stability.
/// A miss or comparison error leaves every index untouched for the original
/// merge path or common cleanup. Reverse only after the complete proof.
#[cfg(test)]
fn monotone_order<E>(
    order: &mut [usize],
    compare: &mut impl FnMut(usize, usize) -> Result<Ordering, E>,
) -> Result<bool, E> {
    if order.len() < 2 {
        return Ok(true);
    }
    let descending = compare(order[0], order[1])? == Ordering::Greater;
    for pair in order[1..].windows(2) {
        let ordering = compare(pair[0], pair[1])?;
        let continues = if descending {
            ordering == Ordering::Greater
        } else {
            ordering != Ordering::Greater
        };
        if !continues {
            return Ok(false);
        }
    }
    if descending {
        order.reverse();
    }
    Ok(true)
}

/// Only use the upper half for keys when the low word holds every index.
/// A full-width mask also disables packing on 32-bit targets.
fn sort_index_mask(len: usize) -> usize {
    if u32::try_from(len).is_ok() {
        u32::MAX as usize
    } else {
        usize::MAX
    }
}

/// Consume destination->source order by following each cycle, without an
/// inverse allocation or payload clones. Every finished cycle becomes the
/// identity permutation. Charge once per destination and once per swap, as
/// before; completed swaps conserve all payloads even if the next tick fails.
/// The caller has not published this private capture buffer to the receiver.
fn apply_order<T, E>(
    items: &mut [T],
    order: &mut [usize],
    tick: &mut impl FnMut() -> Result<(), E>,
) -> Result<(), E> {
    debug_assert_eq!(items.len(), order.len());
    let index_mask = sort_index_mask(order.len());
    for start in 0..items.len() {
        tick()?;
        let mut current = start;
        loop {
            let source = order[current] & index_mask;
            if source == start {
                order[current] = current;
                break;
            }
            tick()?;
            items.swap(current, source);
            order[current] = current;
            current = source;
        }
    }
    Ok(())
}

fn buffer_bytes<T>(capacity: usize) -> u64 {
    u64::try_from(capacity)
        .unwrap_or(u64::MAX)
        .saturating_mul(std::mem::size_of::<T>() as u64)
}

/// Stable top-down merges using at most floor(order.len() / 2) scratch
/// indices. Save only the left run: while it has unread entries, output is
/// strictly before the unread right cursor, so copying right entries forward
/// cannot overwrite them. Once the left run is exhausted the remaining right
/// suffix is already in place. Both recursive children reuse the same scratch.
///
/// Split points, comparison operands, equality handling and throw points are
/// unchanged, even for stateful or inconsistent guest comparators. No Value
/// moves during comparisons. Each comparison is metered by the caller, and
/// recursion depth is bounded by usize's bit width.
fn stable_order<E>(
    order: &mut [usize],
    scratch: &mut [usize],
    compare: &mut impl FnMut(usize, usize) -> Result<Ordering, E>,
) -> Result<(), E> {
    if order.len() < 2 {
        return Ok(());
    }
    if let [a, b] = order {
        if compare(*a, *b)? == Ordering::Greater {
            std::mem::swap(a, b);
        }
        return Ok(());
    }
    let middle = order.len() / 2;
    debug_assert!(scratch.len() >= middle);
    let (left, right) = order.split_at_mut(middle);
    stable_order(left, scratch, compare)?;
    stable_order(right, scratch, compare)?;
    let saved = &mut scratch[..middle];
    saved.copy_from_slice(&order[..middle]);
    let (mut left, mut right, mut output) = (0, middle, 0);
    while left < saved.len() && right < order.len() {
        debug_assert!(output < right);
        let a = saved[left];
        let b = order[right];
        let take_right = compare(a, b)? == Ordering::Greater;
        // Advance exactly one cursor. Equal elements still come from
        // the left run, even for an inconsistent guest comparator.
        order[output] = if take_right { b } else { a };
        left += usize::from(!take_right);
        right += usize::from(take_right);
        output += 1;
    }
    // If left is exhausted, output == right and this copy is empty. Otherwise
    // right reached the end and only the saved left suffix needs restoring.
    order[output..right].copy_from_slice(&saved[left..]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        InterpreterConfig, InterpreterCore, InterpreterError, JsString, Label, ObjectId,
        RuntimeCapability, Value, apply_order, immutable_sort_primitive, monotone_order,
        stable_order,
    };
    use std::cmp::Ordering;

    // The previous allocation-heavy merge topology, independent of the new
    // scratch implementation. Values here are original element identities.
    fn allocating_reference<E>(
        mut right: Vec<usize>,
        compare: &mut impl FnMut(usize, usize) -> Result<Ordering, E>,
    ) -> Result<Vec<usize>, E> {
        if right.len() < 2 {
            return Ok(right);
        }
        let left = right.drain(..right.len() / 2).collect();
        let left = allocating_reference(left, compare)?;
        let right = allocating_reference(right, compare)?;
        let mut result = Vec::with_capacity(left.len() + right.len());
        let (mut left, mut right) = (left.into_iter().peekable(), right.into_iter().peekable());
        while let (Some(a), Some(b)) = (left.peek(), right.peek()) {
            if compare(*a, *b)? == Ordering::Greater {
                result.extend(right.next());
            } else {
                result.extend(left.next());
            }
        }
        result.extend(left);
        result.extend(right);
        Ok(result)
    }

    #[test]
    fn order_and_exact_comparison_trace_match_the_previous_sort() {
        let mut seed = 0x5eeda11_u64;
        for length in 0..129 {
            for _ in 0..8 {
                let values: Vec<_> = (0..length)
                    .map(|_| {
                        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                        (seed >> 32) % 17
                    })
                    .collect();
                let mut old_trace = Vec::new();
                let expected = allocating_reference((0..length).collect(), &mut |a, b| {
                    old_trace.push((a, b));
                    Ok::<_, ()>(values[a].cmp(&values[b]))
                })
                .unwrap();
                let mut actual: Vec<_> = (0..length).collect();
                let mut scratch = vec![0; length / 2];
                let mut trace = Vec::new();
                stable_order(&mut actual, &mut scratch, &mut |a, b| {
                    trace.push((a, b));
                    Ok::<_, ()>(values[a].cmp(&values[b]))
                })
                .unwrap();
                assert_eq!(actual, expected, "length {length}");
                assert_eq!(trace, old_trace, "comparison schedule at length {length}");
                for pair in actual.windows(2) {
                    if values[pair[0]] == values[pair[1]] {
                        assert!(pair[0] < pair[1], "equal elements remain stable");
                    }
                }
            }
        }
    }

    #[test]
    fn two_element_merge_never_publishes_a_refused_or_equal_swap() {
        for result in [
            Ok(std::cmp::Ordering::Equal),
            Ok(std::cmp::Ordering::Less),
            Ok(std::cmp::Ordering::Greater),
            Err(23),
        ] {
            let mut order = [44, 9];
            let mut scratch = [usize::MAX];
            let mut calls = Vec::new();
            let actual = stable_order(&mut order, &mut scratch, &mut |a, b| {
                calls.push((a, b));
                result
            });
            assert_eq!(calls, [(44, 9)]);
            assert_eq!(actual, result.map(|_| ()));
            assert_eq!(
                order,
                if result == Ok(std::cmp::Ordering::Greater) {
                    [9, 44]
                } else {
                    [44, 9]
                }
            );
        }
    }

    #[test]
    fn a_throw_stops_at_the_same_comparison_without_modifying_values() {
        let values = [9, 2, 7, 3, 1, 8, 4, 0, 6, 5];
        for fail_at in 0..40 {
            let mut old_trace = Vec::new();
            let expected = allocating_reference((0..values.len()).collect(), &mut |a, b| {
                old_trace.push((a, b));
                if old_trace.len() == fail_at {
                    Err(fail_at)
                } else {
                    Ok(values[a].cmp(&values[b]))
                }
            });
            let mut order: Vec<_> = (0..values.len()).collect();
            let mut scratch = vec![0; values.len() / 2];
            let mut trace = Vec::new();
            let result = stable_order(&mut order, &mut scratch, &mut |a, b| {
                trace.push((a, b));
                if trace.len() == fail_at {
                    Err(fail_at)
                } else {
                    Ok(values[a].cmp(&values[b]))
                }
            });
            assert_eq!(result.as_ref().err(), expected.as_ref().err());
            if let Ok(expected) = expected {
                assert_eq!(order, expected);
            }
            assert_eq!(trace, old_trace);
        }
    }

    #[test]
    fn inconsistent_comparators_keep_the_existing_call_schedule() {
        for length in 2..65 {
            for modulus in 2..9 {
                let mut old_calls = 0;
                let mut old_trace = Vec::new();
                let expected = allocating_reference((0..length).collect(), &mut |a, b| {
                    old_calls += 1;
                    old_trace.push((a, b));
                    Ok::<_, ()>(((a + old_calls) % modulus).cmp(&(b % modulus)))
                })
                .unwrap();
                let mut order: Vec<_> = (0..length).collect();
                let mut scratch = vec![0; length / 2];
                let mut calls = 0;
                let mut trace = Vec::new();
                stable_order(&mut order, &mut scratch, &mut |a, b| {
                    calls += 1;
                    trace.push((a, b));
                    Ok::<_, ()>(((a + calls) % modulus).cmp(&(b % modulus)))
                })
                .unwrap();
                assert_eq!(order, expected);
                assert_eq!(calls, old_calls);
                assert_eq!(trace, old_trace);
            }
        }
    }

    fn reference_permutation_steps(order: &[usize]) -> usize {
        let mut inverse = vec![0; order.len()];
        let mut steps = 0;
        for (destination, &source) in order.iter().enumerate() {
            steps += 1;
            inverse[source] = destination;
        }
        for start in 0..order.len() {
            while inverse[start] != start {
                steps += 1;
                let target = inverse[start];
                inverse.swap(start, target);
            }
        }
        steps
    }

    #[test]
    fn cycle_swaps_apply_destination_to_source_order_without_cloning_payloads() {
        // All permutations up to seven values, including multi-cycle orders.
        fn check(order: &mut [usize], fixed: usize) {
            if fixed != order.len() {
                for index in fixed..order.len() {
                    order.swap(fixed, index);
                    check(order, fixed + 1);
                    order.swap(fixed, index);
                }
                return;
            }
            struct Payload(usize); // Intentionally no Clone or Copy.
            let mut items: Vec<_> = (0..order.len()).map(Payload).collect();
            let mut remaining = order.to_vec();
            let mut steps = 0;
            apply_order(&mut items, &mut remaining, &mut || {
                steps += 1;
                Ok::<_, ()>(())
            })
            .unwrap();
            assert_eq!(
                items.iter().map(|item| item.0).collect::<Vec<_>>(),
                order.to_vec()
            );
            assert_eq!(remaining, (0..order.len()).collect::<Vec<_>>());
            assert_eq!(steps, reference_permutation_steps(order));
            assert!(steps <= items.len() + items.len().saturating_sub(1));
        }
        for length in 0..8 {
            check(&mut (0..length).collect::<Vec<_>>(), 0);
        }
    }

    #[test]
    fn resource_failure_in_permutation_never_loses_or_duplicates_a_payload() {
        let order = [2, 4, 1, 0, 3];
        for fail_at in 1..11 {
            let mut values = [0, 1, 2, 3, 4];
            let mut remaining = order;
            let mut steps = 0;
            let result = apply_order(&mut values, &mut remaining, &mut || {
                steps += 1;
                if steps == fail_at {
                    Err(fail_at)
                } else {
                    Ok(())
                }
            });
            if result.is_ok() {
                assert_eq!(values, order);
            } else {
                assert_eq!(steps, fail_at);
            }
            values.sort_unstable();
            assert_eq!(values, [0, 1, 2, 3, 4]);
        }
    }

    #[test]
    fn merges_touch_only_the_left_half_scratch_at_power_of_two_boundaries() {
        for length in [2, 3, 4, 5, 15, 16, 17, 63, 64, 65, 255, 256, 257, 1023] {
            for pattern in 0..4 {
                let values: Vec<_> = (0..length)
                    .map(|index| match pattern {
                        0 => index,
                        1 => length - index,
                        2 => index % 3,
                        _ => (index * 17) % 31,
                    })
                    .collect();
                let mut order: Vec<_> = (0..length).collect();
                let mut storage = vec![usize::MAX; length / 2 + 2];
                let (canary, rest) = storage.split_at_mut(1);
                let (scratch, tail) = rest.split_at_mut(length / 2);
                stable_order(&mut order, scratch, &mut |a, b| {
                    Ok::<_, ()>(values[a].cmp(&values[b]))
                })
                .unwrap();
                assert_eq!(canary, &[usize::MAX]);
                assert_eq!(tail, &[usize::MAX]);
                let mut expected: Vec<_> = (0..length).collect();
                expected.sort_by_key(|index| values[*index]);
                assert_eq!(order, expected);
            }
        }
    }

    #[test]
    fn permutation_refusal_preserves_nonclone_payload_ownership() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct Payload(usize, Rc<Cell<usize>>);
        impl Drop for Payload {
            fn drop(&mut self) {
                self.1.set(self.1.get() + 1);
            }
        }
        let original = [3, 0, 5, 1, 2, 4];
        let total = reference_permutation_steps(&original);
        for fail_at in 1..=total + 1 {
            let drops: Vec<_> = (0..original.len()).map(|_| Rc::new(Cell::new(0))).collect();
            let mut items: Vec<_> = drops
                .iter()
                .enumerate()
                .map(|(index, count)| Payload(index, Rc::clone(count)))
                .collect();
            let mut order = original;
            let mut steps = 0;
            let result = apply_order(&mut items, &mut order, &mut || {
                steps += 1;
                if steps == fail_at { Err(()) } else { Ok(()) }
            });
            assert_eq!(result.is_ok(), fail_at > total);
            assert!(drops.iter().all(|count| count.get() == 0));
            if result.is_ok() {
                assert_eq!(
                    items.iter().map(|item| item.0).collect::<Vec<_>>(),
                    original
                );
            }
            let mut identities: Vec<_> = items.iter().map(|item| item.0).collect();
            identities.sort_unstable();
            assert_eq!(identities, (0..original.len()).collect::<Vec<_>>());
            drop(items);
            assert!(drops.iter().all(|count| count.get() == 1));
        }
    }

    #[test]
    fn monotone_runs_need_one_comparison_per_adjacent_pair() {
        for length in [0, 1, 2, 3, 16, 17, 255, 256, 257, 1024] {
            for pattern in 0..3 {
                let values: Vec<_> = (0..length)
                    .map(|index| match pattern {
                        0 => index,
                        1 => length - index,
                        _ => index / 3,
                    })
                    .collect();
                let mut order: Vec<_> = (0..length).collect();
                let mut calls = 0;
                assert!(
                    monotone_order(&mut order, &mut |a, b| {
                        calls += 1;
                        Ok::<_, ()>(values[a].cmp(&values[b]))
                    })
                    .unwrap()
                );
                let mut expected: Vec<_> = (0..length).collect();
                expected.sort_by_key(|index| values[*index]);
                assert_eq!(order, expected);
                assert_eq!(calls, length.saturating_sub(1));
            }
        }
    }

    #[test]
    fn descending_ties_and_disordered_runs_keep_the_stable_fallback() {
        for values in [
            vec![3, 2, 2, 1],
            vec![4, 3, 2, 2],
            vec![1, 1, 0],
            vec![0, 1, 0],
            vec![3, 1, 2],
            vec![0, 1, 2, 3, 2],
        ] {
            let original: Vec<_> = (0..values.len()).collect();
            let mut order = original.clone();
            assert!(
                !monotone_order(&mut order, &mut |a, b| {
                    Ok::<_, ()>(values[a].cmp(&values[b]))
                })
                .unwrap()
            );
            assert_eq!(order, original, "failed proof must not permute indices");
            stable_order(&mut order, &mut vec![0; values.len() / 2], &mut |a, b| {
                Ok::<_, ()>(values[a].cmp(&values[b]))
            })
            .unwrap();
            let mut expected = original;
            expected.sort_by_key(|index| values[*index]);
            assert_eq!(order, expected);
        }
    }

    #[test]
    fn every_probe_refusal_preserves_the_original_index_order() {
        for length in 2..65 {
            for descending in [false, true] {
                for fail_at in 1..length {
                    let original: Vec<_> = (0..length).collect();
                    let mut order = original.clone();
                    let mut calls = 0;
                    let result = monotone_order(&mut order, &mut |a, b| {
                        calls += 1;
                        if calls == fail_at {
                            return Err(fail_at);
                        }
                        Ok(if descending { b.cmp(&a) } else { a.cmp(&b) })
                    });
                    assert_eq!(result, Err(fail_at));
                    assert_eq!(calls, fail_at);
                    assert_eq!(order, original);
                }
            }
        }
    }

    #[test]
    fn monotone_eligibility_excludes_every_observable_conversion_carrier() {
        use std::sync::Arc;

        for value in [
            Value::Object(ObjectId(0)),
            Value::Function(0),
            Value::Closure(0),
            Value::Iterator(0),
            Value::Generator(0),
            Value::Promise(0),
            Value::Accessor {
                get: None,
                set: None,
            },
            Value::Str(JsString::from("a".repeat(2048)).concat(&JsString::from("b".repeat(2048)))),
        ] {
            assert!(!immutable_sort_primitive(&value));
        }
        for value in [
            Value::Undefined,
            Value::Null,
            Value::Bool(true),
            Value::Bool(false),
            Value::Int(i64::MIN),
            Value::Float(f64::NAN.into()),
            Value::Float((-0.0).into()),
            Value::Float(f64::INFINITY.into()),
            Value::BigInt(Arc::from("123456789012345678901234567890")),
            Value::Str(JsString::from("\u{1f600}\u{e000}")),
            Value::Str(JsString::from_code_units(&[0xd800])),
        ] {
            assert!(immutable_sort_primitive(&value));
        }
    }

    fn sort_config(mut config: InterpreterConfig) -> InterpreterConfig {
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        config
    }

    fn numeric_receiver(config: InterpreterConfig, floating: bool) -> (InterpreterCore, ObjectId) {
        let mut core = InterpreterCore::new(sort_config(config), "packed-sort");
        core.json_observe_label(Label::Public).unwrap();
        let mut items: Vec<_> = (0..13).rev().map(Value::Int).collect();
        if floating {
            items[2] = Value::Float((-0.0).into());
            items[11] = Value::Float((-3.25).into());
        }
        let id = core.alloc_array_from_values(&items).unwrap();
        assert_eq!(
            core.packed_sort_kind(id, 13),
            Some(if floating {
                super::DenseElementKind::PackedF64
            } else {
                super::DenseElementKind::PackedSmi
            })
        );
        core.gc_clear_remembered_set();
        (core, id)
    }

    #[test]
    fn default_storage_sort_follows_utf16_at_decimal_prefixes_and_integer_limits() {
        let mut integers = vec![i64::MIN, i64::MAX, 0, -1, 1, 1, 10, 100, -11, 101, -10];
        for power in 0..=18 {
            let base = 10_i64.pow(power);
            for n in [base - 1, base, base + 1, 9 * base] {
                integers.extend([n, -n]);
            }
        }
        let mut state = 0x7d46_2e65_91bb_f613_u64;
        for _ in 0..4096 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            integers.push(state as i64);
        }
        let original: Vec<_> = integers.iter().copied().map(Value::Int).collect();
        integers.sort_by_cached_key(|n| n.to_string().encode_utf16().collect::<Vec<_>>());
        assert_eq!(
            InterpreterCore::sort_storage_values(original),
            integers.into_iter().map(Value::Int).collect::<Vec<_>>()
        );

        // Distinct values with equal string keys must retain their identities.
        let mut mixed = Vec::new();
        for index in 0..513 {
            mixed.push(if index % 2 == 0 {
                Value::Int(index % 17)
            } else {
                Value::str((index % 17).to_string())
            });
        }
        let mut stable = mixed.clone();
        stable.sort_by_cached_key(InterpreterCore::sort_utf16_key);
        assert_eq!(InterpreterCore::sort_storage_values(mixed), stable);
    }

    #[test]
    fn default_storage_sort_preserves_packed_arrays_and_rechecks_writability() {
        use crate::baseline_interpreter::PropertyAttributes;
        use crate::ir_contract::RegRange;
        let no_args = RegRange { start: 0, count: 0 };
        for floating in [false, true] {
            let (mut core, id) = numeric_receiver(InterpreterConfig::quickjs_defaults(), floating);
            let slot = id.0 as usize;
            core.mutate_heap(|heap| {
                heap[slot].properties.insert_index(0, Value::Int(12));
            });
            assert!(!core.heap[slot].properties.is_materialized_view_cached());
            assert!(core.array_sorts_on_element_storage(id, no_args).unwrap());
            let receiver = core.sort_storage_receiver(id, 13).unwrap();
            let mut values: Vec<_> = (0..13)
                .map(|idx| receiver.properties.get_index_value(idx).unwrap())
                .collect();
            values = InterpreterCore::sort_storage_values(values);
            for (index, value) in values.iter().enumerate() {
                core.packed_sort_write(id, index as u32, value).unwrap();
            }
            assert_eq!(core.heap[slot].properties.dense_elems_len(), 13);
            assert!(!core.heap[slot].properties.is_materialized_view_cached());
            for (index, value) in values.into_iter().enumerate() {
                assert_eq!(
                    core.heap[slot].properties.get_index_value(index as u32),
                    Some(value)
                );
            }
            assert!(core.sort_storage_receiver(id, 12).is_none());
            core.set_reg(0, Value::Function(1));
            assert!(
                !core
                    .array_sorts_on_element_storage(id, RegRange { start: 0, count: 1 })
                    .unwrap()
            );
            core.mutate_heap(|heap| {
                heap[slot].property_attributes_mut().insert(
                    InterpreterCore::generic_index_key(3),
                    PropertyAttributes {
                        writable: false,
                        ..Default::default()
                    },
                );
            });
            assert!(!core.array_sorts_on_element_storage(id, no_args).unwrap());
            assert!(core.sort_storage_receiver(id, 13).is_none());
            core.mutate_heap(|heap| {
                heap[slot].property_attributes_mut().clear();
                heap[slot].properties.insert_index(
                    3,
                    Value::Accessor {
                        get: None,
                        set: None,
                    },
                );
            });
            assert!(!core.array_sorts_on_element_storage(id, no_args).unwrap());
            assert!(core.sort_storage_receiver(id, 13).is_none());
        }
    }

    #[test]
    fn packed_sort_capture_keeps_string_key_witnesses_and_exact_read_costs() {
        use crate::deterministic_replay::WitnessMode;
        for mode in [
            WitnessMode::BoundaryOnly,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::CanonicalPropertyResolution,
        ] {
            for in_place in [false, true] {
                for floating in [false, true] {
                    for budget in 0..=39 {
                        let run = |fast| {
                            let mut config = InterpreterConfig::quickjs_defaults();
                            config.witness_mode = mode;
                            let (mut core, id) = numeric_receiver(config, floating);
                            core.config.instruction_budget = budget;
                            let mut seen = Vec::new();
                            let outcome: Result<(), InterpreterError> =
                                (0..13).try_for_each(|index| {
                                    core.charge_native_hole_read()?;
                                    if fast {
                                        seen.push(
                                            core.packed_sort_read(id, index, in_place)?.unwrap(),
                                        );
                                    } else {
                                        let key =
                                            InterpreterCore::generic_index_key(u64::from(index));
                                        if in_place {
                                            assert!(core.generic_has(None, id, &key)?);
                                        }
                                        core.observe_scoped_callback_result()?;
                                        seen.push(core.generic_get(None, id, &key)?);
                                        core.observe_scoped_callback_result()?;
                                    }
                                    Ok(())
                                });
                            (outcome, seen, core)
                        };
                        let (result, values, fast) = run(true);
                        let (reference, expected, ordinary) = run(false);
                        assert_eq!(result, reference);
                        assert_eq!(values, expected);
                        // Get costs one work tick, HasProperty another for
                        // sort. The next hole-read admission also includes
                        // every preceding native read, even for packed data.
                        let ticks = 1 + u64::from(in_place);
                        let admitted = budget.div_ceil(ticks + 1).min(budget / ticks).min(13);
                        assert_eq!(values.len() as u64, admitted, "{in_place} {budget}");
                        assert_eq!(result.is_ok(), admitted == 13);
                        assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
                        assert_eq!(
                            fast.native_hole_reads.get(),
                            ordinary.native_hole_reads.get()
                        );
                        assert_eq!(fast.nondeterminism_trace, ordinary.nondeterminism_trace);
                        assert_eq!(fast.seed_epoch, ordinary.seed_epoch);
                        assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
                    }
                }
            }
        }
    }

    #[test]
    fn packed_sort_writes_preserve_every_partial_commit_and_seed_boundary() {
        for floating in [false, true] {
            for cancelled in [false, true] {
                for budget in 0..=120 {
                    let run = |fast| {
                        let (mut core, id) =
                            numeric_receiver(InterpreterConfig::quickjs_defaults(), floating);
                        let token = crate::checkpoint::CancellationToken::new();
                        core.config.cancellation_token = Some(token.clone());
                        core.config.instruction_budget = budget;
                        let captured: Vec<_> = (0..13)
                            .rev()
                            .map(|idx| {
                                core.heap[id.0 as usize]
                                    .properties
                                    .get_index_value(idx)
                                    .unwrap()
                            })
                            .collect();
                        let result = captured.iter().enumerate().try_for_each(|(index, value)| {
                            core.charge_native_hole_read()?;
                            if cancelled && index == 3 {
                                token.cancel();
                            }
                            if fast {
                                core.packed_sort_write(id, index as u32, value)
                            } else {
                                let key = InterpreterCore::generic_index_key(index as u64);
                                core.generic_species_output_write(id, &key, |core| {
                                    core.generic_set(None, id, &key, value.clone())
                                })
                            }
                        });
                        (result, id, core)
                    };
                    let (actual, id, fast) = run(true);
                    let (expected, oid, ordinary) = run(false);
                    assert_eq!(id, oid);
                    assert_eq!(
                        actual, expected,
                        "budget={budget} floating={floating} cancelled={cancelled}"
                    );
                    if budget == 120 {
                        if cancelled {
                            assert_eq!(actual, Err(InterpreterError::Cancelled));
                        } else {
                            assert_eq!(actual, Ok(()));
                            assert_eq!(fast.instructions_executed, 13 * 8);
                        }
                    }
                    let index = id.0 as usize;
                    for i in 0..13 {
                        assert_eq!(
                            fast.heap[index].properties.get_index_value(i),
                            ordinary.heap[index].properties.get_index_value(i),
                            "budget={budget}, index={i}"
                        );
                    }
                    assert_eq!(
                        fast.heap[index].cached_dense_length,
                        ordinary.heap[index].cached_dense_length
                    );
                    assert_eq!(
                        fast.heap.slot_shape_id(index),
                        ordinary.heap.slot_shape_id(index)
                    );
                    assert_eq!(fast.gc_is_remembered(id), ordinary.gc_is_remembered(id));
                    assert_eq!(
                        fast.native_hole_reads.get(),
                        ordinary.native_hole_reads.get()
                    );
                    assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
                    assert_eq!(fast.seed_epoch, ordinary.seed_epoch, "budget={budget}");
                    assert_eq!(fast.nondeterminism_trace, ordinary.nondeterminism_trace);
                    assert_eq!(fast.object_mutation_labels, ordinary.object_mutation_labels);
                    assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
                    assert_eq!(
                        fast.estimated_memory_bytes(),
                        fast.recompute_estimated_memory_bytes()
                    );
                    assert_eq!(fast.json_parse_temporary_bytes, 0);
                }
            }
        }
    }

    #[test]
    fn packed_sort_rechecks_length_storage_and_observed_labels() {
        let setup = || numeric_receiver(InterpreterConfig::quickjs_defaults(), false);
        let (mut core, id) = setup();
        assert!(core.packed_sort_kind(id, 14).is_none());
        core.set_own_property_label(id, "2", &Label::Secret)
            .unwrap();
        assert!(core.packed_sort_kind(id, 13).is_none());
        let (mut core, id) = setup();
        core.join_direct_object_mutation_label(id, &Label::Secret)
            .unwrap();
        assert!(core.packed_sort_kind(id, 13).is_none());
        let (mut core, id) = setup();
        core.json_observe_label(Label::Secret).unwrap();
        assert!(core.packed_sort_kind(id, 13).is_none());
        let (mut core, id) = setup();
        core.set_object_property(id, "4".to_owned(), Value::Undefined)
            .unwrap();
        assert!(core.packed_sort_kind(id, 13).is_none());
        let (mut core, id) = setup();
        core.set_object_property(id, "length".to_owned(), Value::Int(7))
            .unwrap();
        assert!(core.packed_sort_kind(id, 13).is_none());
    }

    #[test]
    fn native_default_monotone_sort_has_linear_work_and_releases_scratch() {
        for config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            for descending in [false, true] {
                let mut core = InterpreterCore::new(sort_config(config.clone()), "monotone-sort");
                core.json_observe_label(Label::Public).unwrap();
                // Four-digit decimal spelling preserves the default lexical
                // ordering here; this is NOT a numeric-comparator fast path.
                let expected: Vec<_> = (1000..1257).map(Value::Int).collect();
                let mut items = expected.clone();
                if descending {
                    items.reverse();
                }
                let before = core.native_hole_reads.get();
                core.sort_captured_values(None, &mut items, &Value::Undefined)
                    .unwrap();
                assert_eq!(items, expected);
                let count = items.len() as u64;
                let swaps = if descending { count / 2 } else { 0 };
                // Index initialization + adjacent comparisons + permutation
                // destinations and swaps all use the real shared work meter.
                assert_eq!(core.native_hole_reads.get() - before, 3 * count - 1 + swaps);
                assert_eq!(core.json_parse_temporary_bytes, 0);
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }

    #[test]
    fn native_default_sort_preserves_equal_cross_type_keys_and_undefined_tail() {
        for config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            let mut core = InterpreterCore::new(sort_config(config), "monotone-sort-ties");
            core.json_observe_label(Label::Public).unwrap();
            let mut items = vec![
                Value::Undefined,
                Value::Int(3),
                Value::Int(2),
                Value::Str(JsString::from("2")),
                Value::Int(1),
                Value::Int(10),
            ];
            core.sort_captured_values(None, &mut items, &Value::Undefined)
                .unwrap();
            assert_eq!(
                items,
                vec![
                    Value::Int(1),
                    Value::Int(10),
                    Value::Int(2),
                    Value::Str(JsString::from("2")),
                    Value::Int(3),
                    Value::Undefined,
                ]
            );
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn native_probe_budget_refusal_does_not_publish_partial_sorting() {
        for config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            for compared in [0, 1, 63, 255] {
                let mut core =
                    InterpreterCore::new(sort_config(config.clone()), "monotone-sort-budget");
                core.json_observe_label(Label::Public).unwrap();
                let original: Vec<_> = (1000..1257).rev().map(Value::Int).collect();
                let mut items = original.clone();
                let before = core.native_hole_reads.get();
                core.config.instruction_budget =
                    core.instructions_executed + before + items.len() as u64 + compared;
                assert!(matches!(
                    core.sort_captured_values(None, &mut items, &Value::Undefined),
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
                assert_eq!(items, original);
                assert_eq!(core.json_parse_temporary_bytes, 0);
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }

    #[test]
    fn native_monotone_probe_keeps_pending_callback_provenance() {
        let mut core = InterpreterCore::new(
            sort_config(InterpreterConfig::quickjs_defaults()),
            "monotone-sort-provenance",
        );
        core.json_observe_label(Label::Public).unwrap();
        core.replace_pending_hostcall_result_label(Some(Label::Secret))
            .unwrap();
        let mut items = vec![Value::Int(1), Value::Int(2), Value::Int(3)];
        core.sort_captured_values(None, &mut items, &Value::Undefined)
            .unwrap();
        assert_eq!(items, vec![Value::Int(1), Value::Int(2), Value::Int(3)]);
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(Label::Secret)
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    fn subtraction_module() -> crate::ir_contract::Ir3Module {
        use crate::hash_tiers::ContentHash;
        use crate::ir_contract::{Ir3FunctionDesc, Ir3Instruction, Ir3Module};

        let mut module = Ir3Module::new(ContentHash::compute(b"dense-sort-budget"), "dense-sort");
        module.instructions = vec![
            Ir3Instruction::Halt,
            Ir3Instruction::Sub {
                dst: 2,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Return { value: 2 },
        ];
        module.function_table = vec![
            Ir3FunctionDesc {
                entry: 0,
                arity: 0,
                frame_size: 4,
                name: Some("main".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
            Ir3FunctionDesc {
                entry: 1,
                arity: 2,
                frame_size: 3,
                name: Some("cmp".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
        ];

        module
    }

    #[test]
    fn signed_sort_keys_preserve_callback_frames_ties_and_wide_fallback() {
        let module = subtraction_module();
        let cmp = Value::Function(1);
        for last in [
            Value::Int(-1),
            Value::Int(i64::from(i32::MIN) - 1),
            Value::Int(i64::from(i32::MAX) + 1),
            Value::Float(0.5.into()),
        ] {
            let original = [
                Value::Int(i64::from(i32::MAX)),
                Value::Int(-1),
                Value::Int(0),
                Value::Int(i64::from(i32::MIN)),
                Value::Int(0),
                last,
            ];
            let make = || {
                let mut core = InterpreterCore::new(
                    sort_config(InterpreterConfig::quickjs_defaults()),
                    "signed-sort",
                );
                core.json_observe_label(Label::Public).unwrap();
                core
            };
            let mut reference = make();
            let mut core = make();
            let order = {
                let mut compare = reference.sort_comparisons(Some(&module), &cmp);
                allocating_reference((0..original.len()).collect(), &mut |a, b| {
                    compare(&original[a], &original[b])
                })
                .unwrap()
            };
            let expected: Vec<_> = order.iter().map(|&i| original[i].clone()).collect();
            let mut actual = original;
            core.sort_captured_values(Some(&module), &mut actual, &cmp)
                .unwrap();
            assert_eq!(actual.as_slice(), expected);
            assert_eq!(core.instructions_executed, reference.instructions_executed);
            assert_eq!(
                core.native_hole_reads.get(),
                reference.native_hole_reads.get()
                    + (actual.len() + reference_permutation_steps(&order)) as u64
            );
            assert_eq!(core.registers.value, reference.registers.value);
            assert_eq!(core.seed_epoch, reference.seed_epoch);
            assert_eq!(core.nondeterminism_trace, reference.nondeterminism_trace);
            assert_eq!(core.json_parse_temporary_bytes, 0);
        }
    }

    #[test]
    fn dense_leaf_sort_meters_writes_after_comparator_work() {
        let module = subtraction_module();
        for profile in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            for initial_ticks in [0u64, 17] {
                for prior_reads in [0u64, 5] {
                    // Capturing two elements costs two native steps; the
                    // comparator costs CallMethod + Sub + Return + Halt.
                    // The last two steps admit the writes independently.
                    for remaining in [6u64, 7, 8] {
                        let mut core =
                            InterpreterCore::new(sort_config(profile.clone()), "dense-sort-budget");
                        core.json_observe_label(Label::Public).unwrap();
                        let array = core
                            .alloc_array_from_values(&[Value::Int(2), Value::Int(1)])
                            .unwrap();
                        core.gc_clear_remembered_set();
                        core.instructions_executed = initial_ticks;
                        core.native_hole_reads.set(prior_reads);
                        let budget = initial_ticks + prior_reads + remaining;
                        core.config.instruction_budget = budget;

                        let result = core.try_fast_generic_sort_dense_leaf(
                            &module,
                            array,
                            2,
                            &Value::Function(1),
                        );
                        if remaining < 8 {
                            assert_eq!(
                                result,
                                Err(InterpreterError::BudgetExhausted {
                                    executed: initial_ticks + 4,
                                    budget,
                                }),
                                "initial={initial_ticks}, prior={prior_reads}, remaining={remaining}"
                            );
                        } else {
                            assert_eq!(result, Ok(Some(Value::Object(array))));
                        }
                        let observed: Vec<_> = (0..2)
                            .map(|index| {
                                core.heap
                                    .get(array.0 as usize)
                                    .and_then(|object| object.properties.get_index(index))
                                    .cloned()
                                    .unwrap()
                            })
                            .collect();
                        let expected = match remaining {
                            6 => vec![Value::Int(2), Value::Int(1)],
                            7 => vec![Value::Int(1), Value::Int(1)],
                            8 => vec![Value::Int(1), Value::Int(2)],
                            _ => unreachable!(),
                        };
                        assert_eq!(observed, expected, "only admitted writes may commit");
                        assert_eq!(core.gc_is_remembered(array), remaining >= 7);
                        assert_eq!(core.instructions_executed, initial_ticks + 4);
                        assert_eq!(
                            core.native_hole_reads.get(),
                            prior_reads + if remaining == 6 { 3 } else { 4 }
                        );
                        assert_eq!(core.json_parse_temporary_bytes, 0);
                        assert_eq!(
                            core.estimated_memory_bytes(),
                            core.recompute_estimated_memory_bytes()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn dense_leaf_sort_activates_under_public_context_and_respects_secret_context() {
        use crate::hash_tiers::ContentHash;
        use crate::ir_contract::{Ir3FunctionDesc, Ir3Instruction, Ir3Module};

        let mut module = Ir3Module::new(ContentHash::compute(b"dense-leaf-sort"), "dense-leaf");
        module.instructions = vec![
            Ir3Instruction::Halt,
            Ir3Instruction::Sub {
                dst: 2,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::Return { value: 2 },
        ];
        module.function_table = vec![
            Ir3FunctionDesc {
                entry: 0,
                arity: 0,
                frame_size: 4,
                name: Some("main".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
            Ir3FunctionDesc {
                entry: 1,
                arity: 2,
                frame_size: 3,
                name: Some("cmp".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
        ];

        let mut core = InterpreterCore::new(
            sort_config(InterpreterConfig::quickjs_defaults()),
            "dense-leaf-public-context",
        );
        // Mirror `generic_sort_properties`'s real entry state where the inline
        // observation context holds `Some(Label::Public)`.
        core.json_observe_label(Label::Public).unwrap();
        let arr = core
            .alloc_array_from_values(&[
                Value::Undefined,
                Value::Int(42),
                Value::Int(-5),
                Value::Float(f64::NAN.into()),
                Value::Int(7),
                Value::Int(-5),
            ])
            .unwrap();
        let cmp = Value::Function(1);
        let fast = core
            .try_fast_generic_sort_dense_leaf(&module, arr, 6, &cmp)
            .expect("public dense leaf sort should succeed");
        assert_eq!(
            fast,
            Some(Value::Object(arr)),
            "dense leaf sort fast path must activate under Some(Label::Public) context"
        );
        let sorted: Vec<Value> = (0..6)
            .map(|i| {
                core.heap
                    .get(arr.0 as usize)
                    .and_then(|o| o.properties.get_index(i))
                    .cloned()
                    .unwrap()
            })
            .collect();
        assert_eq!(sorted[0], Value::Int(-5));
        assert_eq!(sorted[1], Value::Int(-5));
        assert_eq!(sorted[5], Value::Undefined);
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        // Non-Public context must refuse the fast path so IFC provenance stays intact.
        core.json_observe_label(Label::Secret).unwrap();
        let secret_fast = core
            .try_fast_generic_sort_dense_leaf(&module, arr, 6, &cmp)
            .expect("secret context check should not fail");
        assert!(
            secret_fast.is_none(),
            "dense leaf sort fast path must bail under Secret context"
        );
    }
}
