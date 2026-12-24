//! Live sparse moves shared by Array mutation algorithms.
//!
//! A missing source still deletes its destination. Seeking only source keys
//! would therefore leave stale destination properties behind. Seek both CURRENT
//! intervals and stop at the first candidate in either, without retaining any
//! candidate across a getter, setter or proxy operation. Actual moves remain
//! HasProperty/Get/Set/Delete through the existing native property machinery.

use super::iteration::{MIN_SPARSE_INTERVAL, NextIndex};
use super::*;

struct MoveCursor {
    source: u64,
    target: u64,
    // Linear targets advance with the source. Reverse pairs instead use an
    // exclusive upper bound and approach the untouched midpoint from above.
    mirrored: bool,
    front: u64,
    back: u64,
    backwards: bool,
    sparse: bool,
    probes_left: u64,
}

impl MoveCursor {
    fn new(source: u64, target: u64, count: u64, backwards: bool) -> Self {
        // Every caller has already performed its method's length/coercion
        // checks. All arithmetic below is within the original safe interval.
        debug_assert!(source <= MAX_SAFE_LENGTH && count <= MAX_SAFE_LENGTH - source);
        debug_assert!(target <= MAX_SAFE_LENGTH && count <= MAX_SAFE_LENGTH - target);
        Self {
            source,
            target,
            mirrored: false,
            front: 0,
            back: count,
            backwards,
            sparse: count >= MIN_SPARSE_INTERVAL,
            probes_left: 0,
        }
    }

    fn mirrored(length: u64) -> Self {
        debug_assert!(length <= MAX_SAFE_LENGTH);
        let count = length / 2;
        Self {
            source: 0,
            target: length,
            mirrored: true,
            front: 0,
            back: count,
            backwards: false,
            sparse: count >= MIN_SPARSE_INTERVAL,
            probes_left: 0,
        }
    }

    fn target_range(&self) -> (u64, u64, bool) {
        if self.mirrored {
            (self.target - self.back, self.target - self.front, true)
        } else {
            (
                self.target + self.front,
                self.target + self.back,
                self.backwards,
            )
        }
    }

    fn target_offset(&self, candidate: NextIndex, edge: u64) -> Option<u64> {
        match candidate {
            NextIndex::Present(index) if self.mirrored => Some(self.target - 1 - index),
            other => candidate_offset(other, self.target, edge),
        }
    }

    fn next(
        &mut self,
        core: &mut InterpreterCore,
        object: ObjectId,
    ) -> Result<Option<(u64, u64)>, InterpreterError> {
        if self.front == self.back {
            return Ok(None);
        }
        let edge = if self.backwards {
            self.back - 1
        } else {
            self.front
        };
        let mut offset = edge;
        // Unlike a read-only cursor, this may omit absent Delete operations.
        // Retain ordinary writes whenever current control/callback provenance
        // is non-public, even if the receiver's own metadata is still public.
        if self.sparse
            && self.probes_left == 0
            && core
                .active_execution_context_label()
                .is_none_or(|label| label == &Label::Public)
            && core
                .active_inline_callback_context_label
                .as_ref()
                .is_none_or(|label| label == &Label::Public)
            && core
                .pending_hostcall_result_label
                .as_ref()
                .is_none_or(|label| label == &Label::Public)
        {
            let (source, source_work) = core.live_array_like_index(
                object,
                self.source + self.front,
                self.source + self.back,
                self.backwards,
            )?;
            self.probes_left = source_work.max(1);
            let source = candidate_offset(source, self.source, edge);
            // A source at the current edge must run immediately. Do not scan
            // unrelated destination metadata before its getter can throw.
            if source != Some(edge) {
                let (target_front, target_back, target_backwards) = self.target_range();
                let (target, target_work) = core.live_array_like_index(
                    object,
                    target_front,
                    target_back,
                    target_backwards,
                )?;
                self.probes_left = source_work.saturating_add(target_work).max(1);
                let target = self.target_offset(target, edge);
                let next = match (source, target) {
                    (Some(a), Some(b)) => Some(if self.backwards { a.max(b) } else { a.min(b) }),
                    (Some(index), None) | (None, Some(index)) => Some(index),
                    (None, None) => None,
                };
                let Some(next) = next else {
                    self.front = self.back;
                    return Ok(None);
                };
                offset = next;
            }
        } else {
            // Sequential work amortizes inventories of wide/named indices and
            // inherited dense prefixes. It cannot skip callback-created keys.
            self.probes_left = self.probes_left.saturating_sub(1);
        }
        if self.backwards {
            self.back = offset;
        } else {
            self.front = offset + 1;
        }
        // The caller owns the per-pair work check, including empty pairs.
        // Seeking separately charges its bounded storage/prototype probes.
        let target = if self.mirrored {
            self.target - 1 - offset
        } else {
            self.target + offset
        };
        Ok(Some((self.source + offset, target)))
    }
}

fn candidate_offset(candidate: NextIndex, base: u64, edge: u64) -> Option<u64> {
    match candidate {
        NextIndex::Present(index) => Some(index - base),
        NextIndex::Exhausted => None,
        NextIndex::Probe => Some(edge),
    }
}

impl InterpreterCore {
    /// The length of an Array whose elements can move in storage, without any
    /// guest code, if one of them or an argument may have a label. The property
    /// path runs a whole method under one label, which each protected element
    /// it meets raises for everything written afterwards.
    fn labeled_elements_length(&self, array: ObjectId) -> Result<Option<u32>, InterpreterError> {
        let Some(object) = self.heap.get(array.0 as usize) else {
            return Ok(None);
        };
        let Some(length) = mutation::mutation_length(object) else {
            return Ok(None);
        };
        let labeled = !self.all_register_labels_public
            || object
                .property_labels()
                .is_some_and(OrderedStringMap::has_index_keys);
        let moves_in_storage = labeled
            && object.is_array
            && object.brand() != Some(PROXY_TYPE_TAG)
            && object.typed_array.is_none()
            && !object.is_frozen
            && !object.is_non_extensible
            && object.property_attributes_is_empty()
            && object
                .properties
                .probe_index_key(length..u32::MAX, false)
                .0
                .is_none()
            && !self.mapped_argument_bindings.contains_key(&array)
            && self.array_has_dense_data_elements(array)
            && self.own_stored_runtime_property_label(array, &Self::generic_length_key())
                == Label::Public
            && self.array_mutation_plain_prototypes(array)?
            && self.json_parse_context_label()? == Label::Public;
        Ok(moves_in_storage.then_some(length))
    }

    /// `shift`, `unshift`, `reverse`, `fill` or `copyWithin` in storage, each
    /// element with its label. `None` has changed nothing and leaves the method
    /// to the property path.
    pub(super) fn move_labeled_elements(
        &mut self,
        kind: BuiltinFunctionKind,
        array: ObjectId,
        args: RegRange,
    ) -> Result<Option<Value>, InterpreterError> {
        use BuiltinFunctionKind as K;
        if !matches!(
            kind,
            K::ArrayShift | K::ArrayUnshift | K::ArrayReverse | K::ArrayFill | K::ArrayCopyWithin
        ) {
            return Ok(None);
        }
        let Some(length) = self.labeled_elements_length(array)? else {
            return Ok(None);
        };
        let bound = |core: &Self, index: u32, default: u32| {
            if core.generic_argument_label(args, index)? != Label::Public {
                return Ok::<_, InterpreterError>(None);
            }
            let value = core.builtin_arg(args, index)?;
            Ok(mutation::primitive_index(value, length, default))
        };
        let result = match kind {
            K::ArrayShift => {
                if length == 0 {
                    return Ok(None);
                }
                let (first, label) = self.labeled_element(array, 0)?;
                let rest = self.labeled_elements(array, 1..length)?;
                self.store_labeled_elements(array, 0, rest, [length, length - 1])?;
                self.join_pending_array_result_label(&label)?;
                first
            }
            K::ArrayUnshift => {
                let new_length = length
                    .checked_add(args.count)
                    .filter(|new_length| *new_length != u32::MAX && args.count > 0);
                let Some(new_length) = new_length else {
                    return Ok(None);
                };
                let mut elements = self.labeled_arguments(args, 0)?;
                elements.append(&mut self.labeled_elements(array, 0..length)?);
                self.store_labeled_elements(array, 0, elements, [length, new_length])?;
                Value::Int(i64::from(new_length))
            }
            K::ArrayReverse => {
                let mut elements = self.labeled_elements(array, 0..length)?;
                elements.reverse();
                self.store_labeled_elements(array, 0, elements, [length, length])?;
                Value::Object(array)
            }
            K::ArrayFill => {
                let (Some(start), Some(end)) = (bound(self, 1, 0)?, bound(self, 2, length)?) else {
                    return Ok(None);
                };
                let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let label = self.generic_argument_label(args, 0)?;
                let count = end.saturating_sub(start) as usize;
                self.check_temporary_memory_budget(
                    Self::estimate_label_bytes(&label).saturating_mul(count as u64),
                )?;
                let mut elements = self.element_buffer(count)?;
                elements.resize(count, (value, label));
                self.store_labeled_elements(array, start, elements, [length, length])?;
                Value::Object(array)
            }
            _ => {
                let (Some(target), Some(start), Some(end)) = (
                    bound(self, 0, 0)?,
                    bound(self, 1, 0)?,
                    bound(self, 2, length)?,
                ) else {
                    return Ok(None);
                };
                let count = end.saturating_sub(start).min(length - target);
                let elements = self.labeled_elements(array, start..start + count)?;
                self.store_labeled_elements(array, target, elements, [length, length])?;
                Value::Object(array)
            }
        };
        Ok(Some(result))
    }

    /// The same for `splice`, once its bounds are known and `removed`, a new
    /// Array, is allocated. `false` has changed nothing.
    pub(super) fn splice_labeled_elements(
        &mut self,
        array: ObjectId,
        removed: ObjectId,
        [length, start, count]: [u64; 3],
        args: RegRange,
    ) -> Result<bool, InterpreterError> {
        // The getter of `constructor` may have changed the Array.
        let Some(old_length) = self
            .labeled_elements_length(array)?
            .filter(|old_length| u64::from(*old_length) == length)
        else {
            return Ok(false);
        };
        // Both are within the length.
        let (Ok(start), Ok(count)) = (u32::try_from(start), u32::try_from(count)) else {
            return Ok(false);
        };
        let new_length = (old_length - count)
            .checked_add(args.count.saturating_sub(2))
            .filter(|new_length| *new_length != u32::MAX);
        let Some(new_length) = new_length else {
            return Ok(false);
        };
        for (index, (value, label)) in
            (0u64..).zip(self.labeled_elements(array, start..start + count)?)
        {
            self.create_data_property_or_throw(removed, index.to_string(), value)?;
            if label != Label::Public {
                self.set_own_runtime_property_label(
                    removed,
                    &Self::generic_index_key(index),
                    &label,
                )?;
                self.join_object_mutation_label(removed, &label)?;
            }
        }
        self.set_object_property(removed, "length".to_string(), Value::Int(i64::from(count)))?;
        let mut elements = self.labeled_arguments(args, 2)?;
        if new_length != old_length {
            elements.append(&mut self.labeled_elements(array, start + count..old_length)?);
        }
        self.store_labeled_elements(array, start, elements, [old_length, new_length])?;
        Ok(true)
    }

    fn labeled_element(
        &self,
        array: ObjectId,
        index: u32,
    ) -> Result<(Value, Label), InterpreterError> {
        let value = self
            .array_index_value(array, index as usize)?
            .unwrap_or(Value::Undefined);
        let label = self.own_array_element_label(array, index as usize);
        Ok((value, label.cloned().unwrap_or(Label::Public)))
    }

    fn labeled_elements(
        &self,
        array: ObjectId,
        range: std::ops::Range<u32>,
    ) -> Result<Vec<(Value, Label)>, InterpreterError> {
        let mut elements = self.element_buffer(range.len())?;
        let mut label_bytes = 0u64;
        for index in range {
            let element = self.labeled_element(array, index)?;
            if element.1 != Label::Public {
                label_bytes = label_bytes.saturating_add(Self::estimate_label_bytes(&element.1));
                self.check_temporary_memory_budget(label_bytes)?;
            }
            elements.push(element);
        }
        Ok(elements)
    }

    /// The arguments from `first` on.
    fn labeled_arguments(
        &self,
        args: RegRange,
        first: u32,
    ) -> Result<Vec<(Value, Label)>, InterpreterError> {
        (first..args.count.max(first))
            .map(|index| {
                let value = self.builtin_arg(args, index)?.unwrap_or(Value::Undefined);
                Ok((value, self.generic_argument_label(args, index)?))
            })
            .collect()
    }

    /// Write `elements` from `start` on and change the length of the Array from
    /// `old_length` to `new_length`.
    fn store_labeled_elements(
        &mut self,
        array: ObjectId,
        start: u32,
        elements: Vec<(Value, Label)>,
        [old_length, new_length]: [u32; 2],
    ) -> Result<(), InterpreterError> {
        for _ in &elements {
            self.charge_native_hole_read()?;
        }
        let highest = elements.iter().map(|(_, label)| label).max().cloned();
        let highest = highest.unwrap_or(Label::Public);
        if highest != Label::Public {
            self.join_object_mutation_label(array, &highest)?;
        }
        let outcome = (|| {
            for (index, (value, label)) in (start..).zip(elements) {
                self.set_object_property(array, index.to_string(), value)?;
                let key = Self::generic_index_key(u64::from(index));
                self.set_own_runtime_property_label(array, &key, &label)?;
            }
            for index in (new_length..old_length).rev() {
                self.array_delete_or_throw(array, &index.to_string())?;
                let key = Self::generic_index_key(u64::from(index));
                self.set_own_runtime_property_label(array, &key, &Label::Public)?;
            }
            if new_length != old_length {
                let length = Value::Int(i64::from(new_length));
                self.set_object_property(array, "length".to_string(), length)?;
            }
            Ok(())
        })();
        if outcome.is_err() {
            // An element may be stored without its label.
            self.raise_run_label(&highest)?;
            return outcome;
        }
        self.refresh_dense_length_cache(array, new_length as usize, true);
        Ok(())
    }

    /// Reverse visits lower Has/Get before upper Has/Get, then writes in the
    /// specification's order. A move in each direction would read changed
    /// values and reorder getters. Hold both values before either write.
    /// Only pairs proved absent on BOTH sides may be skipped, and no proof
    /// survives a getter, setter, proxy trap or nested reversal.
    pub(super) fn generic_reverse_properties(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        length: u64,
    ) -> Result<(), InterpreterError> {
        let mut cursor = MoveCursor::mirrored(length);
        while let Some((lower, upper)) = cursor.next(self, object)? {
            self.charge_native_hole_read()?;
            let lower_key = Self::generic_index_key(lower);
            let upper_key = Self::generic_index_key(upper);
            let lower_exists = self.generic_has(module, object, &lower_key)?;
            self.observe_scoped_callback_result()?;
            let lower_value = if lower_exists {
                let value = self.generic_get(module, object, &lower_key)?;
                self.observe_scoped_callback_result()?;
                value
            } else {
                Value::Undefined
            };
            let upper_exists = self.generic_has(module, object, &upper_key)?;
            self.observe_scoped_callback_result()?;
            let upper_value = if upper_exists {
                let value = self.generic_get(module, object, &upper_key)?;
                self.observe_scoped_callback_result()?;
                value
            } else {
                Value::Undefined
            };
            match (lower_exists, upper_exists) {
                (true, true) => {
                    self.generic_species_output_write(object, &lower_key, |core| {
                        core.generic_set(module, object, &lower_key, upper_value)
                    })?;
                    self.observe_scoped_callback_result()?;
                    self.generic_species_output_write(object, &upper_key, |core| {
                        core.generic_set(module, object, &upper_key, lower_value)
                    })?;
                }
                (false, true) => {
                    self.generic_species_output_write(object, &lower_key, |core| {
                        core.generic_set(module, object, &lower_key, upper_value)
                    })?;
                    self.observe_scoped_callback_result()?;
                    self.generic_delete(module, object, &upper_key)?;
                }
                (true, false) => {
                    self.generic_delete(module, object, &lower_key)?;
                    self.observe_scoped_callback_result()?;
                    self.generic_species_output_write(object, &upper_key, |core| {
                        core.generic_set(module, object, &upper_key, lower_value)
                    })?;
                }
                (false, false) => {}
            }
            self.observe_scoped_callback_result()?;
        }
        Ok(())
    }

    /// Move in the caller's prescribed direction. Both ranges belong to the
    /// same receiver, so overlap and source/destination aliasing stay live.
    pub(super) fn generic_move_range(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        source: u64,
        target: u64,
        count: u64,
        backwards: bool,
    ) -> Result<(), InterpreterError> {
        let mut cursor = MoveCursor::new(source, target, count, backwards);
        while let Some((from, to)) = cursor.next(self, object)? {
            self.generic_move(module, object, from, to)?;
        }
        Ok(())
    }

    /// Delete a captured interval without reading its values. Identical
    /// source/target ranges reuse the live move cursor's absence proof and
    /// provenance gates. Inherited candidates are harmless conservative work;
    /// only the actual receiver's [[Delete]] is invoked, never Has or Get.
    pub(super) fn generic_delete_range(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        start: u64,
        count: u64,
        backwards: bool,
    ) -> Result<(), InterpreterError> {
        let mut cursor = MoveCursor::new(start, start, count, backwards);
        while let Some((index, _)) = cursor.next(self, object)? {
            self.charge_native_hole_read()?;
            self.generic_delete(module, object, &Self::generic_index_key(index))?;
            self.observe_scoped_callback_result()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod reverse_tests;
