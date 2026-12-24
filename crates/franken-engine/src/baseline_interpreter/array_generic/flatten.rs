//! One callback-safe FlattenIntoArray walker for Arrays and array-likes.
//!
//! Each source owns a live cursor and its captured length. Child traversal
//! never freezes the parent's unread keys. The explicit stack is fallibly
//! allocated and charged across callbacks; every exit releases that scratch.

use super::*;

struct FlattenFrame {
    source: ObjectId,
    cursor: LiveArrayCursor,
    depth: f64,
    mapped: bool,
}

impl FlattenFrame {
    fn new(source: ObjectId, length: u64, depth: f64, mapped: bool) -> Self {
        Self {
            source,
            cursor: LiveArrayCursor::new(0, length, false, false),
            depth,
            mapped,
        }
    }
}

fn frame_bytes(capacity: usize) -> u64 {
    u64::try_from(capacity)
        .unwrap_or(u64::MAX)
        .saturating_mul(std::mem::size_of::<FlattenFrame>() as u64)
}

impl InterpreterCore {
    /// ES FlattenIntoArray: top-level mapping only, depth-first nested Array
    /// expansion, and CreateDataPropertyOrThrow at consecutive output indices.
    /// The caller owns the species/provenance scope. Only the top frame is
    /// mapped: pin its source and species result while the mapper runs.
    /// Getters and traps still run without a nested collection request.
    ///
    /// In a new intrinsic Array, an element from a source that has no other
    /// label than those of its elements keeps its own.
    pub(super) fn generic_flatten_into(
        &mut self,
        module: Option<&Ir3Module>,
        target: ArraySpeciesAllocation,
        source: ObjectId,
        source_len: u64,
        depth: f64,
        mapper: Option<(&Value, &Value)>,
    ) -> Result<(), InterpreterError> {
        let ArraySpeciesAllocation {
            object: target,
            intrinsic,
        } = target;
        let mut stack = Vec::new();
        let mut reserved = 0;
        let outcome = (|| {
            self.push_flatten_frame(
                &mut stack,
                &mut reserved,
                FlattenFrame::new(source, source_len, depth, true),
            )?;
            let mut target_index = 0u64;
            while let Some(frame) = stack.last_mut() {
                // Even an empty source, a cycle, or a callback-free descent
                // must consume work. Never let flat(Infinity) grow forever.
                self.json_charge_work()?;
                let from = frame.source;
                let depth_left = frame.depth;
                let mapped = frame.mapped;
                let by_element = intrinsic && self.labels_only_its_elements(from)?;
                // An empty nested Array still controls the compacted output's
                // shape. Retain its length/mutation provenance on a species
                // result that may already have a Public alias, including when
                // this frame emits no element at all.
                if !by_element {
                    let prefix_label =
                        self.array_result_prefix_label(from, target, &Label::Public)?;
                    self.record_array_result_prefix_label(target, &prefix_label)?;
                }
                self.observe_scoped_callback_result()?;
                let Some(index) = frame.cursor.next(self, from)? else {
                    stack.pop();
                    continue;
                };
                let key = Self::generic_index_key(index);
                let mut element;
                let mut element_label;
                if by_element {
                    // What a getter observed stays observed for the rest.
                    let read = self.array_index_get(module, from, index as usize)?;
                    element_label = self.array_element_label(from, index as usize);
                    self.observe_scoped_callback_result()?;
                    let Some(value) = read else {
                        continue;
                    };
                    element = value;
                } else {
                    let present = self.generic_has(module, from, &key)?;
                    self.observe_scoped_callback_result()?;
                    if !present {
                        continue;
                    }
                    let prior_pending = self.take_pending_hostcall_result_label();
                    let element_result = self.generic_get(module, from, &key);
                    let get_label = self
                        .pending_hostcall_result_label
                        .clone()
                        .unwrap_or(Label::Public);
                    if let Some(prev) = prior_pending {
                        let merged = prev.join(&get_label);
                        self.replace_pending_hostcall_result_label(Some(merged))?;
                    }
                    self.observe_scoped_callback_result()?;
                    element = element_result?;
                    element_label = self.runtime_property_label(from, &key).join(&get_label);
                    if let Some(storage) = self.binary_storage_label_ref(from) {
                        element_label = element_label.join(storage);
                    }
                }
                if mapped
                    && by_element
                    && let Some((mapper, this_arg)) = mapper
                {
                    let arguments = [
                        element,
                        Self::generic_length_value(index),
                        self.generic_object_value(from),
                    ];
                    (element, element_label) = self.with_gc_nested_request(
                        vec![Value::Object(target), Value::Object(source)],
                        |core| {
                            core.call_with_labeled_element(
                                module,
                                mapper,
                                this_arg.clone(),
                                arguments,
                                element_label,
                            )
                        },
                    )?;
                    self.observe_scoped_callback_result()?;
                } else if mapped && let Some((mapper, this_arg)) = mapper {
                    let argument_label = (element_label != Label::Public).then_some(element_label);
                    // Child frames are never mapped. These are the only
                    // traversal-owned objects outside interpreter state;
                    // the call itself pins mapper, thisArg and arguments.
                    let (mapped_element, mapped_label) = self.with_gc_nested_request(
                        vec![Value::Object(target), Value::Object(source)],
                        |core| {
                            core.invoke_inline_method_call_with_argument_label(
                                module,
                                mapper.clone(),
                                this_arg.clone(),
                                vec![
                                    element,
                                    Self::generic_length_value(index),
                                    core.generic_object_value(from),
                                ],
                                argument_label,
                            )
                        },
                    )?;
                    element = mapped_element;
                    self.join_pending_array_result_label(&mapped_label)?;
                    self.observe_scoped_callback_result()?;
                    element_label = mapped_label;
                }
                if depth_left > 0.0
                    && let Value::Object(inner) = element
                    && self.generic_is_array(inner)?
                {
                    // An element is one element, unless it is an Array.
                    if by_element && element_label != Label::Public {
                        self.raise_run_label(&element_label)?;
                    }
                    let inner_len = if intrinsic && self.labels_only_its_elements(inner)? {
                        self.array_like_length(inner)? as u64
                    } else {
                        self.generic_length(module, inner)?
                    };
                    self.observe_scoped_callback_result()?;
                    self.push_flatten_frame(
                        &mut stack,
                        &mut reserved,
                        FlattenFrame::new(inner, inner_len, depth_left - 1.0, false),
                    )?;
                    continue;
                }
                if target_index >= MAX_SAFE_LENGTH {
                    return Err(Self::generic_length_error());
                }
                if intrinsic {
                    let label = element_label.join(&self.json_parse_context_label()?);
                    self.append_labeled_element(target, target_index, element, &label)?;
                } else {
                    self.generic_create_data_property(module, target, target_index, element)?;
                }
                target_index += 1;
            }
            if intrinsic {
                let length = Self::generic_length_value(target_index);
                self.set_object_property(target, "length".to_string(), length)?;
            }
            Ok(())
        })();
        drop(stack);
        self.json_release_temporary(reserved);
        outcome
    }

    /// Reserve before growing. Charge the actual capacity before another
    /// getter, mapper or result trap may run and resynchronize live memory.
    /// The caller's common cleanup owns reservations even after a failed grow.
    fn push_flatten_frame(
        &mut self,
        stack: &mut Vec<FlattenFrame>,
        reserved: &mut u64,
        frame: FlattenFrame,
    ) -> Result<(), InterpreterError> {
        if stack.len() == stack.capacity() {
            let minimum = stack
                .len()
                .checked_add(1)
                .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            let capacity = stack
                .capacity()
                .checked_mul(2)
                .unwrap_or(minimum)
                .max(minimum)
                .max(4);
            let requested = frame_bytes(capacity).saturating_sub(*reserved);
            let next = reserved
                .checked_add(requested)
                .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            self.json_reserve_temporary(requested)?;
            *reserved = next;
            stack
                .try_reserve_exact(capacity - stack.len())
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            let actual = frame_bytes(stack.capacity());
            if actual > *reserved {
                self.json_reserve_temporary(actual - *reserved)?;
                *reserved = actual;
            }
        }
        stack.push(frame);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
