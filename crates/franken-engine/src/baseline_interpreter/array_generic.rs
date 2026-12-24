//! Array.prototype methods (ES2020 23.1.3) on a receiver that is not an
//! Array: a Proxy, an array-like object, a primitive `this`; and concat
//! spreading a Proxy or an object with @@isConcatSpreadable.
//!
//! The ordinary paths read an array's element storage directly, and a Proxy
//! has none of its own: `proxy.push(x)` changed nothing, `map` returned `[]`,
//! `indexOf` gave -1 and `Array.isArray(proxy)` was false, so immer's drafts
//! and reactive arrays (Vue, MobX, valtio) misbehaved silently. On an
//! array-like they read data properties only, so a `length` getter or an
//! inherited length counted as 0, element getters read as missing, and a
//! boolean or number `this` was a TypeError. Here the methods run as the
//! specification writes them, over [[Get]], [[Set]], [[HasProperty]] and
//! [[Delete]], so getters and proxy traps observe every step.
//!
//! Traps run without a nested collection request, so the arrays and values
//! held here stay reachable. Callback paths that enumerate their held roots,
//! including the flattening mapper, can request collection within the call.
//!
//! Proxy `values`/`keys`/`entries` use the same source-retaining iterator as
//! ordinary arrays: construction reads neither length nor elements. Borrowed
//! Array.prototype methods run here on typed arrays too: LengthOfArrayLike
//! observes a guest-defined length getter or conversion, while the native
//! TypedArray.prototype methods retain their internal-slot length. A function
//! `this` runs here over its own properties (bd-9vouw.285). `flat`, `flatMap` and
//! `toSpliced` run here too (bd-9vouw.354). `toSorted` shares one stable
//! sort with borrowed calls, including observable conversions and holes.

use super::*;

use std::cmp::Ordering;

mod flatten;
mod iteration;
mod movement;
mod mutation;
mod sorting;
use iteration::LiveArrayCursor;

const MAX_SAFE_LENGTH: u64 = (1 << 53) - 1;

/// Only a fresh intrinsic Array is unreachable by guest code until the method
/// returns. A species constructor may instead expose an alias, a Proxy, or an
/// exotic object, so its result always needs observable property operations.
#[derive(Clone, Copy)]
pub(super) struct ArraySpeciesAllocation {
    pub(super) object: ObjectId,
    pub(super) intrinsic: bool,
}

impl InterpreterCore {
    /// The Array.prototype methods `array_method_generic` implements.
    pub(super) fn has_generic_array_path(kind: BuiltinFunctionKind) -> bool {
        use BuiltinFunctionKind as K;
        matches!(
            kind,
            K::ArrayPush
                | K::ArrayPop
                | K::ArrayShift
                | K::ArrayUnshift
                | K::ArraySplice
                | K::ArraySliceMethod
                | K::ArrayConcat
                | K::ArrayIndexOf
                | K::ArrayLastIndexOf
                | K::ArrayIncludes
                | K::ArrayJoin
                | K::ArrayReverse
                | K::ArrayFill
                | K::ArrayCopyWithin
                | K::ArrayAt
                | K::ArrayForEach
                | K::ArrayMap
                | K::ArrayFilter
                | K::ArraySome
                | K::ArrayEvery
                | K::ArrayFind
                | K::ArrayFindIndex
                | K::ArrayFindLast
                | K::ArrayFindLastIndex
                | K::ArrayReduce
                | K::ArrayReduceRight
                | K::ArraySort
                | K::ArrayToSorted
                | K::ArrayToReversed
                | K::ArrayWith
                | K::ArrayToSpliced
                | K::ArrayFlat
                | K::ArrayFlatMap
                | K::ArrayKeys
                | K::ArrayValues
                | K::ArrayEntries
        )
    }

    /// The object the Array.prototype method `kind` runs on generically, or
    /// `None` for the ordinary path: a Proxy; an object that is not an
    /// Array (an arguments object, `{ length: 2, 0: 'a' }`, a String
    /// wrapper), except for the iterator methods, which stay lazy; a
    /// primitive `this`, boxed (ToObject); a function `this`, through the
    /// object holding its own properties (its indices and `length`,
    /// bd-9vouw.285; a callable proxy's record); and an Array receiver of a
    /// concat that must spread generically. Arrays read their element
    /// storage when it is safe. Borrowed Array.prototype methods on typed
    /// arrays run generically: their length is an observable property read,
    /// not [[ArrayLength]], and its getter or conversion may mutate or detach
    /// the view before elements are visited. Native %TypedArray%.prototype
    /// methods (`typed_array_method`) retain their internal-slot algorithms.
    pub(super) fn generic_array_receiver(
        &mut self,
        module: &Ir3Module,
        kind: BuiltinFunctionKind,
        typed_array_method: bool,
        receiver: Option<&Value>,
        args: RegRange,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        use BuiltinFunctionKind as K;
        let iterator = matches!(kind, K::ArrayKeys | K::ArrayValues | K::ArrayEntries);
        if iterator && !typed_array_method {
            match receiver {
                // CreateArrayIterator performs ToObject only. Even a revoked
                // Proxy is a valid receiver until next() reads its length.
                // Inspect the record without the eager revocation check below.
                Some(Value::Object(id)) if self.proxy_record(*id)?.is_some() => {
                    return Ok(Some(*id));
                }
                // The intrinsic iterator retains this box. In particular,
                // borrowed Array iteration of a string visits UTF-16 units,
                // not the code points of String.prototype's own iterator.
                Some(
                    primitive @ (Value::Bool(_)
                    | Value::Int(_)
                    | Value::Float(_)
                    | Value::Str(_)
                    | Value::BigInt(_)
                    | Value::Symbol(_)),
                ) => {
                    return Ok(Some(self.alloc_primitive_wrapper(primitive.clone())?));
                }
                _ => {}
            }
        }
        match receiver {
            Some(function) if function.is_callable() && !iterator => {
                if let Value::BuiltinFunction(builtin) = function
                    && let Some(object) = Self::builtin_function_property_object(builtin)
                {
                    return Ok(Some(object));
                }
                self.ensure_function_own_property_object(module, function)
            }
            Some(Value::Object(object_id)) => {
                let object_id = *object_id;
                if self.active_proxy_record(object_id)?.is_some() {
                    return Ok(Some(object_id));
                }
                let (is_array, is_typed_array) = self
                    .heap
                    .get(object_id.0 as usize)
                    .map_or((true, false), |object| {
                        (object.is_array, object.typed_array.is_some())
                    });
                if is_array {
                    // A length-changing method on an Array whose `length`
                    // is not writable (defineProperty, freeze) runs
                    // generically: its Set(O, "length", len, true) fails with
                    // a TypeError (ES2020 23.1.3.17 and relatives), where the
                    // element-storage path changed the length anyway.
                    let length_locked =
                        matches!(
                            kind,
                            K::ArrayPush
                                | K::ArrayPop
                                | K::ArrayShift
                                | K::ArrayUnshift
                                | K::ArraySplice
                        ) && self.heap.get(object_id.0 as usize).is_some_and(|object| {
                            !object
                                .own_property_attributes(&RuntimePropertyKey::String(
                                    JsString::from("length"),
                                ))
                                .writable
                        });
                    // Species construction and writes to the removed-items
                    // object can run guest code before splice moves elements.
                    // No pre-call storage proof survives those observations.
                    // Flattening must also share the observable walker:
                    // nested arrays, species writes and proxy results cannot
                    // be handled by a separate direct-storage recursion.
                    // Copying sort must read every index, including holes,
                    // before calling a comparator or converting any sort key.
                    let generic = matches!(
                        kind,
                        K::ArraySplice | K::ArrayFlat | K::ArrayFlatMap | K::ArrayToSorted
                    ) || (kind == K::ArrayConcat
                        && self.concat_spreads_generically(object_id, args)?)
                        || self.converts_object_argument(kind, args)?
                        || length_locked
                        || self.array_mutation_requires_generic(object_id, kind, args)?
                        || self.array_ifc_requires_generic(object_id, kind, args)?
                        || (kind == K::ArraySort
                            && !self.array_sorts_on_element_storage(object_id, args)?)
                        || (kind == K::ArrayCopyWithin
                            && !self.array_has_dense_data_elements(object_id));
                    return Ok(generic.then_some(object_id));
                }
                // Every borrowed Array.prototype method uses ordinary
                // LengthOfArrayLike, including readers such as map, slice,
                // indexOf and reduce. The element-storage reader cannot call
                // a length getter or ToNumber hook, and may inspect stale
                // storage after either hook reenters. Share the observable
                // path already used by typed-array writes and concat.
                // Native TypedArray methods still use [[ArrayLength]], and
                // iterator construction keeps its separate lazy path.
                Ok(((!is_typed_array || !typed_array_method) && !iterator).then_some(object_id))
            }
            Some(
                primitive @ (Value::Bool(_)
                | Value::Int(_)
                | Value::Float(_)
                | Value::Str(_)
                | Value::BigInt(_)
                | Value::Symbol(_)),
            ) if !iterator => Ok(Some(self.alloc_primitive_wrapper(primitive.clone())?)),
            _ => Ok(None),
        }
    }

    /// Budget a plain push before the first guest-visible store. Use only
    /// the in-frame slice here. Overflow arguments, symbols and exotic
    /// receivers need the ordinary observable dispatch path.
    pub(super) fn array_append_delta(
        &self,
        array_id: ObjectId,
        start: u32,
        args: RegRange,
    ) -> Option<u64> {
        let end = args.start.checked_add(args.count)?;
        if end > self.config.max_registers || start.checked_add(args.count)? >= u32::MAX - 1 {
            return None;
        }
        self.array_append_proto_steps(array_id)?;
        let object = self.heap.get(array_id.0 as usize)?;
        let properties = &object.properties;
        // The prototype walk checked the array, extensibility, labels
        // and attributes. The heap primitive also requires these two.
        if object.brand().is_some() || object.cached_dense_length != Some(start) {
            return None;
        }
        let init = match properties.get_ordinary_int("length") {
            Some(length) if length == i64::from(start) => 0u64,
            None if start == 0
                && properties.ordinary_len() == 0
                && !properties.is_ordinary_fallback() =>
            {
                8
            }
            _ => return None,
        };
        let values = self.registers.value.get(
            self.register_base.checked_add(args.start as usize)?
                ..self.register_base.checked_add(end as usize)?,
        )?;
        if values
            .iter()
            .any(|value| matches!(value, Value::Symbol(_) | Value::Accessor { .. }))
        {
            return None;
        }
        if properties.is_dense_sparse() {
            return Some(Self::saturating_sum(values.iter().enumerate().map(
                |(i, value)| {
                    super::estimate_index_property_entry_bytes(
                        start + i as u32,
                        Self::estimate_value_bytes(value),
                    )
                },
            )));
        }
        if properties.dense_elems_len() != start {
            return None;
        }
        Some(init.saturating_add(properties.dense_elems.predict_extend_delta(values)?))
    }

    /// Whether an Array receiver's method must run generically because an
    /// argument it ToNumbers (an index, a length, a count) or ToStrings
    /// (join's separator) is an object: the element-storage paths convert
    /// primitives only, so `[1, 2, 3].slice({ valueOf() { return 1 } })`
    /// ignored the start. Arguments that are values (indexOf's search
    /// element, fill's value, splice's items) do not count.
    fn converts_object_argument(
        &self,
        kind: BuiltinFunctionKind,
        args: RegRange,
    ) -> Result<bool, InterpreterError> {
        use BuiltinFunctionKind as K;
        let positions: &[u32] = match kind {
            K::ArraySliceMethod | K::ArraySplice => &[0, 1],
            K::ArrayAt | K::ArrayWith | K::ArrayJoin => &[0],
            K::ArrayFill => &[1, 2],
            K::ArrayCopyWithin => &[0, 1, 2],
            K::ArrayIndexOf | K::ArrayLastIndexOf | K::ArrayIncludes => &[1],
            _ => return Ok(false),
        };
        for &position in positions {
            if position < args.count
                && self
                    .builtin_arg(args, position)?
                    .is_some_and(|value| value.is_object_like())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether an ordinary `Array` receiver must run on the generic property
    /// path to preserve per-element IFC labels (`property_labels`) or labeled
    /// mutation/index arguments (`bd-ojvo1`). Pure-`Public` arrays with
    /// `Public` arguments return `false` in `O(1)` without scanning elements.
    fn array_ifc_requires_generic(
        &self,
        array_id: ObjectId,
        kind: BuiltinFunctionKind,
        args: RegRange,
    ) -> Result<bool, InterpreterError> {
        use BuiltinFunctionKind as K;
        let mutates_length = matches!(kind, K::ArrayPush | K::ArrayPop);
        let moves_or_copies_elements = matches!(
            kind,
            K::ArrayShift
                | K::ArrayUnshift
                | K::ArrayReverse
                | K::ArrayFill
                | K::ArrayCopyWithin
                | K::ArraySort
                | K::ArrayConcat
                | K::ArraySliceMethod
                | K::ArrayToReversed
                | K::ArrayToSorted
                | K::ArrayWith
                | K::ArrayToSpliced
        );
        if !moves_or_copies_elements && !mutates_length {
            return Ok(false);
        }
        if self
            .active_execution_context_label()
            .is_some_and(|label| label != &Label::Public)
        {
            return Ok(true);
        }
        let length_key = Self::generic_length_key();
        // These give each element of the new Array the label of the element or
        // argument it is, when there is no hole and no getter.
        let labels_copies = matches!(
            kind,
            K::ArrayConcat
                | K::ArraySliceMethod
                | K::ArrayToReversed
                | K::ArrayWith
                | K::ArrayToSpliced
        ) && self.array_has_dense_data_elements(array_id);
        let mut current = Some(array_id);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some(id) = current else {
                break;
            };
            let Some(object) = self.heap.get(id.0 as usize) else {
                return Ok(true);
            };
            if self.own_stored_runtime_property_label(id, &length_key) != Label::Public
                || (moves_or_copies_elements
                    && !(labels_copies && id == array_id)
                    && object
                        .property_labels()
                        .is_some_and(OrderedStringMap::has_index_keys))
            {
                return Ok(true);
            }
            current = self.observable_prototype_link(object, id);
        }
        if current.is_some() {
            return Ok(true);
        }
        if !self.all_register_labels_public
            && !labels_copies
            && matches!(
                kind,
                K::ArrayUnshift
                    | K::ArrayFill
                    | K::ArrayCopyWithin
                    | K::ArrayConcat
                    | K::ArraySliceMethod
                    | K::ArrayWith
                    | K::ArrayToSpliced
            )
        {
            for offset in 0..args.count {
                let register = args.start.checked_add(offset).ok_or(
                    InterpreterError::RegisterOutOfBounds {
                        register: args.start,
                        max: self.config.max_registers,
                    },
                )?;
                if self.get_register_label(register)? != &Label::Public {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether Array.prototype.sort may sort the Array `array_id`'s element
    /// storage directly: the comparator is undefined, every index below the
    /// length is an own writable data property, and every element is a
    /// primitive other than a Symbol, whose ToString runs no guest code.
    /// Otherwise the sort runs generically, as
    /// ES2023 23.1.3.30 writes it: holes are skipped and deleted after the
    /// sorted values, element getters and setters run, an object's ToString
    /// calls its `toString`, and a non-callable comparator is a TypeError.
    fn array_sorts_on_element_storage(
        &self,
        array_id: ObjectId,
        args: RegRange,
    ) -> Result<bool, InterpreterError> {
        // A comparator may freeze the receiver, replace an index with a
        // setter, or change the prototype. Collect first and perform ordinary
        // Set/Delete after comparison; do not reuse a pre-callback proof.
        if !matches!(self.builtin_arg(args, 0)?, None | Some(Value::Undefined)) {
            return Ok(false);
        }
        let Some(object) = self.heap.get(array_id.0 as usize) else {
            return Ok(false);
        };
        let Some(length) = mutation::mutation_length(object) else {
            return Ok(false);
        };
        if !mutation::plain_writable_range(object, 0, length) {
            return Ok(false);
        }
        // Packed numeric elements cannot trigger a conversion. Other dense
        // representations need a value check, but no decimal property keys.
        if matches!(
            object.properties.dense_kind(),
            DenseElementKind::PackedSmi | DenseElementKind::PackedF64
        ) {
            return Ok(true);
        }
        Ok((0..length).all(|index| {
            matches!(
                object.properties.get_index_value(index),
                Some(
                    Value::Undefined
                        | Value::Null
                        | Value::Bool(_)
                        | Value::Int(_)
                        | Value::Float(_)
                        | Value::Str(_)
                        | Value::BigInt(_),
                )
            )
        }))
    }

    /// Validate the live receiver separately at capture and publication.
    /// A callback may replace an index with an accessor, even at the same
    /// length. The packed range proof never builds the compatibility map.
    pub(super) fn sort_storage_receiver(&self, id: ObjectId, length: usize) -> Option<&HeapObject> {
        let n = u32::try_from(length).ok()?;
        let object = self.heap.get(id.0 as usize)?;
        (object.is_array
            && !object.is_frozen
            && object.brand() != Some(PROXY_TYPE_TAG)
            && object.typed_array.is_none()
            && object.cached_dense_length == Some(n)
            && mutation::mutation_length(object) == Some(n)
            && !object.properties.has_exact_only_keys()
            && object.property_labels_exact_empty()
            && mutation::plain_writable_range(object, 0, n))
        .then_some(object)
    }

    /// Whether every index below the Array `array_id`'s length is an own
    /// writable data property, so copyWithin's element-storage path moves
    /// the same values the spec steps would; a hole (deleted at the target),
    /// an accessor (its getter and setter run) or a read-only element (a
    /// TypeError) takes the generic path (bd-9vouw.276).
    fn array_has_dense_data_elements(&self, array_id: ObjectId) -> bool {
        let Some(slot) = self.heap.slot(array_id.0 as usize) else {
            return false;
        };
        let object = &slot.object;
        let Some(length) = mutation::mutation_length(object) else {
            return false;
        };
        // A queue has moved out of the packed carrier. Reuse its accessor
        // proof after a successful shift, but recheck both the lower bound
        // on the live count and the absence of keys past the end. Together
        // these prove coverage of 0..length even with a stale length cache.
        if object.properties.is_dense_sparse()
            && object.cached_dense_length == Some(length)
            && !object.is_frozen
            && object.property_attributes_is_empty()
            && slot.dense_moves_plain.get() == Some(true)
            && object.properties.index_values().size_hint().0 >= length as usize
            && object
                .properties
                .probe_index_key(length..u32::MAX, false)
                .0
                .is_none()
        {
            return true;
        }
        mutation::plain_writable_range(object, 0, length)
    }

    /// Whether nothing but the labels of its elements says anything about a
    /// list, and reading them asks no Proxy, no buffer and no prototype.
    pub(super) fn labels_only_its_elements(
        &self,
        list: ObjectId,
    ) -> Result<bool, InterpreterError> {
        let Some(object) = self.heap.get(list.0 as usize) else {
            return Ok(false);
        };
        Ok(object.brand() != Some(PROXY_TYPE_TAG)
            && object.typed_array.is_none()
            && object.primitive_value().is_none()
            && self.binary_storage_label_ref(list).is_none()
            && !self.mapped_argument_bindings.contains_key(&list)
            && self.own_stored_runtime_property_label(list, &Self::generic_length_key())
                == Label::Public
            && self.array_mutation_plain_prototypes(list)?)
    }

    /// Append an element to a new intrinsic Array. The caller owns its length.
    pub(super) fn append_labeled_element(
        &mut self,
        array: ObjectId,
        index: u64,
        element: Value,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        if label == &Label::Public {
            self.define_array_callback_result(array, index as usize, element, label)?;
            return Ok(());
        }
        self.create_data_property_or_throw(array, index.to_string(), element)?;
        self.set_own_runtime_property_label(array, &Self::generic_index_key(index), label)?;
        self.join_object_mutation_label(array, label)
    }

    /// Whether concat on the Array `receiver` must spread generically: an
    /// argument is a Proxy, or the receiver or an argument has an
    /// @@isConcatSpreadable property. Read without running guest code: a
    /// Proxy on a prototype chain counts as having one.
    fn concat_spreads_generically(
        &self,
        receiver: ObjectId,
        args: RegRange,
    ) -> Result<bool, InterpreterError> {
        if self.concat_item_requires_generic(&Value::Object(receiver))? {
            return Ok(true);
        }
        for index in 0..args.count {
            let item = self.builtin_arg(args, index)?.unwrap_or(Value::Undefined);
            if self.concat_item_requires_generic(&item)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A storage-copy proof for ONE concat item, without running guest code.
    /// Recheck it after species construction and after every earlier item.
    /// Proxy revocation is observed by the real Get, never by this guard.
    pub(super) fn concat_item_requires_generic(
        &self,
        item: &Value,
    ) -> Result<bool, InterpreterError> {
        let Value::Object(object_id) = item else {
            return Ok(item.is_callable() || Self::has_exotic_backing_object(item));
        };
        if self
            .sparse_array_iteration_requires_generic(*object_id, BuiltinFunctionKind::ArrayConcat)
        {
            return Ok(true);
        }
        // The storage copy labels each element.
        let labels_copies = self.array_has_dense_data_elements(*object_id)
            && self.own_stored_runtime_property_label(*object_id, &Self::generic_length_key())
                == Label::Public;
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::IsConcatSpreadable.id());
        let mut current = Some(*object_id);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some(id) = current else {
                return Ok(false);
            };
            // Even a revoked Proxy is only a reason to select the spec path.
            if self.proxy_record(id)?.is_some() {
                return Ok(true);
            }
            let Some(object) = self.heap.get(id.0 as usize) else {
                return Ok(true);
            };
            if (!(labels_copies && id == *object_id)
                && object
                    .property_labels()
                    .is_some_and(OrderedStringMap::has_index_keys))
                || object.contains_own_runtime_property(&key)
            {
                return Ok(true);
            }
            current = self.observable_prototype_link(object, id);
        }
        // Exhausting the bounded proof is not proof that the symbol is absent.
        Ok(current.is_some())
    }

    /// IR3 builtin 299 supplies `this` as its first argument. Route the
    /// remaining registers through the same comparator checks, capture,
    /// observation and stable ordering as a property-resolved call.
    pub(super) fn array_to_sorted_hostcall(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let receiver = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let tail = RegRange {
            start: args.start.saturating_add(1),
            count: args.count.saturating_sub(1),
        };
        // Validate before ToObject or entering the species observation
        // scope. Invalid comparators are a direct TypeError even for an
        // empty receiver or a standalone hostcall without an owner module.
        if tail.count != 0 {
            self.sort_comparator(tail)?;
        }
        if let Some(module) = module {
            return self.dispatch_builtin_function(
                module,
                &BuiltinFunction::array_to_sorted(),
                tail,
                Some(receiver),
                Some(args.start),
            );
        }
        // Standalone builtin calls have no owner program for guest callbacks.
        // Plain data still uses the metered sorter, including read-through holes.
        let object = match receiver {
            Value::Object(object) => object,
            Value::Null | Value::Undefined => {
                return Err(InterpreterError::TypeError {
                    expected: "object-coercible receiver for Array.prototype.toSorted".to_owned(),
                    got: receiver.type_name().to_owned(),
                });
            }
            other => self.alloc_primitive_wrapper(other)?,
        };
        self.gc_nested_request = None;
        self.generic_species_scope(|core| {
            core.generic_sort_properties(None, BuiltinFunctionKind::ArrayToSorted, object, tail)
        })
    }

    /// The result of the Array.prototype method `kind` called on `object`
    /// (chosen by `generic_array_receiver`), or `None` when it has no
    /// generic path here.
    pub(super) fn array_method_generic(
        &mut self,
        module: &Ir3Module,
        kind: BuiltinFunctionKind,
        object: ObjectId,
        args: RegRange,
    ) -> Result<Option<Value>, InterpreterError> {
        use BuiltinFunctionKind as K;
        if matches!(
            kind,
            K::ArrayPush
                | K::ArrayPop
                | K::ArrayShift
                | K::ArrayUnshift
                | K::ArrayReverse
                | K::ArrayFill
                | K::ArrayCopyWithin
                | K::ArrayAt
                | K::ArrayIncludes
                | K::ArrayJoin
                | K::ArrayToString
                | K::ArraySort
                | K::ArrayToSorted
                | K::ArrayToReversed
                | K::ArrayWith
                | K::ArrayToSpliced
                | K::ArrayMap
                | K::ArrayFilter
                | K::ArrayForEach
                | K::ArraySome
                | K::ArrayEvery
                | K::ArrayFind
                | K::ArrayFindIndex
                | K::ArrayFindLast
                | K::ArrayFindLastIndex
                | K::ArrayReduce
                | K::ArrayReduceRight
                | K::ArrayIndexOf
                | K::ArrayLastIndexOf
                | K::ArraySliceMethod
                | K::ArraySplice
                | K::ArrayConcat
                | K::ArrayFlat
                | K::ArrayFlatMap
        ) {
            // Length, species constructors, element reads and callbacks can
            // each replace the pending result slot. Keep their observations
            // alive until every write finishes, including in-place mutations
            // whose getters/setters can change descriptors and throw mid-move.
            return self.generic_species_scope(|core| {
                core.array_method_generic_body(module, kind, object, args)
            });
        }
        self.array_method_generic_body(module, kind, object, args)
    }

    fn array_method_generic_body(
        &mut self,
        module: &Ir3Module,
        kind: BuiltinFunctionKind,
        object: ObjectId,
        args: RegRange,
    ) -> Result<Option<Value>, InterpreterError> {
        use BuiltinFunctionKind as K;
        // A collection request is for one guest call; none may run while
        // this method holds values in native locals.
        self.gc_nested_request = None;
        if let Some(value) = self.move_labeled_elements(kind, object, args)? {
            return Ok(Some(value));
        }
        let m = Some(module);
        let o = object;
        let arg = |core: &Self, index: u32| -> Result<Value, InterpreterError> {
            Ok(core.builtin_arg(args, index)?.unwrap_or(Value::Undefined))
        };
        let value = match kind {
            K::ArrayPush => {
                let mut len = self.generic_changed_length(m, o)?;
                self.observe_scoped_callback_result()?;
                if len + u64::from(args.count) > MAX_SAFE_LENGTH {
                    return Err(Self::generic_length_error());
                }
                for index in 0..args.count {
                    self.preflight_generic_array_argument(args, index)?;
                }
                for index in 0..args.count {
                    self.charge_native_hole_read()?;
                    let item = arg(self, index)?;
                    let key = Self::generic_index_key(len);
                    self.generic_species_output_write_with_arg(o, &key, args, index, |core| {
                        core.generic_set(m, o, &key, item)
                    })?;
                    len += 1;
                }
                let length = Self::generic_length_value(len);
                self.generic_species_set_length(m, o, len)?;
                length
            }
            K::ArrayPop => {
                let len = self.generic_changed_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let length_label = self.json_parse_context_label()?;
                if len == 0 {
                    self.generic_species_set_length(m, o, 0)?;
                    Value::Undefined
                } else {
                    self.charge_native_hole_read()?;
                    let key = Self::generic_index_key(len - 1);
                    let element = self.generic_get(m, o, &key)?;
                    self.observe_scoped_callback_result()?;
                    if length_label != Label::Public {
                        self.reflect_admit_mutation_label(o)?;
                    }
                    self.generic_delete(m, o, &key)?;
                    let length = Self::generic_length_value(len - 1);
                    let length_key = Self::generic_length_key();
                    self.generic_set(m, o, &length_key, length)?;
                    if length_label != Label::Public {
                        let previous = self.own_stored_runtime_property_label(o, &length_key);
                        let stored = previous.join(&length_label);
                        self.set_own_runtime_property_label(o, &length_key, &stored)?;
                    }
                    element
                }
            }
            K::ArrayShift => {
                let len = self.generic_changed_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let length_label = self.json_parse_context_label()?;
                if len == 0 {
                    self.generic_species_set_length(m, o, 0)?;
                    Value::Undefined
                } else {
                    let first = self.generic_get(m, o, &Self::generic_index_key(0))?;
                    self.observe_scoped_callback_result()?;
                    // The first getter can change any unread source or target.
                    // Seek both live ranges; a missing source still deletes a
                    // present destination through the ordinary property path.
                    self.generic_move_range(m, o, 1, 0, len - 1, false)?;
                    self.charge_native_hole_read()?;
                    self.generic_delete(m, o, &Self::generic_index_key(len - 1))?;
                    self.observe_scoped_callback_result()?;
                    let length = Self::generic_length_value(len - 1);
                    let length_key = Self::generic_length_key();
                    self.generic_set(m, o, &length_key, length)?;
                    if length_label != Label::Public {
                        self.reflect_admit_mutation_label(o)?;
                        let previous = self.own_stored_runtime_property_label(o, &length_key);
                        let stored = previous.join(&length_label);
                        self.set_own_runtime_property_label(o, &length_key, &stored)?;
                    }
                    first
                }
            }
            K::ArrayUnshift => {
                let len = self.generic_changed_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let count = u64::from(args.count);
                if count > 0 {
                    if len + count > MAX_SAFE_LENGTH {
                        return Err(Self::generic_length_error());
                    }
                    for index in 0..args.count {
                        self.preflight_generic_array_argument(args, index)?;
                    }
                    // Move backwards with the original captured length.
                    // No key inventory survives a getter or destination setter.
                    self.generic_move_range(m, o, 0, count, len, true)?;
                    for index in 0..args.count {
                        self.charge_native_hole_read()?;
                        let item = arg(self, index)?;
                        let key = Self::generic_index_key(u64::from(index));
                        self.generic_species_output_write_with_arg(o, &key, args, index, |core| {
                            core.generic_set(m, o, &key, item)
                        })?;
                        self.observe_scoped_callback_result()?;
                    }
                }
                let length = Self::generic_length_value(len + count);
                self.generic_species_set_length(m, o, len + count)?;
                length
            }
            K::ArraySplice => self.generic_splice(module, o, args)?,
            K::ArraySliceMethod => {
                let len = self.generic_length(m, o)?;
                let start = self.generic_relative_index(m, arg(self, 0)?, len, 0)?;
                self.observe_scoped_callback_result()?;
                let end = self.generic_relative_index(m, arg(self, 1)?, len, len)?;
                self.observe_scoped_callback_result()?;
                let count = end.saturating_sub(start);
                if count > 0 {
                    for index in [0, 1] {
                        self.preflight_generic_array_argument(args, index)?;
                    }
                    for index in [0, 1] {
                        self.observe_generic_array_argument(args, index)?;
                    }
                }
                let result = self.array_species_result(module, o, count)?;
                self.generic_slice_result(module, o, start, end, result)?
            }
            K::ArrayConcat => {
                for index in 0..args.count {
                    self.preflight_generic_array_argument(args, index)?;
                }
                let mut items = vec![(self.generic_object_value(o), Label::Public)];
                for index in 0..args.count {
                    let item_label = self.generic_argument_label(args, index)?;
                    items.push((arg(self, index)?, item_label));
                }
                let result = self.array_species_result(module, o, 0)?;
                self.generic_concat_labeled_result(module, items, result)?
            }
            K::ArrayIndexOf | K::ArrayLastIndexOf => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let search = arg(self, 0)?;
                let forward = kind == K::ArrayIndexOf;
                if len == 0 {
                    return Ok(Some(Value::Int(-1)));
                }
                let from = if forward {
                    self.generic_from_index(m, arg(self, 1)?, len, 0.0)?
                } else if args.count > 1 {
                    let n = self.generic_to_integer(m, arg(self, 1)?)?;
                    if n >= 0.0 {
                        n.min(len as f64 - 1.0)
                    } else {
                        len as f64 + n
                    }
                } else {
                    len as f64 - 1.0
                };
                self.observe_scoped_callback_result()?;
                let mut found = -1i64;
                let (front, back) = if forward {
                    ((from.max(0.0) as u64).min(len), len)
                } else if from >= 0.0 {
                    (0, (from as u64).min(len - 1) + 1)
                } else {
                    (0, 0)
                };
                let mut indices = LiveArrayCursor::new(front, back, !forward, false);
                while let Some(k) = indices.next(self, o)? {
                    let key = Self::generic_index_key(k);
                    let present = self.generic_has(m, o, &key)?;
                    self.observe_scoped_callback_result()?;
                    if present {
                        let element = self.generic_get(m, o, &key)?;
                        self.observe_scoped_callback_result()?;
                        if Self::strict_eq_values(&element, &search) {
                            found = k as i64;
                            break;
                        }
                    }
                }
                Value::Int(found)
            }
            K::ArrayIncludes => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let search = arg(self, 0)?;
                if len == 0 {
                    return Ok(Some(Value::Bool(false)));
                }
                let start = self
                    .generic_from_index(m, arg(self, 1)?, len, 0.0)?
                    .max(0.0) as u64;
                self.observe_scoped_callback_result()?;
                // Get on a proven ordinary hole returns undefined. Such a
                // hole can match only an undefined search, which must visit it.
                let mut indices =
                    LiveArrayCursor::new(start, len, false, matches!(search, Value::Undefined));
                let mut found = false;
                while let Some(k) = indices.next(self, o)? {
                    let element = self.generic_get(m, o, &Self::generic_index_key(k))?;
                    self.observe_scoped_callback_result()?;
                    if Self::generic_same_value_zero(&element, &search) {
                        found = true;
                        break;
                    }
                }
                Value::Bool(found)
            }
            K::ArrayJoin => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let separator = match arg(self, 0)? {
                    Value::Undefined => JsString::from(","),
                    other => {
                        let sep = self.generic_to_js_string(m, other)?;
                        self.observe_scoped_callback_result()?;
                        sep
                    }
                };
                self.observe_scoped_callback_result()?;
                // Reentrant join still reads length and coerces its separator.
                // Its element walk shares the ordinary Array join's ancestor
                // set, including when a getter switches between dispatch paths.
                if len == 0 || self.array_join_stack.contains(&o.0) {
                    return Ok(Some(Value::str("")));
                }
                self.json_reserve_temporary(MEMORY_ESTIMATE_MAP_ENTRY_BYTES)?;
                self.array_join_stack.insert(o.0);
                let mut out = StringOutputBuffer::default();
                let outcome = (|| {
                    for k in 0..len {
                        self.json_charge_work()?;
                        if k > 0 {
                            out.push(self, &separator)?;
                        }
                        let element = self.generic_get(m, o, &Self::generic_index_key(k))?;
                        self.observe_scoped_callback_result()?;
                        if !element.is_nullish() {
                            let text = self.generic_to_js_string(m, element)?;
                            self.observe_scoped_callback_result()?;
                            out.push(self, &text)?;
                        }
                    }
                    out.finish(self)
                })();
                out.release(self);
                self.array_join_stack.remove(&o.0);
                self.json_release_temporary(MEMORY_ESTIMATE_MAP_ENTRY_BYTES);
                Value::Str(outcome?)
            }
            K::ArrayToString => {
                let join =
                    self.generic_get(m, o, &RuntimePropertyKey::String(JsString::from("join")))?;
                self.observe_scoped_callback_result()?;
                if join.is_callable() {
                    let result = self.invoke_inline_method_call(
                        m,
                        join,
                        self.generic_object_value(o),
                        Vec::new(),
                    )?;
                    self.observe_scoped_callback_result()?;
                    result
                } else if self.generic_is_array(o)? {
                    Value::str("[object Array]")
                } else {
                    self.observe_coerced_object_string_label(o)?;
                    self.object_prototype_to_string_value(&self.generic_object_value(o))
                }
            }
            K::ArrayReverse => {
                let len = self.generic_changed_length(m, o)?;
                self.observe_scoped_callback_result()?;
                self.generic_reverse_properties(m, o, len)?;
                self.generic_object_value(o)
            }
            // ES2020 23.1.3.3: the indices convert in order, then each element
            // moves with HasProperty/Get/Set or DeletePropertyOrThrow,
            // backwards when the ranges overlap with the target after the
            // source (bd-9vouw.276).
            K::ArrayCopyWithin => {
                let len = self.generic_changed_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let to = self.generic_relative_index(m, arg(self, 0)?, len, 0)?;
                self.observe_scoped_callback_result()?;
                let from = self.generic_relative_index(m, arg(self, 1)?, len, 0)?;
                self.observe_scoped_callback_result()?;
                let end = self.generic_relative_index(m, arg(self, 2)?, len, len)?;
                self.observe_scoped_callback_result()?;
                let count = end.saturating_sub(from).min(len - to);
                if count > 0 {
                    for index in [0, 1, 2] {
                        self.preflight_generic_array_argument(args, index)?;
                    }
                    for index in [0, 1, 2] {
                        self.observe_generic_array_argument(args, index)?;
                    }
                }
                let backwards = from < to && to < from + count;
                self.generic_move_range(m, o, from, to, count, backwards)?;
                self.generic_object_value(o)
            }
            K::ArrayFill => {
                let len = self.generic_changed_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let value = arg(self, 0)?;
                let start = self.generic_relative_index(m, arg(self, 1)?, len, 0)?;
                self.observe_scoped_callback_result()?;
                let end = self.generic_relative_index(m, arg(self, 2)?, len, len)?;
                self.observe_scoped_callback_result()?;
                if start < end {
                    for index in [0, 1, 2] {
                        self.preflight_generic_array_argument(args, index)?;
                    }
                    for index in [0, 1, 2] {
                        self.observe_generic_array_argument(args, index)?;
                    }
                }
                for k in start..end.max(start) {
                    self.charge_native_hole_read()?;
                    let key = Self::generic_index_key(k);
                    self.generic_species_output_write(o, &key, |core| {
                        core.generic_set(m, o, &key, value.clone())
                    })?;
                }
                self.generic_object_value(o)
            }
            K::ArrayAt => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let relative = self.generic_to_integer(m, arg(self, 0)?)?;
                self.observe_scoped_callback_result()?;
                let k = if relative >= 0.0 {
                    relative
                } else {
                    len as f64 + relative
                };
                if k < 0.0 || k >= len as f64 {
                    Value::Undefined
                } else {
                    self.preflight_generic_array_argument(args, 0)?;
                    self.observe_generic_array_argument(args, 0)?;
                    self.generic_get(m, o, &Self::generic_index_key(k as u64))?
                }
            }
            K::ArrayForEach
            | K::ArrayMap
            | K::ArrayFilter
            | K::ArraySome
            | K::ArrayEvery
            | K::ArrayFind
            | K::ArrayFindIndex
            | K::ArrayFindLast
            | K::ArrayFindLastIndex => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let callback = arg(self, 0)?;
                if !callback.is_callable() {
                    return Err(InterpreterError::TypeError {
                        expected: "callable Array.prototype callback".to_string(),
                        got: callback.type_name().to_string(),
                    });
                }
                let this_arg = arg(self, 1)?;
                self.generic_iterate(module, o, kind, len, &callback, &this_arg)?
            }
            K::ArrayReduce | K::ArrayReduceRight => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let callback = arg(self, 0)?;
                if !callback.is_callable() {
                    return Err(InterpreterError::TypeError {
                        expected: "callable Array.prototype.reduce callback".to_string(),
                        got: callback.type_name().to_string(),
                    });
                }
                let backwards = kind == K::ArrayReduceRight;
                let mut indices = LiveArrayCursor::new(0, len, backwards, false);
                let mut accumulator_label = Label::Public;
                let mut accumulator = if args.count > 1 {
                    let init_label = self.generic_argument_label(args, 1)?;
                    if init_label != Label::Public {
                        self.json_observe_label(init_label.clone())?;
                    }
                    accumulator_label = init_label;
                    Some(arg(self, 1)?)
                } else {
                    None
                };
                if accumulator.is_none() {
                    while let Some(k) = indices.next(self, o)? {
                        let key = Self::generic_index_key(k);
                        let present = self.generic_has(m, o, &key)?;
                        self.observe_scoped_callback_result()?;
                        if present {
                            let (elem, elem_label) = self.generic_read_with_label(m, o, &key)?;
                            self.observe_scoped_callback_result()?;
                            accumulator = Some(elem);
                            accumulator_label = elem_label;
                            break;
                        }
                    }
                }
                let Some(mut accumulator) = accumulator else {
                    return Err(InterpreterError::TypeError {
                        expected: "non-empty array or initial value".to_string(),
                        got: "empty Array.prototype.reduce without initialValue".to_string(),
                    });
                };
                while let Some(k) = indices.next(self, o)? {
                    let key = Self::generic_index_key(k);
                    let present = self.generic_has(m, o, &key)?;
                    self.observe_scoped_callback_result()?;
                    if present {
                        let prior_pending = self.take_pending_hostcall_result_label();
                        let element_result = self.generic_get(m, o, &key);
                        let get_label = self
                            .pending_hostcall_result_label
                            .clone()
                            .unwrap_or(Label::Public);
                        if let Some(prev) = prior_pending {
                            let merged = prev.join(&get_label);
                            self.replace_pending_hostcall_result_label(Some(merged))?;
                        }
                        self.observe_scoped_callback_result()?;
                        let element = element_result?;
                        let mut elem_label = self.runtime_property_label(o, &key).join(&get_label);
                        if let Some(storage) = self.binary_storage_label_ref(o) {
                            elem_label = elem_label.join(storage);
                        }
                        let combined_arg_label = accumulator_label.join(&elem_label);
                        let argument_label =
                            (combined_arg_label != Label::Public).then_some(combined_arg_label);
                        // The receiver and the accumulator chain must remain
                        // rooted while a callback's nested run loop collects.
                        // Passing the accumulator as an argument roots it in
                        // the callee; explicitly pin the enclosing receiver.
                        let (next_acc, outcome_label) =
                            self.with_gc_nested_request(vec![Value::Object(o)], |core| {
                                core.invoke_inline_method_call_with_argument_label(
                                    m,
                                    callback.clone(),
                                    Value::Undefined,
                                    vec![
                                        accumulator,
                                        element,
                                        Self::generic_length_value(k),
                                        core.generic_object_value(o),
                                    ],
                                    argument_label,
                                )
                            })?;
                        accumulator = next_acc;
                        accumulator_label = outcome_label.clone();
                        self.join_pending_array_result_label(&outcome_label)?;
                        self.observe_scoped_callback_result()?;
                    }
                }
                accumulator
            }
            K::ArraySort | K::ArrayToSorted => self.generic_sort_properties(m, kind, o, args)?,
            K::ArrayToReversed => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                Self::generic_array_create_length(len)?;
                let mut items = self.generic_buffer(len)?;
                let mut labels: Vec<(u64, Label)> = Vec::new();
                for (out_idx, k) in (0..len).rev().enumerate() {
                    let key = Self::generic_index_key(k);
                    let (elem, label) = self.generic_read_with_label(m, o, &key)?;
                    if label != Label::Public {
                        labels.push((out_idx as u64, label));
                    }
                    items.push(elem);
                }
                let array = self.alloc_array_from_values(&items)?;
                self.install_copied_element_labels(array, labels)?;
                Value::Object(array)
            }
            K::ArrayWith => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let relative = self.generic_to_integer(m, arg(self, 0)?)?;
                self.observe_scoped_callback_result()?;
                let actual = if relative >= 0.0 {
                    relative
                } else {
                    len as f64 + relative
                };
                if actual < 0.0 || actual >= len as f64 {
                    return Err(InterpreterError::RangeError {
                        message: "Invalid index for Array.prototype.with".to_string(),
                    });
                }
                Self::generic_array_create_length(len)?;
                self.preflight_generic_array_argument(args, 0)?;
                self.preflight_generic_array_argument(args, 1)?;
                let index_label = self.generic_argument_label(args, 0)?;
                if index_label != Label::Public {
                    self.json_observe_label(index_label.clone())?;
                }
                let replacement_label = self.generic_argument_label(args, 1)?.join(&index_label);
                let replacement = arg(self, 1)?;
                let mut items = self.generic_buffer(len)?;
                let mut labels: Vec<(u64, Label)> = Vec::new();
                for k in 0..len {
                    if k == actual as u64 {
                        if replacement_label != Label::Public {
                            labels.push((k, replacement_label.clone()));
                        }
                        items.push(replacement.clone());
                    } else {
                        let key = Self::generic_index_key(k);
                        let (elem, elem_label) = self.generic_read_with_label(m, o, &key)?;
                        let combined = elem_label.join(&index_label);
                        if combined != Label::Public {
                            labels.push((k, combined));
                        }
                        items.push(elem);
                    }
                }
                let array = self.alloc_array_from_values(&items)?;
                self.install_copied_element_labels(array, labels)?;
                Value::Object(array)
            }
            // ES2023 23.1.3.35: the elements before `start`, the items,
            // then the elements after the skipped ones, into an ArrayCreate
            // of the new length (bd-9vouw.354).
            K::ArrayToSpliced => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let start = self.generic_relative_index(m, arg(self, 0)?, len, 0)?;
                self.observe_scoped_callback_result()?;
                let skip = match args.count {
                    0 => 0,
                    1 => len - start,
                    _ => {
                        let requested = self.generic_to_integer(m, arg(self, 1)?)?;
                        self.observe_scoped_callback_result()?;
                        requested.clamp(0.0, (len - start) as f64) as u64
                    }
                };
                let new_len = len - skip + u64::from(args.count.saturating_sub(2));
                if new_len > MAX_SAFE_LENGTH {
                    return Err(Self::generic_length_error());
                }
                Self::generic_array_create_length(new_len)?;
                let control_label = if skip > 0 || args.count > 2 {
                    self.preflight_generic_array_argument(args, 0)?;
                    self.preflight_generic_array_argument(args, 1)?;
                    let joined = self
                        .generic_argument_label(args, 0)?
                        .join(&self.generic_argument_label(args, 1)?);
                    if joined != Label::Public {
                        self.json_observe_label(joined.clone())?;
                    }
                    joined
                } else {
                    Label::Public
                };
                for index in 2..args.count {
                    self.preflight_generic_array_argument(args, index)?;
                }
                let mut items = self.generic_buffer(new_len)?;
                let mut labels: Vec<(u64, Label)> = Vec::new();
                let mut out_idx = 0u64;
                for k in 0..start {
                    let key = Self::generic_index_key(k);
                    let (elem, elem_label) = self.generic_read_with_label(m, o, &key)?;
                    let combined = elem_label.join(&control_label);
                    if combined != Label::Public {
                        labels.push((out_idx, combined));
                    }
                    items.push(elem);
                    out_idx += 1;
                }
                for index in 2..args.count {
                    let item_label = self
                        .generic_argument_label(args, index)?
                        .join(&control_label);
                    if item_label != Label::Public {
                        labels.push((out_idx, item_label));
                    }
                    items.push(arg(self, index)?);
                    out_idx += 1;
                }
                for k in start + skip..len {
                    let key = Self::generic_index_key(k);
                    let (elem, elem_label) = self.generic_read_with_label(m, o, &key)?;
                    let combined = elem_label.join(&control_label);
                    if combined != Label::Public {
                        labels.push((out_idx, combined));
                    }
                    items.push(elem);
                    out_idx += 1;
                }
                let array = self.alloc_array_from_values(&items)?;
                self.install_copied_element_labels(array, labels)?;
                Value::Object(array)
            }
            // ES2019 22.1.3.10-11: FlattenIntoArray into ArraySpeciesCreate(O,
            // 0); flatMap maps the top-level elements and flattens one level
            // (bd-9vouw.354).
            K::ArrayFlat | K::ArrayFlatMap => {
                let len = self.generic_length(m, o)?;
                self.observe_scoped_callback_result()?;
                let (depth, mapper, this_arg) = if kind == K::ArrayFlat {
                    let depth = match arg(self, 0)? {
                        Value::Undefined => 1.0,
                        depth => self.generic_to_integer(m, depth)?.max(0.0),
                    };
                    (depth, None, Value::Undefined)
                } else {
                    let mapper = arg(self, 0)?;
                    if !mapper.is_callable() {
                        return Err(InterpreterError::TypeError {
                            expected: "callable Array.prototype.flatMap mapper".to_string(),
                            got: mapper.type_name().to_string(),
                        });
                    }
                    (1.0, Some(mapper), arg(self, 1)?)
                };
                self.observe_scoped_callback_result()?;
                let result = self.array_species_allocation(module, o, 0)?;
                self.observe_scoped_callback_result()?;
                let mapper = mapper.as_ref().map(|mapper| (mapper, &this_arg));
                self.generic_flatten_into(m, result, o, len, depth, mapper)?;
                Value::Object(result.object)
            }
            K::ArrayKeys | K::ArrayValues | K::ArrayEntries => {
                let projection = match kind {
                    K::ArrayKeys => "keys",
                    K::ArrayValues => "values",
                    _ => "entries",
                };
                // Reuse the native iterator's live length/Get, advancement,
                // tracing, GC roots and memory accounting. Never snapshot the
                // source or allocate entry pairs until a next() requests them.
                self.array_prototype_iterator_for_receiver(Value::Object(o), projection)?
            }
            _ => return Ok(None),
        };
        Ok(Some(value))
    }

    /// Preflight temporary-memory headroom for an actually consumed argument
    /// register before any observable mutation or move begins (`bd-ojvo1`).
    fn preflight_generic_array_argument(
        &self,
        args: RegRange,
        index: u32,
    ) -> Result<(), InterpreterError> {
        let _ = self.generic_argument_label(args, index)?;
        Ok(())
    }

    fn generic_argument_label(
        &self,
        args: RegRange,
        index: u32,
    ) -> Result<Label, InterpreterError> {
        if index >= args.count {
            return Ok(Label::Public);
        }
        let register =
            args.start
                .checked_add(index)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        self.clone_register_label_with_temporary_budget(register)
    }

    fn generic_read_with_label(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(Value, Label), InterpreterError> {
        let mut stored = self.runtime_property_label(o, key);
        if let Some(storage) = self.binary_storage_label_ref(o) {
            stored = stored.join(storage);
        }
        let prior_pending = self.take_pending_hostcall_result_label();
        let value =
            self.proxy_aware_get_runtime_property(m, o, key, self.generic_object_value(o), 0);
        let getter_observed = self
            .pending_hostcall_result_label
            .as_ref()
            .cloned()
            .unwrap_or(Label::Public);
        if getter_observed != Label::Public {
            self.json_observe_label(getter_observed.clone())?;
        }
        let context = self.json_parse_context_label()?;
        let elem_label = stored.join(&getter_observed).join(&context);
        let merged_pending = match prior_pending {
            Some(prev) => prev.join(&elem_label),
            None => elem_label.clone(),
        };
        if merged_pending != Label::Public {
            self.replace_pending_hostcall_result_label(Some(merged_pending))?;
        }
        Ok((value?, elem_label))
    }

    fn install_copied_element_labels(
        &mut self,
        array: ObjectId,
        labels: Vec<(u64, Label)>,
    ) -> Result<(), InterpreterError> {
        for (index, label) in labels {
            let joined = self
                .pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(&label);
            self.replace_pending_hostcall_result_label(Some(joined))?;
            self.set_own_runtime_property_label(array, &Self::generic_index_key(index), &label)?;
        }
        Ok(())
    }

    /// Retain the label of an actually consumed argument without treating a
    /// missing argument's default `undefined` as an out-of-bounds register.
    fn observe_generic_array_argument(
        &mut self,
        args: RegRange,
        index: u32,
    ) -> Result<(), InterpreterError> {
        let label = self.generic_argument_label(args, index)?;
        if label == Label::Public {
            return Ok(());
        }
        self.json_observe_label(label)
    }

    /// ES2020 23.1.3.28 Array.prototype.splice over [[Get]]/[[Set]]/[[Delete]].
    fn generic_splice(
        &mut self,
        module: &Ir3Module,
        o: ObjectId,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let m = Some(module);
        let len = self.generic_changed_length(m, o)?;
        self.observe_scoped_callback_result()?;
        let start_arg = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let start = self.generic_relative_index(m, start_arg, len, 0)?;
        self.observe_scoped_callback_result()?;
        let delete_count = match args.count {
            0 => 0,
            1 => len - start,
            _ => {
                let requested = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                let requested = self.generic_to_integer(m, requested)?;
                requested.clamp(0.0, (len - start) as f64) as u64
            }
        };
        self.observe_scoped_callback_result()?;
        let mut items = Vec::new();
        for index in 2..args.count.max(2) {
            items.push(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined));
        }
        let item_count = items.len() as u64;
        let new_len = len - delete_count + item_count;
        if new_len > MAX_SAFE_LENGTH {
            return Err(Self::generic_length_error());
        }
        let mutates_elements = delete_count > 0 || item_count > 0;
        if mutates_elements {
            for index in [0, 1] {
                self.preflight_generic_array_argument(args, index)?;
            }
        }
        for index in 2..args.count {
            self.preflight_generic_array_argument(args, index)?;
        }
        if mutates_elements {
            for index in [0, 1] {
                self.observe_generic_array_argument(args, index)?;
            }
        }
        let allocation = self.array_species_allocation(module, o, delete_count)?;
        let removed = allocation.object;
        self.observe_scoped_callback_result()?;
        if allocation.intrinsic
            && self.splice_labeled_elements(o, removed, [len, start, delete_count], args)?
        {
            return Ok(Value::Object(removed));
        }
        // A species definition can mutate the source, including when it
        // returns that source itself. Keep only the unread interval, never a
        // snapshot of its keys. Holes keep their original result positions.
        let mut indices = LiveArrayCursor::new(start, start + delete_count, false, false);
        while let Some(index) = indices.next(self, o)? {
            let key = Self::generic_index_key(index);
            let present = self.generic_has(m, o, &key)?;
            self.observe_scoped_callback_result()?;
            if present {
                let element = self.generic_get(m, o, &key)?;
                self.observe_scoped_callback_result()?;
                self.generic_create_data_property(m, removed, index - start, element)?;
                self.observe_scoped_callback_result()?;
            }
        }
        self.generic_species_set_length(m, removed, delete_count)?;
        self.observe_scoped_callback_result()?;
        let tail = len - start - delete_count;
        if item_count < delete_count {
            self.generic_move_range(m, o, start + delete_count, start + item_count, tail, false)?;
            // Delete in descending order AFTER all moves, using current own
            // properties. A preceding setter may have created another tail key.
            self.generic_delete_range(m, o, new_len, len - new_len, true)?;
        } else if item_count > delete_count {
            self.generic_move_range(m, o, start + delete_count, start + item_count, tail, true)?;
        }
        for (index, item) in (2..args.count).zip(items) {
            self.charge_native_hole_read()?;
            let key = Self::generic_index_key(start + u64::from(index - 2));
            self.generic_species_output_write_with_arg(o, &key, args, index, |core| {
                core.generic_set(m, o, &key, item)
            })?;
            self.observe_scoped_callback_result()?;
        }
        self.generic_species_set_length(m, o, new_len)?;
        Ok(Value::Object(removed))
    }

    /// Continue a native Array method after a custom species has run. Keep
    /// its already captured length, indices and callback; neither source
    /// conversion nor species construction may happen a second time.
    pub(super) fn with_custom_array_species_result<T>(
        &mut self,
        source: ObjectId,
        result: ObjectId,
        args: RegRange,
        receiver_register: Option<u32>,
        step: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        let mut input_label = self.join_arg_range_label(args)?;
        if let Some(register) = receiver_register {
            input_label = self.join_owned_label_with_temporary_budget(
                input_label,
                self.get_register_label(register)?,
            )?;
        }
        let label = self.array_result_prefix_label(source, result, &input_label)?;
        drop(input_label);
        // Generic algorithms keep values in native locals. A trap or getter
        // must not inherit a collection request that omitted those roots.
        self.gc_nested_request = None;
        self.generic_species_scope(|core| {
            core.json_observe_label(label)?;
            step(core)
        })
    }

    pub(super) fn generic_slice_result(
        &mut self,
        module: &Ir3Module,
        source: ObjectId,
        start: u64,
        end: u64,
        result: ObjectId,
    ) -> Result<Value, InterpreterError> {
        let m = Some(module);
        let mut indices = LiveArrayCursor::new(start, end.max(start), false, false);
        while let Some(k) = indices.next(self, source)? {
            let key = Self::generic_index_key(k);
            let present = self.generic_has(m, source, &key)?;
            self.observe_scoped_callback_result()?;
            if present {
                let (element, elem_label) = self.generic_read_with_label(m, source, &key)?;
                // Holes retain their positions, including trailing ones.
                self.generic_create_labeled_data_property(
                    m,
                    result,
                    k - start,
                    element,
                    &elem_label,
                )?;
            }
        }
        self.generic_species_set_length(m, result, end.saturating_sub(start))?;
        Ok(Value::Object(result))
    }

    pub(super) fn generic_concat_result(
        &mut self,
        module: &Ir3Module,
        items: Vec<Value>,
        result: ObjectId,
    ) -> Result<Value, InterpreterError> {
        self.generic_concat_tail(module, items, result, 0, None)
    }

    fn generic_concat_labeled_result(
        &mut self,
        module: &Ir3Module,
        items: Vec<(Value, Label)>,
        result: ObjectId,
    ) -> Result<Value, InterpreterError> {
        self.generic_concat_labeled_tail(module, items, result, 0, None)
    }

    pub(super) fn concat_result_end(
        current: u64,
        additional: u64,
    ) -> Result<u64, InterpreterError> {
        current
            .checked_add(additional)
            .filter(|end| *end <= MAX_SAFE_LENGTH)
            .ok_or_else(Self::generic_length_error)
    }

    /// Resume after a native prefix. A pending source has already had its
    /// spreadability and length observed; neither may be read a second time.
    /// The tuple is (source, next index, captured length).
    pub(super) fn generic_concat_tail(
        &mut self,
        module: &Ir3Module,
        items: Vec<Value>,
        result: ObjectId,
        n: u64,
        pending_source: Option<(ObjectId, u64, u64)>,
    ) -> Result<Value, InterpreterError> {
        let labeled = items
            .into_iter()
            .map(|item| (item, Label::Public))
            .collect();
        self.generic_concat_labeled_tail(module, labeled, result, n, pending_source)
    }

    fn generic_concat_labeled_tail(
        &mut self,
        module: &Ir3Module,
        items: Vec<(Value, Label)>,
        result: ObjectId,
        mut n: u64,
        pending_source: Option<(ObjectId, u64, u64)>,
    ) -> Result<Value, InterpreterError> {
        let m = Some(module);
        if let Some((source, start, len)) = pending_source {
            n = self.generic_concat_spread_tail(
                module,
                source,
                result,
                n,
                start,
                len,
                &Label::Public,
            )?;
        }
        for (item, item_label) in items {
            let spreadable = match &item {
                Value::Object(id) => self.generic_is_concat_spreadable(m, *id)?,
                other if other.is_callable() || Self::has_exotic_backing_object(other) => {
                    let key = RuntimePropertyKey::Symbol(WellKnownSymbol::IsConcatSpreadable.id());
                    match self.get_v(module, other, &key)? {
                        Value::Undefined => false,
                        val => val.is_truthy(),
                    }
                }
                _ => false,
            };
            self.observe_scoped_callback_result()?;
            if !spreadable {
                let end = Self::concat_result_end(n, 1)?;
                self.generic_create_labeled_data_property(m, result, n, item, &item_label)?;
                n = end;
                continue;
            }
            match item {
                Value::Object(source) => {
                    let len = self.generic_length(m, source)?;
                    self.observe_scoped_callback_result()?;
                    n = self.generic_concat_spread_tail(
                        module,
                        source,
                        result,
                        n,
                        0,
                        len,
                        &item_label,
                    )?;
                }
                other => {
                    n = self.generic_concat_spread_value(module, &other, result, n, &item_label)?;
                }
            }
        }
        self.generic_species_set_length(m, result, n)?;
        Ok(Value::Object(result))
    }

    #[allow(clippy::too_many_arguments)]
    fn generic_concat_spread_tail(
        &mut self,
        module: &Ir3Module,
        source: ObjectId,
        result: ObjectId,
        n: u64,
        start: u64,
        len: u64,
        item_label: &Label,
    ) -> Result<u64, InterpreterError> {
        let m = Some(module);
        if item_label != &Label::Public {
            let joined = self
                .pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(item_label);
            self.replace_pending_hostcall_result_label(Some(joined))?;
        }
        let end = Self::concat_result_end(n, len.saturating_sub(start))?;
        let mut indices = LiveArrayCursor::new(start, len, false, false);
        while let Some(k) = indices.next(self, source)? {
            let key = Self::generic_index_key(k);
            let present = self.generic_has(m, source, &key)?;
            self.observe_scoped_callback_result()?;
            if present {
                let (element, elem_label) = self.generic_read_with_label(m, source, &key)?;
                let combined = elem_label.join(item_label);
                self.generic_create_labeled_data_property(
                    m,
                    result,
                    n + (k - start),
                    element,
                    &combined,
                )?;
            }
        }
        Ok(end)
    }

    /// Spread a callable or exotic object-like value whose `@@isConcatSpreadable`
    /// evaluated truthy (ES2020 22.1.3.1 step 5.c).
    fn generic_concat_spread_value(
        &mut self,
        module: &Ir3Module,
        source: &Value,
        result: ObjectId,
        n: u64,
        item_label: &Label,
    ) -> Result<u64, InterpreterError> {
        let m = Some(module);
        if item_label != &Label::Public {
            let joined = self
                .pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(item_label);
            self.replace_pending_hostcall_result_label(Some(joined))?;
        }
        let len_val = self.get_v(module, source, &Self::generic_length_key())?;
        self.observe_scoped_callback_result()?;
        let len = self
            .generic_to_integer(m, len_val)?
            .clamp(0.0, MAX_SAFE_LENGTH as f64) as u64;
        self.observe_scoped_callback_result()?;
        let end = Self::concat_result_end(n, len)?;
        for k in 0..len {
            self.json_charge_work()?;
            let key = Self::generic_index_key(k);
            let present = if source.is_callable() {
                self.function_has_property(module, source, &key)?
            } else {
                self.exotic_has_property(module, source, &key)?
            };
            self.observe_scoped_callback_result()?;
            if present {
                let prior_pending = self.take_pending_hostcall_result_label();
                let element = self.get_v(module, source, &key)?;
                let observed = self
                    .pending_hostcall_result_label
                    .as_ref()
                    .cloned()
                    .unwrap_or(Label::Public);
                if observed != Label::Public {
                    self.json_observe_label(observed.clone())?;
                }
                let context = self.json_parse_context_label()?;
                let combined = observed.join(&context).join(item_label);
                let merged_pending = match prior_pending {
                    Some(prev) => prev.join(&combined),
                    None => combined.clone(),
                };
                if merged_pending != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(merged_pending))?;
                }
                self.generic_create_labeled_data_property(m, result, n + k, element, &combined)?;
            }
        }
        Ok(end)
    }

    /// forEach, map, filter, some, every and the find family.
    fn generic_iterate(
        &mut self,
        module: &Ir3Module,
        o: ObjectId,
        kind: BuiltinFunctionKind,
        len: u64,
        callback: &Value,
        this_arg: &Value,
    ) -> Result<Value, InterpreterError> {
        use BuiltinFunctionKind as K;
        let result = match kind {
            K::ArrayMap => Some(self.array_species_result(module, o, len)?),
            K::ArrayFilter => Some(self.array_species_result(module, o, 0)?),
            _ => None,
        };
        self.generic_iterate_result(module, o, kind, len, callback, this_arg, result)
    }

    /// Filter's rejected predicates still determine the result prefix.
    /// Preserve that control provenance on a pre-existing species alias even
    /// when no indexed property is defined; this is metadata, never a JS Set.
    fn generic_filter_admit_prefix(
        &mut self,
        source: ObjectId,
        result: ObjectId,
    ) -> Result<(), InterpreterError> {
        let context = self.json_parse_context_label()?;
        let label = self.array_result_prefix_label(source, result, &context)?;
        drop(context);
        self.record_array_result_prefix_label(result, &label)?;
        self.json_observe_label(label)?;
        // A custom result may wrap a public target. Keep its length label
        // protected without invoking a Proxy trap or guest length setter.
        self.generic_species_admit_output_label(result, &Self::generic_length_key())
    }

    // These are already captured algorithm inputs. Re-reading a callback,
    // thisArg, or species result here would run guest code a second time.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn generic_iterate_result(
        &mut self,
        module: &Ir3Module,
        o: ObjectId,
        kind: BuiltinFunctionKind,
        len: u64,
        callback: &Value,
        this_arg: &Value,
        result: Option<ObjectId>,
    ) -> Result<Value, InterpreterError> {
        use BuiltinFunctionKind as K;
        let m = Some(module);
        let filter_result = if kind == K::ArrayFilter { result } else { None };
        if let Some(result) = filter_result {
            self.generic_filter_admit_prefix(o, result)?;
        }
        let backwards = matches!(kind, K::ArrayFindLast | K::ArrayFindLastIndex);
        // The find family visits every index; the others skip holes.
        let visits_holes = matches!(
            kind,
            K::ArrayFind | K::ArrayFindIndex | K::ArrayFindLast | K::ArrayFindLastIndex
        );
        let mut filtered = 0u64;
        let mut steps = LiveArrayCursor::new(0, len, backwards, visits_holes);
        while let Some(k) = steps.next(self, o)? {
            let key = Self::generic_index_key(k);
            if !visits_holes {
                let present = self.generic_has(m, o, &key)?;
                self.observe_scoped_callback_result()?;
                if let Some(result) = filter_result {
                    self.generic_filter_admit_prefix(o, result)?;
                }
                if !present {
                    continue;
                }
            }
            let prior_pending = self.take_pending_hostcall_result_label();
            let element_result = self.generic_get(m, o, &key);
            let get_label = self
                .pending_hostcall_result_label
                .clone()
                .unwrap_or(Label::Public);
            if let Some(prev) = prior_pending {
                let merged = prev.join(&get_label);
                self.replace_pending_hostcall_result_label(Some(merged))?;
            }
            self.observe_scoped_callback_result()?;
            let element = element_result?;
            if let Some(result) = filter_result {
                self.generic_filter_admit_prefix(o, result)?;
            }
            let mut element_label = self.runtime_property_label(o, &key).join(&get_label);
            if let Some(storage) = self.binary_storage_label_ref(o) {
                element_label = element_label.join(storage);
            }
            let argument_label = (element_label != Label::Public).then_some(element_label);
            let (outcome, outcome_label) = self.invoke_inline_method_call_with_argument_label(
                m,
                callback.clone(),
                this_arg.clone(),
                vec![
                    element.clone(),
                    Self::generic_length_value(k),
                    self.generic_object_value(o),
                ],
                argument_label,
            )?;
            self.join_pending_array_result_label(&outcome_label)?;
            self.observe_scoped_callback_result()?;
            if let Some(result) = filter_result {
                self.generic_filter_admit_prefix(o, result)?;
            }
            match kind {
                K::ArrayMap => {
                    let result = result.expect("map allocates its result");
                    self.generic_create_data_property(m, result, k, outcome)?;
                }
                K::ArrayFilter if outcome.is_truthy() => {
                    let result = result.expect("filter allocates its result");
                    self.generic_create_data_property(m, result, filtered, element)?;
                    filtered += 1;
                }
                K::ArrayFilter => {
                    // A rejected predicate still decides whether any existing
                    // property at `filtered` on a custom species result survives
                    // without being overwritten.
                    let result = result.expect("filter allocates its result");
                    self.generic_species_admit_output_label(
                        result,
                        &Self::generic_index_key(filtered),
                    )?;
                }
                K::ArraySome if outcome.is_truthy() => return Ok(Value::Bool(true)),
                K::ArrayEvery if !outcome.is_truthy() => return Ok(Value::Bool(false)),
                K::ArrayFind | K::ArrayFindLast if outcome.is_truthy() => return Ok(element),
                K::ArrayFindIndex | K::ArrayFindLastIndex if outcome.is_truthy() => {
                    return Ok(Self::generic_length_value(k));
                }
                _ => {}
            }
        }
        Ok(match kind {
            K::ArrayMap | K::ArrayFilter => {
                let result = result.expect("map and filter allocate their result");
                Value::Object(result)
            }
            K::ArraySome => Value::Bool(false),
            K::ArrayEvery => Value::Bool(true),
            K::ArrayFindIndex | K::ArrayFindLastIndex => Value::Int(-1),
            _ => Value::Undefined,
        })
    }

    /// Compare a pair already metered by `sort_comparisons`.
    pub(super) fn generic_sort_compare(
        &mut self,
        m: Option<&Ir3Module>,
        a: Value,
        b: Value,
        comparator: &Value,
    ) -> Result<Ordering, InterpreterError> {
        // Comparisons involving undefined do not invoke the comparator.
        match (matches!(a, Value::Undefined), matches!(b, Value::Undefined)) {
            (true, true) => return Ok(Ordering::Equal),
            (true, false) => return Ok(Ordering::Greater),
            (false, true) => return Ok(Ordering::Less),
            (false, false) => {}
        }
        if comparator.is_callable() {
            let compare_label = self.json_parse_context_label()?;
            let (result, callback_label) = self.invoke_inline_method_call_with_argument_label(
                m,
                comparator.clone(),
                Value::Undefined,
                vec![a, b],
                (compare_label != Label::Public).then_some(compare_label),
            )?;
            if callback_label != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(callback_label))?;
            }
            // ToNumber may itself call guest code. Retain the comparator's
            // observations before that second callback replaces its result.
            self.observe_scoped_callback_result()?;
            let number = self.generic_to_number(m, result)?;
            return Ok(number.partial_cmp(&0.0).unwrap_or(Ordering::Equal));
        }
        self.compare_sort_strings(m, a, b)
    }

    /// IsArray (ES2020 7.2.2), looking through proxies to their targets;
    /// Array.prototype is itself an Array exotic object.
    pub(super) fn generic_is_array(&self, object: ObjectId) -> Result<bool, InterpreterError> {
        let mut current = object;
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            if let Some((target, _handler)) = self.active_proxy_record(current)? {
                current = target;
                continue;
            }
            return Ok(self
                .heap
                .get(current.0 as usize)
                .is_some_and(|object| object.is_array));
        }
        Err(InterpreterError::TypeError {
            expected: "bounded Proxy target chain".to_string(),
            got: format!("depth {MAX_PROTOTYPE_CHAIN_DEPTH}"),
        })
    }

    /// ArrayCreate(len)'s RangeError (ES2020 9.4.2.2) for toReversed,
    /// toSorted, with and toSpliced, before any element is read or buffered:
    /// an array-like's length past 2^32 - 1 (`{ length: 2 ** 32 }`) is no
    /// array's, and buffering it first exhausted the memory budget instead
    /// (bd-9vouw.354).
    fn generic_array_create_length(len: u64) -> Result<(), InterpreterError> {
        if len > u64::from(u32::MAX) {
            return Err(InterpreterError::RangeError {
                message: "Invalid array length".to_string(),
            });
        }
        Ok(())
    }

    /// A buffer for up to `len` elements, charged to the temporary budget
    /// first: the length is guest-chosen, up to 2^53 - 1.
    fn generic_buffer(&self, len: u64) -> Result<Vec<Value>, InterpreterError> {
        self.element_buffer(usize::try_from(len).unwrap_or(usize::MAX))
    }

    /// IsConcatSpreadable (ES2020 22.1.3.1.1): a defined @@isConcatSpreadable
    /// decides, else IsArray.
    fn generic_is_concat_spreadable(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
    ) -> Result<bool, InterpreterError> {
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::IsConcatSpreadable.id());
        match self.generic_get(m, o, &key)? {
            Value::Undefined => self.generic_is_array(o),
            spreadable => Ok(spreadable.is_truthy()),
        }
    }

    pub(super) fn generic_index_key(index: u64) -> RuntimePropertyKey {
        RuntimePropertyKey::String(JsString::from(index.to_string()))
    }

    fn generic_key_name(key: &RuntimePropertyKey) -> String {
        match key {
            RuntimePropertyKey::String(name) => name.to_string(),
            RuntimePropertyKey::Symbol(_) => "(symbol)".to_string(),
        }
    }

    pub(super) fn generic_length_key() -> RuntimePropertyKey {
        RuntimePropertyKey::String(JsString::from("length"))
    }

    fn generic_length_value(length: u64) -> Value {
        Value::Int(i64::try_from(length).unwrap_or(i64::MAX))
    }

    fn generic_length_error() -> InterpreterError {
        InterpreterError::TypeError {
            expected: "array length at most 2^53 - 1".to_string(),
            got: "a longer result".to_string(),
        }
    }

    /// [[Get]](O, P). IFC: the stored label of the property read joins the
    /// pending result label, as GetProperty's does (bd-ojvo1).
    /// The algorithm's O for the generic receiver `o`: the function whose
    /// own-property object `o` is, when the method runs on a function
    /// (bd-9vouw.285), else `o` itself.
    fn generic_object_value(&self, o: ObjectId) -> Value {
        match &self.generic_function_receiver {
            Some((object, function)) if *object == o => function.clone(),
            _ => Value::Object(o),
        }
    }

    pub(super) fn generic_get(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<Value, InterpreterError> {
        let mut stored = self.runtime_property_label(o, key);
        if let Some(storage) = self.binary_storage_label_ref(o) {
            stored = stored.join(storage);
        }
        if stored != Label::Public {
            let joined = self
                .pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(&stored);
            self.replace_pending_hostcall_result_label(Some(joined))?;
        }
        self.proxy_aware_get_runtime_property(m, o, key, self.generic_object_value(o), 0)
    }

    /// CreateDataPropertyOrThrow on a species result. Species may return a
    /// Proxy or an object with an existing property: defining an element
    /// uses [[DefineOwnProperty]], never [[Set]] or an inherited setter.
    pub(super) fn generic_create_data_property(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        index: u64,
        value: Value,
    ) -> Result<(), InterpreterError> {
        self.generic_create_labeled_data_property(module, object, index, value, &Label::Public)
    }

    pub(super) fn generic_create_labeled_data_property(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        index: u64,
        value: Value,
        extra_label: &Label,
    ) -> Result<(), InterpreterError> {
        if extra_label != &Label::Public {
            let joined = self
                .pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(extra_label);
            self.replace_pending_hostcall_result_label(Some(joined))?;
        }
        let fields = PropertyDescriptorFields {
            value: Some(value),
            writable: Some(true),
            get: None,
            set: None,
            enumerable: Some(true),
            configurable: Some(true),
        };
        let key = Self::generic_index_key(index);
        self.generic_species_output_write_with_label(object, &key, extra_label, |core| {
            if core.proxy_aware_define_own_property(module, object, key.clone(), fields, 0)? {
                Ok(())
            } else {
                Err(InterpreterError::TypeError {
                    expected: "definable element on an Array species result".to_string(),
                    got: "a refused [[DefineOwnProperty]]".to_string(),
                })
            }
        })
    }

    pub(super) fn generic_species_set_length(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        length: u64,
    ) -> Result<(), InterpreterError> {
        self.generic_species_set_length_with_receiver(
            module,
            object,
            length,
            self.generic_object_value(object),
        )
    }

    pub(super) fn generic_species_set_length_with_receiver(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        length: u64,
        receiver: Value,
    ) -> Result<(), InterpreterError> {
        let key = Self::generic_length_key();
        self.generic_species_output_write(object, &key, |core| {
            core.generic_set_with_receiver(
                module,
                object,
                &key,
                Self::generic_length_value(length),
                receiver,
            )
        })
    }

    /// A species can return an existing public alias. Admit its mutation
    /// label before guest code can write, including through Proxy targets,
    /// and retain observations when a later definition or length write fails.
    /// The scoped callback floor also protects values handed to destination
    /// traps whose nested calls replace the pending result label.
    pub(super) fn generic_species_output_write(
        &mut self,
        object: ObjectId,
        key: &RuntimePropertyKey,
        write: impl FnOnce(&mut Self) -> Result<(), InterpreterError>,
    ) -> Result<(), InterpreterError> {
        self.generic_species_output_write_with_label(object, key, &Label::Public, write)
    }

    fn generic_species_output_write_with_label(
        &mut self,
        object: ObjectId,
        key: &RuntimePropertyKey,
        extra_label: &Label,
        write: impl FnOnce(&mut Self) -> Result<(), InterpreterError>,
    ) -> Result<(), InterpreterError> {
        self.generic_species_scope(|core| {
            core.generic_species_admit_output_label_with_extra(object, key, extra_label)?;
            let outcome = write(core);
            core.observe_scoped_callback_result()?;
            // A trap may mutate its target before returning false or throwing.
            core.generic_species_admit_output_label_with_extra(object, key, extra_label)?;
            outcome
        })
    }

    fn generic_species_output_write_with_arg(
        &mut self,
        object: ObjectId,
        key: &RuntimePropertyKey,
        args: RegRange,
        arg_index: u32,
        write: impl FnOnce(&mut Self) -> Result<(), InterpreterError>,
    ) -> Result<(), InterpreterError> {
        let arg_label = self.generic_argument_label(args, arg_index)?;
        self.generic_species_output_write_with_label(object, key, &arg_label, write)
    }

    fn generic_species_admit_output_label(
        &mut self,
        object: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        self.generic_species_admit_output_label_with_extra(object, key, &Label::Public)
    }

    fn generic_species_admit_output_label_with_extra(
        &mut self,
        object: ObjectId,
        key: &RuntimePropertyKey,
        extra_label: &Label,
    ) -> Result<(), InterpreterError> {
        self.reflect_admit_mutation_label(object)?;
        let context = self.json_parse_context_label()?;
        let label = self.join_owned_label_with_temporary_budget(context, extra_label)?;
        let bytes = Self::estimate_label_bytes(&label);
        self.json_reserve_temporary(bytes)?;
        let outcome = (|| {
            let mut current = object;
            for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
                self.json_charge_work()?;
                let previous = self.own_stored_runtime_property_label(current, key);
                let stored = self.join_owned_label_with_temporary_budget(previous, &label)?;
                let stored_bytes = Self::estimate_label_bytes(&stored);
                self.json_reserve_temporary(stored_bytes)?;
                let outcome = self.set_own_runtime_property_label(current, key, &stored);
                drop(stored);
                self.json_release_temporary(stored_bytes);
                outcome?;
                match self.proxy_record(current)? {
                    Some((target, _, false)) => current = target,
                    _ => return Ok(()),
                }
            }
            Err(InterpreterError::StackOverflow {
                depth: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
                max: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
            })
        })();
        drop(label);
        self.json_release_temporary(bytes);
        outcome
    }

    fn generic_species_scope<T>(
        &mut self,
        step: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        self.scoped_conversion(|core| {
            let label = core.json_parse_context_label()?;
            core.json_observe_label(label)?;
            let mut outcome = step(core);
            if let Err(error) = core.observe_scoped_callback_result() {
                outcome = Err(error);
            }
            match outcome {
                Err(error) if Self::js_catchable_error_name(&error).is_some() => {
                    Err(core.scoped_native_error(&error)?)
                }
                Err(error @ InterpreterError::UncaughtException { .. }) => {
                    let label = core.json_parse_context_label()?;
                    core.join_pending_exception_label(&label)?;
                    Err(error)
                }
                other => other,
            }
        })
    }

    /// Set(O, P, V, true): a refused write is a TypeError.
    pub(super) fn generic_set(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
        key: &RuntimePropertyKey,
        value: Value,
    ) -> Result<(), InterpreterError> {
        self.generic_set_with_receiver(m, o, key, value, self.generic_object_value(o))
    }

    /// Keep a callable destination's actual identity separate from the object
    /// holding its properties, including the receiver observed by Proxy traps
    /// and inherited setters.
    pub(super) fn generic_set_with_receiver(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
        key: &RuntimePropertyKey,
        value: Value,
        receiver: Value,
    ) -> Result<(), InterpreterError> {
        if self.proxy_aware_set_runtime_property(m, o, key, value, receiver, 0)? {
            Ok(())
        } else {
            Err(InterpreterError::TypeError {
                expected: format!("writable property {}", Self::generic_key_name(key)),
                got: "a refused [[Set]]".to_string(),
            })
        }
    }

    fn generic_has(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<bool, InterpreterError> {
        self.proxy_aware_has_runtime_property(m, o, key, 0)
    }

    /// DeletePropertyOrThrow.
    fn generic_delete(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        if self.proxy_aware_delete_runtime_property(m, o, key, 0)? {
            Ok(())
        } else {
            Err(InterpreterError::TypeError {
                expected: format!("configurable property {}", Self::generic_key_name(key)),
                got: "a refused [[Delete]]".to_string(),
            })
        }
    }

    /// Move element `from` to `to`, or delete `to` when `from` is a hole.
    fn generic_move(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
        from: u64,
        to: u64,
    ) -> Result<(), InterpreterError> {
        // Moving a hole runs no guest code. Meter it too, so selecting the
        // generic path cannot turn a sparse shift/unshift into unbounded work.
        self.charge_native_hole_read()?;
        let (from_key, to_key) = (Self::generic_index_key(from), Self::generic_index_key(to));
        let present = self.generic_has(m, o, &from_key)?;
        self.observe_scoped_callback_result()?;
        if present {
            self.generic_species_scope(|core| {
                let value = core.generic_get(m, o, &from_key)?;
                core.observe_scoped_callback_result()?;
                core.generic_species_output_write(o, &to_key, |core| {
                    core.generic_set(m, o, &to_key, value)
                })
            })?;
        } else {
            self.generic_species_output_write(o, &to_key, |core| {
                core.generic_delete(m, o, &to_key)
            })?;
        }
        self.observe_scoped_callback_result()?;
        Ok(())
    }

    /// LengthOfArrayLike: ToLength(Get(O, "length")).
    pub(super) fn generic_length(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
    ) -> Result<u64, InterpreterError> {
        let length = self.generic_get(m, o, &Self::generic_length_key())?;
        self.observe_scoped_callback_result()?;
        let number = self.generic_to_integer(m, length)?;
        self.observe_scoped_callback_result()?;
        Ok(number.clamp(0.0, MAX_SAFE_LENGTH as f64) as u64)
    }

    /// The length of an object whose elements the method moves or removes. No
    /// element's label says how many there were, and an array's own length is
    /// public (see `implicit_flow`), so only an array-like can have a label
    /// here.
    fn generic_changed_length(
        &mut self,
        m: Option<&Ir3Module>,
        o: ObjectId,
    ) -> Result<u64, InterpreterError> {
        let earlier = self.take_pending_hostcall_result_label();
        let length = self.generic_get(m, o, &Self::generic_length_key());
        let observed = self.pending_hostcall_result_label.clone();
        self.join_into_pending_hostcall_result_label(earlier)?;
        let length = length?;
        if let Some(label) = observed {
            self.raise_run_label(&label)?;
        }
        self.observe_scoped_callback_result()?;
        let number = self.generic_to_integer(m, length)?;
        self.observe_scoped_callback_result()?;
        Ok(number.clamp(0.0, MAX_SAFE_LENGTH as f64) as u64)
    }

    fn generic_to_number(
        &mut self,
        m: Option<&Ir3Module>,
        value: Value,
    ) -> Result<f64, InterpreterError> {
        let primitive = if value.is_object_like() {
            self.coerce_runtime_primitive(m, value, false)?
        } else {
            value
        };
        Self::coerce_to_float(&primitive).ok_or_else(|| InterpreterError::TypeError {
            expected: "value convertible to a number".to_string(),
            got: primitive.type_name().to_string(),
        })
    }

    /// ToIntegerOrInfinity.
    fn generic_to_integer(
        &mut self,
        m: Option<&Ir3Module>,
        value: Value,
    ) -> Result<f64, InterpreterError> {
        let number = self.generic_to_number(m, value)?;
        Ok(if number.is_nan() { 0.0 } else { number.trunc() })
    }

    /// A relative start or end (slice, splice, fill): `undefined` is `default`.
    fn generic_relative_index(
        &mut self,
        m: Option<&Ir3Module>,
        value: Value,
        len: u64,
        default: u64,
    ) -> Result<u64, InterpreterError> {
        if matches!(value, Value::Undefined) {
            return Ok(default);
        }
        let relative = self.generic_to_integer(m, value)?;
        Ok(if relative < 0.0 {
            (len as f64 + relative).max(0.0) as u64
        } else {
            relative.min(len as f64) as u64
        })
    }

    /// indexOf/includes fromIndex: the first index to examine (may be past
    /// the end).
    fn generic_from_index(
        &mut self,
        m: Option<&Ir3Module>,
        value: Value,
        len: u64,
        default: f64,
    ) -> Result<f64, InterpreterError> {
        let n = if matches!(value, Value::Undefined) {
            default
        } else {
            self.generic_to_integer(m, value)?
        };
        Ok(if n >= 0.0 {
            n
        } else {
            (len as f64 + n).max(0.0)
        })
    }

    pub(super) fn generic_to_js_string(
        &mut self,
        m: Option<&Ir3Module>,
        value: Value,
    ) -> Result<JsString, InterpreterError> {
        let primitive = if value.is_object_like() {
            self.coerce_runtime_primitive(m, value, true)?
        } else {
            value
        };
        if matches!(primitive, Value::Symbol(_)) {
            return Err(Self::symbol_to_string_error());
        }
        Ok(match primitive {
            Value::Str(text) => text,
            other => JsString::from(self.value_to_string(&other)),
        })
    }

    /// ES2020 22.1.3.30: ToObject, Get("join"), then Call with the
    /// original object as receiver and no arguments. A non-callable join
    /// selects the intrinsic Object.prototype.toString, including its
    /// observable @@toStringTag lookup.
    pub(super) fn array_to_string(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        // Keep the boxed receiver and getter result alive across guest calls,
        // as in the other generic array conversion algorithms.
        self.gc_nested_request = None;
        self.generic_species_scope(|core| {
            let object = match receiver {
                Value::Undefined | Value::Null => {
                    return Err(InterpreterError::TypeError {
                        expected: "object-coercible this for Array.prototype.toString".to_string(),
                        got: receiver.type_name().to_string(),
                    });
                }
                other if other.is_object_like() => other,
                primitive => Value::Object(core.alloc_primitive_wrapper(primitive)?),
            };
            let key = RuntimePropertyKey::String(JsString::from("join"));
            let join = core.get_v(module, &object, &key)?;
            core.observe_scoped_callback_result()?;
            if join.is_callable() {
                core.call_conversion_method(module, join, &object, Vec::new())
            } else {
                core.object_prototype_to_string_with_getters(module, &object)
            }
        })
    }

    /// Array.prototype.toLocaleString (ECMA-402 2020 16.5.1): ToObject,
    /// capture the length, then Invoke each non-nullish element with exactly
    /// `locales` and `options`. GetV preserves callable and exotic receivers,
    /// including the `this` observed by their getters. The TypedArray entry
    /// has already validated its receiver and uses its internal array length.
    pub(super) fn array_to_locale_string(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
        typed_array_method: bool,
    ) -> Result<Value, InterpreterError> {
        // As in the generic array algorithms, native locals retained across
        // guest calls are not enumerated by nested GC. Defer that collection
        // until the outer dispatch regains its ordinary roots.
        self.gc_nested_request = None;
        self.generic_species_scope(|core| {
            let object = match receiver {
                Value::Undefined | Value::Null => {
                    return Err(InterpreterError::TypeError {
                        expected: "object-coercible this for Array.prototype.toLocaleString"
                            .to_string(),
                        got: receiver.type_name().to_string(),
                    });
                }
                other if other.is_object_like() => other,
                primitive => Value::Object(core.alloc_primitive_wrapper(primitive)?),
            };
            let locales = core.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
            let options = core.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
            if let Value::Object(object_id) = &object {
                let mut receiver_label = core
                    .object_mutation_labels
                    .get(object_id)
                    .cloned()
                    .unwrap_or(Label::Public);
                if let Some(storage) = core.binary_storage_label_ref(*object_id) {
                    receiver_label = receiver_label.join(storage);
                }
                if receiver_label != Label::Public {
                    core.json_observe_label(receiver_label)?;
                }
            }
            let len = match (&object, typed_array_method) {
                (Value::Object(object_id), true) => {
                    core.array_method_length(*object_id, true)? as u64
                }
                _ => {
                    let length = core.get_v(module, &object, &Self::generic_length_key())?;
                    core.observe_scoped_callback_result()?;
                    let n = core
                        .generic_to_integer(Some(module), length)?
                        .clamp(0.0, MAX_SAFE_LENGTH as f64) as u64;
                    core.observe_scoped_callback_result()?;
                    n
                }
            };
            if len > 0 {
                core.observe_generic_array_argument(args, 0)?;
                core.observe_generic_array_argument(args, 1)?;
            }
            // The separators alone must fit: a huge length fails here, not
            // after a long walk. The buffer admits every subsequent growth.
            core.check_string_limit(usize::try_from(len.saturating_sub(1)).unwrap_or(usize::MAX))?;
            let separator = JsString::from(",");
            let to_locale_string = RuntimePropertyKey::String(JsString::from("toLocaleString"));
            let mut out = StringOutputBuffer::default();
            let outcome = (|| {
                for k in 0..len {
                    core.json_charge_work()?;
                    if k > 0 {
                        out.push(core, &separator)?;
                    }
                    let element = core.get_v(module, &object, &Self::generic_index_key(k))?;
                    core.observe_scoped_callback_result()?;
                    if matches!(element, Value::Undefined | Value::Null) {
                        continue;
                    }
                    let method = core.get_v(module, &element, &to_locale_string)?;
                    core.observe_scoped_callback_result()?;
                    if !method.is_callable() {
                        return Err(InterpreterError::TypeError {
                            expected: "callable toLocaleString of an element".to_string(),
                            got: method.type_name().to_string(),
                        });
                    }
                    let result = core.call_conversion_method(
                        module,
                        method,
                        &element,
                        vec![locales.clone(), options.clone()],
                    )?;
                    core.observe_scoped_callback_result()?;
                    let text = core.generic_to_js_string(Some(module), result)?;
                    core.observe_scoped_callback_result()?;
                    out.push(core, &text)?;
                }
                out.finish(core)
            })();
            out.release(core);
            outcome.map(Value::Str)
        })
    }

    fn generic_same_value_zero(a: &Value, b: &Value) -> bool {
        let is_nan = |value: &Value| matches!(value, Value::Float(f) if f.inner().is_nan());
        Self::strict_eq_values(a, b) || (is_nan(a) && is_nan(b))
    }
}

#[cfg(test)]
mod iterator_tests;
