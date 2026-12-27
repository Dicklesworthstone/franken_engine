//! Admission-accounted scratch for reachable provenance walks.
//!
//! Stream edges into one reusable stack. Growing exactly to each fanout can
//! repeatedly copy a growing pending prefix on a comb-shaped graph; collecting
//! a fresh child vector also allocates once per non-leaf. Neither is necessary.

use super::*;

// A frontier may contain thousands of references to the same object before
// visited membership removes them. Keep a bounded number of adjacent runs
// inline instead of allocating one ObjectId per reference. These are counts
// of pending visits, not deduplication: pop still returns EVERY queued edge.
const MAX_REACHABLE_PENDING_RUNS: usize = 16;

#[derive(Clone, Copy, Default)]
struct ReachablePendingRun {
    index: usize,
    additional: usize,
}

#[derive(Default)]
struct ReachablePending {
    objects: Vec<ObjectId>,
    bytes: u64,
    runs: [ReachablePendingRun; MAX_REACHABLE_PENDING_RUNS],
    run_count: usize,
}

impl ReachablePending {
    /// `committed` is the part of this stack already charged to core. While
    /// enumerating an object's immutable edges, every growth checks all the
    /// not-yet-published capacity, not merely the latest increment. No guest
    /// code or mutable core operation may run until that increment is charged.
    /// On failure the owning walk drops the entire stack.
    fn push(
        &mut self,
        core: &InterpreterCore,
        object: ObjectId,
        committed: u64,
    ) -> Result<(), InterpreterError> {
        self.push_with_temporary(core, object, committed, 0)
    }

    fn push_with_temporary(
        &mut self,
        core: &InterpreterCore,
        object: ObjectId,
        committed: u64,
        other_uncommitted: u64,
    ) -> Result<(), InterpreterError> {
        if self.objects.last() == Some(&object) {
            let index = self.objects.len() - 1;
            if self.run_count != 0 && self.runs[self.run_count - 1].index == index {
                let run = &mut self.runs[self.run_count - 1];
                if let Some(additional) = run.additional.checked_add(1) {
                    run.additional = additional;
                    return Ok(());
                }
                // Even an overflowing count keeps the exact sequence: append
                // an ordinary slot rather than wrapping or dropping an edge.
            } else if self.run_count < self.runs.len() {
                self.runs[self.run_count] = ReachablePendingRun {
                    index,
                    additional: 1,
                };
                self.run_count += 1;
                return Ok(());
            }
        }
        if self.objects.len() == self.objects.capacity() {
            let additional = self.objects.capacity().max(1);
            let error = || core.memory_budget_error(u64::MAX, core.heap_object_count_u32());
            let growth = u64::try_from(additional)
                .ok()
                .and_then(|slots| slots.checked_mul(std::mem::size_of::<ObjectId>() as u64))
                .ok_or_else(error)?;
            let requested = self.bytes.checked_add(growth).ok_or_else(error)?;
            core.check_temporary_memory_budget(
                other_uncommitted.saturating_add(requested - committed),
            )?;
            self.objects
                .try_reserve_exact(additional)
                .map_err(|_| error())?;
            let retained = u64::try_from(self.objects.capacity())
                .ok()
                .and_then(|slots| slots.checked_mul(std::mem::size_of::<ObjectId>() as u64))
                .ok_or_else(error)?;
            // Vec may expose more capacity than requested. It too belongs to
            // this walk, and must be admitted before any further operation.
            if retained > requested {
                core.check_temporary_memory_budget(
                    other_uncommitted.saturating_add(retained - committed),
                )?;
            }
            self.bytes = retained;
        }
        self.objects.push(object);
        Ok(())
    }

    fn pop(&mut self) -> Option<ObjectId> {
        let index = self.objects.len().checked_sub(1)?;
        if self.run_count != 0 {
            let run = &mut self.runs[self.run_count - 1];
            if run.index == index {
                let object = self.objects[index];
                run.additional -= 1;
                if run.additional == 0 {
                    self.run_count -= 1;
                }
                return Some(object);
            }
        }
        self.objects.pop()
    }
}

/// Keep short/sparse walks on the existing ordered set. Once a walk has
/// enough distinct objects to pay for a bitmap, replace covered tree nodes
/// with direct membership bits. This is scratch owned by ONE walk, not a
/// liveness/provenance cache: callbacks and subsequent walks see fresh state.
#[derive(Default)]
struct ReachableVisited {
    sparse: BTreeSet<ObjectId>,
    dense: Vec<u64>,
    first_word: usize,
    bytes: u64,
}

// Bound both optional scratch and the uninterruptible migration. Attempts
// happen only at 64, 128, 256, 512 and 1024 distinct sparse entries. A large
// heap or an allocation refusal always keeps the complete ordered-set path.
const MAX_REACHABLE_BITMAP_BYTES: usize = 64 * 1024;
const MAX_REACHABLE_BITMAP_MIGRATION: usize = 1024;

impl ReachableVisited {
    fn insert(
        &mut self,
        core: &mut InterpreterCore,
        object: ObjectId,
    ) -> Result<bool, InterpreterError> {
        let arena_len = core.heap.len();
        self.insert_in_arena(core, object, arena_len)
    }

    fn insert_in_arena(
        &mut self,
        core: &mut InterpreterCore,
        object: ObjectId,
        arena_len: usize,
    ) -> Result<bool, InterpreterError> {
        let word = object.0 as usize / 64;
        if let Some(index) = word.checked_sub(self.first_word)
            && let Some(bits) = self.dense.get_mut(index)
        {
            let mask = 1_u64 << (object.0 % 64);
            let fresh = *bits & mask == 0;
            *bits |= mask;
            return Ok(fresh);
        }
        // Out-of-window (including invalid) IDs must never alias a bitmap
        // slot or disappear. Retain the original exact-key fallback for them.
        if self.sparse.contains(&object) {
            return Ok(false);
        }
        core.json_reserve_temporary(64)?;
        self.bytes += 64;
        self.sparse.insert(object);
        let count = self.sparse.len();
        if self.dense.is_empty()
            && (64..=MAX_REACHABLE_BITMAP_MIGRATION).contains(&count)
            && count.is_power_of_two()
        {
            self.try_promote(core, arena_len)?;
        }
        Ok(true)
    }

    fn try_promote(
        &mut self,
        core: &mut InterpreterCore,
        arena_len: usize,
    ) -> Result<(), InterpreterError> {
        if !self.dense.is_empty() || self.sparse.len() > MAX_REACHABLE_BITMAP_MIGRATION {
            return Ok(());
        }
        let Some(first) = self.sparse.first() else {
            return Ok(());
        };
        // A recently allocated graph need not pay for unrelated older heap
        // slots. The window starts at its lowest observed word; earlier IDs
        // discovered later still use sparse membership.
        let first_word = first.0 as usize / 64;
        let end_word = arena_len.div_ceil(64);
        let Some(words) = end_word.checked_sub(first_word) else {
            return Ok(());
        };
        let Some(requested) = words.checked_mul(std::mem::size_of::<u64>()) else {
            return Ok(());
        };
        if requested == 0 || requested > MAX_REACHABLE_BITMAP_BYTES {
            return Ok(());
        }
        let covered = self
            .sparse
            .iter()
            .filter(|object| (object.0 as usize / 64) < end_word)
            .count();
        let released = covered as u64 * 64;
        if requested as u64 > released {
            return Ok(());
        }
        // Pay for BOTH representations during migration. A refused optional
        // allocation is not a refused walk; no work/cancellation error may be
        // hidden by this fallback.
        match core.json_reserve_temporary(requested as u64) {
            Ok(()) => {}
            Err(InterpreterError::MemoryBudgetExceeded { .. }) => return Ok(()),
            Err(error) => return Err(error),
        }
        let mut dense = Vec::<u64>::new();
        if dense.try_reserve_exact(words).is_err() {
            drop(dense);
            core.json_release_temporary(requested as u64);
            return Ok(());
        }
        let retained = dense.capacity().checked_mul(std::mem::size_of::<u64>());
        let Some(retained) = retained
            .filter(|&bytes| bytes <= MAX_REACHABLE_BITMAP_BYTES && bytes as u64 <= released)
        else {
            drop(dense);
            core.json_release_temporary(requested as u64);
            return Ok(());
        };
        if retained > requested
            && let Err(error) = core.json_reserve_temporary((retained - requested) as u64)
        {
            drop(dense);
            core.json_release_temporary(requested as u64);
            return match error {
                InterpreterError::MemoryBudgetExceeded { .. } => Ok(()),
                error => Err(error),
            };
        }
        dense.resize(words, 0);
        self.sparse.retain(|object| {
            let word = object.0 as usize / 64;
            if let Some(index) = word.checked_sub(first_word)
                && let Some(bits) = dense.get_mut(index)
            {
                *bits |= 1_u64 << (object.0 % 64);
                false
            } else {
                true
            }
        });
        // retain has dropped the covered tree entries before their charge is
        // released. Spare Vec capacity is charged too, even if never indexed.
        self.dense = dense;
        self.first_word = first_word;
        self.bytes = self.bytes + retained as u64 - released;
        core.json_release_temporary(released);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReachableNode {
    Object(ObjectId),
    Promise(u32),
    FunctionBacking(ObjectId),
}

/// Follow exactly the object edges of `all_data_values` without building an
/// ordered map for every packed array and shaped object in a JSON document.
/// The order is significant even though the label join is commutative. An
/// interrupted walk must have the same frontier and charge the same work.
fn visit_data_objects(
    properties: &ObjectProperties,
    mut visit: impl FnMut(ObjectId) -> Result<(), InterpreterError>,
) -> Result<(), InterpreterError> {
    use crate::baseline_interpreter::dense_elems::OrdinaryProps;

    let mut follow = |tag: TaggedVal, side: &[Value]| -> Result<(), InterpreterError> {
        if let Some(id) = tag.as_object_id() {
            visit(id)?;
        } else if let Some(index) = tag.as_side_table()
            && let Some(Value::Object(child)) = side.get(index as usize)
        {
            visit(*child)?;
        }
        Ok(())
    };
    // The GC can scan the side tables separately. Here each *live* reference
    // belongs at its actual position, even when two slots point to one object.
    match &properties.dense_elems {
        DenseElems::InlineVal { len, tags } => {
            for &tag in &tags[..usize::from(*len)] {
                follow(tag, &[])?;
            }
        }
        DenseElems::PackedVal(packed) => {
            for &tag in &packed.values {
                follow(tag, &packed.overflow)?;
            }
        }
        DenseElems::Empty
        | DenseElems::Sparse
        | DenseElems::PackedSmi(..)
        | DenseElems::PackedF64(..) => {}
    }
    let (slots, overflow): (&[TaggedVal], &[Value]) = match &properties.ordinary {
        OrdinaryProps::Empty => return Ok(()),
        OrdinaryProps::ShapedInline { slots, .. } => (slots, &[]),
        OrdinaryProps::ShapedOverflow(storage) => (&storage.slots, &storage.overflow),
        OrdinaryProps::Fallback(map) => {
            // Named entries can spill without moving any packed indices.
            // all_data_values visits indices first, then ordinary and
            // exact-only keys. On sparse promotion the map itself owns
            // all the indices and the packed walk above is empty.
            debug_assert!(properties.dense_elems.is_dense_empty() || !map.has_index_keys());
            for value in map.all_data_values() {
                if let Value::Object(child) = value {
                    visit(*child)?;
                }
            }
            return Ok(());
        }
    };
    for &tag in slots {
        follow(tag, overflow)?;
    }
    Ok(())
}

impl InterpreterCore {
    fn inspected_reachable_node(
        &self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Option<ReachableNode> {
        match value {
            Value::Object(object) => Some(ReachableNode::Object(*object)),
            Value::Promise(promise) => Some(ReachableNode::Promise(*promise)),
            // Printing a Map or Set iterator shows the entries it has left.
            Value::Iterator(handle) => match self.iterators.get(*handle as usize)? {
                RuntimeIteratorState::ForOf(iterator) => iterator
                    .collection
                    .as_ref()
                    .map(|cursor| ReachableNode::Object(cursor.collection)),
                RuntimeIteratorState::ForIn(_) => None,
            },
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::CallableProxy =>
            {
                Self::callable_proxy_record_id(builtin)
                    .ok()
                    .map(ReachableNode::Object)
            }
            Value::Function(_)
            | Value::Closure(_)
            | Value::GeneratorFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncGeneratorFunction(_) => {
                let module = module?;
                let key = self.function_own_property_key(module, value).ok()??;
                let backing = *self.function_prototypes.get(&key)?;
                let object = self.heap.get(backing.0 as usize)?;
                let has_visible_own = object.properties.exact_len()
                    > usize::from(object.properties.contains_key("prototype"))
                    || !object.properties.baseline_symbol_key_order().is_empty();
                has_visible_own.then_some(ReachableNode::FunctionBacking(backing))
            }
            _ => None,
        }
    }

    /// Enumerate the original edge sets in their original order, without a
    /// child vector or a counting pass. This reads storage only, never Get,
    /// accessors, Proxy traps, or other guest code.
    #[cfg(test)]
    fn visit_reachable_children(
        &self,
        object: ObjectId,
        edges: ReachableEdges,
        visit: impl FnMut(ReachableNode) -> Result<(), InterpreterError>,
    ) -> Result<(), InterpreterError> {
        self.visit_reachable_children_in_module(object, edges, None, visit)
    }

    fn visit_reachable_children_in_module(
        &self,
        object: ObjectId,
        edges: ReachableEdges,
        module: Option<&Ir3Module>,
        mut visit: impl FnMut(ReachableNode) -> Result<(), InterpreterError>,
    ) -> Result<(), InterpreterError> {
        let Some(heap_object) = self.heap.get(object.0 as usize) else {
            return Ok(());
        };
        // Moving builtin data out of guest properties must not hide its
        // contents from either confidentiality walk. Follow the same heap
        // edge explicitly, without invoking guest getters or Proxy traps.
        if let Some(storage) = heap_object.collection_storage() {
            visit(ReachableNode::Object(storage))?;
        }
        if let Some(target) = heap_object.weak_ref_target()
            && let Value::Object(child) = &target.value
        {
            visit(ReachableNode::Object(*child))?;
        }
        if let Some(metadata) = self
            .crypto_objects
            .get(&object)
            .and_then(CryptoObjectState::web_crypto_metadata)
        {
            for child in metadata {
                visit(ReachableNode::Object(child))?;
            }
        }
        if let Some(slots) = heap_object.host_slots() {
            let visit_value =
                |value: &Value,
                 visit: &mut dyn FnMut(ReachableNode) -> Result<(), InterpreterError>|
                 -> Result<(), InterpreterError> {
                    match edges {
                        ReachableEdges::Data => {
                            if let Value::Object(child) = value {
                                visit(ReachableNode::Object(*child))?;
                            }
                        }
                        ReachableEdges::Inspect => {
                            if let Some(child) = self.inspected_reachable_node(module, value) {
                                visit(child)?;
                            }
                        }
                    }
                    Ok(())
                };
            match slots {
                HostObjectSlots::LegacyClientRequest(req) => {
                    visit(ReachableNode::Object(req.headers))?;
                    visit_value(&req.response_cb, &mut visit)?;
                }
                HostObjectSlots::IntlResolved(resolved_id) => {
                    visit(ReachableNode::Object(*resolved_id))?;
                }
                HostObjectSlots::FetchResponse(response) => {
                    visit(ReachableNode::Object(response.headers))?;
                    for child in [response.body_stream, response.signal]
                        .into_iter()
                        .flatten()
                    {
                        visit(ReachableNode::Object(child))?;
                    }
                }
                HostObjectSlots::FetchRequest(request) => {
                    for child in [
                        Some(request.headers),
                        Some(request.signal),
                        request.body_stream,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        visit(ReachableNode::Object(child))?;
                    }
                }
                HostObjectSlots::FetchHeadersIterator(iterator) => {
                    visit(ReachableNode::Object(iterator.headers))?;
                }
                HostObjectSlots::TimersPromisesInterval(interval) => {
                    visit_value(&interval.value, &mut visit)?;
                }
                HostObjectSlots::DisposableStack(stack) => {
                    for value in stack.values() {
                        visit_value(value, &mut visit)?;
                    }
                }
                HostObjectSlots::IteratorHelper(helper) => {
                    for value in [
                        &helper.iterated,
                        &helper.next,
                        &helper.callback,
                        &helper.inner,
                        &helper.inner_next,
                    ] {
                        visit_value(value, &mut visit)?;
                    }
                }
                HostObjectSlots::CommonJsParent { value, .. } => {
                    visit_value(value, &mut visit)?;
                }
                HostObjectSlots::RegExpStringIterator(rsi) => {
                    visit_value(&rsi.regexp, &mut visit)?;
                }
                HostObjectSlots::EventTarget(target) => {
                    if let Some(listeners) = target.listeners {
                        visit(ReachableNode::Object(listeners))?;
                    }
                }
                HostObjectSlots::Event(event) => {
                    visit_value(&event.target, &mut visit)?;
                    visit_value(&event.current_target, &mut visit)?;
                    if let Some(detail) = &event.detail {
                        visit_value(detail, &mut visit)?;
                    }
                }
                HostObjectSlots::AbortController(signal) => {
                    visit(ReachableNode::Object(*signal))?;
                }
                HostObjectSlots::AbortSignal(signal) => {
                    for child in [
                        signal.listeners,
                        signal.algorithms,
                        signal.dependents,
                        signal.sources,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        visit(ReachableNode::Object(child))?;
                    }
                    visit_value(&signal.reason, &mut visit)?;
                }
                HostObjectSlots::TextDecoder(_)
                | HostObjectSlots::FetchHeaders(_)
                | HostObjectSlots::TimerHandle(_)
                | HostObjectSlots::CallableIdentity(_)
                | HostObjectSlots::ExoticIdentity(_)
                | HostObjectSlots::CallSites(_) => {}
            }
        }
        if let Some(url) = self.url_objects.get(&object) {
            visit(ReachableNode::Object(url.search_params))?;
        }
        match edges {
            ReachableEdges::Data => visit_data_objects(&heap_object.properties, |child| {
                visit(ReachableNode::Object(child))
            })?,
            ReachableEdges::Inspect => {
                for value in heap_object.properties.all_data_values() {
                    if let Some(child) = self.inspected_reachable_node(module, value) {
                        visit(child)?;
                    }
                }
                for (_, property) in heap_object.properties.baseline_symbol_properties() {
                    if let BaselineSymbolProperty::Data(value) = property
                        && let Some(child) = self.inspected_reachable_node(module, value)
                    {
                        visit(child)?;
                    }
                }
                // Console inspection also prints object-valued Map keys.
                if let Some(storage_id) = self.collection_storage_id(object, "Map")
                    && let Some(storage) = self.heap.get(storage_id.0 as usize)
                {
                    for repr in storage.properties.keys() {
                        if let Some(child) = self
                            .inspected_reachable_node(module, &Self::collection_key_from_repr(repr))
                        {
                            visit(child)?;
                        }
                    }
                }
                // Formatting an Error reads inherited plain data with
                // chain_data_property, even after its prototype is replaced.
                // Follow the same links and stop when all fields are shadowed.
                // Keep the immediate explicit prototype for the constructor
                // prefix. What only inherits from Error.prototype, without
                // the internal brand checked by Error.isError, prints alike.
                if self.prints_as_error(object) {
                    let mut fields = [Some("name"), Some("message"), Some("stack")];
                    let mut current = object;
                    for depth in 1..MAX_PROTOTYPE_CHAIN_DEPTH {
                        let Some(owner) = self.heap.get(current.0 as usize) else {
                            break;
                        };
                        for field in &mut fields {
                            if field.is_some_and(|key| owner.properties.get(key).is_some()) {
                                *field = None;
                            }
                        }
                        if fields.iter().all(Option::is_none) {
                            if depth == 1
                                && let Some(prototype) = owner.prototype
                            {
                                visit(ReachableNode::Object(prototype))?;
                            }
                            break;
                        }
                        let Some(prototype) = self.observable_prototype_link(owner, current) else {
                            break;
                        };
                        visit(ReachableNode::Object(prototype))?;
                        current = prototype;
                    }
                }
            }
        }
        Ok(())
    }

    fn visit_function_backing_children(
        &self,
        object: ObjectId,
        module: Option<&Ir3Module>,
        mut visit: impl FnMut(ReachableNode) -> Result<(), InterpreterError>,
    ) -> Result<(), InterpreterError> {
        let Some(heap_object) = self.heap.get(object.0 as usize) else {
            return Ok(());
        };
        for (key, value) in heap_object.properties.well_formed_data_entries() {
            if key == "prototype" {
                continue;
            }
            if let Some(child) = self.inspected_reachable_node(module, value) {
                visit(child)?;
            }
        }
        for (_, value) in heap_object.properties.exact_only_data_entries() {
            if let Some(child) = self.inspected_reachable_node(module, value) {
                visit(child)?;
            }
        }
        for (_, property) in heap_object.properties.baseline_symbol_properties() {
            if let BaselineSymbolProperty::Data(value) = property
                && let Some(child) = self.inspected_reachable_node(module, value)
            {
                visit(child)?;
            }
        }
        Ok(())
    }

    /// The highest label of what `object` itself holds, without what the
    /// objects it refers to hold.
    fn held_label_ref(
        &self,
        object: ObjectId,
        function_backing: bool,
        edges: ReachableEdges,
    ) -> Option<&Label> {
        let heap_object = self.heap.get(object.0 as usize);
        if function_backing {
            self.object_mutation_labels
                .get(&object)
                .into_iter()
                .chain(
                    heap_object
                        .and_then(HeapObject::property_labels)
                        .into_iter()
                        .flat_map(|labels| {
                            labels
                                .well_formed_data_entries()
                                .filter(|(key, _)| key.as_str() != "prototype")
                                .map(|(_, label)| label)
                                .chain(labels.exact_only_data_entries().map(|(_, label)| label))
                                .chain(labels.baseline_symbol_properties().filter_map(
                                    |(_, property)| match property {
                                        BaselineSymbolProperty::Data(label) => Some(label),
                                        BaselineSymbolProperty::Accessor { .. } => None,
                                    },
                                ))
                        }),
                )
                .max()
        } else {
            self.object_mutation_labels
                .get(&object)
                .into_iter()
                .chain(self.binary_storage_label_ref(object))
                .chain(self.url_state_label_ref(object))
                .chain(self.cluster_state_label_ref(object))
                .chain(self.stream_state_label_ref(object))
                .chain(
                    self.crypto_objects
                        .get(&object)
                        .map(CryptoObjectState::lifecycle_label),
                )
                .chain(
                    heap_object
                        .and_then(HeapObject::weak_ref_target)
                        .map(|target| &target.label),
                )
                .chain(
                    heap_object
                        .and_then(HeapObject::host_slots)
                        .and_then(|slots| match slots {
                            HostObjectSlots::DisposableStack(stack) => Some(&stack.label),
                            HostObjectSlots::RegExpStringIterator(rsi) => Some(&rsi.subject_label),
                            _ => None,
                        }),
                )
                .chain(
                    heap_object
                        .and_then(HeapObject::property_labels)
                        .into_iter()
                        .flat_map(OrderedStringMap::all_data_values),
                )
                .chain(
                    matches!(edges, ReachableEdges::Inspect)
                        .then_some(heap_object)
                        .flatten()
                        .and_then(HeapObject::property_labels)
                        .into_iter()
                        .flat_map(|labels| {
                            labels
                                .baseline_symbol_properties()
                                .filter_map(|(_, property)| match property {
                                    BaselineSymbolProperty::Data(label) => Some(label),
                                    BaselineSymbolProperty::Accessor { .. } => None,
                                })
                        }),
                )
                .max()
        }
    }

    /// Observe what `object` holds at the point where it is printed. The walk
    /// before the formatter saw the objects of that moment; a print method, a
    /// getter or a comparator that ran since may have stored another one.
    pub(in crate::baseline_interpreter) fn console_observe_shown_object(
        &mut self,
        object: ObjectId,
    ) -> Result<(), InterpreterError> {
        // Without an operation that collects labels there is nothing to join.
        if self.active_inline_callback_context_label.is_none() {
            return Ok(());
        }
        // An error also shows the name, the message and the stack it inherits.
        let inherits = self.prints_as_error(object);
        let mut current = Some(object);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some(id) = current else { break };
            let owner = self.heap.get(id.0 as usize);
            let storage = owner.and_then(HeapObject::collection_storage);
            current = owner
                .filter(|_| inherits)
                .and_then(|owner| self.observable_prototype_link(owner, id));
            for holder in [Some(id), storage].into_iter().flatten() {
                let held = self.held_label_ref(holder, false, ReachableEdges::Inspect);
                if held <= self.active_inline_callback_context_label.as_ref() {
                    continue;
                }
                if let Some(label) = held.cloned() {
                    self.check_temporary_memory_budget(Self::estimate_label_bytes(&label))?;
                    self.json_observe_label(label)?;
                }
            }
        }
        Ok(())
    }

    pub(in crate::baseline_interpreter) fn console_observe_reachable_value_in_module(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<(), InterpreterError> {
        self.observe_reachable_value_in_module(module, value, ReachableEdges::Inspect)
    }

    pub(super) fn observe_reachable_value(
        &mut self,
        value: &Value,
        edges: ReachableEdges,
    ) -> Result<(), InterpreterError> {
        self.observe_reachable_value_in_module(None, value, edges)
    }

    fn observe_reachable_value_in_module(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        edges: ReachableEdges,
    ) -> Result<(), InterpreterError> {
        let root = match (value, edges) {
            (Value::Object(root), _) => Some(ReachableNode::Object(*root)),
            (other, ReachableEdges::Inspect) => self.inspected_reachable_node(module, other),
            _ => None,
        };
        let Some(root) = root else {
            return Ok(());
        };
        // This walk never invokes guest code. In particular, stream tables
        // must be empty globally: a label can come from a prototype even
        // when there is no entry for the current object.
        let data_without_hosts = edges == ReachableEdges::Data
            && self.all_host_property_tables_empty()
            && self.crypto_objects.is_empty();
        let before = self.instructions_executed;
        let mut watching = match root {
            ReachableNode::Object(object)
                if data_without_hosts
                    && self.object_mutation_labels.is_empty()
                    && self.mapped_argument_bindings.is_empty() =>
            {
                self.heap.watched_json_data(object)
            }
            _ => None,
        };
        if let Some((_, work)) = &watching
            && *work != 0
        {
            // Each pop can own one sparse entry (64 bytes). Even during
            // bitmap migration we admit at most another 64 per ID. The
            // doubling frontier holds at most twice the total pushes. Use
            // a sufficient bound only: at a tight limit run the real walk
            // to preserve its first refusal and exact instruction count.
            let bound = work.saturating_mul(128 + 2 * size_of::<ObjectId>() as u64);
            if self.check_temporary_memory_budget(bound).is_ok() {
                return self.json_charge_reused_work(*work);
            }
            watching = None;
        }
        let mut pending = ReachablePending::default();
        let mut visited = ReachableVisited::default();
        // Promise handles and heap IDs have independent arenas. Reuse the
        // bounded u32 frontier and visited bitmap in a separate namespace,
        // preserving the exact scratch cost of ordinary object-only walks.
        let mut promise_pending = ReachablePending::default();
        let mut promise_visited = ReachableVisited::default();
        let mut function_pending = ReachablePending::default();
        let mut charged = 0_u64;
        let outcome = (|| {
            match root {
                ReachableNode::Object(object) => pending.push(self, object, 0)?,
                ReachableNode::Promise(promise) => {
                    promise_pending.push(self, ObjectId(promise), 0)?;
                }
                ReachableNode::FunctionBacking(object) => {
                    function_pending.push(self, object, 0)?;
                }
            }
            let bytes = pending.bytes + promise_pending.bytes + function_pending.bytes;
            self.json_reserve_temporary(bytes)?;
            charged += bytes;
            while let Some(node) = pending
                .pop()
                .map(ReachableNode::Object)
                .or_else(|| promise_pending.pop().map(|id| ReachableNode::Promise(id.0)))
                .or_else(|| function_pending.pop().map(ReachableNode::FunctionBacking))
            {
                // Charge every popped edge, including duplicates, exactly as
                // before. No deduplication moves work past the budget gate.
                self.json_charge_work()?;
                if let ReachableNode::Promise(promise) = node {
                    let arena_len = self.promise_store.slot_count();
                    if !promise_visited.insert_in_arena(self, ObjectId(promise), arena_len)? {
                        continue;
                    }
                    let Ok(record) = self
                        .promise_store
                        .get(crate::promise_model::PromiseHandle(promise))
                    else {
                        continue;
                    };
                    self.check_temporary_memory_budget(Self::estimate_label_bytes(&record.label))?;
                    let label = record.label.clone();
                    // Inspect prints the settlement and what the program
                    // added to the promise, never reaction closures or pending
                    // jobs. Read carrier identity without cloning a potentially
                    // large settled string or function.
                    let child = match &record.state {
                        crate::promise_model::PromiseState::Fulfilled(value)
                        | crate::promise_model::PromiseState::Rejected(value) => match value {
                            crate::object_model::JsValue::Object(object) => {
                                Some(ReachableNode::Object(ObjectId(object.0)))
                            }
                            crate::object_model::JsValue::Function(carrier) => self
                                .promise_value_carriers
                                .get(carrier)
                                .and_then(|value| self.inspected_reachable_node(module, value)),
                            _ => None,
                        },
                        crate::promise_model::PromiseState::Pending => None,
                    };
                    if label != Label::Public {
                        self.json_observe_label(label)?;
                    }
                    let added = Self::exotic_own_property_key(&Value::Promise(promise))
                        .and_then(|key| self.function_prototypes.get(&key).copied())
                        .map(ReachableNode::Object);
                    for child in [child, added].into_iter().flatten() {
                        let frontier = match child {
                            ReachableNode::Object(object) => (&mut pending, object),
                            ReachableNode::Promise(promise) => {
                                (&mut promise_pending, ObjectId(promise))
                            }
                            ReachableNode::FunctionBacking(object) => {
                                (&mut function_pending, object)
                            }
                        };
                        let committed = frontier.0.bytes;
                        frontier.0.push(self, frontier.1, committed)?;
                        let growth = frontier.0.bytes - committed;
                        self.json_reserve_temporary(growth)?;
                        charged += growth;
                    }
                    continue;
                }
                let (object, function_backing) = match node {
                    ReachableNode::Object(object) => (object, false),
                    ReachableNode::FunctionBacking(object) => (object, true),
                    ReachableNode::Promise(_) => {
                        unreachable!("Promise nodes were handled above");
                    }
                };
                if !visited.insert(self, object)? {
                    continue;
                }
                let heap_object = self.heap.get(object.0 as usize);
                // Ordinary data objects have just one kind of outgoing edge.
                // Check the live backing and labels on *each* visit, including
                // children of ordinary parents. Any private state takes the
                // full path below. The pop charge and visited set are shared.
                if data_without_hosts
                    && !function_backing
                    && let Some(obj) = heap_object
                    && obj.has_no_rare_slots()
                    && obj.array_buffer.is_none()
                    && obj.typed_array.is_none()
                    && obj.data_view.is_none()
                    && !self.object_mutation_labels.contains_key(&object)
                {
                    if let Some((slots, _)) = &watching
                        && !slots.contains(&(object.0 as usize))
                    {
                        watching = None;
                    }
                    let committed = pending.bytes;
                    visit_data_objects(&obj.properties, |child| {
                        pending.push(self, child, committed)
                    })?;
                    let growth = pending.bytes - committed;
                    if growth != 0 {
                        self.json_reserve_temporary(growth)?;
                        charged += growth;
                    }
                    continue;
                }
                // A rare slot, missing object, backing store or other label
                // source cannot be proved public by an ordinary slot watch.
                watching = None;
                let label = self.held_label_ref(object, function_backing, edges);
                if let Some(label) = label {
                    self.check_temporary_memory_budget(Self::estimate_label_bytes(label))?;
                    let label = label.clone();
                    self.json_observe_label(label)?;
                }
                let committed = pending.bytes;
                let promises_committed = promise_pending.bytes;
                let functions_committed = function_pending.bytes;
                let mut push_child = |child: ReachableNode| match child {
                    ReachableNode::Object(child) => pending.push_with_temporary(
                        self,
                        child,
                        committed,
                        (promise_pending.bytes - promises_committed)
                            + (function_pending.bytes - functions_committed),
                    ),
                    ReachableNode::Promise(child) => promise_pending.push_with_temporary(
                        self,
                        ObjectId(child),
                        promises_committed,
                        (pending.bytes - committed)
                            + (function_pending.bytes - functions_committed),
                    ),
                    ReachableNode::FunctionBacking(child) => function_pending.push_with_temporary(
                        self,
                        child,
                        functions_committed,
                        (pending.bytes - committed) + (promise_pending.bytes - promises_committed),
                    ),
                };
                if function_backing {
                    self.visit_function_backing_children(object, module, &mut push_child)?;
                } else {
                    self.visit_reachable_children_in_module(
                        object,
                        edges,
                        module,
                        &mut push_child,
                    )?;
                }
                let growth = (pending.bytes - committed)
                    + (promise_pending.bytes - promises_committed)
                    + (function_pending.bytes - functions_committed);
                if growth != 0 {
                    // The immutable enumeration checked this entire growth
                    // before allocation. Publish it before the next label or
                    // work operation; spare capacity is charged exactly once.
                    self.json_reserve_temporary(growth)?;
                    charged += growth;
                }
            }
            Ok(())
        })();
        drop(pending);
        drop(promise_pending);
        drop(function_pending);
        let visited_bytes = visited.bytes;
        drop(visited);
        let promise_visited_bytes = promise_visited.bytes;
        drop(promise_visited);
        self.json_release_temporary(visited_bytes + promise_visited_bytes);
        self.json_release_temporary(charged);
        if outcome.is_ok()
            && watching.is_some()
            && let ReachableNode::Object(object) = root
        {
            self.heap
                .remember_json_data_work(object, self.instructions_executed - before);
        }
        outcome
    }
}

#[cfg(test)]
mod tests;
