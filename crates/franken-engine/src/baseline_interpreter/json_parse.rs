//! Native JSON.parse: coercion, transactional parsing, and reviver execution.
//!
//! UTF-16 lexical helpers live in the parent module; container parsing uses
//! an explicit, metered work stack. No guest callback runs
//! while its unpublished heap suffix is transactional: input coercion happens
//! before the checkpoint, and revivers run only after the complete text parses.

use super::*;

mod document;
mod raw_validation;
mod reachable;
mod records;
mod syntax_error;

/// Same interpreter and allocation policy in both arms. Eager skips only
/// the watched-tree copy, leaving ordinary parsing and stringify reuse live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonParseMode {
    Eager,
    Watched,
}

/// Deterministic path evidence from one synchronous execution. No source
/// bytes, pointer values, clock readings or input-derived labels are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonParseProbe {
    pub mode: JsonParseMode,
    pub calls: u64,
    pub container_attempts: u64,
    pub registrations: u64,
    pub no_render: u64,
    pub no_parse: u64,
    pub config_misses: u64,
    pub owner_misses: u64,
    pub invalidated: u64,
    /// Matched a live parse. Each hit must end in one decline, interruption
    /// or completed copy. Keep zero-valued additions out of signed traces.
    pub watch_hits: u64,
    #[serde(default, skip_serializing_if = "zero_count")]
    pub profile_misses: u64,
    #[serde(default, skip_serializing_if = "zero_count")]
    pub state_misses: u64,
    #[serde(default, skip_serializing_if = "zero_count")]
    pub instruction_misses: u64,
    #[serde(default, skip_serializing_if = "zero_count")]
    pub allocation_misses: u64,
    #[serde(default, skip_serializing_if = "zero_count")]
    pub slot_misses: u64,
    #[serde(default, skip_serializing_if = "zero_count")]
    pub shape_misses: u64,
    #[serde(default, skip_serializing_if = "zero_count")]
    pub field_misses: u64,
    pub scratch_misses: u64,
    pub interrupted_copies: u64,
    pub interrupted_work: u64,
    pub copied_trees: u64,
    pub copied_containers: u64,
    pub copied_heap_bytes: u64,
    pub copied_work: u64,
    pub polled_work: u64,
}

fn zero_count(count: &u64) -> bool {
    *count == 0
}

enum JsonCopyMiss {
    Profile,
    State,
    Instruction,
    Allocation,
    Slot,
    Shape,
    Scratch,
}

struct JsonCopyPlan {
    source: std::ops::Range<u32>,
    first: u32,
    bytes: u64,
}

impl JsonCopyPlan {
    // Copy the fields before growing the destination. Only owned data can
    // cross that boundary, even when both slots are in the same vector.
    #[inline]
    fn prepare(&self, slot: &HeapSlot) -> Option<impl FnOnce() -> HeapSlot + use<>> {
        let obj = &slot.object;
        let fields = obj
            .properties
            .copy_json_fields(self.source.clone(), self.first)?;
        let prototype = obj.prototype;
        let array = obj.is_array;
        let len = obj.cached_dense_length;
        let shape = slot.shape_id.get();
        let size = slot.measured_bytes.get();
        Some(move || {
            let mut copy = HeapObject::new_plain(fields, prototype, None, array);
            copy.cached_dense_length = len;
            HeapSlot::plain(copy, shape, size)
        })
    }
}

enum CopyStop {
    Cancelled,
    Field,
}

impl Heap {
    /// The caller has copied the first row and opened the destination chunk.
    /// Extend only to the nearer chunk boundary. A shared tail needs the
    /// single-row path because growth can move the source. A swept chunk
    /// can have holes before the run, but admission checked every ID in it.
    fn extend_json_copy(
        &mut self,
        plan: &JsonCopyPlan,
        index: usize,
        token: Option<&CancellationToken>,
    ) -> Result<(), CopyStop> {
        let src = index / HEAP_CHUNK_SLOTS;
        let dst = self.len / HEAP_CHUNK_SLOTS;
        let offset = self.len % HEAP_CHUNK_SLOTS;
        if offset == 0 || src >= dst || index >= plan.source.end as usize {
            return Ok(());
        }
        let start = index % HEAP_CHUNK_SLOTS;
        let count = (plan.source.end as usize - index).min(HEAP_CHUNK_SLOTS - start.max(offset));
        let (old, tail) = self.chunks.split_at_mut(dst);
        let from = old[src].as_ref().ok_or(CopyStop::Field)?;
        let row = from.position(start);
        if from.position(start + count - 1) != row + count - 1 {
            return Err(CopyStop::Field);
        }
        let rows = from.slots.get(row..row + count).ok_or(CopyStop::Field)?;
        let to = tail[0].as_mut().expect("resident allocation tail");
        let before = to.slots.len();
        to.slots.reserve(count);
        let mut bytes = 0u64;
        let mut result = Ok(());
        for slot in rows {
            if token.is_some_and(CancellationToken::is_cancelled) {
                result = Err(CopyStop::Cancelled);
                break;
            }
            let Some(make) = plan.prepare(slot) else {
                result = Err(CopyStop::Field);
                break;
            };
            bytes = bytes.saturating_add(slot.measured_bytes.get());
            to.slots.push(make());
        }
        // Account the exact completed prefix even on interruption, so the
        // ordinary rollback can pop it and release every byte and ID.
        if !to.positions.is_empty() {
            to.positions.extend(before as u16..to.slots.len() as u16);
        }
        let appended = to.slots.len() - before;
        self.len += appended;
        self.live += appended;
        let total = self.measured_bytes.get_mut();
        *total = total.saturating_add(bytes);
        result
    }
}

/// Only a completed guarded copy proves the entire fresh storage layout.
/// A watched lookup can still fall back to ordinary parsing.
pub(super) enum ParseWork {
    Read(u64),
    Copied(u64),
}

thread_local! {
    static PARSE_PROBE: std::cell::RefCell<Option<JsonParseProbe>> = const { std::cell::RefCell::new(None) };
}

impl JsonParseProbe {
    /// Scope the experiment to one synchronous execution, including nested JS
    /// callbacks. Restore the caller on normal return and unwind. A nested
    /// invocation gets its own counts, even when it disables diagnostics.
    pub fn measure<T>(mode: Option<JsonParseMode>, run: impl FnOnce() -> T) -> (T, Option<Self>) {
        let initial = mode.map(|mode| Self {
            mode,
            calls: 0,
            container_attempts: 0,
            registrations: 0,
            no_render: 0,
            no_parse: 0,
            config_misses: 0,
            owner_misses: 0,
            invalidated: 0,
            watch_hits: 0,
            profile_misses: 0,
            state_misses: 0,
            instruction_misses: 0,
            allocation_misses: 0,
            slot_misses: 0,
            shape_misses: 0,
            field_misses: 0,
            scratch_misses: 0,
            interrupted_copies: 0,
            interrupted_work: 0,
            copied_trees: 0,
            copied_containers: 0,
            copied_heap_bytes: 0,
            copied_work: 0,
            polled_work: 0,
        });
        Self::with_state(initial, run)
    }

    pub(super) fn snapshot() -> Option<Self> {
        PARSE_PROBE.with_borrow(|probe| *probe)
    }

    pub(super) fn resume(state: Option<Self>) {
        PARSE_PROBE.set(state);
    }

    pub(super) fn with_state<T>(state: Option<Self>, run: impl FnOnce() -> T) -> (T, Option<Self>) {
        struct Restore(Option<JsonParseProbe>);
        impl Drop for Restore {
            fn drop(&mut self) {
                PARSE_PROBE.set(self.0);
            }
        }
        let _restore = Restore(PARSE_PROBE.replace(state));
        let result = run();
        (result, PARSE_PROBE.take())
    }

    #[inline]
    pub(super) fn record(update: impl FnOnce(&mut Self)) {
        PARSE_PROBE.with_borrow_mut(|probe| {
            if let Some(probe) = probe {
                update(probe);
            }
        });
    }

    fn allow_copy() -> bool {
        PARSE_PROBE.with_borrow_mut(|probe| match probe {
            Some(probe) => {
                probe.container_attempts += 1;
                probe.mode == JsonParseMode::Watched
            }
            None => true,
        })
    }
}

// Exercise the real token at deterministic work boundaries, including
// checkpoints inside an unpublished parse transaction.
#[cfg(test)]
thread_local! {
    pub(super) static CANCEL_BEFORE_JSON_WORK: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    pub(super) static COPIED_JSON_TREES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Which edges a reachable-label walk follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReachableEdges {
    /// Data properties reached through `properties.values()`: what JSON
    /// serialization and the other data consumers read.
    Data,
    /// Everything `util.inspect` can print (console sinks).
    Inspect,
}

/// A JSON Parse Record (JSON.parse source text access, bd-9vouw.380): the
/// value one parse node produced, a primitive's source span, and the
/// indices of an array's elements or an object's entries, each taken once
/// from the owning arena as the reviver walk reaches it.
struct JsonParseRecord {
    value: Value,
    // Offsets into the operation's immutable UTF-16 input. Materialize only
    // when a still-matching primitive reaches its reviver callback.
    source: Option<std::ops::Range<usize>>,
    elements: Vec<Option<usize>>,
    entries: Vec<JsonParseRecordEntry>,
}

/// Every descendant is owned once by this arena. Edges contain indices, so
/// even a discarded deep duplicate or an abrupt callback cannot recurse in Drop.
struct JsonParseRecords {
    root: JsonParseRecord,
    nodes: Vec<Option<JsonParseRecord>>,
}

/// One reviver operation owns the flat records and borrows the input buffer
/// whose temporary charge remains with json_parse_builtin_inner.
struct JsonReviverInput<'a> {
    records: JsonParseRecords,
    units: &'a [u16],
}

/// Source order is retained only to select the final textual duplicate.
/// Guest enumeration order comes from the heap, never from this index.
struct JsonParseRecordEntry {
    key: JsString,
    ordinal: usize,
    record: Option<usize>,
}

impl JsonParseRecord {
    fn source_units<'a>(&self, input: &'a [u16]) -> Option<&'a [u16]> {
        let span = self.source.as_ref()?;
        Some(&input[span.clone()])
    }

    /// Index once, without allocating sorting scratch. Sorting by the unique
    /// textual ordinal makes last-duplicate selection independent of sort
    /// stability. Building and consuming a wide record now takes O(n log n)
    /// key comparisons rather than two quadratic sequences of linear scans.
    fn finish_entries(&mut self) {
        self.entries.sort_unstable_by(|left, right| {
            left.key
                .cmp(&right.key)
                .then(left.ordinal.cmp(&right.ordinal))
        });
        self.entries.dedup_by(|later, retained| {
            if later.key != retained.key {
                return false;
            }
            // dedup_by removes `later`; keep its newer source record in the
            // retained slot before the overwritten record is dropped.
            std::mem::swap(later, retained);
            true
        });
    }

    fn take_entry(&mut self, key: &JsString) -> Option<usize> {
        let index = self
            .entries
            .binary_search_by(|entry| entry.key.cmp(key))
            .ok()?;
        self.entries[index].record.take()
    }
}

/// End of a primitive token in already-validated JSON, not a JSON validator.
/// The source-record pass needs the original spelling, not another decoded
/// string or binary64 conversion. Escaped quotes are skipped as code units;
/// UTF-16 content, including lone surrogates, is never projected through UTF-8.
fn json_primitive_source_end(units: &[u16], start: usize) -> usize {
    let mut end = start.min(units.len());
    if units.get(end) == Some(&0x22) {
        end += 1;
        while end < units.len() {
            let unit = units[end];
            end += 1;
            if unit == 0x22 {
                return end;
            }
            if unit == 0x5C && end < units.len() {
                // This skips an escaped quote or backslash. For a unicode
                // escape, its hex digits contain neither and are scanned next.
                end += 1;
            }
        }
        return end;
    }
    while end < units.len() && !matches!(units[end], 0x09 | 0x0A | 0x0D | 0x20 | 0x2C | 0x5D | 0x7D)
    {
        end += 1;
    }
    end
}

impl InterpreterCore {
    /// Parse module data without calling guest-visible JSON.parse or coercion.
    ///
    /// The loader retains the original source for authentication and admission.
    /// A single UTF-8 BOM is ignored only for decoding, matching Node's JSON
    /// file loader while leaving ordinary JSON.parse's grammar unchanged.
    pub(super) fn json_parse_module_source(
        &mut self,
        source: &str,
    ) -> Result<Value, InterpreterError> {
        self.json_charge_work()?;
        let source = source.strip_prefix('\u{feff}').unwrap_or(source);
        self.check_string_limit(source.len())?;
        let unit_count = source.encode_utf16().count();
        let unit_bytes = u64::try_from(unit_count)
            .unwrap_or(u64::MAX)
            .saturating_mul(2);
        self.json_reserve_temporary(unit_bytes)?;
        // Reserve the exact admitted length so Vec growth cannot allocate an
        // uncharged second input buffer. Parsing runs without guest callbacks.
        let mut units = Vec::with_capacity(unit_count);
        units.extend(source.encode_utf16());
        let outcome = self.json_parse_document(&units);
        drop(units);
        self.json_release_temporary(unit_bytes);
        outcome
    }

    pub(super) fn json_parse_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        JsonParseProbe::record(|probe| probe.calls += 1);
        let input = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let reviver = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let context = self.join_arg_range_label(args)?;
        // Keep the caller's context accounted while it is moved out. Coercion
        // hooks and revivers inherit the input provenance, including zero-arg
        // effects performed from a callback. Restore it on every exit path.
        let context_bytes = Self::estimate_label_bytes(&context);
        let previous_context_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        self.json_reserve_temporary(previous_context_bytes)?;
        if let Err(error) = self.apply_memory_component_delta(previous_context_bytes, context_bytes)
        {
            self.json_release_temporary(previous_context_bytes);
            return Err(error);
        }
        let previous_context = self.active_inline_callback_context_label.replace(context);
        let mut outcome = (|| {
            for value in [&input, &reviver] {
                self.json_observe_reachable_value(value)?;
            }
            self.json_parse_builtin_inner(module, input, reviver)
        })();
        // Coercion and reviver traversal can fail with native TypeErrors as
        // well as guest throws. Materialize language errors before removing
        // the observation context; resource refusals must remain host faults.
        if let Err(error) = self.observe_scoped_callback_result() {
            outcome = Err(error);
        }
        if let Err(error) = &outcome
            && Self::js_catchable_error_name(error).is_some()
        {
            outcome = match self.scoped_native_error(error) {
                Ok(error) | Err(error) => Err(error),
            };
        }
        let context = self
            .active_inline_callback_context_label
            .take()
            .expect("JSON callback context must be restored by nested calls");
        if outcome.is_ok() {
            let joined = self.clone_dominant_label_with_temporary_budget(
                &context,
                self.pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public),
                0,
            );
            if let Err(error) =
                joined.and_then(|label| self.replace_pending_hostcall_result_label(Some(label)))
            {
                outcome = Err(error);
            }
        } else if matches!(outcome, Err(InterpreterError::UncaughtException { .. }))
            && let Err(error) = self.join_pending_exception_label(&context)
        {
            outcome = Err(error);
        }
        self.active_inline_callback_context_label = previous_context;
        let context_bytes = Self::estimate_label_bytes(&context);
        drop(context);
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(context_bytes)
            .saturating_add(previous_context_bytes);
        self.json_release_temporary(previous_context_bytes);
        outcome
    }

    /// Check the full copy before publishing anything. A decline leaves
    /// all work and the exact first trap to the ordinary reader.
    fn plan_watched_json_copy(
        &self,
        text: &JsString,
        prototypes: (ObjectId, ObjectId),
        slots: std::ops::RangeInclusive<usize>,
        work: u64,
    ) -> Result<JsonCopyPlan, JsonCopyMiss> {
        use JsonCopyMiss::*;
        if self.profiling_data.is_some() {
            return Err(Profile);
        }
        if !self.pending_lazy_seeds.is_empty()
            || !self.object_mutation_labels.is_empty()
            || !self.mapped_argument_bindings.is_empty()
            || !self.all_host_property_tables_empty()
            || !self.crypto_objects.is_empty()
        {
            return Err(State);
        }
        if self
            .instructions_executed
            .checked_add(work)
            .ok_or(Instruction)?
            > self.config.instruction_budget
        {
            return Err(Instruction);
        }
        self.ensure_heap_allocation_allowed()
            .map_err(|_| Allocation)?;
        let start = u32::try_from(*slots.start()).map_err(|_| Slot)?;
        let end = u32::try_from(*slots.end())
            .map_err(|_| Slot)?
            .checked_add(1)
            .ok_or(Slot)?;
        let count = end.checked_sub(start).ok_or(Slot)?;
        let first = u32::try_from(self.heap.len()).map_err(|_| Allocation)?;
        if end > first {
            return Err(Slot);
        }
        if self
            .heap_object_count_u32()
            .checked_add(count)
            .ok_or(Allocation)?
            > self.config.max_heap_objects
        {
            return Err(Allocation);
        }
        first.checked_add(count).ok_or(Allocation)?;

        // Check the whole interval before publication. In particular a
        // shape-table reset can reuse a numeric ID with a new descriptor.
        let mut bytes = self.estimated_memory_bytes;
        for index in slots {
            let slot = self.heap.slot(index).ok_or(Slot)?;
            let obj = &slot.object;
            let prototype = if obj.is_array {
                prototypes.1
            } else {
                prototypes.0
            };
            if slot.dirty.get()
                || obj.rare.is_some()
                || obj.prototype != Some(prototype)
                || obj.is_array != obj.cached_dense_length.is_some()
                || obj.properties.is_dense_sparse()
                || (!obj.is_array && obj.properties.has_index_keys())
            {
                return Err(Slot);
            }
            if !obj.properties.is_plain_empty() {
                let expected = self
                    .shape_table
                    .descriptor(slot.shape_id.get())
                    .ok_or(Shape)?;
                if !Arc::ptr_eq(expected, obj.properties.shape_descriptor().ok_or(Shape)?) {
                    return Err(Shape);
                }
            }
            bytes = bytes
                .checked_add(slot.measured_bytes.get())
                .ok_or(Allocation)?;
        }
        // Leave the ordinary reader in charge of every tight limit. Its
        // doubling frame stack needs at most two frames per opening byte,
        // key/atom scratch is bounded by the input, and the inline row slab
        // is fixed. Include the whole final tree even at the first token.
        let scratch = (text.len() as u64)
            .checked_mul(128)
            .and_then(|n| n.checked_add(4096))
            .ok_or(Scratch)?;
        if bytes.checked_add(scratch).ok_or(Scratch)?
            > self
                .fast_quantum_max_base_mem(self.config.max_total_memory_bytes)
                .ok_or(Scratch)?
        {
            return Err(Scratch);
        }
        Ok(JsonCopyPlan {
            source: start..end,
            first,
            bytes,
        })
    }

    /// Only data may be copied. Objects and mutable property storage must
    /// be fresh even when the previous parse still has a live watch.
    fn copy_watched_json_parse(
        &mut self,
        text: &JsString,
        prototypes: (ObjectId, ObjectId),
    ) -> Option<Result<Value, InterpreterError>> {
        let (slots, work) =
            self.heap
                .watched_json_parse(text, prototypes, self.config.max_string_size)?;
        let plan = self.plan_watched_json_copy(text, prototypes, slots.clone(), work);
        JsonParseProbe::record(|probe| {
            probe.watch_hits += 1;
            if let Err(miss) = &plan {
                match miss {
                    JsonCopyMiss::Profile => probe.profile_misses += 1,
                    JsonCopyMiss::State => probe.state_misses += 1,
                    JsonCopyMiss::Instruction => probe.instruction_misses += 1,
                    JsonCopyMiss::Allocation => probe.allocation_misses += 1,
                    JsonCopyMiss::Slot => probe.slot_misses += 1,
                    JsonCopyMiss::Shape => probe.shape_misses += 1,
                    JsonCopyMiss::Scratch => probe.scratch_misses += 1,
                }
            }
        });
        let plan = plan.ok()?;
        let first = plan.first;
        let bytes = plan.bytes;
        let count = plan.source.end - plan.source.start;
        let copied_bytes = bytes - self.estimated_memory_bytes;
        let token = self.config.cancellation_token.clone();
        let mut index = *slots.start();
        while index <= *slots.end() {
            if token.as_ref().is_some_and(CancellationToken::is_cancelled) {
                JsonParseProbe::record(|probe| probe.interrupted_copies += 1);
                return Some(Err(InterpreterError::Cancelled));
            }
            let result = if let Some(make) = self.heap.slot(index).and_then(|s| plan.prepare(s)) {
                let before = self.heap.len();
                let result = self.mutate_heap(|heap| {
                    heap.push_slot_with(make);
                    heap.extend_json_copy(&plan, index + 1, token.as_ref())
                });
                let appended = self.heap.len() - before;
                // mutate_heap advanced the epoch once. No lazy seed or guest
                // operation can intervene between these admitted allocations.
                self.seed_epoch = self.seed_epoch.wrapping_add(appended as u64 - 1);
                index += appended;
                result
            } else {
                Err(CopyStop::Field)
            };
            if let Err(stop) = result {
                if matches!(stop, CopyStop::Cancelled) {
                    JsonParseProbe::record(|probe| probe.interrupted_copies += 1);
                    return Some(Err(InterpreterError::Cancelled));
                }
                // Defensive refusal of an unexpected carrier or external ID.
                // No work has been charged and no guest can see this suffix.
                self.rollback_heap_to_len(first as usize);
                JsonParseProbe::record(|probe| probe.field_misses += 1);
                return None;
            }
        }
        self.estimated_memory_bytes = bytes;
        let before = self.instructions_executed;
        if let Err(error) = self.json_charge_reused_work(work) {
            // This tree will roll back. Count the completed prefix only.
            JsonParseProbe::record(|probe| {
                probe.interrupted_copies += 1;
                probe.interrupted_work += self.instructions_executed - before;
            });
            return Some(Err(error));
        }
        #[cfg(test)]
        COPIED_JSON_TREES.set(COPIED_JSON_TREES.get() + 1);
        JsonParseProbe::record(|probe| {
            probe.copied_trees += 1;
            probe.copied_containers += u64::from(count);
            probe.copied_heap_bytes = probe.copied_heap_bytes.saturating_add(copied_bytes);
            probe.copied_work += work;
            if self.config.cancellation_token.is_some() {
                probe.polled_work += work;
            }
        });
        Some(Ok(Value::Object(ObjectId(first))))
    }

    fn json_parse_builtin_inner(
        &mut self,
        module: Option<&Ir3Module>,
        input: Value,
        reviver: Value,
    ) -> Result<Value, InterpreterError> {
        // ToString, not String(): a Symbol must throw even though String(symbol)
        // can produce a descriptive string. Observable object hooks run once.
        self.json_charge_work()?;
        let primitive = self.coerce_runtime_primitive(module, input, true)?;
        let coercion_label = self.json_parse_context_label()?;
        self.json_observe_label(coercion_label)?;
        let text = match primitive {
            Value::Str(text) => text,
            Value::Symbol(_) => {
                return Err(InterpreterError::TypeError {
                    expected: "JSON text convertible to a String".to_string(),
                    got: "Symbol".to_string(),
                });
            }
            Value::Float(number) if number.inner().is_finite() => {
                JsString::from(ryu_js::Buffer::new().format(number.inner()))
            }
            other => JsString::from(self.value_to_string(&other)),
        };
        self.check_string_limit(text.len())?;
        if !reviver.is_callable()
            && text.is_ascii()
            && let Some(ascii_text) = text.as_str()
            && self.json_parse_context_label()? == Label::Public
        {
            // Only materialize prototypes when the root token is a container,
            // matching canonical `json_parse_document` and keeping them outside
            // the rollback checkpoint so rollback cannot dangle cached ids.
            let first_non_ws = ascii_text
                .as_bytes()
                .iter()
                .copied()
                .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
            let protos = if matches!(first_non_ws, Some(b'{' | b'[')) {
                Some((
                    self.ensure_builtin_prototype("Object")?,
                    self.ensure_builtin_prototype("Array")?,
                ))
            } else {
                None
            };
            let heap_checkpoint = self.heap.len();
            let memory_checkpoint = self.estimated_memory_bytes;
            let before = self.instructions_executed;
            let copy = protos
                .filter(|_| JsonParseProbe::allow_copy())
                .and_then(|pair| self.copy_watched_json_parse(&text, pair));
            let copied = copy.is_some();
            let result = match copy {
                Some(result) => result.map(Some),
                None => self.try_json_parse_ascii_document(ascii_text, protos),
            };
            match result {
                Ok(Some(value)) => {
                    if let Value::Object(object) = &value
                        && let Some(prototypes) = protos
                    {
                        let ticks = self.instructions_executed - before;
                        self.heap.watch_json_parse(
                            &text,
                            *object,
                            heap_checkpoint,
                            prototypes,
                            self.config.max_string_size,
                            if copied {
                                ParseWork::Copied(ticks)
                            } else {
                                ParseWork::Read(ticks)
                            },
                        );
                    }
                    return Ok(value);
                }
                Ok(None) => {
                    self.rollback_json_parse(heap_checkpoint, memory_checkpoint);
                }
                Err(error) => {
                    self.rollback_json_parse(heap_checkpoint, memory_checkpoint);
                    return Err(error);
                }
            }
        }
        let unit_count = text.utf16_len();
        let unit_bytes = u64::try_from(unit_count)
            .unwrap_or(u64::MAX)
            .saturating_mul(2);
        self.json_reserve_temporary(unit_bytes)?;
        let units = text.code_units_vec();
        let outcome = self.json_parse_document(&units);
        // A reviver sees each unmodified primitive's source text (JSON.parse
        // source text access, bd-9vouw.380): record the parse tree before
        // any guest code runs.
        let mut record_bytes = 0;
        let record = match &outcome {
            Ok(value) if reviver.is_callable() => {
                Some(self.json_parse_record(&units, &mut 0, value.clone(), &mut record_bytes))
            }
            _ => None,
        };
        let outcome = (|| {
            let value = outcome?;
            let Some(record) = record else {
                return Ok(value);
            };
            let record = record?;
            let prototype = self.ensure_builtin_prototype("Object")?;
            let holder = self.alloc_object_with_prototype(Some(prototype))?;
            self.json_store_parsed_property(holder, JsString::from(""), value)?;
            // Parsing is committed before user code begins. A reviver can
            // retain a reference to the holder or any descendant and then
            // throw; none of its effects or escaped objects may be rolled back
            // as syntax scratch.
            self.json_internalize_property(
                module,
                holder,
                JsString::from(""),
                &reviver,
                JsonReviverInput {
                    records: record,
                    units: &units,
                },
            )
        })();
        self.json_release_temporary(record_bytes);
        // Reviver records borrow spans, not strings. Keep the original input
        // admitted across every callback and nested parse; no repeated UTF-8
        // offset scan or copied per-primitive source buffer is needed.
        drop(units);
        self.json_release_temporary(unit_bytes);
        outcome
    }

    /// The parsed value of `key` in the parsed container `parent`.
    fn json_parsed_child(&self, parent: &Value, key: &JsString) -> Value {
        let Value::Object(id) = parent else {
            return Value::Undefined;
        };
        self.heap
            .get(id.0 as usize)
            .and_then(|object| {
                object.own_runtime_property_value(&RuntimePropertyKey::String(key.clone()))
            })
            .unwrap_or(Value::Undefined)
    }

    /// `JSON.rawJSON(text)` (JSON.parse source text access, in Node v22;
    /// bd-9vouw.380): a frozen null-prototype object whose only property,
    /// `rawJSON`, is ToString(text), and which JSON.stringify emits
    /// verbatim. The text must be one JSON number, string, boolean or null
    /// with no whitespace around it; anything else is a SyntaxError.
    pub(super) fn json_raw_json_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if matches!(self.builtin_arg(args, 0)?, Some(Value::Symbol(_))) {
            return Err(InterpreterError::TypeError {
                expected: "JSON text convertible to a String".to_string(),
                got: "Symbol".to_string(),
            });
        }
        let text = if args.count == 0 {
            JsString::from("undefined")
        } else {
            match self.primitive_conversion_builtin(module, args, PrimitiveConversion::String)? {
                Value::Str(text) => text,
                other => {
                    return Err(InterpreterError::TypeError {
                        expected: "string conversion result".to_string(),
                        got: other.type_name().to_string(),
                    });
                }
            }
        };
        self.check_string_limit(text.len())?;
        if !self.json_raw_text_is_valid(&text)? {
            // Retain the established parser's exact SyntaxError diagnostic for
            // rejected text. Valid primitives never allocate an input-sized
            // UTF-16 buffer or a decoded value merely to discard it.
            let units = text.code_units_vec();
            let padded = |unit: Option<&u16>| {
                unit.is_none_or(|unit| matches!(unit, 0x09 | 0x0A | 0x0D | 0x20))
            };
            if padded(units.first())
                || padded(units.last())
                || matches!(units.first(), Some(0x7B | 0x5B))
            {
                return self.json_syntax_error(syntax_error::raw_refusal(&units));
            }
            self.json_parse_document(&units)?;
            drop(units);
        }
        let label = self.clone_dominant_label_with_temporary_budget(
            &self.join_arg_range_label(args)?,
            &self.json_parse_context_label()?,
            0,
        )?;
        let object = self.alloc_object_with_properties(&[("rawJSON", Value::Str(text))])?;
        self.store_prototype_link(object, None);
        self.set_object_brand(object, RAW_JSON_BRAND)?;
        self.mutate_heap(|heap| heap[object.0 as usize].is_frozen = true);
        if label != Label::Public {
            let key = RuntimePropertyKey::String(JsString::from("rawJSON"));
            self.set_own_runtime_property_label(object, &key, &label)?;
            self.join_direct_object_mutation_label(object, &label)?;
        }
        Ok(Value::Object(object))
    }

    /// `JSON.isRawJSON(value)`: whether `value` is a JSON.rawJSON result.
    pub(super) fn json_is_raw_json_builtin(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let raw = match self.builtin_arg(args, 0)? {
            Some(Value::Object(object)) => self.is_raw_json_object(object),
            _ => false,
        };
        Ok(Value::Bool(raw))
    }

    /// Whether `object` has [[IsRawJSON]] (a JSON.rawJSON result).
    pub(super) fn is_raw_json_object(&self, object: ObjectId) -> bool {
        self.heap
            .get(object.0 as usize)
            .is_some_and(|object| object.brand() == Some(RAW_JSON_BRAND))
    }

    fn json_parse_document(&mut self, units: &[u16]) -> Result<Value, InterpreterError> {
        // Admit proportional lexical work before a long string, number or
        // whitespace run can scan a constant-size syntax tree. The value
        // parser charges the first interval, preserving short-input counts.
        // This is admission cost, not a checkpoint inside native conversion.
        for _ in 0..units.len().saturating_sub(1) / 256 {
            self.json_charge_work()?;
        }
        let mut pos = 0;
        Self::json_skip_ws(units, &mut pos);
        if matches!(units.get(pos), Some(0x7B | 0x5B)) {
            // Intrinsics outlive the parse transaction. Initializing them inside
            // it and then rolling back would leave dangling cached object ids.
            self.ensure_builtin_prototype("Object")?;
            self.ensure_builtin_prototype("Array")?;
        }
        let heap_checkpoint = self.heap.len();
        let memory_checkpoint = self.estimated_memory_bytes;
        let parsed = self.json_parse_document_value(units, &mut pos);
        match parsed {
            Ok(Some(value)) => {
                Self::json_skip_ws(units, &mut pos);
                if pos == units.len() {
                    // Even an empty container carries provenance. Until these
                    // labels commit, no guest can observe any object in the
                    // suffix. A refusal must retire its ObjectId keys too.
                    if let Err(error) = self.json_label_containers(heap_checkpoint) {
                        while self
                            .object_mutation_labels
                            .last_key_value()
                            .is_some_and(|(id, _)| id.0 as usize >= heap_checkpoint)
                        {
                            self.object_mutation_labels.pop_last();
                        }
                        self.rollback_json_parse(heap_checkpoint, memory_checkpoint);
                        return Err(error);
                    }
                    return Ok(value);
                }
            }
            Ok(None) => {}
            Err(error) => {
                self.rollback_json_parse(heap_checkpoint, memory_checkpoint);
                return Err(error);
            }
        }
        self.rollback_json_parse(heap_checkpoint, memory_checkpoint);
        let message = syntax_error::refusal(units).map_or_else(
            || format!("Invalid JSON at position {pos}"),
            |(_, message)| message,
        );
        self.json_syntax_error(message)
    }

    fn json_label_containers(&mut self, start: usize) -> Result<(), InterpreterError> {
        let label = self.json_parse_context_label()?;
        if label == Label::Public {
            return Ok(());
        }
        let label_bytes = Self::estimate_label_bytes(&label);
        self.json_reserve_temporary(label_bytes)?;
        let outcome = (|| {
            let end = self.heap.len();
            // Fresh ids have no previous label to join. With no pending seed
            // to materialize, each write adds the same charge and no other
            // component changes. A tight budget still takes the ordinary
            // path so the first rejected request has its exact byte count.
            if start < end
                && u32::try_from(end - 1).is_ok()
                && self.pending_lazy_seeds.is_empty()
                && self
                    .object_mutation_labels
                    .last_key_value()
                    .is_none_or(|(id, _)| (id.0 as usize) < start)
            {
                let bytes = Self::estimate_object_mutation_label_entry_bytes(&label)
                    .saturating_mul((end - start) as u64);
                if self.apply_memory_component_delta(0, bytes).is_ok() {
                    for index in start..end {
                        self.before_seed_surface_write();
                        self.object_mutation_labels
                            .insert(ObjectId(index as u32), label.clone());
                    }
                    return Ok(());
                }
            }
            for index in start..end {
                let id = u32::try_from(index).map_err(|_| InterpreterError::RangeError {
                    message: "JSON object id exceeds heap index range".to_string(),
                })?;
                self.join_direct_object_mutation_label(ObjectId(id), &label)?;
            }
            Ok(())
        })();
        drop(label);
        self.json_release_temporary(label_bytes);
        outcome
    }

    fn json_syntax_error(&mut self, message: String) -> Result<Value, InterpreterError> {
        let prototype = self.ensure_builtin_prototype("SyntaxError")?;
        let object = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(object, "SyntaxError", message)?;
        let label = self.json_parse_context_label()?;
        let thrown = Value::Object(object);
        self.replace_pending_abrupt_slots(Some((thrown.clone(), label)), None)?;
        Err(InterpreterError::UncaughtException {
            value: self.uncaught_exception_description(&thrown),
        })
    }

    pub(super) fn json_parse_context_label(&self) -> Result<Label, InterpreterError> {
        self.clone_dominant_label_with_temporary_budget(
            self.active_execution_context_label()
                .unwrap_or(&Label::Public),
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
            0,
        )
    }

    pub(super) fn json_store_parsed_property(
        &mut self,
        holder: ObjectId,
        key: JsString,
        value: Value,
    ) -> Result<(), InterpreterError> {
        let key = RuntimePropertyKey::String(key);
        self.set_object_runtime_property(holder, key.clone(), value)?;
        let label = self.json_parse_context_label()?;
        let label_bytes = Self::estimate_label_bytes(&label);
        self.json_reserve_temporary(label_bytes)?;
        let outcome = self.set_own_runtime_property_label(holder, &key, &label);
        drop(label);
        self.json_release_temporary(label_bytes);
        outcome
    }

    pub(super) fn json_reserve_temporary(&mut self, bytes: u64) -> Result<(), InterpreterError> {
        self.check_temporary_memory_budget(bytes)?;
        self.json_parse_temporary_bytes = self
            .json_parse_temporary_bytes
            .checked_add(bytes)
            .ok_or_else(|| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        Ok(())
    }

    pub(super) fn json_release_temporary(&mut self, bytes: u64) {
        debug_assert!(self.json_parse_temporary_bytes >= bytes);
        self.json_parse_temporary_bytes = self.json_parse_temporary_bytes.saturating_sub(bytes);
    }

    /// Match the runtime's conservative reachable-value provenance floor,
    /// without recursing on an attacker-controlled graph before the JSON depth
    /// guard. Both the visited set and pending edges are admission-accounted.
    /// This walk performs no guest Get and cannot change callback order.
    pub(super) fn json_observe_reachable_value(
        &mut self,
        value: &Value,
    ) -> Result<(), InterpreterError> {
        self.observe_reachable_value(value, ReachableEdges::Data)
    }

    /// The console sink's walk (bd-39iih): console output is `util.inspect`,
    /// which prints more than the data edges JSON follows.
    #[cfg(test)]
    pub(super) fn console_observe_reachable_value(
        &mut self,
        value: &Value,
    ) -> Result<(), InterpreterError> {
        self.observe_reachable_value(value, ReachableEdges::Inspect)
    }

    #[inline]
    fn json_cancelled_at(token: &CancellationToken, _executed: u64) -> bool {
        #[cfg(test)]
        if CANCEL_BEFORE_JSON_WORK.get() == Some(_executed) {
            token.cancel();
        }
        token.is_cancelled()
    }

    pub(super) fn json_charge_work(&mut self) -> Result<(), InterpreterError> {
        if self
            .config
            .cancellation_token
            .as_ref()
            .is_some_and(|token| Self::json_cancelled_at(token, self.instructions_executed))
        {
            return Err(InterpreterError::Cancelled);
        }
        self.charge_property_copy_work()
    }

    /// Replay a known run of charges with no intervening guest operation.
    /// Bound the affordable prefix once. Every live cancellation/revocation
    /// poll still runs, including the poll before a failing budget check.
    pub(super) fn json_charge_reused_work(&mut self, work: u64) -> Result<(), InterpreterError> {
        let start = self.instructions_executed;
        let available = self.config.instruction_budget.saturating_sub(start);
        let end = start + work.min(available);
        if let Some(token) = &self.config.cancellation_token {
            for executed in start..end {
                if Self::json_cancelled_at(token, executed) {
                    self.instructions_executed = executed;
                    return Err(InterpreterError::Cancelled);
                }
            }
        }
        self.instructions_executed = end;
        if work > available {
            return self.json_charge_work();
        }
        Ok(())
    }

    /// Preserve observations across reentrant calls, whose own builtin
    /// dispatches may clear the pending-result slot. The operation context is
    /// a monotone provenance floor, not a replacement for per-property labels.
    pub(super) fn json_observe_label(&mut self, label: Label) -> Result<(), InterpreterError> {
        let current = self.active_inline_callback_context_label.as_ref();
        if current.is_some_and(|current| current >= &label) {
            return Ok(());
        }
        let previous_bytes = current.map(Self::estimate_label_bytes).unwrap_or(0);
        self.apply_memory_component_delta(previous_bytes, Self::estimate_label_bytes(&label))?;
        self.active_inline_callback_context_label = Some(label);
        Ok(())
    }

    fn json_internalize_property(
        &mut self,
        module: Option<&Ir3Module>,
        holder: ObjectId,
        name: JsString,
        reviver: &Value,
        input: JsonReviverInput<'_>,
    ) -> Result<Value, InterpreterError> {
        // Original records are finite and consumed once, so deeply parsed
        // data needs no recursion guard. Guest mutations may introduce cycles:
        // those paths lose their matching records and retain a bounded dynamic
        // descent. Both records and frames use explicit, admitted heap storage.
        enum Children {
            None,
            Array {
                object: ObjectId,
                length: u64,
                next: u64,
            },
            Object {
                object: ObjectId,
                keys: Vec<JsString>,
                next: usize,
            },
        }
        struct Frame {
            holder: ObjectId,
            name: JsString,
            value: Value,
            children: Children,
            charged: u64,
            /// The parse record when `value` is still the parsed one.
            record: Option<JsonParseRecord>,
            /// Consecutive frames not backed by matching original records.
            dynamic_depth: usize,
        }
        let mut frames = Vec::<Frame>::new();
        let mut frame_bytes = 0_u64;
        let source_units = input.units;
        let mut source_records = input.records.nodes;
        let mut next = Some((holder, name, Some(input.records.root)));
        let mut retained = 0_u64;
        let outcome = (|| {
            loop {
                if let Some((holder, name, record)) = next.take() {
                    self.json_charge_work()?;
                    let key = RuntimePropertyKey::String(name.clone());
                    // Preserve inherited/Proxy selection provenance before
                    // Get can throw or reenter and replace the pending label.
                    let value = self.iterator_protocol_property(
                        module,
                        holder,
                        &key,
                        Value::Object(holder),
                    )?;
                    let label = self.json_parse_context_label()?;
                    self.json_observe_label(label)?;
                    // Only a consumed, still-matching parse record certifies
                    // this part of the originally acyclic tree. A sibling's
                    // replacement must not reset the dynamic descent guard.
                    let record = record.filter(|record| Self::same_value(&record.value, &value));
                    let dynamic_depth = if record.is_some() {
                        0
                    } else {
                        frames
                            .last()
                            .map_or(0, |frame| frame.dynamic_depth)
                            .saturating_add(1)
                    };
                    if dynamic_depth > 200 {
                        return Err(InterpreterError::StackOverflow {
                            depth: dynamic_depth,
                            max: 200,
                        });
                    }
                    self.json_observe_reachable_value(&value)?;
                    let charged = Self::estimate_js_string_bytes(&name)
                        .saturating_add(Self::estimate_value_bytes(&value));
                    self.json_reserve_temporary(charged)?;
                    retained += charged;
                    self.json_reserve_record_slot(&mut frames, &mut frame_bytes)?;
                    frames.push(Frame {
                        holder,
                        name,
                        value,
                        children: Children::None,
                        charged,
                        record,
                        dynamic_depth,
                    });
                    let frame = frames.last_mut().expect("pushed reviver frame");
                    if frame.value.is_object_like()
                        && let Some(object) =
                            self.iterator_carrier_backing_id(&frame.value, "JSON reviver object")?
                    {
                        let target = self
                            .proxy_set_receiver_object(&Value::Object(object))?
                            .unwrap_or(object);
                        if self.heap[target.0 as usize].is_array {
                            let length = self.json_reviver_array_length(
                                module,
                                object,
                                frame.value.clone(),
                            )?;
                            frame.children = Children::Array {
                                object,
                                length,
                                next: 0,
                            };
                        } else {
                            self.check_temporary_memory_budget(
                                Self::estimate_ordered_property_map_bytes_nonalloc(
                                    &self.heap[target.0 as usize].properties,
                                ),
                            )?;
                            let keys = self.proxy_own_enumerable_string_keys(module, object)?;
                            let observed = self.json_parse_context_label()?;
                            self.json_observe_label(observed)?;
                            let slots = (keys.capacity() as u64)
                                .saturating_mul(std::mem::size_of::<JsString>() as u64);
                            let bytes = keys.iter().fold(slots, |bytes, key| {
                                bytes.saturating_add(Self::estimate_js_string_bytes(key))
                            });
                            self.json_reserve_temporary(bytes)?;
                            retained += bytes;
                            frame.charged += bytes;
                            frame.children = Children::Object {
                                object,
                                keys,
                                next: 0,
                            };
                        }
                    }
                }
                let frame = frames.last_mut().expect("active reviver frame");
                match &mut frame.children {
                    Children::Array {
                        object,
                        length,
                        next: index,
                    } if *index < *length => {
                        let child = frame
                            .record
                            .as_mut()
                            .and_then(|record| {
                                record.elements.get_mut(usize::try_from(*index).ok()?)
                            })
                            .and_then(Option::take)
                            .and_then(|index| source_records.get_mut(index))
                            .and_then(Option::take);
                        next = Some((*object, JsString::from(index.to_string()), child));
                        *index += 1;
                        continue;
                    }
                    Children::Object {
                        object,
                        keys,
                        next: index,
                    } if *index < keys.len() => {
                        let key = keys[*index].clone();
                        let child = frame
                            .record
                            .as_mut()
                            .and_then(|record| record.take_entry(&key))
                            .and_then(|index| source_records.get_mut(index))
                            .and_then(Option::take);
                        next = Some((*object, key, child));
                        *index += 1;
                        continue;
                    }
                    _ => {}
                }
                let frame = frames.pop().expect("completed reviver frame");
                // The reviver's third argument: a plain object with the
                // source text of a still-parsed primitive.
                let context_object = {
                    let prototype = self.ensure_builtin_prototype("Object")?;
                    let object = self.alloc_object_with_prototype(Some(prototype))?;
                    if !frame.value.is_object_like()
                        && let Some(source) = frame
                            .record
                            .as_ref()
                            .and_then(|record| record.source_units(source_units))
                    {
                        self.json_store_reviver_source(object, source)?;
                    }
                    Value::Object(object)
                };
                // Keep the popped frame charged until its callback returns,
                // even when it recursively parses or retains the original value.
                let context = self.json_parse_context_label()?;
                let (result, label) = self.invoke_inline_method_call_with_argument_label(
                    module,
                    reviver.clone(),
                    Value::Object(frame.holder),
                    vec![Value::Str(frame.name.clone()), frame.value, context_object],
                    Some(context),
                )?;
                self.json_observe_label(label)?;
                if frames.is_empty() {
                    return Ok(result);
                }
                self.json_apply_revived_property(module, frame.holder, frame.name, result, 0)?;
                self.json_release_temporary(frame.charged);
                retained -= frame.charged;
            }
        })();
        drop(frames);
        self.json_release_temporary(frame_bytes);
        self.json_release_temporary(retained);
        outcome
    }

    /// The context object must own its source even if the callback retains it.
    /// Admit normalization and the returned backing before allocating, using
    /// the serializer's bound: four bytes per exact unit plus two copies of
    /// the at-most-three-byte projection. The fixed allowance covers backing
    /// headers and the property name. No guest callback runs during this copy.
    fn json_store_reviver_source(
        &mut self,
        object: ObjectId,
        units: &[u16],
    ) -> Result<(), InterpreterError> {
        let bytes = u64::try_from(units.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(10)
            .saturating_add(128);
        self.json_reserve_temporary(bytes)?;
        let outcome = self.json_store_parsed_property(
            object,
            JsString::from("source"),
            Value::Str(JsString::from_code_units(units)),
        );
        self.json_release_temporary(bytes);
        outcome
    }

    pub(super) fn json_reviver_array_length(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        receiver: Value,
    ) -> Result<u64, InterpreterError> {
        let key = RuntimePropertyKey::String(JsString::from("length"));
        // Shared with stringify and replacer-list extraction. Use the same
        // receiver-preserving Get as element reads, including the access hook
        // and the shape labels of an inherited or proxied length property.
        let value = self.iterator_protocol_property(module, object, &key, receiver)?;
        let observed = self.json_parse_context_label()?;
        self.json_observe_label(observed)?;
        self.json_observe_reachable_value(&value)?;
        let value = self.coerce_runtime_primitive(module, value, false)?;
        let observed = self.json_parse_context_label()?;
        self.json_observe_label(observed)?;
        let number = match value {
            Value::Int(number) => number as f64,
            Value::Float(number) => number.inner(),
            Value::Str(text) => Self::array_like_length_string_number(&text),
            Value::Undefined => f64::NAN,
            Value::Null | Value::Bool(false) => 0.0,
            Value::Bool(true) => 1.0,
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "Number-convertible array length".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };
        Ok(if number.is_nan() || number <= 0.0 {
            0
        } else {
            number.min(9_007_199_254_740_991.0).trunc() as u64
        })
    }

    fn json_apply_revived_property(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        name: JsString,
        value: Value,
        depth: u32,
    ) -> Result<(), InterpreterError> {
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::StackOverflow {
                depth: depth as usize,
                max: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
            });
        }
        let key = RuntimePropertyKey::String(name);
        if matches!(value, Value::Undefined) {
            // InternalizeJSONProperty ignores a false [[Delete]] result.
            self.proxy_aware_delete_runtime_property(module, object, &key, 0)?;
            let observed = self.json_parse_context_label()?;
            self.json_observe_label(observed)?;
            return Ok(());
        }
        // ES2020 24.5.1.1 InternalizeJSONProperty -> CreateDataProperty(val, P, newElement):
        // validate and apply [[DefineOwnProperty]] with { value, writable: true,
        // enumerable: true, configurable: true }, silently ignoring a false result
        // (e.g. non-configurable or non-extensible own properties) while propagating
        // Proxy trap/invariant TypeErrors and resource failures.
        let context = self.json_parse_context_label()?;
        let label_bytes = Self::estimate_label_bytes(&context);
        self.json_reserve_temporary(label_bytes)?;
        let fields = PropertyDescriptorFields {
            value: Some(value),
            writable: Some(true),
            enumerable: Some(true),
            configurable: Some(true),
            get: None,
            set: None,
        };
        let outcome = self.proxy_aware_define_own_property_with_label(
            module, object, key, fields, &context, depth,
        );
        drop(context);
        self.json_release_temporary(label_bytes);
        let _defined = outcome?;
        let observed = self.json_parse_context_label()?;
        self.json_observe_label(observed)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod depth;
    mod lexical_work;
    mod source_spans;

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "json-parse-test")
    }

    fn parse(core: &mut InterpreterCore, input: Value) -> Result<Value, InterpreterError> {
        core.seed_register(0, input)?;
        core.dispatch_builtin_hostcall("builtin:JsonParse", RegRange { start: 0, count: 1 }, None)
    }

    #[test]
    fn json_chunk_copy_handles_packed_holes_and_rolls_back_a_late_external_edge() {
        let n = HEAP_CHUNK_SLOTS;
        for external in [false, true] {
            let mut heap = Heap::new();
            for _ in 0..n + 16 {
                heap.push_plain_empty(None, None, false, 1);
            }
            heap.sweep(|id| id != 3 && id != n + 4, |_, _| {});
            for (slot, target) in [(23, 24), (25, if external { 7 } else { 23 })] {
                heap.get_mut(slot)
                    .unwrap()
                    .properties
                    .insert_index(0, Value::Object(ObjectId(target)));
            }
            let first = heap.len();
            let live = heap.live_len();
            let bytes = heap.estimated_bytes();
            let plan = JsonCopyPlan {
                source: 22..26,
                first: first as u32,
                bytes,
            };
            let make = plan.prepare(heap.slot(22).unwrap()).unwrap();
            heap.push_slot_with(make);
            let token = CancellationToken::new();
            token.cancel();
            assert!(matches!(
                heap.extend_json_copy(&plan, 23, Some(&token)),
                Err(CopyStop::Cancelled)
            ));
            assert_eq!(heap.len(), first + 1);
            let result = heap.extend_json_copy(&plan, 23, None);
            if external {
                assert!(matches!(result, Err(CopyStop::Field)));
                assert_eq!(heap.len(), first + 3);
            } else {
                assert!(result.is_ok());
                assert_eq!(heap.len(), first + 4);
                assert_eq!(
                    heap[first + 3].properties.get_index_value(0),
                    Some(Value::Object(ObjectId(plan.first + 1)))
                );
            }
            assert_eq!(heap.live_len(), live + heap.len() - first);
            assert_eq!(
                heap[first + 1].properties.get_index_value(0),
                Some(Value::Object(ObjectId(plan.first + 2)))
            );
            heap.truncate(first);
            assert_eq!(heap.live_len(), live);
            assert_eq!(heap.estimated_bytes(), bytes);
            assert!(heap.is_reclaimed(3) && heap.is_reclaimed(n + 4));
        }
    }

    #[test]
    fn json_reused_work_preserves_every_prefix_and_cancellation_before_exhaustion() {
        let mut vm = core();
        for start in [0, 7, u64::MAX - 3, u64::MAX] {
            for remaining in 0..=5 {
                let budget = start.saturating_add(remaining);
                for work in 0..=6 {
                    for cut in [None, Some(0), Some(1), Some(3), Some(6)] {
                        let mut run = |batch| {
                            vm.instructions_executed = start;
                            vm.config.instruction_budget = budget;
                            vm.config.cancellation_token = cut.map(|_| CancellationToken::new());
                            CANCEL_BEFORE_JSON_WORK.set(cut.and_then(|n| start.checked_add(n)));
                            let result = if batch {
                                vm.json_charge_reused_work(work)
                            } else {
                                (0..work).try_for_each(|_| vm.json_charge_work())
                            };
                            CANCEL_BEFORE_JSON_WORK.set(None);
                            (result, vm.instructions_executed)
                        };
                        assert_eq!(run(true), run(false), "{start} {budget} {work} {cut:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn probe_accumulates_across_lanes_and_restores_nested_scopes_on_failure() {
        use crate::ast::ParseGoal::Script;

        assert!(JsonParseProbe::snapshot().is_none());
        let (_, outer) = JsonParseProbe::measure(Some(JsonParseMode::Watched), || {
            crate::QuickJsInspiredNativeEngine
                .eval_with_goal("JSON.parse('[1]');", Script)
                .unwrap();
            let before = JsonParseProbe::snapshot().unwrap();
            assert_eq!(before.calls, 1);
            let ((), inner) = JsonParseProbe::measure(Some(JsonParseMode::Eager), || {
                crate::V8InspiredNativeEngine
                    .eval_with_goal("JSON.parse('[');", Script)
                    .expect_err("the incomplete array must fail JSON parsing");
            });
            let inner = inner.unwrap();
            assert_eq!(inner.mode, JsonParseMode::Eager);
            assert_eq!(inner.calls, 1);
            let (_, disabled) = JsonParseProbe::measure(None, || {
                crate::QuickJsInspiredNativeEngine
                    .eval_with_goal("JSON.parse('1');", Script)
                    .unwrap();
            });
            assert!(disabled.is_none());
            assert_eq!(JsonParseProbe::snapshot(), Some(before));
            crate::V8InspiredNativeEngine
                .eval_with_goal("JSON.parse('[2]');", Script)
                .unwrap();
        });
        let outer = outer.unwrap();
        assert_eq!(outer.mode, JsonParseMode::Watched);
        assert_eq!(outer.calls, 2);
        assert!(JsonParseProbe::snapshot().is_none());
    }

    #[test]
    fn module_source_uses_native_json_semantics_after_one_leading_bom() {
        let mut core = core();
        let Value::Object(id) = core
            .json_parse_module_source(concat!(
                "\u{feff}",
                r#"{"__proto__":7,"\ud800":1,"\ud801":2,"z":-0}"#,
            ))
            .unwrap()
        else {
            panic!("JSON module must produce its parsed object");
        };
        let prototype = core.ensure_builtin_prototype("Object").unwrap();
        let object = &core.heap[id.0 as usize];
        assert_eq!(object.prototype, Some(prototype));
        assert_eq!(object.properties.get("__proto__"), Some(&Value::Int(7)));
        for (unit, expected) in [(0xD800, 1), (0xD801, 2)] {
            assert_eq!(
                object
                    .properties
                    .get_exact(&JsString::from_code_units(&[unit])),
                Some(&Value::Int(expected))
            );
        }
        let Some(Value::Float(zero)) = object.properties.get("z") else {
            panic!("JSON -0 must keep its binary64 sign");
        };
        assert_eq!(zero.inner().to_bits(), (-0.0f64).to_bits());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn module_bom_handling_does_not_relax_json_parse_or_accept_two_boms() {
        let mut core = core();
        assert!(matches!(
            core.json_parse_module_source("\u{feff}\u{feff}null"),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        core.replace_pending_abrupt_slots(None, None).unwrap();
        assert!(matches!(
            parse(&mut core, Value::str("\u{feff}null")),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn module_source_admits_scratch_before_allocation_and_keeps_host_limits() {
        let mut limited = core();
        limited.config.max_string_size = 3;
        let heap_before = limited.heap_size();
        assert!(matches!(
            limited.json_parse_module_source("true"),
            Err(InterpreterError::StringLimitExceeded { length: 4, max: 3 })
        ));
        assert_eq!(limited.heap_size(), heap_before);
        assert!(limited.pending_exception.is_none());
        assert_eq!(limited.json_parse_temporary_bytes, 0);

        let mut limited = core();
        let baseline = limited.estimated_memory_bytes();
        limited.config.max_total_memory_bytes = baseline + 27;
        let heap_before = limited.heap_size();
        assert!(matches!(
            limited.json_parse_module_source(r#""abcdefghijkl""#),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(limited.heap_size(), heap_before);
        assert!(limited.pending_exception.is_none());
        assert_eq!(limited.json_parse_temporary_bytes, 0);
        assert_eq!(limited.estimated_memory_bytes(), baseline);

        let mut cancelled = core();
        let token = CancellationToken::new();
        token.cancel();
        cancelled.config.cancellation_token = Some(token);
        let heap_before = cancelled.heap_size();
        assert_eq!(
            cancelled.json_parse_module_source("[1,2]"),
            Err(InterpreterError::Cancelled)
        );
        assert_eq!(cancelled.heap_size(), heap_before);
        assert!(cancelled.pending_exception.is_none());
        assert_eq!(cancelled.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn module_source_preserves_context_on_values_and_syntax_errors() {
        let mut core = core();
        core.active_inline_callback_context_label = Some(Label::Secret);
        core.sync_estimated_memory_bytes().unwrap();
        let Value::Object(root) = core
            .json_parse_module_source(r#"{"empty":{},"items":[]}"#)
            .unwrap()
        else {
            panic!("JSON module object expected");
        };
        for name in ["empty", "items"] {
            assert_eq!(core.own_property_label(root, name), Label::Secret);
            let Some(Value::Object(child)) = core.heap[root.0 as usize].properties.get(name) else {
                panic!("nested container expected");
            };
            assert_eq!(core.object_mutation_labels.get(child), Some(&Label::Secret));
        }
        assert_eq!(core.object_mutation_labels.get(&root), Some(&Label::Secret));
        assert!(matches!(
            core.json_parse_module_source(r#"{"items":[1]} invalid"#),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(core.pending_exception_label, Label::Secret);
        assert!(
            core.object_mutation_labels
                .keys()
                .all(|id| (id.0 as usize) < core.heap.len())
        );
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

    fn labeled_core(label: &Label) -> InterpreterCore {
        let mut core = core();
        core.ensure_builtin_prototype("Object").unwrap();
        core.ensure_builtin_prototype("Array").unwrap();
        let prior = core.alloc_object_with_prototype(None).unwrap();
        core.join_direct_object_mutation_label(prior, &Label::Internal)
            .unwrap();
        core.active_inline_callback_context_label = Some(label.clone());
        core.sync_estimated_memory_bytes().unwrap();
        core.json_reserve_temporary(77).unwrap();
        core
    }

    #[test]
    fn container_label_refusal_retires_only_the_unpublished_suffix() {
        // Several objects per element keep the final label charge above the
        // earlier peak for projecting the array's property labels.
        let text = format!("[{}]", [r#"{"a":{"b":{}}}"#; 64].join(","));
        let units: Vec<_> = text.encode_utf16().collect();
        for label in [
            Label::Secret,
            Label::Custom {
                name: "invoice".repeat(32),
                level: 8,
            },
        ] {
            let mut reference = labeled_core(&label);
            let start = reference.heap.len();
            let prior = reference.object_mutation_labels.clone();
            // Build the reference with the ordinary per-object join. The
            // module reader also charges entry and each full lexical block.
            let mut pos = 0;
            let value = reference
                .json_parse_document_value(&units, &mut pos)
                .unwrap();
            let Some(Value::Object(root)) = value else {
                panic!("array expected");
            };
            assert_eq!(pos, units.len());
            let work = reference.instructions_executed + 1 + ((units.len() - 1) / 256) as u64;
            assert_eq!(root.0 as usize, start);
            assert_eq!(reference.heap.len(), start + 193);
            assert_eq!(reference.own_property_label(root, "length"), label);
            assert_eq!(reference.own_property_label(root, "63"), label);
            for index in start..reference.heap.len() {
                reference
                    .join_direct_object_mutation_label(ObjectId(index as u32), &label)
                    .unwrap();
            }
            let peak = reference.recompute_estimated_memory_bytes()
                + units.len() as u64 * 2
                + InterpreterCore::estimate_label_bytes(&label);
            let entry = InterpreterCore::estimate_object_mutation_label_entry_bytes(&label);
            for request in [peak, peak - entry, peak - 16 * entry] {
                let mut limited = labeled_core(&label);
                let before = limited.estimated_memory_bytes();
                limited.config.max_total_memory_bytes = request - 1;
                assert_eq!(
                    limited.json_parse_module_source(&text),
                    Err(InterpreterError::MemoryBudgetExceeded {
                        requested_bytes: request,
                        max_bytes: request - 1,
                        requested_heap_objects: reference.heap_object_count_u32(),
                        max_heap_objects: limited.config.max_heap_objects,
                    })
                );
                assert_eq!(limited.instructions_executed, work);
                assert_eq!(limited.heap.len(), start);
                assert_eq!(limited.object_mutation_labels, prior);
                assert_eq!(limited.estimated_memory_bytes(), before);
                assert_eq!(limited.recompute_estimated_memory_bytes(), before);
                assert!(limited.pending_exception.is_none());
                assert_eq!(limited.json_parse_temporary_bytes, 77);
                limited.json_release_temporary(77);
                limited.active_inline_callback_context_label = None;
                limited.sync_estimated_memory_bytes().unwrap();
                assert_eq!(
                    limited.json_parse_module_source("{}"),
                    Ok(Value::Object(root))
                );
                assert_eq!(limited.object_mutation_labels, prior);
                assert_eq!(limited.json_parse_temporary_bytes, 0);
            }
            let mut exact = labeled_core(&label);
            exact.config.max_total_memory_bytes = peak;
            assert_eq!(
                exact.json_parse_module_source(&text),
                Ok(Value::Object(root))
            );
            assert_eq!(
                exact.object_mutation_labels,
                reference.object_mutation_labels
            );
            assert_eq!(
                exact.estimated_memory_bytes(),
                reference.estimated_memory_bytes()
            );
            assert_eq!(
                exact.estimated_memory_bytes(),
                exact.recompute_estimated_memory_bytes()
            );
            assert_eq!(exact.instructions_executed, work);
            assert_eq!(exact.json_parse_temporary_bytes, 77);
            assert_eq!(exact.seed_epoch, reference.seed_epoch);
        }
    }

    #[test]
    fn context_clone_refusal_after_parsing_an_empty_object_releases_the_object() {
        let label = Label::Custom {
            name: "customer".repeat(64),
            level: 9,
        };
        let mut core = labeled_core(&label);
        let start = core.heap.len();
        let labels = core.object_mutation_labels.clone();
        let before = core.estimated_memory_bytes();
        let request = before
            + 4 // two UTF-16 units
            + MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES
            + InterpreterCore::estimate_label_bytes(&label);
        core.config.max_total_memory_bytes = request - 1;
        assert!(matches!(
            core.json_parse_module_source("{}"),
            Err(InterpreterError::MemoryBudgetExceeded { requested_bytes, requested_heap_objects, .. })
                if requested_bytes == request && requested_heap_objects == core.heap_object_count_u32() + 1
        ));
        assert_eq!(core.heap.len(), start);
        assert_eq!(core.object_mutation_labels, labels);
        assert_eq!(core.json_parse_temporary_bytes, 77);
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(core.recompute_estimated_memory_bytes(), before);
        assert!(core.pending_exception.is_none());
    }

    fn parse_record(core: &mut InterpreterCore, text: &str) -> (JsonParseRecords, u64, Vec<u16>) {
        let units: Vec<u16> = text.encode_utf16().collect();
        let value = core.json_parse_document(&units).unwrap();
        let mut charged = 0;
        let mut pos = 0;
        let record = core
            .json_parse_record(&units, &mut pos, value, &mut charged)
            .unwrap();
        assert_eq!(pos, units.len());
        (record, charged, units)
    }

    fn take_root_entry(records: &mut JsonParseRecords, key: &JsString) -> Option<JsonParseRecord> {
        let index = records.root.take_entry(key)?;
        records.nodes.get_mut(index)?.take()
    }

    #[test]
    fn source_record_index_keeps_final_duplicate_and_consumes_once() {
        let mut core = core();
        let (mut record, charged, units) =
            parse_record(&mut core, r#"{"z":0,"a":1.00,"middle":3,"a":2e0,"z":-0}"#);
        assert_eq!(record.root.entries.len(), 3);
        for (key, source) in [("z", "-0"), ("middle", "3"), ("a", "2e0")] {
            let key = JsString::from(key);
            let child = take_root_entry(&mut record, &key).expect("parsed key");
            assert_eq!(
                child.source_units(&units).map(JsString::from_code_units),
                Some(JsString::from(source))
            );
            assert!(take_root_entry(&mut record, &key).is_none());
        }
        assert!(take_root_entry(&mut record, &JsString::from("missing")).is_none());
        let Value::Object(id) = record.root.value else {
            panic!("object expected");
        };
        assert_eq!(
            core.heap[id.0 as usize].properties.exact_keys(),
            vec![
                JsString::from("z"),
                JsString::from("a"),
                JsString::from("middle")
            ]
        );
        drop(record);
        core.json_release_temporary(charged);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn source_record_index_distinguishes_exact_surrogate_keys() {
        let mut core = core();
        let (mut record, charged, units) = parse_record(
            &mut core,
            r#"{"\ud800":1,"\ud801":2,"\ufffd":3,"\ud800":4.00}"#,
        );
        assert_eq!(record.root.entries.len(), 3);
        for (unit, source) in [(0xD800, "4.00"), (0xD801, "2"), (0xFFFD, "3")] {
            let child = take_root_entry(&mut record, &JsString::from_code_units(&[unit]))
                .expect("distinct exact key");
            assert_eq!(
                child.source_units(&units).map(JsString::from_code_units),
                Some(JsString::from(source))
            );
        }
        drop(record);
        core.json_release_temporary(charged);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn source_record_index_handles_wide_reverse_ordered_objects() {
        let mut core = core();
        let width = 2048;
        let entries: Vec<String> = (0..width)
            .rev()
            .map(|index| format!("\"k{index:04}\":{index}"))
            .collect();
        let text = format!("{{{}}}", entries.join(","));
        let (mut record, charged, units) = parse_record(&mut core, &text);
        assert_eq!(record.root.entries.len(), width);
        assert!(
            record
                .root
                .entries
                .windows(2)
                .all(|pair| pair[0].key < pair[1].key)
        );
        // Use a different order from both the source and the sorted index.
        for index in (0..width).step_by(2).chain((1..width).step_by(2)) {
            let child = take_root_entry(&mut record, &JsString::from(format!("k{index:04}")))
                .expect("indexed key");
            assert_eq!(child.value, Value::Int(index as i64));
            assert_eq!(
                child.source_units(&units).map(JsString::from_code_units),
                Some(JsString::from(index.to_string()))
            );
        }
        assert!(
            record
                .root
                .entries
                .iter()
                .all(|entry| entry.record.is_none())
        );
        drop(record);
        core.json_release_temporary(charged);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn source_record_index_memory_refusal_releases_all_staged_scratch() {
        let mut core = core();
        let units: Vec<u16> = r#"{"a":1,"b":2,"a":3}"#.encode_utf16().collect();
        let value = core.json_parse_document(&units).unwrap();
        let baseline = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes =
            baseline + std::mem::size_of::<JsonParseRecord>() as u64;
        let mut charged = 0;
        let result = core.json_parse_record(&units, &mut 0, value, &mut charged);
        assert!(matches!(
            result,
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert!(charged > 0);
        core.json_release_temporary(charged);
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert!(core.pending_exception.is_none());
    }

    #[test]
    fn source_spans_preserve_literal_spellings_and_delimiters() {
        for literal in [
            "0",
            "-0",
            "1.00",
            "2e0",
            "-1.25e-300",
            "1e400",
            "true",
            "false",
            "null",
            r#""""#,
            r#""plain""#,
            r#""a\"b\\c\n\uD800""#,
            r#""😀""#,
        ] {
            for prefix in ["", "  ", "\r\n\t"] {
                for suffix in ["", ",", "]", "}", "\r\n\t "] {
                    let units: Vec<u16> = format!("{prefix}{literal}{suffix}")
                        .encode_utf16()
                        .collect();
                    let start = prefix.encode_utf16().count();
                    assert_eq!(
                        json_primitive_source_end(&units, start),
                        start + literal.encode_utf16().count(),
                        "{prefix:?} {literal:?} {suffix:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn source_spans_keep_escaped_quotes_and_exact_utf16_units() {
        let units = [0x22, 0xD800, 0x5C, 0x22, 0xD801, 0x22, 0x2C];
        assert_eq!(json_primitive_source_end(&units, 0), 6);
        let text = JsString::from_code_units(&units[..6]);
        let mut core = core();
        let parsed = core.json_parse_document(&units[..6]).unwrap();
        let mut charged = 0;
        let mut pos = 0;
        let record = core
            .json_parse_record(&units[..6], &mut pos, parsed, &mut charged)
            .unwrap();
        assert_eq!(pos, 6);
        assert_eq!(record.root.source, Some(0..6));
        assert_eq!(
            record
                .root
                .source_units(&units)
                .map(JsString::from_code_units),
            Some(text)
        );
        drop(record);
        core.json_release_temporary(charged);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn source_spans_bound_invalid_offsets_without_revalidating_json() {
        assert_eq!(json_primitive_source_end(&[], usize::MAX), 0);
        assert_eq!(json_primitive_source_end(&[0x22, 0x5C], 0), 2);
        assert_eq!(json_primitive_source_end(&[0x22, 0x5C], usize::MAX), 2);
        // Syntax acceptance still belongs to the original parser.
        let mut core = core();
        assert!(matches!(
            parse(&mut core, Value::str("1e+")),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    fn execute_reviver_source(source: &str) -> Value {
        let parser = crate::parser::CanonicalEs2020Parser;
        let tree = parser
            .parse_with_options(
                source,
                ParseGoal::Script,
                &crate::parser::ParserOptions::default(),
            )
            .unwrap();
        let ir0 = crate::ir_contract::Ir0Module::from_syntax_tree(
            tree,
            "json-reviver-index.js".to_string(),
        );
        let context = crate::lowering_pipeline::LoweringContext::new(
            "json-reviver-trace".to_string(),
            "json-reviver-decision".to_string(),
            "json-reviver-policy".to_string(),
        );
        let lowering = crate::lowering_pipeline::lower_ir0_to_ir3(&ir0, &context).unwrap();
        let mut core = core();
        let result = core.execute(&lowering.ir3).unwrap();
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert!(core.active_inline_callback_context_label.is_none());
        result.value
    }

    #[test]
    fn json_reviver_source_keeps_enumeration_order_and_final_duplicates() {
        assert_eq!(
            execute_reviver_source(
                r#"
                var seen = [];
                JSON.parse('{"z":0,"10":1,"2":2,"a":1.00,"a":2e0}',
                    function(key, value, context) {
                        seen.push(key + ':' + context.source);
                        return value;
                    });
                seen.join('|');
                "#,
            ),
            Value::str("2:2|10:1|z:0|a:2e0|:undefined")
        );
    }

    #[test]
    fn json_reviver_source_is_omitted_for_replaced_values() {
        assert_eq!(
            execute_reviver_source(
                r#"
                var seen = [];
                JSON.parse('{"a":1,"b":2,"c":{"x":3}}',
                    function(key, value, context) {
                        if (key === 'a') {
                            this.b = 9;
                            this.c = { x: 3 };
                        }
                        seen.push(key + ':' + context.source);
                        return value;
                    });
                seen.join('|');
                "#,
            ),
            Value::str("a:1|b:undefined|x:undefined|c:undefined|:undefined")
        );
    }

    #[test]
    fn json_reviver_source_survives_reentrant_parse() {
        assert_eq!(
            execute_reviver_source(
                r#"
                var seen = [];
                JSON.parse('{"a":1.00,"b":2e0}',
                    function(key, value, context) {
                        seen.push(key + ':' + context.source);
                        if (key === 'a') {
                            JSON.parse('3.00', function(k, v, c) {
                                seen.push('inner:' + c.source);
                                return v;
                            });
                        }
                        return value;
                    });
                seen.join('|');
                "#,
            ),
            Value::str("a:1.00|inner:3.00|b:2e0|:undefined")
        );
    }

    #[test]
    fn primitive_inputs_follow_to_string() {
        for (input, expected) in [
            (Value::Bool(true), Value::Bool(true)),
            (Value::Null, Value::Null),
            (Value::Int(123), Value::Int(123)),
            (Value::Float(Float64::new(-0.0)), Value::Int(0)),
        ] {
            let mut core = core();
            assert_eq!(parse(&mut core, input).unwrap(), expected);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn numbers_outside_safe_integer_range_round_as_binary64() {
        let mut core = core();
        for (text, expected) in [
            ("9007199254740993", 9007199254740992.0),
            ("-9007199254740993", -9007199254740992.0),
            ("9223372036854775807", 9223372036854775808.0),
            ("1e400", f64::INFINITY),
            ("-1e400", f64::NEG_INFINITY),
        ] {
            let Value::Float(actual) = parse(&mut core, Value::str(text)).unwrap() else {
                panic!("{text} must use the binary64 carrier");
            };
            assert_eq!(actual.inner().to_bits(), expected.to_bits());
        }
        let Value::Float(zero) = parse(&mut core, Value::str("-0")).unwrap() else {
            panic!("JSON -0 must retain its sign");
        };
        assert_eq!(zero.inner().to_bits(), (-0.0f64).to_bits());
    }

    #[test]
    fn malformed_utf16_keys_stay_distinct_and_duplicates_replace_in_place() {
        let mut core = core();
        let Value::Object(id) = parse(
            &mut core,
            Value::str(r#"{"\ud800":1,"\ud801":2,"\ufffd":3,"\ud800":4}"#),
        )
        .unwrap() else {
            panic!("object expected");
        };
        let object = &core.heap[id.0 as usize];
        assert_eq!(object.properties.exact_keys().len(), 3);
        for (unit, expected) in [(0xD800, 4), (0xD801, 2), (0xFFFD, 3)] {
            assert_eq!(
                object
                    .properties
                    .get_exact(&JsString::from_code_units(&[unit])),
                Some(&Value::Int(expected))
            );
        }
        assert_eq!(object.properties.exact_keys()[0].code_units_vec(), [0xD800]);
    }

    #[test]
    fn parsed_containers_have_intrinsic_prototypes_and_proto_is_data() {
        let mut core = core();
        let Value::Object(id) =
            parse(&mut core, Value::str(r#"{"__proto__":{"x":1},"a":[]}"#)).unwrap()
        else {
            panic!("object expected");
        };
        let object_proto = core.ensure_builtin_prototype("Object").unwrap();
        let array_proto = core.ensure_builtin_prototype("Array").unwrap();
        assert_eq!(core.heap[id.0 as usize].prototype, Some(object_proto));
        assert!(
            core.heap[id.0 as usize]
                .properties
                .contains_key("__proto__")
        );
        let Some(Value::Object(array)) = core.heap[id.0 as usize].properties.get("a") else {
            panic!("array expected");
        };
        assert_eq!(core.heap[array.0 as usize].prototype, Some(array_proto));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn invalid_json_throws_real_syntax_error_and_releases_scratch() {
        let mut core = core();
        for text in [
            "",
            "undefined",
            "01",
            "1.",
            "[1,]",
            "{\"a\":1,}",
            "true false",
            "\"\u{1f}\"",
        ] {
            assert!(matches!(
                parse(&mut core, Value::str(text)),
                Err(InterpreterError::UncaughtException { .. })
            ));
            let Some(Value::Object(id)) = core.pending_exception.as_ref() else {
                panic!("exception expected");
            };
            assert_eq!(
                core.chain_data_property(*id, "name"),
                Some(&Value::str("SyntaxError"))
            );
            assert!(core.active_inline_callback_context_label.is_none());
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            core.replace_pending_abrupt_slots(None, None).unwrap();
        }
    }

    #[test]
    fn instruction_exhaustion_is_not_a_syntax_error() {
        let mut core = core();
        core.config.instruction_budget = core.instructions_executed;
        assert!(matches!(
            parse(&mut core, Value::str("[1]")),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn exact_input_provenance_covers_empty_containers_and_restores_caller_context() {
        let mut core = core();
        let caller = Label::Custom {
            name: "outer-context".repeat(8),
            level: 7,
        };
        let input_label = Label::Custom {
            name: "json-input".repeat(16),
            level: 8,
        };
        core.active_inline_callback_context_label = Some(caller.clone());
        core.sync_estimated_memory_bytes().unwrap();
        core.seed_register(0, Value::str(r#"{"empty":{},"items":[]}"#))
            .unwrap();
        core.set_register_label(0, input_label.clone()).unwrap();
        let Value::Object(root) = core
            .dispatch_builtin_hostcall("builtin:JsonParse", RegRange { start: 0, count: 1 }, None)
            .unwrap()
        else {
            panic!("object expected");
        };
        for name in ["empty", "items"] {
            assert_eq!(core.own_property_label(root, name), input_label);
            let Some(Value::Object(child)) = core.heap[root.0 as usize].properties.get(name) else {
                panic!("nested container expected");
            };
            assert_eq!(core.object_mutation_labels.get(child), Some(&input_label));
            if name == "items" {
                assert_eq!(core.own_property_label(*child, "length"), input_label);
            }
        }
        assert_eq!(
            core.object_mutation_labels.get(&root),
            Some(input_label.clone()).as_ref()
        );
        assert_eq!(core.pending_hostcall_result_label, Some(input_label));
        assert_eq!(core.active_inline_callback_context_label, Some(caller));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn syntax_error_carries_input_provenance_without_dangling_parse_metadata() {
        let mut core = core();
        core.seed_register(0, Value::str(r#"{"empty":{},"items":[1]} invalid"#))
            .unwrap();
        core.set_register_label(0, Label::Secret).unwrap();
        assert!(matches!(
            core.dispatch_builtin_hostcall(
                "builtin:JsonParse",
                RegRange { start: 0, count: 1 },
                None,
            ),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(core.pending_exception_label, Label::Secret);
        assert!(
            core.object_mutation_labels
                .keys()
                .all(|id| (id.0 as usize) < core.heap.len())
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert!(core.active_inline_callback_context_label.is_none());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn callback_scratch_remains_charged_across_accounting_resynchronization() {
        let mut core = core();
        let baseline = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = baseline + 2048;
        core.json_reserve_temporary(2048).unwrap();
        assert_eq!(core.sync_estimated_memory_bytes().unwrap(), baseline + 2048);
        assert!(matches!(
            core.json_reserve_temporary(1),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 2048);
        core.json_release_temporary(2048);
        assert!(matches!(
            core.json_reserve_temporary(u64::MAX),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(core.estimated_memory_bytes(), baseline);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn cancelled_json_dispatch_is_a_host_fault_not_a_catchable_syntax_error() {
        let mut core = core();
        let token = CancellationToken::new();
        token.cancel();
        core.config.cancellation_token = Some(token);
        let heap_before = core.heap_size();
        assert_eq!(
            parse(&mut core, Value::str("[1,2]")),
            Err(InterpreterError::Cancelled)
        );
        assert_eq!(core.heap_size(), heap_before);
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn configured_string_limit_applies_after_primitive_to_string_coercion() {
        let mut core = core();
        core.seed_register(0, Value::Int(1234)).unwrap();
        core.config.max_string_size = 3;
        assert!(matches!(
            core.dispatch_builtin_hostcall(
                "builtin:JsonParse",
                RegRange { start: 0, count: 1 },
                None,
            ),
            Err(InterpreterError::StringLimitExceeded { length: 4, max: 3 })
        ));
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn symbol_input_type_error_retains_context_and_allows_subsequent_parse() {
        let mut core = core();
        // IDs 1..=13 are the runtime's reserved well-known Symbols.
        core.seed_register(0, Value::Symbol(SymbolId(1))).unwrap();
        let input_label = Label::Custom {
            name: "json-symbol-input".repeat(16),
            level: 9,
        };
        let caller = Label::Custom {
            name: "outer-json-call".repeat(8),
            level: 7,
        };
        core.set_register_label(0, input_label.clone()).unwrap();
        core.active_inline_callback_context_label = Some(caller.clone());
        core.sync_estimated_memory_bytes().unwrap();
        assert!(matches!(
            core.dispatch_builtin_hostcall(
                "builtin:JsonParse",
                RegRange { start: 0, count: 1 },
                None,
            ),
            Err(InterpreterError::UncaughtException { .. })
        ));
        let Some(Value::Object(error)) = core.pending_exception.as_ref() else {
            panic!("coercion must create a guest TypeError, not a SyntaxError");
        };
        assert_eq!(
            core.chain_data_property(*error, "name"),
            Some(&Value::str("TypeError"))
        );
        assert_eq!(core.pending_exception_label, input_label);
        assert_eq!(core.active_inline_callback_context_label, Some(caller));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        core.replace_pending_abrupt_slots(None, None).unwrap();
        core.active_inline_callback_context_label = None;
        core.sync_estimated_memory_bytes().unwrap();
        core.set_register_label(0, Label::Public).unwrap();
        assert_eq!(
            parse(&mut core, Value::str("123")).unwrap(),
            Value::Int(123)
        );
        assert!(core.pending_exception.is_none());
        assert!(core.active_inline_callback_context_label.is_none());
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Public));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn array_length_preserves_the_label_of_an_inherited_length() {
        let mut core = core();
        let owner = core
            .alloc_object_with_properties(&[("length", Value::Int(3))])
            .unwrap();
        let receiver = core.alloc_object_with_prototype(Some(owner)).unwrap();
        core.set_own_property_label(owner, "length", &Label::Secret)
            .unwrap();
        // The label of the property, not that of everything in its owner.
        core.join_direct_object_mutation_label(owner, &Label::TopSecret)
            .unwrap();
        core.json_observe_label(Label::Public).unwrap();
        assert_eq!(
            core.json_reviver_array_length(None, receiver, Value::Object(receiver))
                .unwrap(),
            3
        );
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

    #[test]
    fn array_length_own_shadow_does_not_observe_unused_prototype() {
        let mut core = core();
        let prototype = core
            .alloc_object_with_properties(&[("length", Value::Int(99))])
            .unwrap();
        core.join_direct_object_mutation_label(prototype, &Label::Secret)
            .unwrap();
        let receiver = core.alloc_object_with_prototype(Some(prototype)).unwrap();
        core.set_object_property(receiver, "length".into(), Value::Int(2))
            .unwrap();
        core.json_observe_label(Label::Public).unwrap();
        assert_eq!(
            core.json_reviver_array_length(None, receiver, Value::Object(receiver))
                .unwrap(),
            2
        );
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(Label::Public)
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn invalid_inherited_length_keeps_its_label_on_abrupt_exit() {
        let mut core = core();
        let owner = core
            .alloc_object_with_properties(&[("length", Value::BigInt("1".into()))])
            .unwrap();
        let receiver = core.alloc_object_with_prototype(Some(owner)).unwrap();
        core.set_own_property_label(owner, "length", &Label::Secret)
            .unwrap();
        core.json_observe_label(Label::Public).unwrap();
        assert!(matches!(
            core.json_reviver_array_length(None, receiver, Value::Object(receiver)),
            Err(InterpreterError::TypeError { .. })
        ));
        // The owning JSON boundary materializes this error while the label
        // is still live. No guest heap mutation or scratch may be rolled back.
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(Label::Secret)
        );
        assert_eq!(
            core.heap[owner.0 as usize].properties.get("length"),
            Some(&Value::BigInt("1".into()))
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn reviver_create_data_property_respects_non_configurable_and_accessor_descriptors() {
        assert_eq!(
            execute_reviver_source(
                r#"
                var arr = JSON.parse('[1, 2]', function(key, value) {
                  if (key === '0') Object.defineProperty(this, '1', { configurable: false });
                  if (key === '1') return 22;
                  return value;
                });
                var obj = JSON.parse('{"a": 1, "b": 2, "c": 3, "d": 4}', function(key, value) {
                  if (key === 'a') {
                    Object.defineProperty(this, 'b', { configurable: false });
                    Object.defineProperty(this, 'c', {
                      get: function() { return 30; },
                      enumerable: true,
                      configurable: true
                    });
                    Object.defineProperty(this, 'd', {
                      get: function() { return 40; },
                      enumerable: true,
                      configurable: false
                    });
                  }
                  if (key === 'b') return 22;
                  if (key === 'c') return 33;
                  if (key === 'd') return 44;
                  return value;
                });
                var dC = Object.getOwnPropertyDescriptor(obj, 'c');
                var dD = Object.getOwnPropertyDescriptor(obj, 'd');
                var proxyErr = 'none';
                try {
                  JSON.parse('{"a": 1, "b": 2}', function(key, value) {
                    if (key === 'a') {
                      var target = {};
                      Object.defineProperty(target, 'p', { value: 7, enumerable: true, configurable: false });
                      this.b = new Proxy(target, {
                        defineProperty: function() { return true; }
                      });
                    }
                    if (key === 'p') return 99;
                    return value;
                  });
                } catch (e) {
                  proxyErr = e.name;
                }
                [
                  arr[0], arr[1],
                  obj.a, obj.b,
                  obj.c, dC.writable, dC.enumerable, dC.configurable, typeof dC.get,
                  obj.d, typeof dD.get, dD.configurable,
                  proxyErr
                ].join('|');
                "#,
            ),
            Value::str("1|2|1|2|33|true|true|true|undefined|40|function|false|TypeError")
        );
    }
}
