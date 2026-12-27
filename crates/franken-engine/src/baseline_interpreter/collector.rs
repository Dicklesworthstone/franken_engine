//! Reclaiming collector for the baseline interpreter heap (bd-9vouw.57).
//!
//! Before this collector every allocation was permanent. A program died at its
//! 100,001st object however small its live set was:
//! `for (...) { const o = { a: i } }` failed with "memory budget exceeded".
//!
//! Design:
//! - Precise, stop-the-world mark from an enumerated root set, then a sweep
//!   that empties the slot of every unmarked object (`Heap::sweep_chunks`).
//! - Slot ids are never reused. A missed root therefore surfaces as a missing
//!   object, never as another object's identity. Memory is released by chunk:
//!   a full chunk of slots whose objects are all reclaimed is dropped, and
//!   mark and sweep visit only resident chunks.
//! - Collection runs only at a safe point, where every live value sits in
//!   interpreter state. The first safe point is the top of the dispatch loop
//!   of the top-level script's own run loop.
//! - The second safe point is between event-loop jobs (turns, microtasks,
//!   nextTick callbacks) after the script, while no run loop is active. The
//!   script's completion value, held by the caller across that phase, is
//!   pinned.
//! - Nested run loops (callbacks, generator bodies, isolated calls) hold
//!   caller state in Rust locals, so by default no collection runs while one
//!   is active. A call site that knows what its Rust frames hold may arm the
//!   nested loop it enters (bd-9vouw.77): async function calls, event-loop
//!   callbacks and audited array/collection callback paths. The caller's saved
//!   execution and the values the native frames retain (such as a partially
//!   built result or reduction accumulator) are pinned for the duration.
//!   Other paths, including sort's native element buffers, remain unarmed
//!   until every value held across their callbacks has an explicit root.
//! - Child processes, streams, loopback sockets, HTTP, URL and crypto state
//!   are traced. Pending native lifecycles remain roots; dead host-object
//!   records release their memory charge with their heap owner.
//! - Triggers are deterministic: live-object and live-byte thresholds derived
//!   from the configured budgets, so replay reproduces every collection.
//! - `roots` destructures `InterpreterCore` exhaustively. Adding a field does
//!   not compile until the field is registered here as a root, a weak table,
//!   or non-referencing state.
//!
//! Closures are traced from the values that reference them: an unreachable
//! closure's captured environment is released, its function index is
//! poisoned (`ClosureTable::reclaim`) and its per-closure side-table entries
//! are purged; its id is never reused. The closure table releases fully dead
//! chunks like the heap. Weak side tables keyed by object id drop the entries
//! of reclaimed objects (mutation labels), and the write-barrier remembered
//! set restarts empty after each collection.
//!
//! Promises, iterators, generators and async-function records live in id
//! tables that are traced too:
//! - A settled promise, or an iterator, survives only while a reachable value
//!   or engine table names it.
//! - Pending promises are roots.
//! - A completed async-function record survives only while a call frame or
//!   an await continuation names it.
//! - Ids are never reused, so a stale id fails loudly.
//!
//! Generators are traced the same way: an unreachable generator, suspended
//! or not, can never resume. An async generator is kept while a value names
//! it, while it runs or awaits, or while requests are queued on it; its
//! backing generator follows it. WeakMap entries are ephemerons: a value is
//! kept only while its key is reachable.

use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

use super::*;
use crate::object_model::JsValue;
use crate::promise_model::PromiseEdge;

mod ephemerons;
mod network;

/// Collection totals over one interpreter's lifetime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcStats {
    /// Completed collections.
    pub collections: u64,
    /// Historical safe points where untraced host state blocked collection.
    /// All current host state is traced, so new collections do not skip.
    pub skipped_collections: u64,
    /// Objects reclaimed over all collections.
    pub reclaimed_objects: u64,
    /// Estimated bytes released over all collections.
    pub reclaimed_bytes: u64,
    /// Closures whose captured environments were released.
    pub reclaimed_closures: u64,
    /// Settled promises whose records were vacated.
    pub reclaimed_promises: u64,
    /// Completed async-function records released.
    pub reclaimed_async_functions: u64,
    /// Iterator-table entries released.
    pub reclaimed_iterators: u64,
    /// Generators released with their suspended executions.
    pub reclaimed_generators: u64,
    /// Async-generator records released.
    #[serde(default)]
    pub reclaimed_async_generators: u64,
}

/// Collector state carried by `InterpreterCore`.
#[derive(Debug, Clone, Default)]
pub(super) struct GcState {
    /// Nesting depth of `run_loop_labeled_with_trampoline`.
    run_loop_depth: u32,
    /// The run-loop depth whose dispatch loop may collect: the top-level
    /// script's own loop. `None` outside top-level execution.
    safe_depth: Option<u32>,
    /// Collect when the live object count reaches this.
    trigger_objects: usize,
    /// Collect when the estimated live bytes reach this.
    trigger_bytes: u64,
    /// Diagnostic stress mode: collect at every `n`th due safe point.
    stress_interval: Option<u64>,
    stress_safe_points: u64,
    stats: GcStats,
    /// Set while a top-level CommonJS entry is being evaluated, until
    /// `evaluate_cjs_ir3` arms its run loop.
    cjs_entry_pending: bool,
    /// Objects, closures and promises referenced by state that a Rust caller
    /// holds across the armed run loop (the CommonJS entry's saved caller
    /// execution). Roots.
    pinned: Vec<Value>,
    /// Shared derived-constructor `this` bindings referenced by that saved
    /// caller execution. Roots.
    pinned_derived_this_bindings: Vec<u64>,
    /// Set while the event loop runs after the top-level script: collection
    /// may run between jobs whenever no run loop is active.
    event_loop_armed: bool,
    /// Values a Rust caller holds across the event-loop phase (the script's
    /// completion value). Roots.
    pinned_values: Vec<Value>,
    /// One entry per armed nested run loop (bd-9vouw.77): what its callers
    /// hold in Rust locals. Roots.
    nested_pins: Vec<NestedPins>,
    /// Network tasks leave their queues before calling guest code. Keep the
    /// task and listener-snapshot values rooted until dispatch returns.
    network_task_pins: Vec<Value>,
    /// Builtin dispatches active in the current run loop. A builtin whose
    /// Rust frame calls another builtin's dispatch holds its own locals
    /// across it, so only the outermost one may arm a nested loop.
    builtin_depth: u32,
    /// `builtin_depth` of each enclosing run loop, restored on exit.
    builtin_depth_stack: Vec<u32>,
    /// How many scope frames and binding cells the last collection visited:
    /// the next one reserves that much in its visited sets up front instead
    /// of growing them by rehashing (3% of babel-standalone's run).
    last_visited_frames: usize,
    last_visited_cells: usize,
    /// Planted negative for the root-coverage tests: skip the registers,
    /// call frames, scope chain and realm globals.
    #[cfg(test)]
    drop_execution_roots: bool,
}

/// State a Rust frame holds outside the interpreter while a nested run loop
/// it armed for collection runs (bd-9vouw.77).
pub(super) enum GcPin<'a> {
    Value(&'a Value),
    /// Async-function records created from this id on.
    AsyncFunctionsFrom(usize),
    ModuleExecution(&'a ModuleExecutionSnapshot),
    GeneratorExecution(&'a GeneratorExecutionSnapshot),
}

/// What the Rust frames around one armed nested run loop hold.
#[derive(Debug, Clone, Default)]
struct NestedPins {
    values: Vec<Value>,
    /// Scope frames those Rust frames hold, whose bindings a collection
    /// marks then. Marking every binding when the loop was armed made each
    /// await and isolated call walk the caller's whole scope chain, the
    /// global frame included (bd-9vouw.500); the cells are shared, so their
    /// values when a collection runs are the ones the frames hold.
    scope_frames: Vec<ScopeFrame>,
    /// Shared derived-constructor `this` bindings referenced by the suspended
    /// caller call stack while a nested callback (such as a getter or Proxy
    /// trap during `super(...)`) triggers collection.
    derived_this_bindings: Vec<u64>,
    /// Async-function records with at least this id, which the caller reads
    /// once the loop returns (the record its isolated call created, and any
    /// it must reject if the call fails), completed or not.
    async_functions_from: Option<usize>,
}

/// Proof that `gc_arm_nested` armed a run loop; `gc_disarm_nested` undoes it.
#[must_use]
pub(super) struct NestedGcArm {
    previous: Option<u32>,
}

/// Mark bits for ids stored in fixed chunks (heap slots, closure-table
/// entries). A chunk's bits are allocated on its first mark, so marking costs
/// follow the live set rather than every id ever allocated.
struct ChunkedMarks {
    chunks: Vec<Option<Box<[u64; HEAP_CHUNK_SLOTS / 64]>>>,
    len: usize,
}

impl ChunkedMarks {
    fn new(len: usize) -> Self {
        Self {
            chunks: vec![None; len.div_ceil(HEAP_CHUNK_SLOTS)],
            len,
        }
    }

    fn is_marked(&self, index: usize) -> bool {
        let offset = index % HEAP_CHUNK_SLOTS;
        self.chunks
            .get(index / HEAP_CHUNK_SLOTS)
            .and_then(Option::as_ref)
            .is_some_and(|bits| bits[offset / 64] & (1 << (offset % 64)) != 0)
    }

    /// A mark can name a pre-existing hole. Only an all-ones bitmap
    /// proves every live row survives, irrespective of the slot layout.
    fn fully_marked(&self, chunk: usize) -> bool {
        self.chunks
            .get(chunk)
            .and_then(Option::as_ref)
            .is_some_and(|bits| bits.iter().all(|&word| word == u64::MAX))
    }

    /// Require every logical ID in an inclusive interval. The first and
    /// last words can contain unrelated garbage on either side of the tree.
    fn covers(&self, slots: std::ops::RangeInclusive<usize>) -> bool {
        let (start, end) = slots.into_inner();
        if start > end || end >= self.len {
            return false;
        }
        const WORDS: usize = HEAP_CHUNK_SLOTS / 64;
        (start / 64..=end / 64).all(|word| {
            let Some(bits) = self.chunks[word / WORDS].as_ref() else {
                return false;
            };
            let lo = start.saturating_sub(word * 64);
            let hi = (end - word * 64).min(63);
            let mask = (u64::MAX << lo) & (u64::MAX >> (63 - hi));
            bits[word % WORDS] & mask == mask
        })
    }

    /// Mark `index`; true when it was not marked before. Ids at or past the
    /// table length are ignored.
    fn mark(&mut self, index: usize) -> bool {
        if index >= self.len {
            return false;
        }
        let offset = index % HEAP_CHUNK_SLOTS;
        let bits = self.chunks[index / HEAP_CHUNK_SLOTS]
            .get_or_insert_with(|| Box::new([0; HEAP_CHUNK_SLOTS / 64]));
        let bit = 1u64 << (offset % 64);
        let unmarked = bits[offset / 64] & bit == 0;
        bits[offset / 64] |= bit;
        unmarked
    }
}

/// Hashes the `Rc` addresses the marker's visited sets hold. The default
/// SipHash with a random key took about 12% of a babel-standalone run
/// (flat profile of a release frankenctl, 2026-10-07: `hash_one`, Sip13
/// `write`, `HashMap<usize, ()>::insert` and rehash), since every
/// collection inserts each reachable scope cell and frame. Addresses are
/// distinct by construction and attacker-chosen keys cannot reach these
/// sets, so one multiply, folded so the low bits hashbrown indexes by see
/// the high ones, spreads them; the sets are only probed, never iterated.
#[derive(Default)]
struct AddressHasher(u64);

impl Hasher for AddressHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.write_u64(u64::from(*byte));
        }
    }

    fn write_u64(&mut self, value: u64) {
        let mixed = (self.0 ^ value).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = mixed ^ (mixed >> 32);
    }

    fn write_usize(&mut self, value: usize) {
        self.write_u64(value as u64);
    }
}

type AddressSet = HashSet<usize, BuildHasherDefault<AddressHasher>>;

/// A registry entry owned by a reclaimable runtime value rather than by an
/// intrinsic. Its heap object is an outgoing edge of this carrier.
#[derive(Clone, Copy)]
enum PrototypeCarrier {
    BoundFunction,
    NativeReceiver(ObjectId),
    NativePromise(u32),
    NativeIterator(u32),
    ClosurePrototype,
    Closure,
    Promise,
    Generator,
    AsyncGenerator,
    Iterator,
}

impl PrototypeCarrier {
    fn is_marked(&self, marker: &GcMarker, id: u32) -> bool {
        let (marks, id) = match self {
            Self::BoundFunction => (&marker.objects, id),
            Self::NativeReceiver(receiver) => (&marker.objects, receiver.0),
            Self::NativePromise(handle) => (&marker.promises, *handle),
            Self::NativeIterator(handle) => (&marker.iterators, *handle),
            Self::ClosurePrototype | Self::Closure => (&marker.closures, id),
            Self::Promise => (&marker.promises, id),
            Self::Generator => (&marker.generators, id),
            Self::AsyncGenerator => (&marker.async_generators, id),
            Self::Iterator => (&marker.iterators, id),
        };
        marks.is_marked(id as usize)
    }

    fn mark(self, marker: &mut GcMarker, id: u32) {
        match self {
            Self::BoundFunction => marker.object(ObjectId(id)),
            Self::NativeReceiver(receiver) => marker.object(receiver),
            Self::NativePromise(handle) => marker.promise(handle),
            Self::NativeIterator(handle) => marker.iterator_handle(handle),
            Self::ClosurePrototype | Self::Closure => marker.closure(id),
            Self::Promise => marker.promise(id),
            Self::Generator => marker.generator_id(id),
            Self::AsyncGenerator => marker.async_generator(id),
            Self::Iterator => marker.iterator_handle(id),
        }
    }

    fn is_identity(self) -> bool {
        !matches!(self, Self::ClosurePrototype)
    }

    fn forward_object(self, id: u32) -> Option<ObjectId> {
        match self {
            Self::BoundFunction => Some(ObjectId(id)),
            Self::NativeReceiver(receiver) => Some(receiver),
            _ => None,
        }
    }

    fn needs_carrier_scan(self) -> bool {
        matches!(self, Self::NativePromise(_) | Self::NativeIterator(_))
    }
}

/// Mark state for one collection.
struct GcMarker {
    objects: ChunkedMarks,
    stack: Vec<u32>,
    closures: ChunkedMarks,
    closure_stack: Vec<u32>,
    promises: ChunkedMarks,
    promise_stack: Vec<u32>,
    /// Promise-value carriers (bd-9vouw.69) named by a traced `JsValue`.
    carriers: HashSet<u32>,
    carrier_stack: Vec<u32>,
    /// Shared derived-constructor `this` environments (bd-9vouw.178) named by
    /// active/suspended call stacks or live arrow closures.
    derived_this_bindings: HashSet<u64>,
    derived_this_binding_stack: Vec<u64>,
    /// Async-function records named by a call frame or an await
    /// continuation. Records that have not completed are always kept.
    async_functions: ChunkedMarks,
    iterators: ChunkedMarks,
    iterator_stack: Vec<u32>,
    generators: ChunkedMarks,
    generator_stack: Vec<u32>,
    async_generators: ChunkedMarks,
    async_generator_stack: Vec<u32>,
    visited_frames: AddressSet,
    visited_cells: AddressSet,
    /// When set, `scope_frames` keeps the frames here instead of marking
    /// their bindings (`gc_arm_nested`'s `NestedPins::scope_frames`).
    deferred_scope_frames: Option<Vec<ScopeFrame>>,
}

impl GcMarker {
    fn new(
        heap_len: usize,
        closures_len: usize,
        promises_len: usize,
        async_functions_len: usize,
        iterators_len: usize,
        generators_len: usize,
        async_generators_len: usize,
    ) -> Self {
        Self {
            objects: ChunkedMarks::new(heap_len),
            stack: Vec::new(),
            closures: ChunkedMarks::new(closures_len),
            closure_stack: Vec::new(),
            promises: ChunkedMarks::new(promises_len),
            promise_stack: Vec::new(),
            carriers: HashSet::new(),
            carrier_stack: Vec::new(),
            derived_this_bindings: HashSet::new(),
            derived_this_binding_stack: Vec::new(),
            async_functions: ChunkedMarks::new(async_functions_len),
            iterators: ChunkedMarks::new(iterators_len),
            iterator_stack: Vec::new(),
            generators: ChunkedMarks::new(generators_len),
            generator_stack: Vec::new(),
            async_generators: ChunkedMarks::new(async_generators_len),
            async_generator_stack: Vec::new(),
            visited_frames: AddressSet::default(),
            visited_cells: AddressSet::default(),
            deferred_scope_frames: None,
        }
    }

    /// Closure-table ids: `Value::Closure` and the generator/async function
    /// values index the closure table.
    fn closure(&mut self, id: u32) {
        if self.closures.mark(id as usize) {
            self.closure_stack.push(id);
        }
    }

    /// Promise-store handles: `Value::Promise` and the engine tables that
    /// name a promise.
    fn promise(&mut self, handle: u32) {
        if self.promises.mark(handle as usize) {
            self.promise_stack.push(handle);
        }
    }

    /// Iterator-table handles: `Value::Iterator`, the iterator methods bound
    /// to one, and `yield*` delegations.
    fn iterator_handle(&mut self, handle: u32) {
        if self.iterators.mark(handle as usize) {
            self.iterator_stack.push(handle);
        }
    }

    /// Generator-table ids: `Value::Generator` and the generator behind
    /// each async generator.
    fn generator_id(&mut self, id: u32) {
        if self.generators.mark(id as usize) {
            self.generator_stack.push(id);
        }
    }

    /// Async-generator table ids: `Value::AsyncGeneratorObject` and the
    /// running or awaiting async generator.
    fn async_generator(&mut self, id: u32) {
        if self.async_generators.mark(id as usize) {
            self.async_generator_stack.push(id);
        }
    }

    fn delegation(&mut self, delegation: &Option<GeneratorDelegation>) {
        if let Some(delegation) = delegation {
            self.iterator_handle(delegation.iterator);
        }
    }

    fn derived_this_binding(&mut self, id: u64) {
        if self.derived_this_bindings.insert(id) {
            self.derived_this_binding_stack.push(id);
        }
    }

    /// A promise/timer handler handle: a closure id, or (at or above
    /// `PROMISE_REACTION_CALLABLE_BASE`) a key of
    /// `promise_reaction_callables`, which is traced as a root.
    fn handler(&mut self, handle: crate::closure_model::ClosureHandle) {
        if handle.0 < PROMISE_REACTION_CALLABLE_BASE {
            self.closure(handle.0);
        }
    }

    fn is_marked(&self, id: u32) -> bool {
        self.objects.is_marked(id as usize)
    }

    fn object(&mut self, id: ObjectId) {
        if self.objects.mark(id.0 as usize) {
            self.stack.push(id.0);
        }
    }

    #[inline]
    fn tagged_val(&mut self, tv: super::TaggedVal) {
        if tv.is_f64() || tv.is_inline_str() || tv.is_smi() {
            return;
        }
        if let Some(id) = tv.as_object_id() {
            self.object(id);
        } else if let Some(id) = tv
            .as_closure()
            .or_else(|| tv.as_generator_function())
            .or_else(|| tv.as_async_function())
            .or_else(|| tv.as_async_generator_function())
        {
            self.closure(id);
        } else if let Some(handle) = tv.as_promise() {
            self.promise(handle);
        } else if let Some(handle) = tv.as_iterator() {
            self.iterator_handle(handle);
        } else if let Some(id) = tv.as_generator() {
            self.generator_id(id);
        } else if let Some(id) = tv.as_async_generator_object() {
            self.async_generator(id);
        }
    }

    fn value(&mut self, value: &Value) {
        match value {
            Value::Object(id) => self.object(*id),
            Value::BuiltinFunction(builtin) => {
                if let Some(bound) = builtin.bound_object {
                    // A resolve/reject capability binds its promise handle
                    // (`make_promise_capability`); every other kind binds an
                    // object.
                    if matches!(
                        builtin.kind,
                        BuiltinFunctionKind::PromiseResolve | BuiltinFunctionKind::PromiseReject
                    ) {
                        self.promise(bound);
                    } else {
                        self.object(ObjectId(bound));
                    }
                }
                // Iterator methods bind an iterator handle; other kinds use
                // the field as a stream token.
                if let Some(handle) = builtin.iterator_handle
                    && matches!(
                        builtin.kind,
                        BuiltinFunctionKind::IteratorNext | BuiltinFunctionKind::IteratorSelf
                    )
                {
                    self.iterator_handle(handle);
                }
            }
            Value::Accessor { get, set } => {
                if let Some(get) = get {
                    self.value(get);
                }
                if let Some(set) = set {
                    self.value(set);
                }
            }
            Value::Closure(id)
            | Value::GeneratorFunction(id)
            | Value::AsyncFunction(id)
            | Value::AsyncGeneratorFunction(id) => self.closure(*id),
            Value::Promise(handle) => self.promise(*handle),
            Value::Iterator(handle) => self.iterator_handle(*handle),
            Value::Generator(id) => self.generator_id(*id),
            Value::AsyncGeneratorObject(id) => self.async_generator(*id),
            // Async-function objects index a table whose entries are roots.
            Value::Undefined
            | Value::Null
            | Value::Bool(_)
            | Value::Int(_)
            | Value::BigInt(_)
            | Value::Float(_)
            | Value::Str(_)
            | Value::Function(_)
            | Value::AsyncFunctionObject(_)
            | Value::Symbol(_) => {}
        }
    }

    fn js_value(&mut self, value: &JsValue) {
        match value {
            JsValue::Object(handle) => self.object(ObjectId(handle.0)),
            JsValue::Function(id) if *id >= PROMISE_VALUE_CARRIER_BASE => {
                if self.carriers.insert(*id) {
                    self.carrier_stack.push(*id);
                }
            }
            _ => {}
        }
    }

    fn labeled_return(&mut self, completion: &LabeledReturn) {
        self.value(&completion.value);
    }

    fn abrupt(&mut self, completion: &AbruptCompletion) {
        match completion {
            AbruptCompletion::Exception(value, _) => self.value(value),
            AbruptCompletion::Return(completion) => self.labeled_return(completion),
        }
    }

    fn cell(&mut self, cell: &Rc<RefCell<ScopeBindingState>>) {
        if self.visited_cells.insert(Rc::as_ptr(cell) as usize) {
            let state = cell.borrow();
            self.value(&state.value);
        }
    }

    fn binding(&mut self, binding: &ScopeBinding) {
        self.cell(&binding.state);
    }

    fn scope_frame(&mut self, frame: &ScopeFrame) {
        if self
            .visited_frames
            .insert(Rc::as_ptr(&frame.bindings) as usize)
        {
            for binding in frame.bindings.values() {
                self.binding(binding);
            }
        }
    }

    fn scope_frames(&mut self, frames: &[ScopeFrame]) {
        if let Some(deferred) = &mut self.deferred_scope_frames {
            deferred.extend_from_slice(frames);
            return;
        }
        for frame in frames {
            self.scope_frame(frame);
        }
    }

    fn call_frame(&mut self, frame: &CallFrame) {
        let CallFrame {
            return_ip: _,
            return_reg: _,
            register_base: _,
            register_width: _,
            function_index: _,
            this_value,
            this_label: _,
            new_target_value,
            new_target_label: _,
            super_value,
            super_label: _,
            super_home_object,
            construct_this,
            derived_constructor: _,
            this_initialized: _,
            initialize_derived_this_on_return: _,
            class_instance_fields,
            saved_pending_exception,
            saved_pending_exception_label: _,
            saved_pending_return,
            saved_suspended_abrupt_depth: _,
            saved_finally_mode_depth: _,
            saved_scope_depth: _,
            saved_scope_chain,
            scope_inert_virtual_scope_bytes: _,
            async_function_id,
            native_boundary: _,
        } = frame;
        if let Some(id) = async_function_id {
            self.async_functions.mark(*id as usize);
        }
        self.value(this_value);
        self.value(new_target_value);
        self.value(super_value);
        if let Some(home) = super_home_object {
            self.object(*home);
        }
        if let Some(value) = construct_this {
            self.value(value);
        }
        if let Some(fields) = class_instance_fields {
            self.value(fields);
        }
        if let Some(value) = saved_pending_exception {
            self.value(value);
        }
        if let Some(completion) = saved_pending_return {
            self.labeled_return(completion);
        }
        if let Some(frames) = saved_scope_chain {
            self.scope_frames(frames);
        }
    }

    fn finally_frame(&mut self, frame: &FinallyFrame) {
        if let Some(completion) = &frame.completion {
            self.abrupt(completion);
        }
    }

    fn generator_execution(&mut self, execution: &GeneratorExecutionSnapshot) {
        let GeneratorExecutionSnapshot {
            registers,
            register_labels: _,
            register_len: _,
            register_label_len: _,
            register_dirty_end: _,
            registers_value_bytes: _,
            register_labels_bytes: _,
            delegation,
            active_inline_callback_context_label: _,
            pc_label_stack: _,
            call_stack,
            call_stack_derived_this_bindings,
            ip: _,
            register_base: _,
            register_width: _,
            catch_frames: _,
            pending_exception,
            pending_exception_label: _,
            pending_hostcall_result_label: _,
            pending_return,
            suspended_abrupt_completions,
            finally_frames,
            pending_finally_entry: _,
            scope_chain,
            pending_captures: _,
            current_module_specifier: _,
            active_generated_function_artifact: _,
            contained_codegen_grant: _,
        } = execution;
        self.delegation(delegation);
        registers.iter().for_each(|value| self.value(value));
        call_stack.iter().for_each(|frame| self.call_frame(frame));
        call_stack_derived_this_bindings
            .iter()
            .for_each(|&(_, id)| self.derived_this_binding(id));
        if let Some(value) = pending_exception {
            self.value(value);
        }
        if let Some(completion) = pending_return {
            self.labeled_return(completion);
        }
        suspended_abrupt_completions
            .iter()
            .for_each(|completion| self.abrupt(completion));
        finally_frames
            .iter()
            .for_each(|frame| self.finally_frame(frame));
        self.scope_frames(&scope_chain.frames);
    }

    fn module_execution(&mut self, execution: &ModuleExecutionSnapshot) {
        let ModuleExecutionSnapshot {
            accounted_bytes: _,
            registers,
            register_bytes: _,
            generator_delegation,
            register_labels: _,
            register_label_bytes: _,
            register_dirty_end,
            active_inline_callback_context_label: _,
            pc_label_stack: _,
            call_stack,
            call_stack_derived_this_bindings,
            ip: _,
            register_base: _,
            register_width: _,
            catch_frames: _,
            pending_exception,
            pending_exception_label: _,
            pending_hostcall_result_label: _,
            pending_return,
            suspended_abrupt_completions,
            finally_frames,
            pending_finally_entry: _,
            scope_chain,
            pending_captures: _,
            current_module_specifier: _,
            active_generated_function_artifact: _,
        } = execution;
        self.delegation(generator_delegation);
        // A module snapshot parks the caller's whole file, including its
        // cleared spare slots. Only the dirty prefix can carry references.
        // It can extend beyond the current frame (e.g. a returned callee),
        // so the active frame's width is not a substitute for this bound.
        let (dirty, clear) = registers.split_at((*register_dirty_end).min(registers.len()));
        debug_assert!(clear.iter().all(|value| matches!(value, Value::Undefined)));
        dirty.iter().for_each(|value| self.value(value));
        call_stack.iter().for_each(|frame| self.call_frame(frame));
        call_stack_derived_this_bindings
            .iter()
            .for_each(|&(_, id)| self.derived_this_binding(id));
        if let Some(value) = pending_exception {
            self.value(value);
        }
        if let Some(completion) = pending_return {
            self.labeled_return(completion);
        }
        suspended_abrupt_completions
            .iter()
            .for_each(|completion| self.abrupt(completion));
        finally_frames
            .iter()
            .for_each(|frame| self.finally_frame(frame));
        self.scope_frames(&scope_chain.frames);
    }

    fn iterator(&mut self, iterator: &RuntimeIteratorState) {
        match iterator {
            RuntimeIteratorState::ForIn(state) => {
                self.object(state.object_id);
                if let Some(leading) = &state.leading
                    && !state.done
                    && !state.closed
                {
                    for &id in leading.iter() {
                        self.object(id);
                    }
                }
            }
            RuntimeIteratorState::ForOf(state) => {
                let RuntimeForOfState {
                    values,
                    next_index: _,
                    array,
                    typed_array,
                    collection,
                    is_string: _,
                    iterator_receiver,
                    next_method,
                    timers_interval,
                    done: _,
                    closed: _,
                    return_called: _,
                    trace_index: _,
                } = state.as_ref();
                values.iter().for_each(|value| self.value(value));
                // Exhausted and closed native iterators never read their
                // source again. Keeping the iterator alive must not retain the
                // source graph after the iterator has reached that state.
                if let Some(array) = array
                    && !state.done
                    && !state.closed
                {
                    self.value(&array.receiver);
                }
                if let Some(collection) = collection {
                    self.object(collection.collection);
                    self.object(collection.storage);
                }
                if let Some(typed_array) = typed_array {
                    self.object(typed_array.view.buffer);
                    self.object(typed_array.object);
                }
                if let Some(value) = iterator_receiver {
                    self.value(value);
                }
                if let Some(value) = next_method {
                    self.value(value);
                }
                if let Some((_, value)) = timers_interval {
                    self.value(value);
                }
            }
        }
    }

    fn generator(&mut self, generator: &GeneratorObject) {
        let GeneratorObject {
            owner_module: _,
            invocation,
            execution,
            resume_dst: _,
            phase: _,
            prototype,
        } = generator;
        if let Some(prototype) = prototype {
            self.object(*prototype);
        }
        if let Some(invocation) = invocation {
            invocation
                .arguments
                .iter()
                .for_each(|value| self.value(value));
            self.value(&invocation.this_value);
            if let Some(closure) = invocation.closure_index {
                self.closure(closure);
            }
        }
        if let Some(execution) = execution {
            self.generator_execution(execution);
        }
    }

    fn writable_callback(&mut self, record: &WritableCallbackRecord) {
        let WritableCallbackRecord {
            value,
            label: _,
            module_specifier: _,
        } = record;
        self.value(value);
    }

    /// A live Writable's guest values: its write/final callbacks, queued
    /// chunks and their callbacks, end callbacks and terminal error.
    fn writable_state(&mut self, state: &WritableState) {
        let WritableState {
            flavor: _,
            object_mode: _,
            high_water_mark: _,
            write_callback,
            final_callback,
            writes,
            buffered_length: _,
            need_drain: _,
            cork_depth: _,
            end_requested: _,
            destroy_requested: _,
            end_callbacks,
            end_callback_batch_remaining: _,
            finished_end_callback_batch_remaining: _,
            final_status: _,
            prefinish_emitted: _,
            finished: _,
            terminal_error,
            terminal_error_origin: _,
            terminal_error_emitted: _,
            tick_phase: _,
            tick_sequence: _,
            deferred_final_tick_sequence: _,
            inside_write_invocation: _,
            lifecycle_label: _,
        } = state;
        write_callback
            .iter()
            .chain(final_callback.iter())
            .for_each(|value| self.value(value));
        // The other WritableWriteQueue fields are byte counts.
        let WritableWriteQueue {
            completed, ready, ..
        } = writes;
        for record in completed.iter().chain(ready.iter()) {
            let WritableWriteRecord {
                value,
                label: _,
                units: _,
                callback,
                status: _,
                completion_failed: _,
            } = record;
            self.value(value);
            if let Some(callback) = callback {
                self.writable_callback(callback);
            }
        }
        for record in end_callbacks {
            let WritableEndCallbackRecord {
                callback,
                registered_after_end: _,
            } = record;
            self.writable_callback(callback);
        }
        if let Some((value, _)) = terminal_error {
            self.value(value);
        }
    }

    fn writable_terminal_state(&mut self, state: &WritableTerminalState) {
        let WritableTerminalState {
            object_mode: _,
            high_water_mark: _,
            end_requested: _,
            finished: _,
            buffered_length: _,
            cork_depth: _,
            accepts_late_end_callback: _,
            callbacks,
            tick_sequence: _,
            lifecycle_label: _,
        } = state;
        for record in callbacks {
            let WritableTerminalCallbackRecord { callback, error: _ } = record;
            self.writable_callback(callback);
        }
    }

    /// A live Readable's source, read callback, buffered chunks, destroy
    /// error and toArray waiter.
    fn readable_from_state(&mut self, state: &ReadableFromState) {
        let ReadableFromState {
            source,
            iterator_is_async: _,
            push_only: _,
            object_mode: _,
            high_water_mark: _,
            read_callback,
            buffer,
            buffered_length: _,
            eof_requested: _,
            data_readable_pending: _,
            eof_readable_pending: _,
            read_callback_active: _,
            decode_utf8: _,
            utf8_pending: _,
            destroy_requested: _,
            destroy_error,
            next_index: _,
            phase: _,
            flowing: _,
            paused: _,
            nonflowing_read_consumed: _,
            lifecycle_label: _,
            to_array_waiter,
        } = state;
        self.value(source);
        read_callback
            .iter()
            .chain(destroy_error.iter())
            .for_each(|value| self.value(value));
        for chunk in buffer {
            let ReadableBufferedChunk {
                value,
                label: _,
                units: _,
            } = chunk;
            self.value(value);
        }
        if let Some(ReadableToArrayWaiter {
            promise,
            result,
            error,
            label: _,
            awaiting: _,
        }) = to_array_waiter
        {
            self.promise(promise.0);
            self.object(*result);
            if let Some(error) = error {
                self.value(error);
            }
        }
    }

    fn stream_pipeline(&mut self, state: &StreamPipelineState) {
        let StreamPipelineState {
            stages,
            pending_close,
            completion,
            registration_label: _,
            first_error,
            phase: _,
        } = state;
        stages
            .iter()
            .chain(pending_close.iter())
            .for_each(|id| self.object(*id));
        match completion {
            StreamPipelineCompletion::Callback(value) => self.value(value),
            StreamPipelineCompletion::Promise(promise) => self.promise(promise.0),
        }
        if let Some((value, _)) = first_error {
            self.value(value);
        }
    }

    fn async_function(&mut self, function: &AsyncFunctionObject) {
        let AsyncFunctionObject {
            owner_module: _,
            isolated_execution,
            function_index: _,
            closure_index,
            saved_ip: _,
            saved_registers,
            saved_register_labels: _,
            saved_register_base: _,
            phase,
            result_promise,
        } = function;
        // A running or suspended async function still settles its result
        // promise; a completed one never reads it again.
        if !matches!(phase, AsyncFunctionPhase::Completed) {
            self.promise(*result_promise);
        }
        if let Some(execution) = isolated_execution {
            self.generator_execution(execution);
        }
        if let Some(closure) = closure_index {
            self.closure(*closure);
        }
        saved_registers.iter().for_each(|value| self.value(value));
    }

    fn combinator(&mut self, state: &PromiseCombinatorState) {
        self.promise(state.result_promise().0);
        match state {
            PromiseCombinatorState::All(tracker, _) => {
                tracker
                    .values
                    .values()
                    .for_each(|value| self.js_value(value));
            }
            PromiseCombinatorState::AllSettled(tracker, _) => {
                tracker
                    .outcomes
                    .values()
                    .for_each(|outcome| self.js_value(&outcome.value));
            }
            PromiseCombinatorState::Race(_) => {}
            PromiseCombinatorState::Any(tracker, _) => {
                tracker
                    .errors
                    .values()
                    .for_each(|value| self.js_value(value));
            }
        }
    }
}

impl InterpreterCore {
    /// Collector totals for this interpreter.
    pub fn gc_stats(&self) -> GcStats {
        self.gc.stats
    }

    /// Diagnostic stress mode: when `Some(n)`, collect at every `n`th safe
    /// point regardless of heap pressure. Used by the root-coverage
    /// differential (a missed root changes the program's output).
    pub fn set_gc_stress_interval(&mut self, interval: Option<u64>) {
        self.gc.stress_interval = interval.filter(|n| *n > 0);
        self.gc.stress_safe_points = 0;
    }

    /// Enter a run loop (tracks the depth that `safe_depth` refers to).
    pub(super) fn gc_enter_run_loop(&mut self) {
        self.gc.run_loop_depth = self.gc.run_loop_depth.saturating_add(1);
        self.gc.builtin_depth_stack.push(self.gc.builtin_depth);
        self.gc.builtin_depth = 0;
    }

    pub(super) fn gc_exit_run_loop(&mut self) {
        self.gc.run_loop_depth = self.gc.run_loop_depth.saturating_sub(1);
        self.gc.builtin_depth = self.gc.builtin_depth_stack.pop().unwrap_or(0);
    }

    /// A builtin dispatch begins in the current run loop (bd-9vouw.77).
    pub(super) fn gc_enter_builtin(&mut self) {
        self.gc.builtin_depth = self.gc.builtin_depth.saturating_add(1);
    }

    pub(super) fn gc_exit_builtin(&mut self) {
        self.gc.builtin_depth = self.gc.builtin_depth.saturating_sub(1);
    }

    /// Allow collection in the next run loop entered (the top-level script's
    /// own loop). Returns the previous setting for `gc_restore_safe_depth`.
    pub(super) fn gc_arm_top_level(&mut self) -> Option<u32> {
        self.gc_reset_triggers();
        self.gc
            .safe_depth
            .replace(self.gc.run_loop_depth.saturating_add(1))
    }

    pub(super) fn gc_restore_safe_depth(&mut self, previous: Option<u32>) {
        self.gc.safe_depth = previous;
        self.gc.pinned.clear();
        self.gc.pinned_derived_this_bindings.clear();
    }

    /// Allow collection between event-loop jobs, pinning the values the
    /// caller holds until `gc_disarm_event_loop`.
    pub(super) fn gc_arm_event_loop(&mut self, pinned: Option<Value>) {
        self.gc.event_loop_armed = true;
        self.gc.pinned_values = pinned.into_iter().collect();
    }

    pub(super) fn gc_disarm_event_loop(&mut self) {
        self.gc.event_loop_armed = false;
        self.gc.pinned_values.clear();
    }

    /// Keep a value the host holds between event-loop jobs.
    pub(super) fn gc_pin_event_loop_value(&mut self, value: Value) {
        self.gc.pinned_values.push(value);
    }

    pub(super) fn gc_unpin_event_loop_value(&mut self) {
        self.gc.pinned_values.pop();
    }

    /// A nested run loop can collect while its caller's context is suspended.
    /// Pin the old frame even on equal IDs: guest enterWith can replace it.
    pub(super) fn enter_job_frame(&mut self, frame: Option<u32>) -> Option<u32> {
        let previous = std::mem::replace(&mut self.event_loop.microtasks.async_frame, frame);
        if let Some(id) = previous {
            self.gc.pinned_values.push(Value::Object(ObjectId(id)));
        }
        previous
    }

    pub(super) fn leave_job_frame(&mut self, previous: Option<u32>) {
        self.event_loop.microtasks.async_frame = previous;
        if previous.is_some() {
            let pinned = self.gc.pinned_values.pop();
            debug_assert_eq!(pinned, previous.map(|id| Value::Object(ObjectId(id))));
        }
    }

    /// Safe point between event-loop jobs (turns, microtasks, nextTick
    /// callbacks). Valid only with no run loop active: every job's state is
    /// then in interpreter tables, and the drivers hold only counters.
    pub(super) fn gc_event_loop_safe_point(&mut self) {
        if self.gc.event_loop_armed
            && self.gc.run_loop_depth == 0
            && (self.heap.live_len() >= self.gc.trigger_objects
                || self.estimated_memory_bytes >= self.gc.trigger_bytes
                || self.gc.stress_interval.is_some())
        {
            self.gc_safe_point();
        }
    }

    /// Whether the event loop is between jobs after the script, with no run
    /// loop active: a job dispatched now is held only by its queue entry.
    pub(super) fn gc_in_event_loop_phase(&self) -> bool {
        self.gc.event_loop_armed && self.gc.run_loop_depth == 0
    }

    /// Whether the code running now is at a safe point context: the armed run
    /// loop itself, or the event loop between jobs.
    fn gc_context_is_safe(&self) -> bool {
        self.gc.safe_depth == Some(self.gc.run_loop_depth)
            || (self.gc.event_loop_armed && self.gc.run_loop_depth == 0)
    }

    /// Arm the next run loop entered for collection while the current one is
    /// suspended in a Rust frame (bd-9vouw.77). `pins` is everything that
    /// frame and its callers hold outside interpreter state; it stays rooted
    /// until `gc_disarm_nested`. Returns `None`, arming nothing, unless the
    /// current context is itself safe: a caller that is not at a safe point
    /// may hold unpinned values of its own.
    pub(super) fn gc_arm_nested(&mut self, pins: &[GcPin<'_>]) -> Option<NestedGcArm> {
        // A builtin dispatched from inside another builtin's Rust frame may
        // not arm: the outer builtin's locals are pinned by nobody.
        if !self.gc_context_is_safe() || self.gc.builtin_depth > 1 {
            return None;
        }
        // A pinned value is kept as it is: a collection marks it with
        // GcMarker::value, which marks what marking it now would. Only an
        // execution needs a marker here, to gather its values and defer its
        // scope frames. Every callback built one (seven mark tables, and a
        // zeroed chunk for each table a pin lands in) and dropped it
        // (bd-9vouw.504).
        let mut values = Vec::with_capacity(pins.len());
        let mut marker: Option<GcMarker> = None;
        let mut async_functions_from: Option<usize> = None;
        for pin in pins {
            match pin {
                GcPin::Value(value) => values.push((*value).clone()),
                GcPin::AsyncFunctionsFrom(id) => {
                    async_functions_from =
                        Some(async_functions_from.map_or(*id, |from| from.min(*id)));
                }
                GcPin::ModuleExecution(execution) => marker
                    .get_or_insert_with(|| self.gc_new_deferring_marker())
                    .module_execution(execution),
                GcPin::GeneratorExecution(execution) => marker
                    .get_or_insert_with(|| self.gc_new_deferring_marker())
                    .generator_execution(execution),
            }
        }
        let mut scope_frames = Vec::new();
        let mut derived_this_bindings = Vec::new();
        if let Some(mut marker) = marker {
            scope_frames = marker.deferred_scope_frames.take().unwrap_or_default();
            derived_this_bindings = marker.derived_this_binding_stack.clone();
            values.extend(Self::gc_marked_values(&marker));
        }
        Some(self.gc_arm_nested_pins(NestedPins {
            values,
            scope_frames,
            derived_this_bindings,
            async_functions_from,
        }))
    }

    /// `gc_arm_nested` when every pin is a value (a callback's held values,
    /// callee, receiver and arguments): the values are kept as they come,
    /// without a `GcPin` list built only to be read back (bd-9vouw.503).
    pub(super) fn gc_arm_nested_values<'v>(
        &mut self,
        values: impl Iterator<Item = &'v Value>,
    ) -> Option<NestedGcArm> {
        if !self.gc_context_is_safe() || self.gc.builtin_depth > 1 {
            return None;
        }
        Some(self.gc_arm_nested_pins(NestedPins {
            values: values.cloned().collect(),
            scope_frames: Vec::new(),
            derived_this_bindings: Vec::new(),
            async_functions_from: None,
        }))
    }

    fn gc_arm_nested_pins(&mut self, pins: NestedPins) -> NestedGcArm {
        self.gc.nested_pins.push(pins);
        let previous = self
            .gc
            .safe_depth
            .replace(self.gc.run_loop_depth.saturating_add(1));
        NestedGcArm { previous }
    }

    /// Undo `gc_arm_nested` once the armed loop has returned.
    pub(super) fn gc_disarm_nested(&mut self, arm: Option<NestedGcArm>) {
        if let Some(NestedGcArm { previous }) = arm {
            self.gc.safe_depth = previous;
            self.gc.nested_pins.pop();
        }
    }

    /// A marker that keeps the scope frames it meets instead of marking
    /// their bindings (`NestedPins::scope_frames`).
    fn gc_new_deferring_marker(&self) -> GcMarker {
        let mut marker = self.gc_new_marker();
        marker.deferred_scope_frames = Some(Vec::new());
        marker
    }

    fn gc_new_marker(&self) -> GcMarker {
        GcMarker::new(
            self.heap.len(),
            self.closures.len(),
            self.promise_store.slot_count(),
            self.async_functions.len(),
            self.iterators.len(),
            self.generators.len(),
            self.async_generators.len(),
        )
    }

    /// The values a marker marked directly, before draining: roots that pin
    /// everything reachable from them.
    fn gc_marked_values(marker: &GcMarker) -> Vec<Value> {
        marker
            .stack
            .iter()
            .map(|id| Value::Object(ObjectId(*id)))
            .chain(marker.closure_stack.iter().map(|id| Value::Closure(*id)))
            .chain(marker.promise_stack.iter().map(|id| Value::Promise(*id)))
            .chain(marker.iterator_stack.iter().map(|id| Value::Iterator(*id)))
            .chain(
                marker
                    .generator_stack
                    .iter()
                    .map(|id| Value::Generator(*id)),
            )
            .chain(
                marker
                    .async_generator_stack
                    .iter()
                    .map(|id| Value::AsyncGeneratorObject(*id)),
            )
            .collect()
    }

    /// Mark the next `evaluate_cjs_ir3` as the top-level CommonJS entry.
    pub(super) fn gc_set_cjs_entry_pending(&mut self, pending: bool) {
        self.gc.cjs_entry_pending = pending;
    }

    /// Arm collection for the top-level CommonJS entry's run loop. The saved
    /// caller execution stays in a Rust local across that loop, so every
    /// object it references is pinned as a root. Returns the previous safe
    /// depth for `gc_restore_safe_depth`, or `None` when this evaluation is
    /// not the top-level entry.
    pub(super) fn gc_arm_cjs_entry(
        &mut self,
        caller: &ModuleExecutionSnapshot,
    ) -> Option<Option<u32>> {
        if !std::mem::take(&mut self.gc.cjs_entry_pending) {
            return None;
        }
        let mut marker = self.gc_new_marker();
        marker.module_execution(caller);
        let pinned = Self::gc_marked_values(&marker);
        let pinned_derived_this_bindings = marker.derived_this_binding_stack;
        let previous = self.gc_arm_top_level();
        self.gc.pinned = pinned;
        self.gc.pinned_derived_this_bindings = pinned_derived_this_bindings;
        Some(previous)
    }

    /// Adaptive GC nursery floor for large configured budgets: triggers early
    /// reclamation of short-lived object churn (32k objects) so empty heap
    /// chunks return to the allocator for cache-warm page reuse instead of
    /// faulting hundreds of megabytes before the first collection, while
    /// keeping the byte floor at 64 MiB so large single-array workloads do not
    /// trigger spurious full-heap traces and preserving the exact budget-derived
    /// ceiling for smaller test/sandbox budgets.
    const ADAPTIVE_GC_FLOOR_OBJECTS: usize = 32_768;
    const ADAPTIVE_GC_FLOOR_BYTES: u64 = 64 * 1024 * 1024;

    pub(super) fn gc_reset_triggers(&mut self) {
        let max_objects = self.config.max_heap_objects as usize;
        let budget_objects = (max_objects / 4).saturating_mul(3).max(1);
        self.gc.trigger_objects = budget_objects.min(Self::ADAPTIVE_GC_FLOOR_OBJECTS);
        let budget_bytes = (self.config.max_total_memory_bytes / 4)
            .saturating_mul(3)
            .max(1);
        self.gc.trigger_bytes = budget_bytes.min(Self::ADAPTIVE_GC_FLOOR_BYTES);
    }

    /// Checked at the top of every dispatch-loop iteration.
    #[inline]
    pub(super) fn fast_quantum_gc_params(&self) -> (bool, bool, usize, u64) {
        (
            self.gc.stress_interval.is_none(),
            self.gc.safe_depth == Some(self.gc.run_loop_depth),
            self.gc.trigger_objects,
            self.gc.trigger_bytes,
        )
    }

    pub(super) fn gc_safe_point_due(&self) -> bool {
        self.gc.safe_depth == Some(self.gc.run_loop_depth)
            && (self.heap.live_len() >= self.gc.trigger_objects
                || self.estimated_memory_bytes >= self.gc.trigger_bytes
                || self.gc.stress_interval.is_some())
    }

    /// Collect at a safe point if a threshold (or stress mode) says so.
    pub(super) fn gc_safe_point(&mut self) {
        if let Some(interval) = self.gc.stress_interval {
            let under_pressure = self.heap.live_len() >= self.gc.trigger_objects
                || self.estimated_memory_bytes >= self.gc.trigger_bytes;
            self.gc.stress_safe_points = self.gc.stress_safe_points.wrapping_add(1);
            if !under_pressure && !self.gc.stress_safe_points.is_multiple_of(interval) {
                return;
            }
        }
        // Time only admitted collections. Keep the clock out of replay and
        // include teardown of the mark/sweep scratch state in the pause.
        let start = self
            .profiling_data
            .as_ref()
            .and_then(|p| p.start_gc_cycle());
        self.collect_garbage();
        if let (Some(start), Some(profiler)) = (start, &mut self.profiling_data) {
            profiler.record_gc_cycle(start.elapsed());
        }
    }

    /// One stop-the-world mark-sweep over the heap.
    fn collect_garbage(&mut self) {
        let mut marker = GcMarker::new(
            self.heap.len(),
            self.closures.len(),
            self.promise_store.slot_count(),
            self.async_functions.len(),
            self.iterators.len(),
            self.generators.len(),
            self.async_generators.len(),
        );
        marker.visited_frames.reserve(self.gc.last_visited_frames);
        marker.visited_cells.reserve(self.gc.last_visited_cells);
        self.gc_mark_roots(&mut marker);
        self.gc_drain(&mut marker);
        self.gc_mark_ephemerons(&mut marker);
        self.gc.last_visited_frames = marker.visited_frames.len();
        self.gc.last_visited_cells = marker.visited_cells.len();

        #[cfg(debug_assertions)]
        let drift_before = self
            .estimated_memory_bytes
            .wrapping_sub(self.recompute_base_estimated_memory_bytes());

        let live_before = self.heap.live_len();
        let bytes_before = self.estimated_memory_bytes;
        let mut reclaimed_objects = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut released_register_bytes = 0u64;
        // Dead popped callee register frames above the active call-stack window
        // are not GC roots (see `gc_mark_roots`); scrub them during collection
        // so reclaimed handles cannot dangle in unused register slots and any
        // dead inline strings/labels release their memory immediately.
        #[cfg(test)]
        let drop_execution_roots = self.gc.drop_execution_roots;
        #[cfg(not(test))]
        let drop_execution_roots = false;
        if !drop_execution_roots {
            let active_end = self.gc_active_register_end();
            let clear_end = self.register_dirty_end.min(self.registers.len());
            if active_end < clear_end {
                let has_dirty_value = self.registers[active_end..clear_end]
                    .iter()
                    .any(|value| !matches!(value, Value::Undefined));
                let released_value_bytes = if has_dirty_value {
                    let released = self.registers[active_end..clear_end]
                        .iter()
                        .fold(0u64, |total, value| {
                            total.saturating_add(Self::estimate_value_bytes(value))
                        });
                    self.mutate_registers_by_bytes(released, 0, |registers| {
                        for register in &mut registers[active_end..clear_end] {
                            if !matches!(register, Value::Undefined) {
                                *register = Value::Undefined;
                            }
                        }
                    });
                    released
                } else {
                    0
                };
                let label_end = clear_end.min(self.register_labels.len());
                let released_label_bytes =
                    if !self.all_register_labels_public && active_end < label_end {
                        let released = self
                            .register_labels
                            .clear_range_returning_released_bytes(active_end..label_end);
                        if released > 0 {
                            self.adjust_register_labels_bytes(released, 0);
                        }
                        if self.register_labels.is_all_public() {
                            self.all_register_labels_public = true;
                        }
                        released
                    } else {
                        0
                    };
                let total_released = released_value_bytes.saturating_add(released_label_bytes);
                self.estimated_memory_bytes =
                    self.estimated_memory_bytes.saturating_sub(total_released);
                released_register_bytes = total_released;
                self.register_dirty_end = active_end;
            }
        }
        // Parameter maps are strong only from their arguments object. A
        // captured parameter cell must not keep a dead arguments object alive
        // through the weak reverse alias; release that alias before sweeping.
        let dead_arguments = self
            .mapped_argument_bindings
            .keys()
            .copied()
            .filter(|object| !marker.objects.is_marked(object.0 as usize))
            .collect::<Vec<_>>();
        let before_arguments = self.estimated_memory_bytes;
        for object in dead_arguments {
            self.disconnect_all_mapped_arguments(object);
        }
        let released_arguments = before_arguments.saturating_sub(self.estimated_memory_bytes);
        let mut swept_heap_bytes = 0u64;
        self.mutate_heap(|heap| {
            // The marker is complete (including ephemerons). Never add
            // roots for JSON. Logical IDs of surviving slots stay fixed
            // even if the sweep packs a chunk's physical rows.
            let json = heap.take_marked_json_reuse(|slots| marker.objects.covers(slots));
            heap.sweep_chunks(
                |chunk| marker.objects.fully_marked(chunk),
                |index| marker.objects.is_marked(index),
                |_object, exact_bytes| {
                    reclaimed_objects += 1;
                    swept_heap_bytes = swept_heap_bytes.saturating_add(exact_bytes);
                },
            );
            *heap.json_reuse.get_mut() = json;
        });
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(swept_heap_bytes);
        reclaimed_bytes = reclaimed_bytes
            .saturating_add(released_register_bytes)
            .saturating_add(swept_heap_bytes)
            .saturating_add(released_arguments);

        // A private backing is an edge from its carrier, not a permanent
        // realm root. Remove its registry key when either endpoint dies.
        // A separately retained prototype can outlive its closure after its
        // `constructor` was deleted; it must not leave a stale registry key
        // once that closure's provenance is released below.
        let dead_prototypes = self
            .function_prototypes
            .iter()
            .filter(|((owner, id), object)| {
                !marker.objects.is_marked(object.0 as usize)
                    || self
                        .gc_prototype_carrier(owner, *id)
                        .is_some_and(|carrier| !carrier.is_marked(&marker, *id))
            })
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();
        if !dead_prototypes.is_empty() {
            self.mutate_function_prototypes(|prototypes| {
                for key in dead_prototypes {
                    prototypes.remove(&key);
                }
            });
        }

        // Mutation labels of reclaimed objects can never be read again, but
        // they stay charged against the memory budget until purged.
        let heap = &self.heap;
        let mut released_label_bytes = 0u64;
        self.object_mutation_labels.retain(|id, label| {
            let live = !heap.is_reclaimed(id.0 as usize);
            if !live {
                released_label_bytes = released_label_bytes
                    .saturating_add(Self::estimate_object_mutation_label_entry_bytes(label));
            }
            live
        });
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(released_label_bytes);
        reclaimed_bytes = reclaimed_bytes.saturating_add(released_label_bytes);

        // The state of reclaimed URL and URLSearchParams objects can never be
        // read again (bd-9vouw.163): drop it with its charge.
        let mut released_state_bytes = 0u64;
        self.url_objects.retain(|id, state| {
            let live = !heap.is_reclaimed(id.0 as usize);
            if !live {
                released_state_bytes =
                    released_state_bytes.saturating_add(Self::estimate_url_state_bytes(state));
            }
            live
        });
        self.url_search_params.retain(|id, state| {
            let live = !heap.is_reclaimed(id.0 as usize);
            if !live {
                released_state_bytes = released_state_bytes
                    .saturating_add(Self::estimate_url_search_params_state_bytes(state));
            }
            live
        });
        // Reclaimed crypto owners release their zeroizing native state too.
        // Web Crypto metadata is traced only through a live owner below.
        self.crypto_objects.retain(|id, state| {
            let live = !heap.is_reclaimed(id.0 as usize);
            if !live {
                released_state_bytes = released_state_bytes
                    .saturating_add(Self::estimate_crypto_object_state_bytes(state));
            }
            live
        });
        self.zlib_streams.retain(|id, stream| {
            let live = !heap.is_reclaimed(id.0 as usize);
            if !live {
                released_state_bytes = released_state_bytes.saturating_add(stream.memory_bytes());
            }
            live
        });
        // A reclaimed stream's terminal state had nothing pending (pending
        // ones are roots, bd-9vouw.164).
        self.writable_terminal_states.retain(|id, state| {
            let live = !heap.is_reclaimed(id.0 as usize);
            if !live {
                released_state_bytes = released_state_bytes
                    .saturating_add(Self::estimate_writable_terminal_state_bytes(state));
            }
            live
        });
        self.readable_terminal_states.retain(|id, state| {
            let live = !heap.is_reclaimed(id.0 as usize);
            if !live {
                released_state_bytes = released_state_bytes
                    .saturating_add(Self::estimate_readable_terminal_state_bytes(state));
            }
            live
        });
        released_state_bytes = released_state_bytes.saturating_add(self.gc_sweep_network_state());
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(released_state_bytes);
        reclaimed_bytes = reclaimed_bytes.saturating_add(released_state_bytes);

        // The write-barrier remembered set records objects written since the
        // last collection. A full collection leaves no younger generation, so
        // it restarts empty, as its contract states; nothing else clears it.
        self.gc_remembered_set.clear();

        // Closures: release unreachable captured environments and the
        // per-closure side-table entries, which no live value can reach
        // again. The closure, cold-cell and scope components move together,
        // so charge the exact difference of the recomputed estimate.
        let dead_closures = self
            .closures
            .live_indices()
            .filter(|index| !marker.closures.is_marked(*index))
            .collect::<Vec<_>>();
        let mut reclaimed_closures = 0u64;
        if !dead_closures.is_empty() {
            let before = self.recompute_base_estimated_memory_bytes();
            for index in dead_closures {
                if self.closures.reclaim(index) {
                    reclaimed_closures += 1;
                }
                let id = index as u32;
                self.closure_method_metadata.remove(&id);
                self.closure_lexical_super_metadata.remove(&id);
                self.arrow_lexical_this.remove(&id);
                self.arrow_derived_this.remove(&id);
                self.closure_module_origins.remove(&id);
                self.closure_generated_function_artifacts.remove(&id);
            }
            let released = before.saturating_sub(self.recompute_base_estimated_memory_bytes());
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
            reclaimed_bytes = reclaimed_bytes.saturating_add(released);
        }

        if !self.derived_this_bindings.is_empty() {
            let before = self.derived_this_bindings_memory_bytes();
            self.derived_this_bindings
                .retain(|id, _| marker.derived_this_bindings.contains(id));
            let released = before.saturating_sub(self.derived_this_bindings_memory_bytes());
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
            reclaimed_bytes = reclaimed_bytes.saturating_add(released);
        }

        // Generators nothing names can never be resumed: release their
        // retained invocation and suspended execution.
        let dead_generators = self
            .generators
            .iter_live()
            .filter(|(id, _)| !marker.generators.is_marked(*id))
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        let mut reclaimed_generators = 0u64;
        if !dead_generators.is_empty() {
            let before = self.recompute_base_estimated_memory_bytes();
            for id in dead_generators {
                if let Some(mut generator) = self.generators.reclaim(id) {
                    self.closures
                        .replace_activation(&mut generator.execution, None);
                    reclaimed_generators += 1;
                }
            }
            let released = before.saturating_sub(self.recompute_base_estimated_memory_bytes());
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
            reclaimed_bytes = reclaimed_bytes.saturating_add(released);
        }

        // Async generators nothing names that neither run, await nor hold
        // requests can never be resumed again.
        let dead_async_generators = self
            .async_generators
            .iter_live()
            .filter(|(id, _)| !marker.async_generators.is_marked(*id))
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        let mut reclaimed_async_generators = 0u64;
        if !dead_async_generators.is_empty() {
            let before = self.recompute_base_estimated_memory_bytes();
            for id in dead_async_generators {
                if self.async_generators.reclaim(id).is_some() {
                    reclaimed_async_generators += 1;
                }
            }
            let released = before.saturating_sub(self.recompute_base_estimated_memory_bytes());
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
            reclaimed_bytes = reclaimed_bytes.saturating_add(released);
        }

        // Iterators nothing names: their state (source array, captured
        // values, next method) is released.
        let dead_iterators = self
            .iterators
            .iter_live()
            .filter(|(id, _)| !marker.iterators.is_marked(*id))
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        let mut reclaimed_iterators = 0u64;
        if !dead_iterators.is_empty() {
            let before = self.recompute_base_estimated_memory_bytes();
            for id in dead_iterators {
                if let Some(iterator) = self.iterators.reclaim(id) {
                    self.forget_for_in_iterator(id, &iterator);
                    reclaimed_iterators += 1;
                }
            }
            let released = before.saturating_sub(self.recompute_base_estimated_memory_bytes());
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
            reclaimed_bytes = reclaimed_bytes.saturating_add(released);
        }

        // Completed async-function records no frame or continuation names:
        // nothing resumes or settles through them again.
        let dead_async_functions = self
            .async_functions
            .iter_live()
            .filter(|(id, function)| {
                matches!(function.phase, AsyncFunctionPhase::Completed)
                    && !marker.async_functions.is_marked(*id)
            })
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        let mut reclaimed_async_functions = 0u64;
        if !dead_async_functions.is_empty() {
            let before = self.recompute_base_estimated_memory_bytes();
            for id in dead_async_functions {
                if let Some(mut function) = self.async_functions.reclaim(id) {
                    self.closures
                        .replace_activation(&mut function.isolated_execution, None);
                    reclaimed_async_functions += 1;
                }
            }
            let released = before.saturating_sub(self.recompute_base_estimated_memory_bytes());
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
            reclaimed_bytes = reclaimed_bytes.saturating_add(released);
        }

        // Promise-value carriers no traced value names.
        let marked_carriers = std::mem::take(&mut marker.carriers);
        let mut released_carrier_bytes = 0u64;
        self.promise_value_carriers.retain(|id, value| {
            let live = marked_carriers.contains(id);
            if !live {
                released_carrier_bytes = released_carrier_bytes
                    .saturating_add(Self::estimate_promise_value_carrier_bytes(value));
            }
            live
        });
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(released_carrier_bytes);
        reclaimed_bytes = reclaimed_bytes.saturating_add(released_carrier_bytes);

        // Settled promises nothing reachable names: vacate their records
        // (values and reactions). Pending promises are roots.
        let before = self.promise_runtime_memory_bytes();
        let reclaimed_promises = self
            .promise_store
            .reclaim_settled(|handle| marker.promises.is_marked(handle.0 as usize));
        let released = before.saturating_sub(self.promise_runtime_memory_bytes());
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
        reclaimed_bytes = reclaimed_bytes.saturating_add(released);

        // Drain the running totals' dirty lists. They name every entry
        // borrowed mutably since the last re-derivation, and a loop that
        // never re-derives (no closure, promise or iterator to reclaim) grew
        // them by one id per object it wrote after allocating.
        self.heap.estimated_bytes();
        self.async_functions.estimated_bytes();
        self.iterators.estimated_bytes();
        self.generators.estimated_bytes();
        self.async_generators.estimated_bytes();

        #[cfg(debug_assertions)]
        debug_assert_eq!(
            self.estimated_memory_bytes
                .wrapping_sub(self.recompute_base_estimated_memory_bytes()),
            drift_before,
            "collection changed memory-accounting drift"
        );

        let stats = &mut self.gc.stats;
        stats.collections = stats.collections.saturating_add(1);
        stats.reclaimed_objects = stats.reclaimed_objects.saturating_add(reclaimed_objects);
        stats.reclaimed_bytes = stats.reclaimed_bytes.saturating_add(reclaimed_bytes);
        stats.reclaimed_closures = stats.reclaimed_closures.saturating_add(reclaimed_closures);
        stats.reclaimed_promises = stats.reclaimed_promises.saturating_add(reclaimed_promises);
        stats.reclaimed_async_functions = stats
            .reclaimed_async_functions
            .saturating_add(reclaimed_async_functions);
        stats.reclaimed_iterators = stats
            .reclaimed_iterators
            .saturating_add(reclaimed_iterators);
        stats.reclaimed_generators = stats
            .reclaimed_generators
            .saturating_add(reclaimed_generators);
        stats.reclaimed_async_generators = stats
            .reclaimed_async_generators
            .saturating_add(reclaimed_async_generators);

        // Survival-rate-adaptive next trigger:
        // - When a collection reclaims at least half of the heap (short-lived
        //   nursery churn), keep the next trigger at `2x live` floored at the
        //   cache-warm adaptive threshold so empty chunks recycle cleanly.
        // - When more than half of the heap survives (growing retained graph),
        //   back off immediately to halfway to the hard budget so non-generational
        //   stop-the-world traces do not repeatedly scan a large live set.
        //   If the workload later enters a high-churn phase, the next collection
        //   will reclaim >= 50% and automatically return to nursery cadence.
        let max_objects = self.config.max_heap_objects as usize;
        let live = self.heap.live_len();
        let budget_next_objects =
            live.saturating_add((max_objects.saturating_sub(live) / 2).max(1));
        self.gc.trigger_objects = if live.saturating_mul(2) <= live_before {
            live.saturating_mul(2)
                .max(Self::ADAPTIVE_GC_FLOOR_OBJECTS)
                .min(budget_next_objects)
        } else {
            budget_next_objects
        };
        let max_bytes = self.config.max_total_memory_bytes;
        let bytes = self.estimated_memory_bytes;
        let budget_next_bytes = bytes.saturating_add((max_bytes.saturating_sub(bytes) / 2).max(1));
        self.gc.trigger_bytes = if bytes.saturating_mul(2) <= bytes_before {
            bytes
                .saturating_mul(2)
                .max(Self::ADAPTIVE_GC_FLOOR_BYTES)
                .min(budget_next_bytes)
        } else {
            budget_next_bytes
        };
    }

    fn gc_drain(&self, marker: &mut GcMarker) {
        self.gc_drain_with_objects(marker, |_, _| {});
    }

    /// Visit each newly marked object as every kind of value queue drains.
    /// Conditional edges may enqueue more work; no recursion is needed.
    /// The ordinary root walk specializes this with a no-op visitor.
    fn gc_drain_with_objects(
        &self,
        marker: &mut GcMarker,
        mut visit_object: impl FnMut(&mut GcMarker, u32),
    ) {
        // The side tables cannot change during this shared borrow. Pure
        // JavaScript heaps need no network ownership probes on each object.
        let trace_network = self.gc_has_network_object_edges();
        loop {
            if let Some(closure) = marker.closure_stack.pop() {
                self.gc_trace_closure(marker, closure);
                continue;
            }
            if let Some(generator) = marker.generator_stack.pop() {
                self.gc_trace_prototype_backing(
                    marker,
                    Self::exotic_object_own_property_owners()[1],
                    generator,
                );
                if let Some(object) = self.generators.get(generator as usize) {
                    marker.generator(object);
                }
                continue;
            }
            if let Some(id) = marker.async_generator_stack.pop() {
                self.gc_trace_prototype_backing(
                    marker,
                    Self::exotic_object_own_property_owners()[2],
                    id,
                );
                if let Some(generator) = self.async_generators.get(id as usize) {
                    marker.generator_id(generator.generator_id);
                    generator.for_each_value(|value| marker.value(value));
                    generator.for_each_promise(|handle| marker.promise(handle.0));
                }
                continue;
            }
            if let Some(iterator) = marker.iterator_stack.pop() {
                self.gc_trace_prototype_backing(
                    marker,
                    Self::exotic_object_own_property_owners()[3],
                    iterator,
                );
                if let Some(state) = self.iterators.get(iterator as usize) {
                    marker.iterator(state);
                }
                continue;
            }
            if let Some(carrier) = marker.carrier_stack.pop() {
                if let Some(value) = self.promise_value_carriers.get(&carrier) {
                    marker.value(value);
                }
                continue;
            }
            if let Some(binding_id) = marker.derived_this_binding_stack.pop() {
                if let Some(binding) = self.derived_this_bindings.get(&binding_id) {
                    marker.value(&binding.this_value);
                    marker.value(&binding.super_value);
                    marker.value(&binding.new_target_value);
                    if let Some(fields) = &binding.class_instance_fields {
                        marker.value(fields);
                    }
                }
                continue;
            }
            if let Some(promise) = marker.promise_stack.pop() {
                self.gc_trace_prototype_backing(
                    marker,
                    Self::exotic_object_own_property_owners()[0],
                    promise,
                );
                self.promise_store.for_each_edge(
                    crate::promise_model::PromiseHandle(promise),
                    |edge| match edge {
                        PromiseEdge::Value(value) => marker.js_value(value),
                        PromiseEdge::Handler(handler) => marker.handler(handler),
                        PromiseEdge::Promise(derived) => marker.promise(derived.0),
                        PromiseEdge::AsyncFrame(id) => marker.object(ObjectId(id)),
                    },
                );
                continue;
            }
            let Some(index) = marker.stack.pop() else {
                break;
            };
            visit_object(marker, index);
            let Some(object) = self.heap.get(index as usize) else {
                continue;
            };
            if trace_network {
                self.gc_trace_network_object(marker, ObjectId(index));
            }
            if let Some(metadata) = self
                .crypto_objects
                .get(&ObjectId(index))
                .and_then(CryptoObjectState::web_crypto_metadata)
            {
                for child in metadata {
                    marker.object(child);
                }
            }
            if let Some(bindings) = self.mapped_argument_bindings.get(&ObjectId(index)) {
                for binding in bindings.values() {
                    marker.binding(binding);
                }
            }
            let HeapObject {
                properties,
                prototype,
                constructor_function: _,
                is_derived_constructor: _,
                is_default_derived_constructor: _,
                is_array: _,
                cached_dense_length: _,
                array_buffer: _,
                typed_array,
                data_view,
                is_frozen: _,
                is_non_extensible: _,
                is_import_meta: _,
                is_null_prototype: _,
                rare,
            } = object;
            // Visit GC roots directly over DenseElems, ShapeSlots, and Fallback
            // (skips PackedSmi/PackedF64 numeric arrays in O(1) without materializing).
            properties.visit_gc_roots_with(marker, |m, tv| m.tagged_val(tv), |m, val| m.value(val));
            if let Some(prototype) = prototype {
                marker.object(*prototype);
            }
            if let Some(rare) = rare.as_deref() {
                let HeapObjectRare {
                    property_labels: _,
                    property_attributes: _,
                    derived_constructor_parent,
                    derived_constructor_parent_label: _,
                    class_fields,
                    primitive_value,
                    // A brand name: no references.
                    brand: _,
                    error_data: _,
                    private_elements,
                    // String keys and well-known Symbols: no references.
                    deleted_virtual_keys: _,
                    // Bytes and a type: no references.
                    blob: _,
                    // A pattern and flags: no references.
                    regexp: _,
                    // Date Numbers and native Temporal payloads have no guest references.
                    time_value: _,
                    // Collection data is private but keeps its backing object alive.
                    collection_storage,
                    // Deterministic WeakRef retention is unchanged by slot privacy.
                    weak_ref_target,
                    // Private host/builtin slots can retain child objects and values.
                    host_slots,
                } = rare;
                for value in private_elements.values().flat_map(PrivateElement::values) {
                    marker.value(value);
                }
                if let Some(parent) = derived_constructor_parent {
                    marker.value(parent);
                }
                if let Some(fields) = class_fields {
                    marker.value(fields);
                }
                if let Some(value) = primitive_value {
                    marker.value(value);
                }
                if let Some(storage) = collection_storage {
                    marker.object(*storage);
                }
                if let Some(target) = weak_ref_target {
                    marker.value(&target.value);
                }
                if let Some(slots) = host_slots.as_deref() {
                    match slots {
                        HostObjectSlots::LegacyClientRequest(req) => {
                            marker.object(req.headers);
                            marker.value(&req.response_cb);
                        }
                        HostObjectSlots::IntlResolved(resolved) => {
                            marker.object(*resolved);
                        }
                        HostObjectSlots::FetchResponse(response) => {
                            marker.object(response.headers);
                            if let Some(stream) = response.body_stream {
                                marker.object(stream);
                            }
                            if let Some(signal) = response.signal {
                                marker.object(signal);
                            }
                        }
                        HostObjectSlots::FetchRequest(request) => {
                            marker.object(request.headers);
                            marker.object(request.signal);
                            if let Some(stream) = request.body_stream {
                                marker.object(stream);
                            }
                        }
                        HostObjectSlots::FetchHeadersIterator(iterator) => {
                            marker.object(iterator.headers);
                        }
                        HostObjectSlots::TimersPromisesInterval(interval) => {
                            marker.value(&interval.value);
                        }
                        HostObjectSlots::DisposableStack(stack) => {
                            for value in stack.values() {
                                marker.value(value);
                            }
                        }
                        HostObjectSlots::IteratorHelper(helper) => {
                            marker.value(&helper.iterated);
                            marker.value(&helper.next);
                            marker.value(&helper.callback);
                            marker.value(&helper.remaining);
                            marker.value(&helper.inner);
                            marker.value(&helper.inner_next);
                        }
                        HostObjectSlots::RegExpStringIterator(rsi) => {
                            marker.value(&rsi.regexp);
                        }
                        HostObjectSlots::CallableIdentity(identity) => {
                            // A prototype link can be the only remaining root
                            // of a closure, bound function, or native callable.
                            marker.value(&identity.value);
                        }
                        HostObjectSlots::CommonJsParent { value, .. } => marker.value(value),
                        HostObjectSlots::ExoticIdentity(value) => {
                            // An ordinary prototype link can be the only root
                            // retaining the runtime state behind this backing.
                            marker.value(value);
                        }
                        HostObjectSlots::EventTarget(target) => {
                            if let Some(listeners) = target.listeners {
                                marker.object(listeners);
                            }
                        }
                        HostObjectSlots::Event(event) => {
                            marker.value(&event.target);
                            marker.value(&event.current_target);
                            marker.value(&event.time_stamp);
                            if let Some(detail) = &event.detail {
                                marker.value(detail);
                            }
                        }
                        HostObjectSlots::AbortController(signal) => {
                            marker.object(*signal);
                        }
                        HostObjectSlots::AbortSignal(signal) => {
                            if let Some(listeners) = signal.listeners {
                                marker.object(listeners);
                            }
                            marker.value(&signal.reason);
                            if let Some(algorithms) = signal.algorithms {
                                marker.object(algorithms);
                            }
                            if let Some(dependents) = signal.dependents {
                                marker.object(dependents);
                            }
                            if let Some(sources) = signal.sources {
                                marker.object(sources);
                            }
                        }
                        HostObjectSlots::TextDecoder(_)
                        | HostObjectSlots::FetchHeaders(_)
                        | HostObjectSlots::TimerHandle(_)
                        | HostObjectSlots::CallSites(_) => {}
                    }
                }
            }
            if let Some(view) = typed_array {
                marker.object(view.buffer);
            }
            if let Some(view) = data_view {
                marker.object(view.buffer);
            }
            // Map keys live in the storage object's property names (see
            // `collection_key_repr`); an object key is reachable through them.
            if object.brand() == Some("Map")
                && let Some(storage_id) = object.collection_storage()
                && let Some(storage) = self.heap.get(storage_id.0 as usize)
            {
                for repr in storage.properties.keys() {
                    marker.value(&Self::collection_key_from_repr(repr));
                }
            }
        }
    }

    /// Recover closure ownership from retained code, not the bounded digest
    /// memo: collecting after visiting many modules must keep the same edges.
    /// Originless private fixtures and malformed provenance remain rooted
    /// conservatively, since their registry identity cannot be proven here.
    fn gc_closure_prototype_owners(&self, closure: u32) -> Option<PrototypeOwnerIds> {
        let module = if let Some(handle) = self
            .closure_generated_function_artifacts
            .get(&closure)
            .copied()
        {
            self.retained_generated_closure_module(closure, handle)
                .ok()?
        } else {
            let origin = self.closure_module_origins.get(&closure)?;
            self.retained_closure_module(closure, origin).ok()?
        };
        Some(self.prototype_owner_ids(&module))
    }

    fn gc_prototype_carrier(&self, owner: &ContentHash, id: u32) -> Option<PrototypeCarrier> {
        if owner == &Self::bound_function_own_property_owner() {
            return Some(PrototypeCarrier::BoundFunction);
        }
        if let Some(backing) = self.function_prototypes.get(&(*owner, id))
            && let Some(identity) = self.heap.get(backing.0 as usize)?.callable_identity()
            && let Value::BuiltinFunction(builtin) = &identity.value
            && builtin.kind != BuiltinFunctionKind::BoundFunction
        {
            // Mirror GcMarker::value: native receiver handles are objects,
            // except resolve/reject capabilities, whose handle is a promise.
            if let Some(receiver) = builtin.bound_object {
                return Some(
                    if matches!(
                        builtin.kind,
                        BuiltinFunctionKind::PromiseResolve | BuiltinFunctionKind::PromiseReject
                    ) {
                        PrototypeCarrier::NativePromise(receiver)
                    } else {
                        PrototypeCarrier::NativeReceiver(ObjectId(receiver))
                    },
                );
            }
            if let Some(handle) = builtin.iterator_handle
                && matches!(
                    builtin.kind,
                    BuiltinFunctionKind::IteratorNext | BuiltinFunctionKind::IteratorSelf
                )
            {
                return Some(PrototypeCarrier::NativeIterator(handle));
            }
        }
        let owners = Self::exotic_object_own_property_owners();
        if owner == &owners[0] {
            return Some(PrototypeCarrier::Promise);
        }
        if owner == &owners[1] {
            return Some(PrototypeCarrier::Generator);
        }
        if owner == &owners[2] {
            return Some(PrototypeCarrier::AsyncGenerator);
        }
        if owner == &owners[3] {
            return Some(PrototypeCarrier::Iterator);
        }
        let owners = self.gc_closure_prototype_owners(id)?;
        if owner == &owners.closure {
            Some(PrototypeCarrier::ClosurePrototype)
        } else {
            owners.own_property[1..]
                .contains(owner)
                .then_some(PrototypeCarrier::Closure)
        }
    }

    fn gc_trace_prototype_backing(&self, marker: &mut GcMarker, owner: ContentHash, id: u32) {
        if let Some(object) = self.function_prototypes.get(&(owner, id)) {
            marker.object(*object);
        }
    }

    /// A live closure keeps its captured environment, private own properties,
    /// default prototype and per-closure metadata alive. Backing objects may
    /// in turn retain other carriers, so these edges join the ordinary drain.
    fn gc_trace_closure(&self, marker: &mut GcMarker, closure: u32) {
        if let Some(owners) = self.gc_closure_prototype_owners(closure) {
            self.gc_trace_prototype_backing(marker, owners.closure, closure);
            for owner in &owners.own_property[1..] {
                self.gc_trace_prototype_backing(marker, *owner, closure);
            }
        }
        if let Some(entry) = self.closures.get(closure as usize) {
            marker.scope_frames(&entry.captured_env);
        }
        if let Some(metadata) = self.closure_method_metadata.get(&closure) {
            marker.object(metadata.home_object);
        }
        if let Some(metadata) = self.closure_lexical_super_metadata.get(&closure) {
            marker.object(metadata.home_object);
            marker.value(&metadata.this_value);
        }
        if let Some((value, _)) = self.arrow_lexical_this.get(&closure) {
            marker.value(value);
        }
        if let Some(&binding_id) = self.arrow_derived_this.get(&closure) {
            marker.derived_this_binding(binding_id);
        }
    }

    /// Exclusive upper bound of register slots owned by live frames (the active
    /// frame plus every caller frame on `call_stack`). Popped callee frames
    /// above this bound are cleared lazily on the next call and must not pin
    /// otherwise unreachable objects or closures as GC roots.
    fn gc_active_register_end(&self) -> usize {
        self.call_stack
            .iter()
            .map(|frame| frame.register_base.saturating_add(frame.register_width))
            .chain(std::iter::once(
                self.register_base.saturating_add(self.register_width),
            ))
            .max()
            .unwrap_or(0)
            .min(self.registers.len())
    }

    /// Enumerate every root. The exhaustive destructuring is the registration
    /// guard: a new field must be classified here before the crate compiles.
    fn gc_mark_roots(&self, m: &mut GcMarker) {
        let InterpreterCore {
            failure_place: _,
            // An id only, compared with a rooted exception; never reused.
            refused_eval: _,
            exit_event_is_over: _,
            // Configuration, providers and hooks hold no heap references.
            config: _,
            test262_async_completion: _,
            conformance_eval: _,
            conformance_eval_depth: _,
            conformance_eval_seq: _,
            hook: _,
            pruned_hostcall_dispatch: _,
            codegen_caller_grants: _,
            preparing_execution: _,
            state_capture_tick: _,
            // A capture is a self-contained copy returned to the caller.
            state_capture_result: _,
            state_capture_batch: _,
            host_io: _,
            host_io_recorder: _,
            process_spawn: _,
            host_effect_journal: _,
            timer_effect_authority: _,
            // A flow label, no heap reference.
            entry_flow_label_ceiling: _,
            registers,
            // Pre-allocated fast-call stack; drained back into `registers`
            // before any GC safepoint runs.
            tagged_stack,
            // A byte count of the register file.
            registers_value_bytes: _,
            // A byte count of the register label file.
            register_labels_bytes: _,
            template_objects,
            call_stack,
            heap: _,
            estimated_memory_bytes: _,
            simple_callback_temporary_bytes: _,
            simple_callback_register_pool: _,
            // Every slot undefined with a Public label.
            spare_register_files: _,
            property_witness_scratch: _,
            // Empty between calls; a call in setup holds them in a local.
            call_argument_value_scratch: _,
            call_argument_label_scratch: _,
            json_parse_temporary_bytes: _,
            // Native text buffers contain no heap object references.
            regexp_temporary_bytes: _,
            module_snapshot_in_flight_bytes: _,
            temporarily_suspended_execution_bytes: _,
            // Traced from the values and delegations that name them.
            iterators: _,
            // Weak: a reclaimed iterator or storage is pruned on the next
            // visit (bd-9vouw.131).
            collection_iterators: _,
            // Weak: an entry leaves when its iterator is reclaimed.
            for_in_iterators: _,
            collection_for_each_cursors,
            iteration_traces: _,
            function_prototypes,
            // Digests of module headers: no references (bd-9vouw.124).
            prototype_owner_ids: _,
            builtin_function_backings: _,
            stack_hook_running: _,
            builtin_chosen_by: _,
            virtual_property_deletions: _,
            builtin_prototypes,
            // Membership bits derived from the registry above hold no references.
            builtin_prototype_ids: _,
            seed_epoch: _,
            // Seeds hold their own heap copies; restoring one replaces the
            // whole heap.
            pending_lazy_seeds: _,
            pending_arguments_object,
            // Traced from a live arguments object, never as unconditional roots.
            mapped_argument_bindings: _,
            // Weak reverse aliases, no root.
            mapped_argument_aliases: _,
            argument_overflow,
            argument_overflow_bytes: _,
            execution_seed_reservation_ledger: _,
            ip: _,
            instructions_executed: _,
            native_hole_reads: _,
            // Instruction count at the last virtual-clock advance (bd-9vouw.59).
            virtual_clock_epoch_ms: _,
            virtual_clock_instruction_mark: _,
            tier_i_instructions_executed: _,
            tier_i_specialized_instructions_executed: _,
            fast_path_bailout_state: _,
            // Evidence and telemetry records name ids but never dereference
            // them.
            witness_events: _,
            timer_callback_witness: _,
            hostcall_decisions: _,
            folded_hostcall_decisions: _,
            recorded_effect_free_grants: _,
            // Compiled patterns hold no guest values.
            regexp_cache: _,
            security_observability: _,
            telemetry_recorder: _,
            events: _,
            general_event_bytes: _,
            dropped_event_count: _,
            generated_code_audit: _,
            generated_code_observability_bytes: _,
            generated_code_observability_reservation_bytes: _,
            witness_seq: _,
            trace_id: _,
            register_base: _,
            register_width: _,
            native_run_loop_depth: _,
            register_dirty_end: _,
            top_level_compact_tier1: _,
            entry_frame_widths: _,
            catch_frames: _,
            pending_exception,
            pending_exception_label: _,
            pending_hostcall_result_label: _,
            // bd-9vouw.113: the last RegExp match is a copied string, spans
            // and a label; no heap references.
            legacy_regexp_match: _,
            legacy_regexp_generation: _,
            legacy_regexp_read_label: _,
            pending_return,
            suspended_abrupt_completions,
            finally_frames,
            pending_finally_entry: _,
            last_pre_run_seed: _,
            last_post_run_epoch: _,
            scope_chain,
            realm_dynamic_globals,
            global_seeds,
            script_realm_lexicals,
            realm_global_object,
            process_global_object,
            process_stdin,
            generated_function_realm_globals,
            generated_function_global_object,
            generated_function_realm_generation: _,
            runtime_name_references,
            // Traced per live closure by `gc_trace_closure`.
            closures: _,
            closure_method_metadata: _,
            closure_lexical_super_metadata: _,
            // Per-module memo of IR headers and booleans (bd-9vouw.159).
            lexical_super_functions: _,
            arrow_lexical_this: _,
            arrow_derived_this: _,
            // Traced per active/suspended frame and live arrow closure, then swept.
            derived_this_bindings: _,
            next_derived_this_binding_id: _,
            closure_module_origins: _,
            closure_generated_function_artifacts: _,
            module_reentrant_call_depth: _,
            active_foreign_module_call_depth: _,
            isolated_async_entry_pending: _,
            gc_nested_request,
            generic_function_receiver,
            pending_captures: _,
            // Traced from the values that name them.
            generators: _,
            generator_yielded: _,
            generator_resume_dst: _,
            generator_result_label: _,
            // A generator id (the object is traced from its value) and a flag.
            generator_prologue_pending: _,
            suspend_at_generator_prologue: _,
            generator_delegation,
            async_functions,
            async_resumption_contexts,
            top_level_await_resumption_contexts,
            top_level_await_outcome,
            top_level_await_thrown,
            async_generators,
            async_generator_runtime,
            promise_store,
            event_loop,
            promise_in_flight_task_bytes: _,
            promise_reaction_callables,
            // Traced from the promise values and jobs that name each carrier.
            promise_value_carriers: _,
            next_promise_value_carrier: _,
            next_tick_queue,
            next_promise_reaction_callable_id: _,
            builtin_dispatch_hit_unknown_member: _,
            pending_io_callbacks,
            pending_fs_promise_reads,
            pending_dynamic_imports,
            // Queue arguments transferred to a running callback are pinned
            // by its invocation. This field holds only their memory charge.
            deferred_callback_in_flight_bytes: _,
            pending_child_process_tasks,
            child_process_task_in_flight_bytes: _,
            event_listeners,
            event_once_wrappers,
            event_promise_waiters,
            next_event_promise_waiter_id: _,
            // Weak: holds only numeric values (Int/Float), swept with dead owners.
            event_max_listeners: _,
            // Realm symbol id stored in symbol_table; holds no heap ObjectId.
            event_error_monitor_symbol: _,
            // Weak owner tables: hidden values are traced from a reachable
            // child or pipe facade, then dead entries are swept with it.
            completed_child_processes: _,
            child_process_streams: _,
            child_process_handles,
            // Weak: traced in gc_mark_ephemerons, purged after the sweep.
            url_objects: _,
            url_search_params: _,
            cluster_facades,
            // Weak: no heap references, purged after the sweep.
            crypto_objects: _,
            zlib_streams: _,
            stream_pipelines,
            next_stream_pipeline_token: _,
            readable_from_streams,
            readable_from_awaits,
            // Labels only; weak, purged after the sweep (bd-9vouw.164).
            readable_terminal_states: _,
            pending_readable_from_pumps,
            readable_pump_reservations,
            active_readable_listener_target,
            readable_pipe_links,
            readable_pipe_sources,
            next_readable_pipe_token: _,
            // Network tables are traced by gc_mark_network_roots and by
            // their reachable heap owners in gc_trace_network_object.
            loopback_servers: _,
            loopback_sockets: _,
            loopback_ports: _,
            pending_loopback_tasks: _,
            loopback_task_in_flight_bytes: _,
            next_loopback_port: _,
            next_loopback_listener_generation: _,
            http_servers: _,
            http_client_requests: _,
            http_incoming_messages: _,
            http_server_responses: _,
            http_agents: _,
            pending_http_tasks: _,
            http_task_in_flight_bytes: _,
            writable_streams,
            writable_terminal_states,
            writable_in_flight_callback_bytes: _,
            // A count; the ticks it counts are the terminal states'
            // tick_sequence, traced with them (bd-9vouw.164).
            pending_writable_terminal_ticks: _,
            next_writable_tick_sequence: _,
            next_writable_completion_token: _,
            promise_combinators,
            // Keyed by the promises they watch.
            promise_combinator_watchers,
            // Byte counts, no references.
            promise_combinators_bytes: _,
            promise_combinator_watchers_bytes: _,
            // Ids of arrays a native join frame is holding: no new references.
            array_join_stack: _,
            next_promise_combinator_id: _,
            module_state,
            // Source records, policy, origin metadata and hashes only;
            // evaluated module values and activations live in module_state.
            module_resolver: _,
            pending_async_module_import,
            active_cjs_context,
            current_module_specifier: _,
            active_generated_function_artifact: _,
            entry_module_specifier: _,
            console_output: _,
            dropped_console_entries: _,
            console_output_bytes: _,
            open_console_lines: _,
            // Labels, counts and timer ticks: no heap references.
            console_group_depth: _,
            console_counts: _,
            console_timers: _,
            process_exit_code: _,
            profiling_data: _,
            next_timer_id: _,
            active_timers,
            pending_timer_tasks,
            signal_timer_registrations: _,
            unref_timer_ids: _,
            atomics_async_waiters,
            wasm_runtime,
            active_sandbox: _,
            sandbox_witness_pending: _,
            decision_receipts: _,
            nondeterminism_trace: _,
            // Scalar enqueue count + 32-byte ContentHash digest; holds no heap references.
            microtask_enqueue_witness: _,
            register_labels: _,
            all_register_labels_public: _,
            // Weak side tables: entries for reclaimed ids are unreachable
            // and ids are never reused. `collect_garbage` purges the
            // mutation labels of reclaimed objects.
            object_mutation_labels: _,
            seeded_register_labels: _,
            element_getter_label: _,
            active_inline_callback_context_label: _,
            pc_label_stack: _,
            run_label: _,
            egress_gate: _,
            export_calls: _,
            ipdom_cache: _,
            ifc_runtime_flow_audit: _,
            audit_public_flows: _,
            ifc_validation_epoch_ms: _,
            inline_callback_start_probes: _,
            proxy_trap_lookup_depth: _,
            weakmap_storage: _,
            symbol_state: _,
            // Ids only; cleared by `collect_garbage`.
            gc_remembered_set: _,
            jit_function_call_counts: _,
            jit_loop_iteration_counts: _,
            jit_hot_threshold: _,
            jit_eviction_counter: _,
            gc: _,
            // Derived non-owning acceleration metadata: heap ObjectIds are
            // never reused, so reclaimed slots return `None` on lookup.
            shape_table: _,
            ic_store: _,
            // Diagnostic stack metadata only (module specifiers, artifact handles,
            // instruction offsets, and function indices; no heap references).
            suspended_caller_stacks: _,
        } = self;

        // A queued Wait owns its child and optional exec callback even if
        // guest code drops every reference. Native handles independently
        // root their facade until settlement or explicit teardown; GC never
        // closes a process or changes effect ordering.
        for task in pending_child_process_tasks.values() {
            m.object(task.child);
            if let Some(callback) = task.callback {
                m.closure(callback);
            }
        }
        child_process_handles
            .keys()
            .for_each(|child| m.object(*child));
        self.gc_mark_network_roots(m);

        // Execution state.
        #[cfg(test)]
        let drop_execution_roots = self.gc.drop_execution_roots;
        #[cfg(not(test))]
        let drop_execution_roots = false;
        if !drop_execution_roots {
            debug_assert!(
                tagged_stack.is_empty(),
                "tagged_stack must be materialized into registers before GC root marking"
            );
            let active_register_end = self.gc_active_register_end();
            registers[..active_register_end]
                .iter()
                .for_each(|value| m.value(value));
            call_stack.iter().for_each(|frame| m.call_frame(frame));
            call_stack
                .derived_this_bindings_slice()
                .iter()
                .for_each(|&(_, id)| m.derived_this_binding(id));
            m.scope_frames(&scope_chain.frames);
            global_seeds
                .entries
                .values()
                .for_each(|seed| m.value(&seed.value));
            realm_dynamic_globals
                .values()
                .chain(script_realm_lexicals.values())
                .for_each(|binding| m.binding(binding));
            if let Some(global) = realm_global_object {
                m.object(*global);
            }
            if let Some(process) = process_global_object {
                m.object(*process);
            }
            if let Some(stdin) = process_stdin {
                m.object(*stdin);
            }
        }
        if let Some((_, value)) = pending_arguments_object {
            m.value(value);
        }
        // Every active call site's out-of-band arguments (bd-9vouw.50): an
        // outer builtin may read its list again after a nested call returns.
        argument_overflow
            .iter()
            .flat_map(|overflow| overflow.values.iter())
            .for_each(|value| m.value(value));
        if let Some(value) = pending_exception {
            m.value(value);
        }
        if let Some(completion) = pending_return {
            m.labeled_return(completion);
        }
        suspended_abrupt_completions
            .iter()
            .for_each(|completion| m.abrupt(completion));
        finally_frames
            .iter()
            .for_each(|frame| m.finally_frame(frame));
        if let Some(globals) = generated_function_realm_globals {
            globals.values().for_each(|binding| m.binding(binding));
        }
        if let Some(global) = generated_function_global_object {
            m.object(*global);
        }
        for reference in runtime_name_references {
            if let RuntimeNameReference::Resolved(binding) = reference {
                m.binding(binding);
            }
        }

        // Objects and values a Rust caller holds across an armed phase.
        self.gc.pinned.iter().for_each(|value| m.value(value));
        self.gc
            .pinned_values
            .iter()
            .for_each(|value| m.value(value));
        self.gc
            .nested_pins
            .iter()
            .flat_map(|pins| pins.values.iter())
            .chain(gc_nested_request.iter().flatten())
            .chain(
                generic_function_receiver
                    .iter()
                    .map(|(_, function)| function),
            )
            .for_each(|value| m.value(value));
        self.gc
            .nested_pins
            .iter()
            .for_each(|pins| m.scope_frames(&pins.scope_frames));
        self.gc
            .pinned_derived_this_bindings
            .iter()
            .copied()
            .chain(
                self.gc
                    .nested_pins
                    .iter()
                    .flat_map(|pins| pins.derived_this_bindings.iter().copied()),
            )
            .for_each(|id| m.derived_this_binding(id));
        if let Some(from) = self
            .gc
            .nested_pins
            .iter()
            .filter_map(|pins| pins.async_functions_from)
            .min()
        {
            for (id, function) in async_functions.iter_live() {
                if id >= from {
                    m.async_functions.mark(id);
                    m.async_function(function);
                }
            }
        }

        // Intrinsics and unknown registry owners remain roots. Reclaimable
        // carriers trace their own backings when their value queues drain;
        // rooting those objects here would make weak collection membership
        // permanently retain a function, promise, iterator or generator.
        for ((owner, id), object) in function_prototypes.iter() {
            if self.gc_prototype_carrier(owner, *id).is_none() {
                m.object(*object);
            }
        }
        builtin_prototypes.values().for_each(|id| m.object(*id));
        // A tagged template's call site answers its one template object on
        // every evaluation (bd-9vouw.343).
        template_objects.values().for_each(|id| m.object(*id));
        // A forEach in progress keeps its collection's storage.
        collection_for_each_cursors
            .iter()
            .for_each(|(storage, _)| m.object(*storage));

        // Tables whose entries are never reclaimed. Closures are traced from
        // the values that reference them (`gc_trace_closure`).
        m.delegation(generator_delegation);
        async_functions
            .iter()
            .for_each(|function| m.async_function(function));
        if let Some(Ok(completion)) = top_level_await_outcome {
            m.labeled_return(completion);
        }
        if let Some(thrown) = top_level_await_thrown {
            m.labeled_return(thrown);
        }
        // An async generator that runs, awaits or has queued requests will
        // resume. Otherwise only a value naming it keeps it.
        for (id, generator) in async_generators.iter_live() {
            if generator.pending() {
                m.async_generator(id as u32);
            }
        }
        if let Some(id) = async_generator_runtime.active {
            m.async_generator(id);
        }
        async_generator_runtime.for_each_generator(|id| m.async_generator(id));
        async_generator_runtime.for_each_value(|value| m.value(value));

        // Promises and queued work, including the handlers they will call.
        // A settled promise is kept only when something reachable names it;
        // its value is traced from the promise.
        promise_store.for_each_root(|handle| m.promise(handle.0));
        event_loop
            .microtasks
            .for_each_promise(|handle| m.promise(handle.0));
        async_resumption_contexts
            .keys()
            .chain(top_level_await_resumption_contexts.keys())
            .for_each(|handle| m.promise(*handle));
        for context in async_resumption_contexts.values() {
            m.async_functions.mark(context.async_function_id as usize);
        }
        promise_combinator_watchers
            .keys()
            .for_each(|handle| m.promise(handle.0));
        if let Some((_, handle)) = pending_async_module_import {
            m.promise(handle.0);
        }
        async_generator_runtime.for_each_promise(|handle| m.promise(handle.0));
        event_loop
            .microtasks
            .for_each_value(|value| m.js_value(value));
        event_loop
            .microtasks
            .for_each_handler(|handler| m.handler(handler));
        event_loop
            .microtasks
            .for_each_async_frame(|id| m.object(ObjectId(id)));
        for task in event_loop.macrotasks.iter_pending() {
            m.handler(task.handler);
            if let Some(id) = task.async_frame {
                m.object(ObjectId(id));
            }
        }
        for timer in active_timers.values() {
            if let Some(handler) = timer.handler {
                m.handler(crate::closure_model::ClosureHandle(handler));
            }
        }
        promise_reaction_callables
            .values()
            .for_each(|value| m.value(value));
        for task in next_tick_queue {
            if let Some(id) = task.async_frame {
                m.object(ObjectId(id));
            }
            m.value(&task.callback);
            task.args.iter().for_each(|value| m.value(value));
        }
        pending_io_callbacks
            .values()
            .flatten()
            .for_each(|value| m.value(value));
        for task in pending_fs_promise_reads.values() {
            m.promise(task.promise.0);
            match &task.outcome {
                Ok(value) | Err(value) => m.value(value),
            }
        }
        for task in pending_dynamic_imports.values() {
            m.promise(task.promise.0);
            if let Some(context) = &task.cjs_context {
                m.object(context.module_object);
                m.object(context.exports_object);
            }
        }
        promise_combinators
            .values()
            .for_each(|state| m.combinator(state));
        for waiter in atomics_async_waiters {
            m.object(waiter.buffer);
            m.promise(waiter.promise.0);
        }
        for object in wasm_runtime.gc_root_objects() {
            m.object(object);
        }
        for value in wasm_runtime.gc_root_values() {
            m.value(value);
        }
        for task in pending_timer_tasks.values() {
            match &task.kind {
                PendingTimerTaskKind::Callback { callback, args, .. } => {
                    m.value(callback);
                    args.iter().for_each(|value| m.value(value));
                }
                PendingTimerTaskKind::PromiseResolve {
                    promise,
                    value,
                    signal,
                    ..
                } => {
                    m.promise(promise.0);
                    m.value(value);
                    if let Some(id) = signal {
                        m.object(*id);
                    }
                }
            }
        }

        // Event emitters.
        for (emitter, events) in event_listeners {
            // Process listeners are owned by the reachable facade, rather
            // than rooting an otherwise dead child/listener capture cycle.
            // Pending native waits and event tasks root that facade until
            // its work finishes. Other emitter ownership is unchanged.
            if self.is_child_process_gc_owner(*emitter) {
                continue;
            }
            m.object(*emitter);
            for record in events.values().flatten() {
                m.value(&record.listener);
            }
        }
        for (wrapper, state) in event_once_wrappers {
            if self.is_child_process_gc_owner(state.target) {
                continue;
            }
            m.object(*wrapper);
            m.object(state.target);
            m.value(&state.original_listener);
        }
        for (emitter, waiters) in event_promise_waiters {
            if self.is_child_process_gc_owner(*emitter) {
                continue;
            }
            m.object(*emitter);
            for record in waiters.values().flatten() {
                m.promise(record.promise.0);
            }
        }

        // Streams, pipelines and the cluster facade (bd-9vouw.164): live
        // state is a root while its entry exists (pending callbacks, queued
        // chunks, scheduled ticks and emissions run against these objects).
        // A terminal state with nothing pending is weak: purged with its
        // charge once its stream is reclaimed.
        for (stream, state) in writable_streams {
            m.object(*stream);
            m.writable_state(state);
        }
        for (stream, state) in writable_terminal_states {
            if state.tick_sequence.is_some() || !state.callbacks.is_empty() {
                m.object(*stream);
                m.writable_terminal_state(state);
            }
        }
        for state in stream_pipelines.values() {
            m.stream_pipeline(state);
        }
        for (stream, state) in readable_from_streams {
            m.object(*stream);
            m.readable_from_state(state);
        }
        for (ticket, context) in readable_from_awaits {
            let ReadableFromAwait {
                object_id,
                source,
                kind: _,
                owned_source: _,
            } = context;
            m.object(*object_id);
            m.promise(*ticket);
            m.promise(source.0);
        }
        pending_readable_from_pumps
            .values()
            .for_each(|stream| m.object(*stream));
        readable_pump_reservations
            .keys()
            .for_each(|stream| m.object(*stream));
        if let Some(target) = active_readable_listener_target {
            m.object(*target);
        }
        for (source, link) in readable_pipe_links {
            let ReadablePipeLink {
                destination,
                token: _,
                end_destination: _,
                awaiting_drain: _,
            } = link;
            m.object(*source);
            m.object(*destination);
        }
        for (destination, source) in readable_pipe_sources {
            m.object(*destination);
            m.object(*source);
        }
        for (facade, state) in cluster_facades {
            let ClusterRuntimeState {
                settings,
                lifecycle_label: _,
            } = state;
            m.object(*facade);
            m.object(*settings);
        }

        // Modules.
        for record in module_state.modules.values() {
            m.object(record.namespace_object);
            match &record.require_projection {
                Some(EsmRequireProjection::Namespace(id)) => m.object(*id),
                Some(EsmRequireProjection::Override(binding)) => m.value(&binding.0),
                None => {}
            }
            if let Some(id) = record.import_meta_object {
                m.object(id);
            }
            record.exports.values().for_each(|value| m.value(value));
            if let Some(id) = record.cjs_module_object {
                m.object(id);
            }
            if let Some(execution) = &record.async_execution {
                m.module_execution(execution);
            }
            if let Some(handle) = record.evaluation_promise {
                m.promise(handle.0);
            }
            if let Some((value, _)) = &record.evaluation_exception {
                m.value(value);
            }
        }
        for entry in &module_state.live_exports {
            m.cell(&entry.cell);
        }
        if let Some(context) = active_cjs_context {
            m.object(context.module_object);
            m.object(context.exports_object);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::ParseGoal;
    use crate::ir_contract::Ir0Module;
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    fn carrier_module(source: &str) -> Ir3Module {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "gc-carriers.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse carrier fixture");
        lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "gc-carriers.js"),
            &LoweringContext::new("gc-carriers", "gc-decision", "gc-policy"),
        )
        .expect("lower carrier fixture")
        .ir3
    }

    fn carrier_core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "gc-carriers")
    }

    #[test]
    fn gc_profile_counts_completed_collections_without_changing_execution() {
        use crate::profiling::{Profiler, ProfilingConfig};

        let module = carrier_module(
            "var i = 0, sum = 0; while (i < 80) { var row = { n: i }; sum += row.n; i++; } sum;",
        );
        let run = |memory: Option<bool>| {
            let mut core = carrier_core();
            core.set_gc_stress_interval(Some(32));
            core.profiling_data = memory.map(|enable_memory_profiling| {
                Profiler::new(ProfilingConfig {
                    enable_memory_profiling,
                    enable_instruction_profiling: false,
                    enable_hotspot_profiling: false,
                    ..Default::default()
                })
            });
            let result = core.execute(&module).expect("execute allocation loop");
            assert_eq!(result.value, Value::Int(3160));
            let collections = core.gc_stats().collections;
            assert!(collections > 1);
            if let Some(profiler) = &core.profiling_data {
                let stats = profiler.generate_report("gc-loop".into()).memory_stats;
                if memory == Some(true) {
                    assert_eq!(stats.gc_cycles, collections);
                    let longest = stats.max_gc_pause_ns.expect("observed a pause");
                    assert!(longest <= stats.gc_time_ns);
                    assert!(stats.gc_time_ns <= longest.saturating_mul(collections));
                } else {
                    assert!(profiler.start_gc_cycle().is_none());
                    assert_eq!(stats.gc_cycles, 0);
                    assert_eq!(stats.gc_time_ns, 0);
                    assert_eq!(stats.max_gc_pause_ns, None);
                }
            }
            (
                result.instructions_executed,
                result.nondeterminism_trace.deterministic_witness,
                collections,
            )
        };
        let plain = run(None);
        assert_eq!(run(Some(true)), plain);
        assert_eq!(run(Some(false)), plain);
    }

    fn web_crypto_key_fixture(
        core: &mut InterpreterCore,
        lifecycle_label: Label,
    ) -> (ObjectId, [ObjectId; 2]) {
        let algorithm = core.alloc_object_with_prototype(None).expect("algorithm");
        let usages = core.alloc_object_with_prototype(None).expect("usages");
        let key = core
            .crypto_alloc_object(CryptoObjectState::WebCryptoKey {
                algorithm: web_crypto::WebCryptoKeyAlgorithm::Hmac {
                    hash: web_crypto::WebCryptoHash::Sha256,
                    length_bits: 256,
                },
                key_type: web_crypto::WebCryptoKeyType::Secret,
                material: Zeroizing::new(vec![0x42; 32]),
                extractable: false,
                usages: 0,
                algorithm_object: algorithm,
                usages_object: usages,
                lifecycle_label,
            })
            .expect("native key");
        let Value::Object(key) = key else {
            panic!("crypto allocator did not return an object");
        };
        core.gc_write_barrier(key);
        core.replace_pending_hostcall_result_label(None)
            .expect("clear allocation result provenance");
        (key, [algorithm, usages])
    }

    #[test]
    fn web_crypto_metadata_lives_with_its_owner_and_unreachable_cycles_are_reclaimed() {
        let mut core = carrier_core();
        let (key, metadata) = web_crypto_key_fixture(&mut core, Label::Public);
        core.set_object_property(metadata[0], "owner".into(), Value::Object(key))
            .expect("metadata cycle");
        core.set_reg(0, Value::Object(key));

        core.collect_garbage();
        for object in [key, metadata[0], metadata[1]] {
            assert!(core.heap.get(object.0 as usize).is_some(), "{object:?}");
        }
        assert!(core.crypto_objects.contains_key(&key));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        core.clear_current_register_frame();
        core.collect_garbage();
        for object in [key, metadata[0], metadata[1]] {
            assert!(core.heap.is_reclaimed(object.0 as usize), "{object:?}");
        }
        assert!(!core.crypto_objects.contains_key(&key));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn web_crypto_private_state_and_metadata_remain_visible_through_aliases() {
        let module = carrier_module("0");
        for private_label in [false, true] {
            for inspect in [false, true] {
                let mut core = carrier_core();
                let lifecycle_label = if private_label {
                    Label::Secret
                } else {
                    Label::Public
                };
                let (key, metadata) = web_crypto_key_fixture(&mut core, lifecycle_label);
                if !private_label {
                    core.join_direct_object_mutation_label(metadata[1], &Label::Secret)
                        .expect("metadata provenance");
                }
                let alias = core
                    .alloc_object_with_properties(&[("key", Value::Object(key))])
                    .expect("unlabeled alias");
                let alias_value = Value::Object(alias);
                assert_eq!(
                    core.process_dynamic_value_label_ref(&alias_value, &mut BTreeSet::new()),
                    Some(&Label::Secret)
                );
                assert_eq!(
                    core.native_builtin_state_label_with_floor(&module, alias, Label::Public)
                        .expect("native export state"),
                    Label::Secret
                );
                core.set_reg(0, alias_value.clone());
                core.set_register_label(0, Label::Secret)
                    .expect("register label");
                let sources = core.capture_heap_label_sources();
                for object in [alias, key, metadata[0], metadata[1]] {
                    assert_eq!(sources[object.0 as usize], Some(0), "{object:?}");
                }
                if inspect {
                    core.console_observe_reachable_value(&alias_value)
                        .expect("console state");
                } else {
                    core.json_observe_reachable_value(&alias_value)
                        .expect("JSON state");
                }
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
        }
    }

    #[test]
    fn native_export_crypto_metadata_edges_are_admitted_before_traversal() {
        let module = carrier_module("0");
        let mut core = carrier_core();
        let (key, _) = web_crypto_key_fixture(&mut core, Label::Public);
        let before = core.instructions_executed;
        // Popping the owner costs one unit; its two private edges must also
        // fit before either child is added to the native-export worklist.
        core.config.instruction_budget = before + 6;
        assert!(matches!(
            core.native_builtin_state_label_with_floor(&module, key, Label::Public),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(core.instructions_executed, before + 1);
    }

    #[test]
    fn for_in_keeps_function_ancestors_alive_until_exhaustion() {
        let mut core = carrier_core();
        let backing = core.alloc_object_with_prototype(None).unwrap();
        let parent = core.alloc_object_with_prototype(None).unwrap();
        core.set_object_property(parent, "x".into(), Value::Int(1))
            .unwrap();
        // The iterator is the only root for this value-level prototype.
        let (keys, recheck_from) = core
            .collect_for_in_keys_continuing(None, backing, &[parent])
            .unwrap();
        let trace_index = core.start_iteration_trace(IterationKind::ForIn, || "function".into());
        let handle = core
            .alloc_iterator(RuntimeIteratorState::ForIn(RuntimeForInState {
                object_id: backing,
                keys,
                recheck_from,
                leading: Some(Arc::from([parent])),
                next_index: 0,
                deleted_keys: BTreeSet::new(),
                done: false,
                closed: false,
                trace_index,
            }))
            .unwrap();
        let iterator = Value::Iterator(handle);
        core.set_reg(0, iterator.clone());
        core.collect_garbage();
        assert!(core.heap.get(parent.0 as usize).is_some());
        assert_eq!(
            core.advance_for_in_iterator(None, iterator.clone()),
            Ok(Some(Value::str("x")))
        );
        assert_eq!(
            core.advance_for_in_iterator(None, iterator.clone()),
            Ok(None)
        );
        core.collect_garbage();
        assert!(core.heap.is_reclaimed(parent.0 as usize));
        assert_eq!(core.advance_for_in_iterator(None, iterator), Ok(None));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn native_array_iterator_releases_source_only_after_exhaustion() {
        for kind in ["values", "keys", "entries"] {
            let mut core = carrier_core();
            let payload = core.alloc_object_with_prototype(None).expect("payload");
            let source = core
                .alloc_array_from_values(&[Value::Object(payload)])
                .expect("source array");
            let iterator = core
                .array_prototype_iterator_for_receiver(Value::Object(source), kind)
                .expect("array iterator");
            core.set_reg(0, iterator.clone());

            core.collect_garbage();
            assert!(core.heap.get(source.0 as usize).is_some(), "{kind}");
            assert!(core.heap.get(payload.0 as usize).is_some(), "{kind}");
            assert!(
                core.advance_for_of_iterator(None, iterator.clone())
                    .expect("first value")
                    .is_some(),
                "{kind}"
            );

            // Yielding the last element has not yet observed exhaustion.
            core.collect_garbage();
            assert!(core.heap.get(source.0 as usize).is_some(), "{kind}");
            assert!(core.heap.get(payload.0 as usize).is_some(), "{kind}");
            assert_eq!(
                core.advance_for_of_iterator(None, iterator.clone()),
                Ok(None),
                "{kind}"
            );

            core.collect_garbage();
            assert!(core.heap.is_reclaimed(source.0 as usize), "{kind}");
            assert!(core.heap.is_reclaimed(payload.0 as usize), "{kind}");
            assert_eq!(
                core.advance_for_of_iterator(None, iterator),
                Ok(None),
                "exhausted {kind} must not revisit reclaimed storage"
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "{kind}"
            );
        }
    }

    #[test]
    fn live_carriers_trace_private_backings_and_dead_weak_members_release_them() {
        let module = carrier_module(
            "(() => { const payload = { answer: 42 }; \
             function ordinary() { return payload; } \
             function* generatorFunction() { yield payload; } \
             async function asyncFunction() { return payload; } \
             async function* asyncGeneratorFunction() { yield payload; } \
             return [ordinary, generatorFunction, asyncFunction, asyncGeneratorFunction, \
               Promise.resolve(payload), [payload].values(), generatorFunction(), \
               asyncGeneratorFunction(), payload]; })()",
        );
        let mut core = carrier_core();
        let Value::Object(result) = core.execute(&module).expect("create carriers").value else {
            panic!("fixture returns the carrier array");
        };
        let carriers = (0..8)
            .map(|index| {
                core.heap[result.0 as usize]
                    .properties
                    .get(&index.to_string())
                    .expect("carrier array element")
                    .clone()
            })
            .collect::<Vec<_>>();
        let Some(Value::Object(payload)) = core.heap[result.0 as usize].properties.get("8") else {
            panic!("fixture payload");
        };
        let payload = *payload;
        let set = core.alloc_weak_collection("WeakSet").expect("weak owner");
        let mut backings = Vec::new();
        let mut property_payloads = Vec::new();
        for carrier in &carriers {
            core.set_reg(0, carrier.clone());
            core.weakset_method(
                Some(&module),
                "add",
                Value::Object(set),
                RegRange { start: 0, count: 1 },
            )
            .expect("add carrier");
            let backing = core
                .function_own_property_object(&module, carrier)
                .expect("resolve private identity")
                .expect("carrier owns a backing");
            let property_payload = core.alloc_object_with_prototype(None).expect("own payload");
            core.set_object_property(backing, "payload".into(), Value::Object(property_payload))
                .expect("own property edge");
            backings.push(backing);
            property_payloads.push(property_payload);
        }
        core.clear_current_register_frame();
        core.set_reg(0, Value::Object(set));
        for (index, carrier) in carriers.iter().enumerate() {
            core.set_reg(index + 1, carrier.clone());
        }
        // Evict every cached owner digest. Retained module provenance must
        // still trace the live closures' own properties and prototypes.
        let mut another_module = module.clone();
        for index in 0..PROTOTYPE_OWNER_MEMO_ENTRIES + 1 {
            another_module.header.source_label = format!("gc-other-{index}.js");
            core.prototype_owner_ids(&another_module);
        }
        assert!(
            !core
                .prototype_owner_ids
                .borrow()
                .iter()
                .any(|(header, _)| *header == module.header)
        );
        core.collect_garbage();
        for object in backings.iter().chain(&property_payloads).chain([&payload]) {
            assert!(
                core.heap.get(object.0 as usize).is_some(),
                "live carrier edge {object:?}"
            );
        }
        for carrier in &carriers {
            core.set_reg(9, carrier.clone());
            assert_eq!(
                core.weakset_method(
                    Some(&module),
                    "has",
                    Value::Object(set),
                    RegRange { start: 9, count: 1 },
                ),
                Ok(Value::Bool(true))
            );
        }
        assert_eq!(core.weakmap_storage[&set].entries.len(), carriers.len());
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        core.clear_current_register_frame();
        core.set_reg(0, Value::Object(set));
        let seed = core.capture_execution_seed().expect("reserve lazy seed");
        core.collect_garbage();
        assert!(core.weakmap_storage[&set].entries.is_empty());
        for object in backings.iter().chain(&property_payloads).chain([&payload]) {
            assert!(
                core.heap.is_reclaimed(object.0 as usize),
                "dead carrier edge {object:?}"
            );
        }
        assert!(
            !core
                .function_prototypes
                .values()
                .any(|object| backings.contains(object))
        );
        // Registry pruning observes the same lazy-seed write barrier as the
        // heap and weak entries, so the old realm snapshot stays coherent.
        let snapshot = seed.0.state.borrow();
        let ExecutionSeed::Materialized {
            heap,
            function_prototypes,
            weakmap_storage,
            ..
        } = snapshot.as_ref()
        else {
            panic!("collection must materialize the pending seed");
        };
        assert_eq!(weakmap_storage[&set].entries.len(), carriers.len());
        for backing in backings {
            assert!(heap.get(backing.0 as usize).is_some());
            assert!(
                function_prototypes
                    .values()
                    .any(|object| *object == backing)
            );
        }
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn prototype_links_keep_callable_backing_identity_alive_in_both_marking_paths() {
        for declaration in [
            "const callable = () => payload.answer;",
            "function callable() { return payload.answer; } delete callable.prototype.constructor;",
        ] {
            for force_scanning in [false, true] {
                let module = carrier_module(&format!(
                    "(() => {{ const payload = {{ answer: 42 }}; {declaration} \
                     delete callable.name; delete callable.length; \
                     return [Object.create(callable), callable, payload]; }})()"
                ));
                let mut core = carrier_core();
                let Value::Object(result) =
                    core.execute(&module).expect("create prototype link").value
                else {
                    panic!("fixture returns identity witnesses");
                };
                let values = (0..3)
                    .map(|index| {
                        core.heap[result.0 as usize]
                            .properties
                            .get(&index.to_string())
                            .expect("identity witness")
                            .clone()
                    })
                    .collect::<Vec<_>>();
                let [
                    Value::Object(holder),
                    Value::Closure(closure),
                    Value::Object(payload),
                ] = values.as_slice()
                else {
                    panic!("holder, callable and captured payload");
                };
                let (holder, closure, payload) = (*holder, *closure, *payload);
                let backing = core.heap[holder.0 as usize]
                    .prototype
                    .expect("callable backing");
                core.clear_current_register_frame();
                core.set_reg(0, Value::Object(holder));
                let memory_limit = core.config.max_total_memory_bytes;
                if force_scanning {
                    // With no scratch headroom the same strong identity edge
                    // must be discovered by the allocation-free fixpoint.
                    core.config.max_total_memory_bytes = core.estimated_memory_bytes;
                }
                core.collect_garbage();
                core.config.max_total_memory_bytes = memory_limit;
                assert!(core.closures.get(closure as usize).is_some());
                assert!(core.heap.get(payload.0 as usize).is_some());
                let callable = core
                    .dispatch_builtin_hostcall(
                        "builtin:ObjectGetPrototypeOf",
                        RegRange { start: 0, count: 1 },
                        Some(&module),
                    )
                    .expect("recover prototype identity after collection");
                assert_eq!(callable, Value::Closure(closure));
                assert_eq!(
                    core.invoke_inline_method_call(
                        Some(&module),
                        callable,
                        Value::Undefined,
                        Vec::new(),
                    ),
                    Ok(Value::Int(42))
                );
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );

                core.clear_current_register_frame();
                core.collect_garbage();
                assert!(core.closures.get(closure as usize).is_none());
                for object in [holder, backing, payload] {
                    assert!(core.heap.is_reclaimed(object.0 as usize));
                }
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }

    #[test]
    fn bound_function_weak_keys_release_private_state_and_keep_live_nested_bindings() {
        for force_scanning in [false, true] {
            let module = carrier_module(
                "(() => { const captured = { answer: 30 }; \
                 const receiver = { offset: 7 }; const argument = { amount: 5 }; \
                 function target(value) { return captured.answer + this.offset + value.amount; } \
                 const first = target.bind(receiver, argument); \
                 const bound = first.bind({ offset: 100 }); \
                 first.payload = { tag: 'first' }; bound.payload = { tag: 'bound' }; \
                 return [bound, first, captured, receiver, argument]; })()",
            );
            let mut core = carrier_core();
            let Value::Object(result) =
                core.execute(&module).expect("create bound functions").value
            else {
                panic!("fixture returns its bound identity witnesses");
            };
            let values = core.read_array_like_values(result);
            let mut graph = Vec::new();
            let set = core.alloc_weak_collection("WeakSet").expect("weak owner");
            let mut keys = Vec::new();
            for value in &values[..2] {
                let Value::BuiltinFunction(builtin) = value else {
                    panic!("native bound callable");
                };
                assert_eq!(builtin.kind, BuiltinFunctionKind::BoundFunction);
                let (target, receiver, arguments, state) =
                    core.bound_function_parts(builtin).expect("bound state");
                graph.push(state);
                if let Value::Object(receiver) = receiver {
                    graph.push(receiver);
                }
                for argument in arguments {
                    if let Value::Object(argument) = argument {
                        graph.push(argument);
                    }
                }
                if let Value::BuiltinFunction(target) = target {
                    graph.push(ObjectId(target.bound_object.expect("nested bound state")));
                }
                core.set_reg(0, value.clone());
                core.weakset_method(
                    Some(&module),
                    "add",
                    Value::Object(set),
                    RegRange { start: 0, count: 1 },
                )
                .expect("weak bound membership");
                let key = InterpreterCore::builtin_function_own_property_key(builtin)
                    .expect("bound backing key");
                let backing = core.function_prototypes[&key];
                graph.push(backing);
                if let Some(Value::Object(payload)) =
                    core.heap[backing.0 as usize].properties.get("payload")
                {
                    graph.push(*payload);
                }
                keys.push(key);
            }
            graph.extend(values[2..].iter().map(|value| {
                let Value::Object(object) = value else {
                    panic!("captured payload object");
                };
                *object
            }));
            core.clear_current_register_frame();
            core.set_reg(0, Value::Object(set));
            core.set_reg(1, values[0].clone());
            let memory_limit = core.config.max_total_memory_bytes;
            if force_scanning {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes();
            }
            core.collect_garbage();
            core.config.max_total_memory_bytes = memory_limit;
            for object in &graph {
                assert!(
                    core.heap.get(object.0 as usize).is_some(),
                    "live edge {object:?}"
                );
            }
            assert_eq!(core.weakmap_storage[&set].entries.len(), 2);
            assert_eq!(
                core.invoke_inline_method_call(
                    Some(&module),
                    values[0].clone(),
                    Value::Undefined,
                    Vec::new(),
                ),
                Ok(Value::Int(42))
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );

            core.clear_current_register_frame();
            core.set_reg(0, Value::Object(set));
            let seed = core
                .capture_execution_seed()
                .expect("snapshot before reclamation");
            if force_scanning {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes();
            }
            core.collect_garbage();
            core.config.max_total_memory_bytes = memory_limit;
            assert!(core.weakmap_storage[&set].entries.is_empty());
            for object in &graph {
                assert!(
                    core.heap.is_reclaimed(object.0 as usize),
                    "dead edge {object:?}"
                );
            }
            for key in &keys {
                assert!(!core.function_prototypes.contains_key(key));
            }
            let snapshot = seed.0.state.borrow();
            let ExecutionSeed::Materialized {
                heap,
                function_prototypes,
                weakmap_storage,
                ..
            } = snapshot.as_ref()
            else {
                panic!("collection must preserve the pending snapshot");
            };
            assert_eq!(weakmap_storage[&set].entries.len(), 2);
            for object in &graph {
                assert!(heap.get(object.0 as usize).is_some());
            }
            for key in &keys {
                assert!(function_prototypes.contains_key(key));
            }
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn prototype_only_roots_preserve_bound_callable_identity_and_invocation() {
        for force_scanning in [false, true] {
            let module = carrier_module(
                "(() => { const captured = { answer: 30 }; \
                 function target(value) { return captured.answer + this.offset + value; } \
                 const bound = target.bind({ offset: 7 }, 5); \
                 bound.tag = { value: 9 }; \
                 delete bound.name; delete bound.length; \
                 return [Object.create(bound), bound, captured]; })()",
            );
            let mut core = carrier_core();
            let Value::Object(result) =
                core.execute(&module).expect("create bound prototype").value
            else {
                panic!("fixture returns an array");
            };
            let values = core.read_array_like_values(result);
            let (Value::Object(holder), Value::BuiltinFunction(bound), Value::Object(payload)) =
                (&values[0], &values[1], &values[2])
            else {
                panic!("holder, bound callable and captured payload");
            };
            let (holder, payload) = (*holder, *payload);
            let state = ObjectId(bound.bound_object.expect("bound private state"));
            let backing = core.heap[holder.0 as usize]
                .prototype
                .expect("backing prototype");
            let (_, Value::Object(receiver), _, _) = core
                .bound_function_parts(bound)
                .expect("bound receiver state")
            else {
                panic!("fixture binds an object receiver");
            };
            core.join_direct_object_mutation_label(receiver, &Label::Secret)
                .expect("late retained-state mutation");
            assert_eq!(
                core.native_builtin_state_label_with_floor(&module, holder, Label::Public)
                    .expect("bounded retained-state walk"),
                Label::Secret,
                "a callable reached only through its backing must retain bound-state labels"
            );
            core.clear_current_register_frame();
            core.set_reg(0, Value::Object(holder));
            let memory_limit = core.config.max_total_memory_bytes;
            if force_scanning {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes();
            }
            core.collect_garbage();
            core.config.max_total_memory_bytes = memory_limit;
            for object in [state, backing, payload] {
                assert!(core.heap.get(object.0 as usize).is_some());
            }
            let restored = core
                .dispatch_builtin_hostcall(
                    "builtin:ObjectGetPrototypeOf",
                    RegRange { start: 0, count: 1 },
                    Some(&module),
                )
                .expect("recover the callable from its strong prototype link");
            assert_eq!(restored, values[1]);
            assert_eq!(
                core.invoke_inline_method_call(
                    Some(&module),
                    restored,
                    Value::Undefined,
                    Vec::new()
                ),
                Ok(Value::Int(42))
            );
            core.clear_current_register_frame();
            core.collect_garbage();
            for object in [holder, state, backing, payload] {
                assert!(core.heap.is_reclaimed(object.0 as usize));
            }
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn native_callable_receivers_and_backings_have_conditional_lifetimes() {
        enum NativeReceiverFixture {
            Script(&'static str),
            BoundIteratorNext,
        }
        for fixture in [
            NativeReceiverFixture::Script(
                "(() => { const receiver = new Intl.NumberFormat('en-US'); \
                 const callable = receiver.format; callable.tag = { kept: 1 }; \
                 return [Object.create(callable), callable, receiver]; })()",
            ),
            NativeReceiverFixture::Script(
                "(() => { let callable; const receiver = new Promise(resolve => { callable = resolve; }); \
                 callable(7); callable.tag = { kept: 1 }; \
                 return [Object.create(callable), callable, receiver]; })()",
            ),
            NativeReceiverFixture::BoundIteratorNext,
        ] {
            for force_scanning in [false, true] {
                for root_callable in [false, true] {
                    let (module, mut core, holder, callable, receiver) = match fixture {
                        NativeReceiverFixture::Script(source) => {
                            let module = carrier_module(source);
                            let mut core = carrier_core();
                            let Value::Object(result) = core
                                .execute(&module)
                                .expect("native receiver fixture")
                                .value
                            else {
                                panic!("fixture returns witnesses");
                            };
                            let values = core.read_array_like_values(result);
                            let (Value::Object(holder), Value::BuiltinFunction(callable)) =
                                (&values[0], &values[1])
                            else {
                                panic!("holder and native callable");
                            };
                            (module, core, *holder, callable.clone(), values[2].clone())
                        }
                        NativeReceiverFixture::BoundIteratorNext => {
                            // `[3, 9].values().next` is the shared `%ArrayIteratorPrototype%.next`
                            // method (unbound, per ES2020 22.1.5.2.1 / be39590fec); verify that
                            // and also exercise conditional lifetime for a handle-bound
                            // `IteratorNext` carrier (`PrototypeCarrier::NativeIterator`).
                            let module = carrier_module(
                                "(() => { const receiver = [3, 9].values(); \
                                 const protoNext = receiver.next; \
                                 const wrap = (callable) => { \
                                     callable.tag = { kept: 1 }; \
                                     return Object.create(callable); \
                                 }; \
                                 return [receiver, protoNext, wrap]; })()",
                            );
                            let mut core = carrier_core();
                            let Value::Object(result) = core
                                .execute(&module)
                                .expect("iterator receiver fixture")
                                .value
                            else {
                                panic!("fixture returns witnesses");
                            };
                            let values = core.read_array_like_values(result);
                            let (Value::Iterator(handle), Value::BuiltinFunction(proto_next), wrap) =
                                (&values[0], &values[1], values[2].clone())
                            else {
                                panic!("iterator, shared prototype next, and wrapper");
                            };
                            assert!(
                                proto_next.iterator_handle.is_none()
                                    && proto_next.bound_object.is_none(),
                                "shared %ArrayIteratorPrototype%.next must not pin an iterator instance"
                            );
                            let mut callable =
                                BuiltinFunction::new_kind(BuiltinFunctionKind::IteratorNext);
                            callable.iterator_handle = Some(*handle);
                            let Value::Object(holder) = core
                                .invoke_inline_method_call(
                                    Some(&module),
                                    wrap,
                                    Value::Undefined,
                                    vec![Value::BuiltinFunction(callable.clone())],
                                )
                                .expect("attach tag and create holder over bound IteratorNext")
                            else {
                                panic!("wrapper returns holder object");
                            };
                            (module, core, holder, callable, Value::Iterator(*handle))
                        }
                    };
                    let key =
                        InterpreterCore::builtin_function_own_property_key(&callable).unwrap();
                    let backing = core.function_prototypes[&key];
                    assert!(
                        core.gc_prototype_carrier(&key.0, key.1).is_some(),
                        "receiver-bearing native backings must not become permanent roots"
                    );
                    if matches!(receiver, Value::Promise(_) | Value::Iterator(_)) {
                        assert_eq!(
                            core.native_builtin_state_label_with_floor(
                                &module,
                                holder,
                                Label::Public
                            )
                            .unwrap(),
                            Label::TopSecret,
                            "unmodeled retained capabilities stay opaque to bounded imports"
                        );
                    }
                    core.clear_current_register_frame();
                    core.set_reg(
                        0,
                        if root_callable {
                            Value::BuiltinFunction(callable.clone())
                        } else {
                            Value::Object(holder)
                        },
                    );
                    let memory_limit = core.config.max_total_memory_bytes;
                    if force_scanning {
                        core.config.max_total_memory_bytes = core.estimated_memory_bytes();
                    }
                    core.collect_garbage();
                    core.config.max_total_memory_bytes = memory_limit;
                    assert_eq!(core.function_prototypes.get(&key), Some(&backing));
                    assert_eq!(
                        core.callable_identity_for_backing(None, backing),
                        Some(Value::BuiltinFunction(callable.clone()))
                    );
                    assert!(core.heap[backing.0 as usize].properties.contains_key("tag"));
                    match &receiver {
                        Value::Object(id) => {
                            assert!(core.heap.get(id.0 as usize).is_some());
                            assert_eq!(
                                core.invoke_inline_method_call(
                                    Some(&module),
                                    Value::BuiltinFunction(callable),
                                    Value::Undefined,
                                    vec![Value::Int(1234)]
                                ),
                                Ok(Value::str("1,234"))
                            );
                        }
                        Value::Promise(handle) => assert!(
                            core.promise_store
                                .get(crate::promise_model::PromiseHandle(*handle))
                                .is_ok()
                        ),
                        Value::Iterator(handle) => {
                            assert!(core.iterators.get(*handle as usize).is_some())
                        }
                        _ => panic!("native receiver carrier"),
                    }
                    core.clear_current_register_frame();
                    core.collect_garbage();
                    assert!(!core.function_prototypes.contains_key(&key));
                    assert!(core.heap.is_reclaimed(backing.0 as usize));
                    match receiver {
                        Value::Object(id) => assert!(core.heap.is_reclaimed(id.0 as usize)),
                        Value::Promise(handle) => assert!(
                            core.promise_store
                                .get(crate::promise_model::PromiseHandle(handle))
                                .is_err()
                        ),
                        Value::Iterator(handle) => {
                            assert!(core.iterators.get(handle as usize).is_none())
                        }
                        _ => unreachable!(),
                    }
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes()
                    );
                }
            }
        }
    }

    #[test]
    fn async_disposable_stack_does_not_retain_a_promise_for_each_await() {
        let module = carrier_module(
            "const s = new AsyncDisposableStack(); const gate = Promise.resolve(7); \
             const next = () => gate; for(let i=0; i<128; ++i) s.defer(next); \
             const output = s.disposeAsync(); [gate, output]",
        );
        let mut core = carrier_core();
        core.config.node_builtins = NodeBuiltinTarget::Node26;
        let initial_id = core.next_promise_reaction_callable_id;
        core.execute(&module).unwrap();
        assert_eq!(core.next_promise_reaction_callable_id, initial_id + 2);
        assert!(core.promise_reaction_callables.is_empty());
        assert!(core.promise_store.slot_count() >= 130);
        assert_eq!(core.promise_store.len(), 2);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn disposable_stack_traces_resources_through_move_and_seed_restore() {
        let module = carrier_module(
            "(() => { const s = new DisposableStack(); const payload = { n: 9 }; \
                s.adopt(payload, x => { x.n += 1; }); return [s.move(), payload]; })()",
        );
        for force_scan in [false, true] {
            let mut core = carrier_core();
            core.config.node_builtins = NodeBuiltinTarget::Node26;
            let object_id = |v: &Value| match v {
                Value::Object(id) => Some(*id),
                _ => None,
            };
            let result = core.execute(&module).unwrap().value;
            let pair = core.read_array_like_values(object_id(&result).unwrap());
            let stack = object_id(&pair[0]).unwrap();
            let resource = object_id(&pair[1]).unwrap();
            let encoded = serde_json::to_value(&core.heap[stack.0 as usize]).unwrap();
            let decoded: HeapObject = serde_json::from_value(encoded.clone()).unwrap();
            assert_eq!(decoded, core.heap[stack.0 as usize]);
            let mut invalid = encoded;
            invalid["host_slots"]["DisposableStack"]["resources"][0]["method"] =
                serde_json::to_value(Value::Int(7)).unwrap();
            assert!(serde_json::from_value::<HeapObject>(invalid).is_err());
            core.clear_current_register_frame();
            core.set_reg(0, Value::Object(stack));
            let seed = core.capture_execution_seed().unwrap();
            let max = core.config.max_total_memory_bytes;
            if force_scan {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes();
            }
            core.collect_garbage();
            core.config.max_total_memory_bytes = max;
            assert!(core.heap.get(resource.0 as usize).is_some());
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            core.reset_execution_state_from_seed(&seed).unwrap();
            let dispose = core
                .get_v(
                    &module,
                    &Value::Object(stack),
                    &RuntimePropertyKey::from("dispose"),
                )
                .unwrap();
            core.invoke_inline_method_call(
                Some(&module),
                dispose,
                Value::Object(stack),
                Vec::new(),
            )
            .unwrap();
            assert_eq!(
                core.chain_data_property(resource, "n"),
                Some(&Value::Int(10))
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn generated_function_global_object_outlives_both_public_aliases_until_rotation() {
        for force_scanning in [false, true] {
            let mut core = carrier_core();
            core.ensure_generated_function_realm_globals().unwrap();
            let global = core.generated_function_global_object.unwrap();
            let bindings = core.generated_function_realm_globals.as_ref().unwrap();
            for name in ["globalThis", "global"] {
                let alias = bindings.get(name).unwrap();
                assert_eq!(alias.value().unwrap(), Value::Object(global));
                alias.set_state(Value::Undefined, true).unwrap();
            }
            core.sync_estimated_memory_bytes().unwrap();
            let memory_limit = core.config.max_total_memory_bytes;
            if force_scanning {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes();
            }
            core.collect_garbage();
            core.config.max_total_memory_bytes = memory_limit;
            assert!(core.heap.get(global.0 as usize).is_some());
            core.rotate_generated_function_realm().unwrap();
            assert!(core.generated_function_global_object.is_none());
            core.collect_garbage();
            assert!(core.heap.get(global.0 as usize).is_none());
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn exotic_prototype_identity_survives_collection_serialization_and_seeds() {
        for force_scanning in [false, true] {
            let module = carrier_module(
                "(() => { const payload = { answer: 42 }; \
                 function* make() { yield payload.answer; } \
                 make.prototype = { obsolete: true }; \
                 const target = make(); make.prototype = Object.prototype; \
                 return [target, payload]; })()",
            );
            let mut core = carrier_core();
            let Value::Object(result) = core
                .execute(&module)
                .expect("exotic identity fixture")
                .value
            else {
                panic!("fixture returns witnesses");
            };
            let values = core.read_array_like_values(result);
            let target = values[0].clone();
            let Value::Generator(generator_id) = target else {
                panic!("generator target");
            };
            let Value::Object(payload) = values[1] else {
                panic!("captured payload");
            };
            let obsolete = core.generators[generator_id as usize]
                .prototype
                .expect("captured initial prototype");
            let backing = core
                .own_property_holder(Some(&module), &target, true)
                .expect("materialize exotic backing")
                .expect("generator backing");
            assert!(
                core.object_set_prototype(Some(&module), backing, None, 0)
                    .unwrap()
            );
            let holder = core.alloc_object_with_prototype(Some(backing)).unwrap();
            let encoded = serde_json::to_value(&core.heap[backing.0 as usize]).unwrap();
            let decoded: HeapObject = serde_json::from_value(encoded.clone()).unwrap();
            assert_eq!(decoded.exotic_identity(), Some(&target));
            assert!(decoded.callable_identity().is_none());
            for invalid_value in [Value::Int(1), Value::Object(holder), Value::Function(0)] {
                let mut invalid = encoded.clone();
                invalid["host_slots"]["ExoticIdentity"] =
                    serde_json::to_value(invalid_value).unwrap();
                assert!(serde_json::from_value::<HeapObject>(invalid).is_err());
            }
            core.clear_current_register_frame();
            core.set_reg(0, Value::Object(holder));
            let seed = core
                .capture_execution_seed()
                .expect("capture exotic identity");
            let memory_limit = core.config.max_total_memory_bytes;
            if force_scanning {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes();
            }
            core.collect_garbage();
            core.config.max_total_memory_bytes = memory_limit;
            assert!(core.generators.get(generator_id as usize).is_some());
            assert!(core.heap.get(payload.0 as usize).is_some());
            assert!(core.heap.is_reclaimed(obsolete.0 as usize));
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
            core.reset_execution_state_from_seed(&seed)
                .expect("restore exotic identity");
            let recovered = core.prototype_value_for_link(Some(&module), Some(backing));
            assert_eq!(recovered, target);
            let Value::Object(step) = core
                .invoke_inline_method_call(
                    Some(&module),
                    Value::BuiltinFunction(BuiltinFunction::new_kind(
                        BuiltinFunctionKind::GeneratorNext,
                    )),
                    recovered,
                    Vec::new(),
                )
                .expect("resume prototype-retained generator")
            else {
                panic!("generator step");
            };
            assert_eq!(
                core.heap[step.0 as usize].properties.get("value"),
                Some(&Value::Int(42))
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn native_callable_identity_survives_collection_serialization_and_seeds() {
        for force_scanning in [false, true] {
            let module = carrier_module(
                "(() => { const target = Math.max; const holder = Object.create(target); \
                 delete target.name; delete target.length; return [holder, target]; })()",
            );
            let mut core = carrier_core();
            let Value::Object(result) = core
                .execute(&module)
                .expect("native identity fixture")
                .value
            else {
                panic!("fixture returns witnesses");
            };
            let values = core.read_array_like_values(result);
            let Value::Object(holder) = values[0] else {
                panic!("holder object");
            };
            let target = values[1].clone();
            let backing = core.heap[holder.0 as usize]
                .prototype
                .expect("callable backing");
            let encoded = serde_json::to_value(&core.heap[backing.0 as usize])
                .expect("serialize callable backing");
            let decoded: HeapObject =
                serde_json::from_value(encoded.clone()).expect("deserialize callable backing");
            assert_eq!(
                decoded.callable_identity(),
                core.heap[backing.0 as usize].callable_identity()
            );
            let mut invalid = encoded;
            invalid["host_slots"]["CallableIdentity"]["value"] =
                serde_json::to_value(Value::Function(0)).expect("bare function wire value");
            assert!(
                serde_json::from_value::<HeapObject>(invalid).is_err(),
                "module-local function identities require ownership metadata"
            );
            core.clear_current_register_frame();
            core.set_reg(0, Value::Object(holder));
            let seed = core
                .capture_execution_seed()
                .expect("capture identity slot");
            let memory_limit = core.config.max_total_memory_bytes;
            if force_scanning {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes();
            }
            core.collect_garbage();
            core.config.max_total_memory_bytes = memory_limit;
            assert_eq!(
                core.callable_identity_for_backing(None, backing),
                Some(target.clone())
            );
            core.reset_execution_state_from_seed(&seed)
                .expect("restore identity slot");
            let recovered = core.prototype_value_for_link(Some(&module), Some(backing));
            assert_eq!(recovered, target);
            assert_eq!(
                core.invoke_inline_method_call(
                    Some(&module),
                    recovered,
                    Value::Undefined,
                    vec![Value::Int(3), Value::Int(9)]
                ),
                Ok(Value::Int(9))
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn bare_function_backing_identity_retains_its_module_owner() {
        let module = carrier_module("function owned() {} owned;");
        let mut foreign = module.clone();
        foreign.header.source_label = "foreign-identity.js".into();
        let mut core = carrier_core();
        let function = Value::Function(0);
        let backing = core
            .ensure_function_own_property_object(&module, &function)
            .expect("materialize bare function")
            .expect("function backing");
        assert_eq!(
            core.callable_identity_for_backing(Some(&module), backing),
            Some(function)
        );
        assert_eq!(
            core.callable_identity_for_backing(Some(&foreign), backing),
            None
        );
        assert_eq!(core.callable_identity_for_backing(None, backing), None);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn bound_function_backings_restore_with_execution_seeds() {
        let module = carrier_module("Math.max.bind(null, 10)");
        let mut core = carrier_core();
        let bound = core.execute(&module).expect("bind native target").value;
        let backing = core
            .ensure_function_own_property_object(&module, &bound)
            .expect("backing allocation")
            .expect("bound backing");
        core.set_object_property(backing, "tag".into(), Value::Int(42))
            .expect("own property");
        core.clear_current_register_frame();
        core.set_reg(0, bound.clone());
        let seed = core
            .capture_execution_seed()
            .expect("capture bound identity");
        core.clear_current_register_frame();
        core.collect_garbage();
        assert!(core.heap.is_reclaimed(backing.0 as usize));
        core.reset_execution_state_from_seed(&seed)
            .expect("restore bound identity");
        assert_eq!(
            core.function_own_property_object(&module, &bound)
                .expect("restored key"),
            Some(backing)
        );
        assert_eq!(
            core.heap[backing.0 as usize].properties.get("tag"),
            Some(&Value::Int(42))
        );
        assert_eq!(
            core.invoke_inline_method_call(
                Some(&module),
                bound,
                Value::Undefined,
                vec![Value::Int(5)]
            ),
            Ok(Value::Int(10))
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn bound_function_weak_membership_churn_reclaims_backings_and_captures() {
        let module = carrier_module(
            "let count = 0; const weak = new WeakSet(); \
             const keep = ((value) => value + 1).bind(null); keep.payload = { answer: 40 }; \
             for (let i = 0; i < 800; i++) { \
               const callback = ((value) => value.answer).bind(null, { answer: i }); \
               callback.extra = { iteration: i }; weak.add(callback); \
               if (weak.has(callback) && callback() === i) count++; \
             } count + keep(keep.payload.answer)",
        );
        let mut core = carrier_core();
        core.config.max_heap_objects = 512;
        core.set_gc_stress_interval(Some(64));
        assert_eq!(
            core.execute(&module)
                .expect("bounded bound-function churn")
                .value,
            Value::Int(841)
        );
        core.collect_garbage();
        assert!(core.gc_stats().reclaimed_objects >= 800);
        let retained = core
            .function_prototypes
            .keys()
            .filter(|(owner, _)| *owner == InterpreterCore::bound_function_own_property_owner())
            .count();
        assert!(retained <= 8, "{retained} bound backings retained");
        assert!(
            core.weakmap_storage
                .values()
                .all(|storage| storage.entries.len() <= 4)
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn noncanonical_builtin_metadata_retains_distinct_structural_identity() {
        let canonical = BuiltinFunction::bound_to(BuiltinFunctionKind::BoundFunction, ObjectId(7));
        let mut with_specifier = canonical.clone();
        with_specifier.module_specifier = BuiltinModuleSpecifier::from_nonempty("custom-bound");
        let mut with_iterator = canonical.clone();
        with_iterator.iterator_handle = Some(11);
        let keys = [&canonical, &with_specifier, &with_iterator]
            .map(|builtin| InterpreterCore::builtin_function_own_property_key(builtin).unwrap());
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);
        assert_ne!(keys[1], keys[2]);
        let core = carrier_core();
        assert!(matches!(
            core.gc_prototype_carrier(&keys[0].0, keys[0].1),
            Some(PrototypeCarrier::BoundFunction)
        ));
        assert!(core.gc_prototype_carrier(&keys[1].0, keys[1].1).is_none());
        assert!(core.gc_prototype_carrier(&keys[2].0, keys[2].1).is_none());
    }

    #[test]
    fn prototype_surviving_its_closure_does_not_become_a_permanent_registry_root() {
        let module = carrier_module("(function Detached() {})");
        let mut core = carrier_core();
        let Value::Closure(closure) = core.execute(&module).expect("create closure").value else {
            panic!("fixture returns a closure");
        };
        let prototype = core
            .ensure_closure_prototype(&module, closure)
            .expect("prototype");
        let key = (core.prototype_owner_ids(&module).closure, closure);
        assert!(
            core.proxy_aware_delete_runtime_property(
                Some(&module),
                prototype,
                &RuntimePropertyKey::String(JsString::from("constructor")),
                0,
            )
            .expect("detach constructor")
        );
        core.clear_current_register_frame();
        core.set_reg(0, Value::Object(prototype));
        core.collect_garbage();
        assert!(core.closures.get(closure as usize).is_none());
        assert!(core.heap.get(prototype.0 as usize).is_some());
        assert!(!core.function_prototypes.contains_key(&key));
        core.set_reg(0, Value::Undefined);
        core.collect_garbage();
        assert!(core.heap.is_reclaimed(prototype.0 as usize));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn temporary_weak_carrier_members_fit_a_bounded_heap_without_registry_growth() {
        let module = carrier_module(
            "const weak = new WeakSet(); const keep = function (n) { return n + 1; }; \
             keep.answer = { value: 40 }; weak.add(keep); let count = 0; \
             for (let i = 0; i < 800; i++) { const payload = { value: i }; \
               const f = function () { return payload.value; }; \
               const p = Promise.resolve(payload); const it = [payload].values(); \
               weak.add(f); weak.add(p); weak.add(it); \
               f.extra = payload; p.extra = payload; it.extra = payload; \
               if (weak.has(f) && weak.has(p) && weak.has(it)) count++; \
             } count + keep(keep.answer.value)",
        );
        let mut core = carrier_core();
        core.config.max_heap_objects = 512;
        core.set_gc_stress_interval(Some(64));
        assert_eq!(
            core.execute(&module).expect("bounded carrier churn").value,
            Value::Int(841)
        );
        core.collect_garbage();
        let stats = core.gc_stats();
        assert!(stats.reclaimed_closures >= 750, "{stats:?}");
        assert!(stats.reclaimed_promises >= 750, "{stats:?}");
        assert!(stats.reclaimed_iterators >= 750, "{stats:?}");
        let dynamic_entries = core
            .function_prototypes
            .keys()
            .filter(|(owner, id)| core.gc_prototype_carrier(owner, *id).is_some())
            .count();
        assert!(
            dynamic_entries <= 16,
            "{dynamic_entries} carrier backing entries retained"
        );
        assert!(
            core.weakmap_storage
                .values()
                .all(|storage| storage.entries.len() <= 12)
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn cached_module_exception_is_a_gc_root_after_pending_throw_is_consumed() {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "gc-entry.mjs".into(),
                    text: "0;".into(),
                },
                ParseGoal::Module,
                &ParserOptions::default(),
            )
            .expect("parse fixture");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "gc-entry.mjs"),
            &LoweringContext::new("gc-failure", "gc-decision", "gc-policy"),
        )
        .expect("lower fixture")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "gc-cached-module-exception");
        core.ensure_module_record(&module, "failed.mjs")
            .expect("failed module record");
        let thrown = core
            .alloc_object_with_prototype(None)
            .expect("thrown object");
        let child = core
            .alloc_object_with_prototype(None)
            .expect("nested thrown payload");
        core.set_object_property(thrown, "payload".into(), Value::Object(child))
            .expect("nested payload");
        let garbage = core
            .alloc_object_with_prototype(None)
            .expect("unrooted object");
        core.replace_pending_abrupt_slots(Some((Value::Object(thrown), Label::Secret)), None)
            .expect("original throw");
        core.cache_pending_module_exception("failed.mjs")
            .expect("retain throw");
        core.clear_pending_exception_slot();

        core.collect_garbage();
        assert!(core.heap.get(thrown.0 as usize).is_some());
        assert!(core.heap.get(child.0 as usize).is_some());
        assert!(core.heap.is_reclaimed(garbage.0 as usize));
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
        assert!(matches!(
            core.rethrow_cached_module_exception::<()>("failed.mjs"),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(core.pending_exception, Some(Value::Object(thrown)));
        assert_eq!(core.pending_exception_label, Label::Secret);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    fn execute(source: &str, drop_execution_roots: bool) -> String {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "gc-unit.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "gc-unit.js"),
            &LoweringContext::new("gc-trace", "gc-decision", "gc-policy"),
        )
        .expect("lower")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        core.set_gc_stress_interval(Some(1));
        core.gc.drop_execution_roots = drop_execution_roots;
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| core.execute(&module))) {
            Ok(Ok(result)) => format!("{:?}", result.value),
            Ok(Err(error)) => format!("error: {error:?}"),
            Err(_) => "panic".to_string(),
        }
    }

    #[test]
    fn parked_caller_pins_the_last_dirty_register_across_nested_collection() {
        let last = InterpreterConfig::quickjs_defaults().max_registers - 1;
        for reg in [0, 7, last] {
            let mut core = carrier_core();
            let live = core.alloc_object_with_prototype(None).expect("caller");
            let garbage = core.alloc_object_with_prototype(None).expect("unreachable");
            core.write_reg_with_label(reg, Value::Object(live), Label::Secret)
                .expect("caller register");
            // A returned callee may have left dirty slots above the active
            // window. The snapshot still owns them until it is restored.
            core.register_width = 1;
            core.gc_enter_run_loop();
            core.gc.safe_depth = Some(1);
            core.gc_enter_builtin();
            let snapshot = core.isolate_module_execution().expect("park caller");
            assert_eq!(snapshot.register_dirty_end, reg as usize + 1);
            assert_eq!(core.register_dirty_end, 0);
            let arm = core.gc_arm_nested(&[GcPin::ModuleExecution(&snapshot)]);
            assert!(arm.is_some());
            core.gc_enter_run_loop();
            core.collect_garbage();
            assert!(core.heap.get(live.0 as usize).is_some());
            assert!(core.heap.is_reclaimed(garbage.0 as usize));
            core.gc_exit_run_loop();
            core.gc_disarm_nested(arm);
            core.restore_module_execution(snapshot, true);
            core.gc_exit_builtin();
            core.gc_exit_run_loop();
            assert_eq!(core.read_reg(reg).unwrap(), Value::Object(live));
            assert_eq!(core.get_register_label(reg).unwrap(), &Label::Secret);

            core.write_reg(reg, Value::Undefined).unwrap();
            core.collect_garbage();
            assert!(core.heap.is_reclaimed(live.0 as usize));
        }
    }

    /// gc_arm_nested keeps pinned values as they are, where it kept the roots
    /// a marker derived from them (bd-9vouw.504). A collection marks each
    /// pinned value with GcMarker::value, so the two must mark the same
    /// entries, for every kind of value a pin can hold.
    #[test]
    fn marking_pinned_values_marks_what_their_derived_roots_mark() {
        let mut promise_resolve = BuiltinFunction::new_kind(BuiltinFunctionKind::PromiseResolve);
        promise_resolve.bound_object = Some(14);
        let mut iterator_next = BuiltinFunction::new_kind(BuiltinFunctionKind::IteratorNext);
        iterator_next.iterator_handle = Some(15);
        let values = [
            Value::Object(ObjectId(3)),
            Value::Closure(5),
            Value::GeneratorFunction(6),
            Value::AsyncFunction(7),
            Value::AsyncGeneratorFunction(8),
            Value::Promise(9),
            Value::Iterator(10),
            Value::Generator(11),
            Value::AsyncGeneratorObject(12),
            Value::BuiltinFunction(BuiltinFunction::bound_to(
                BuiltinFunctionKind::FunctionPrototype,
                ObjectId(13),
            )),
            Value::BuiltinFunction(promise_resolve),
            Value::BuiltinFunction(iterator_next),
            Value::Accessor {
                get: Some(Arc::new(Value::Object(ObjectId(16)))),
                set: Some(Arc::new(Value::Closure(17))),
            },
            Value::Object(ObjectId(3)),
            Value::str("s"),
            Value::Int(1),
            Value::Undefined,
        ];
        let tables = 32;
        let new_marker = || GcMarker::new(tables, tables, tables, tables, tables, tables, tables);
        let mut direct = new_marker();
        values.iter().for_each(|value| direct.value(value));
        let mut derived = new_marker();
        InterpreterCore::gc_marked_values(&direct)
            .iter()
            .for_each(|value| derived.value(value));
        let marks = |marker: &GcMarker| -> Vec<[bool; 6]> {
            (0..tables)
                .map(|id| {
                    [
                        marker.objects.is_marked(id),
                        marker.closures.is_marked(id),
                        marker.promises.is_marked(id),
                        marker.iterators.is_marked(id),
                        marker.generators.is_marked(id),
                        marker.async_generators.is_marked(id),
                    ]
                })
                .collect()
        };
        assert_eq!(marks(&direct), marks(&derived));
        let marked = marks(&direct);
        for (id, table) in [
            (3, 0),
            (13, 0),
            (16, 0),
            (5, 1),
            (8, 1),
            (17, 1),
            (9, 2),
            (14, 2),
            (10, 3),
            (15, 3),
            (11, 4),
            (12, 5),
        ] {
            assert!(marked[id][table], "entry {id} of table {table} is marked");
        }
        assert_eq!(
            marked.iter().flatten().filter(|mark| **mark).count(),
            14,
            "nothing else is marked"
        );
    }

    /// bd-9vouw.503: gc_arm_nested_values arms exactly as gc_arm_nested
    /// with the same values as `GcPin::Value` pins, and refuses where it
    /// refuses.
    #[test]
    fn arming_with_values_matches_arming_with_value_pins() {
        let values = [
            Value::Object(ObjectId(1)),
            Value::Int(2),
            Value::Closure(3),
            Value::str("s"),
        ];
        let arm_with = |by_values: bool| {
            let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "gc-unit");
            core.gc_enter_run_loop();
            core.gc.safe_depth = Some(1);
            core.gc_enter_builtin();
            let arm = if by_values {
                core.gc_arm_nested_values(values.iter())
            } else {
                let pins = values.iter().map(GcPin::Value).collect::<Vec<_>>();
                core.gc_arm_nested(&pins)
            };
            let pins = core.gc.nested_pins.last().expect("armed");
            let state = (
                arm.is_some(),
                pins.values.clone(),
                pins.scope_frames.len(),
                pins.async_functions_from,
                core.gc.safe_depth,
            );
            core.gc_disarm_nested(arm);
            (state, core.gc.nested_pins.len(), core.gc.safe_depth)
        };
        assert_eq!(arm_with(true), arm_with(false));
        assert_eq!(arm_with(true).0.1, values.to_vec());

        // A builtin dispatched inside another builtin's Rust frame refuses
        // either way.
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "gc-unit");
        core.gc_enter_run_loop();
        core.gc.safe_depth = Some(1);
        core.gc_enter_builtin();
        core.gc_enter_builtin();
        assert!(core.gc_arm_nested_values(values.iter()).is_none());
        assert!(core.gc.nested_pins.is_empty());
    }

    /// Only the outermost builtin at a run-loop level may arm a nested loop
    /// (bd-9vouw.77). A builtin dispatched from inside another builtin's Rust
    /// frame would leave the outer builtin's locals unpinned. A nested run
    /// loop starts with no active builtins of its own.
    #[test]
    fn only_the_outermost_builtin_of_a_run_loop_arms() {
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "gc-unit");
        core.gc_enter_run_loop();
        core.gc.safe_depth = Some(1);
        core.gc_enter_builtin();
        let arm = core.gc_arm_nested(&[]);
        assert!(arm.is_some(), "the outermost builtin arms");
        core.gc_disarm_nested(arm);
        core.gc_enter_builtin();
        assert!(
            core.gc_arm_nested(&[]).is_none(),
            "a nested builtin must not arm"
        );
        core.gc_exit_builtin();

        core.gc_enter_run_loop();
        core.gc.safe_depth = Some(2);
        core.gc_enter_builtin();
        let arm = core.gc_arm_nested(&[]);
        assert!(arm.is_some(), "the armed nested loop's own builtin arms");
        core.gc_disarm_nested(arm);
        core.gc_exit_builtin();
        core.gc_exit_run_loop();
        assert_eq!(
            core.gc.builtin_depth, 1,
            "the outer loop's count is restored"
        );
        core.gc_exit_builtin();
        core.gc_exit_run_loop();
        assert_eq!(core.gc.builtin_depth, 0);
    }

    /// The differential must not be vacuous: dropping one root class changes
    /// the outcome of a program whose object lives only in execution state.
    #[test]
    fn dropping_execution_roots_is_detected() {
        let source =
            "var keep = { v: 7 }; for (let i = 0; i < 50; i++) { const g = { i }; } keep.v";
        assert_eq!(execute(source, false), format!("{:?}", Value::Int(7)));
        assert_ne!(execute(source, true), format!("{:?}", Value::Int(7)));
    }

    /// The private native-util reader retains its realm process even when no
    /// source-visible process binding is in the active module's scope.
    #[test]
    fn private_process_root_keeps_argv_alive_without_a_guest_binding() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [RuntimeCapability::HeapAllocate].into_iter().collect();
        config.process_argv = vec!["runtime".into(), "app.cjs".into(), "--mode=live".into()];
        let mut core = InterpreterCore::new(config, "gc-process-root");
        let process = core.alloc_process_global().expect("process allocation");
        let Some(Value::Object(argv)) = core.heap[process.0 as usize].properties.get("argv") else {
            panic!("process owns argv");
        };
        let argv = *argv;
        // A lexical process shadow must not make the private util reader's
        // actual process object collectible. No register or binding owns it.
        core.process_global_object = Some(process);
        let Value::Object(stdin) = core
            .allocate_push_readable(false, 65_536, None, Label::Internal, true)
            .expect("private guest stream")
        else {
            panic!("expected Readable");
        };
        // After the close event, no stream table keeps this object alive.
        core.clear_readable_execution_state();
        core.process_stdin = Some(stdin);
        let garbage = core.alloc_object_with_prototype(None).expect("garbage");
        core.collect_garbage();
        assert!(core.heap.get(process.0 as usize).is_some());
        assert!(!core.heap.is_reclaimed(stdin.0 as usize));
        assert!(core.heap.get(argv.0 as usize).is_some());
        assert!(core.heap.is_reclaimed(garbage.0 as usize));
        assert_eq!(
            core.heap[argv.0 as usize].properties.get("2"),
            Some(&Value::str("--mode=live"))
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    /// Symbol-keyed properties and exact-only (lone-surrogate) string keys
    /// live in sidecars of the property map that `values()` skips. Objects
    /// reachable only through them must survive; unreferenced ones must not.
    /// The heap is built directly so no stale register can keep them alive.
    #[test]
    fn symbol_and_exact_key_property_values_are_traced() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [RuntimeCapability::HeapAllocate].into_iter().collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        let holder = core.alloc_object_with_prototype(None).expect("holder");
        let via_symbol = core
            .alloc_object_with_prototype(None)
            .expect("symbol target");
        let via_symbol_getter = core
            .alloc_object_with_prototype(None)
            .expect("getter target");
        let via_exact_key = core
            .alloc_object_with_prototype(None)
            .expect("exact target");
        let garbage = core.alloc_object_with_prototype(None).expect("garbage");
        core.mutate_heap(|heap| {
            let properties = &mut heap[holder.0 as usize].properties;
            properties.insert_baseline_symbol_property(
                CoreSymbolId(7),
                BaselineSymbolProperty::Data(Value::Object(via_symbol)),
            );
            properties.insert_baseline_symbol_property(
                CoreSymbolId(8),
                BaselineSymbolProperty::Accessor {
                    get: Some(Value::Object(via_symbol_getter)),
                    set: None,
                },
            );
            properties.insert_exact(
                JsString::from_code_units(&[0xD800]),
                Value::Object(via_exact_key),
            );
        });
        core.set_reg(0, Value::Object(holder));
        core.collect_garbage();
        for (name, id) in [
            ("holder", holder),
            ("symbol data", via_symbol),
            ("symbol accessor", via_symbol_getter),
            ("exact-only key", via_exact_key),
        ] {
            assert!(
                core.heap.get(id.0 as usize).is_some(),
                "{name} was reclaimed"
            );
        }
        assert!(
            core.heap.is_reclaimed(garbage.0 as usize),
            "garbage survived"
        );
    }

    /// The script's completion value is held by the caller across the
    /// event-loop phase. 300 timer callbacks allocate 300,000 objects in
    /// total (collections run between them) and reuse register windows, so
    /// the pin is what keeps the completion alive.
    #[test]
    fn completion_value_survives_event_loop_collection() {
        let source = "let n = 300; function tick() { for (let i = 0; i < 1000; i++) { const g = { i }; } \
                      n = n - 1; if (n > 0) { setTimeout(tick, 0); } } setTimeout(tick, 0); \
                      ({ v: 9 })";
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "gc-unit.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "gc-unit.js"),
            &LoweringContext::new("gc-trace", "gc-decision", "gc-policy"),
        )
        .expect("lower")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Timer,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        let result = core.execute(&module).expect("execute");
        assert!(
            core.gc_stats().collections > 0,
            "no event-loop collection ran"
        );
        let Value::Object(id) = result.value else {
            panic!("completion is not an object: {:?}", result.value);
        };
        let object = core
            .heap
            .get(id.0 as usize)
            .expect("completion value was reclaimed");
        assert_eq!(object.properties.get("v"), Some(&Value::Int(9)));
    }

    /// Memory follows the live set: every full chunk whose objects were all
    /// reclaimed is released, and the heap stays usable (ids keep counting,
    /// rollback truncation still crosses released chunks).
    #[test]
    fn fully_reclaimed_chunks_are_released() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [RuntimeCapability::HeapAllocate].into_iter().collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        let holder = core.alloc_object_with_prototype(None).expect("holder");
        let first_garbage = core.heap.len();
        for _ in 0..10 * HEAP_CHUNK_SLOTS {
            core.alloc_object_with_prototype(None).expect("garbage");
        }
        let end = core.heap.len();
        let full_garbage_chunks: Vec<usize> =
            (first_garbage.div_ceil(HEAP_CHUNK_SLOTS)..end / HEAP_CHUNK_SLOTS).collect();
        assert!(full_garbage_chunks.len() >= 9);
        let resident_before = core.heap.resident_chunks();

        core.set_reg(0, Value::Object(holder));
        core.collect_garbage();

        for chunk in &full_garbage_chunks {
            assert!(core.heap.chunks[*chunk].is_none(), "chunk {chunk} kept");
        }
        assert_eq!(
            core.heap.resident_chunks(),
            resident_before - full_garbage_chunks.len()
        );
        assert!(
            core.heap.get(holder.0 as usize).is_some(),
            "holder reclaimed"
        );
        let dead = full_garbage_chunks[0] * HEAP_CHUNK_SLOTS;
        assert!(core.heap.is_reclaimed(dead));
        assert_eq!(core.heap.len(), end, "ids are never reused");

        let fresh = core.alloc_object_with_prototype(None).expect("fresh");
        assert_eq!(fresh.0 as usize, end);
        assert!(core.heap.get(end).is_some());

        // A transactional rollback truncates back into a released chunk.
        let mut heap = core.heap.clone();
        let rollback_len = dead + 7;
        heap.truncate(rollback_len);
        assert_eq!(heap.len(), rollback_len);
        assert!(heap.is_reclaimed(dead));
        heap.push(heap[holder.0 as usize].clone());
        assert!(heap.get(rollback_len).is_some());
        assert_eq!(heap.len(), rollback_len + 1);
    }

    /// A reclaimed object's IFC mutation label is purged and its charge
    /// released; a live object keeps its label.
    #[test]
    fn mutation_labels_of_reclaimed_objects_are_purged() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [RuntimeCapability::HeapAllocate].into_iter().collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        let holder = core.alloc_object_with_prototype(None).expect("holder");
        let garbage = core.alloc_object_with_prototype(None).expect("garbage");
        for id in [holder, garbage] {
            core.join_direct_object_mutation_label(id, &Label::Secret)
                .expect("label charge");
        }
        let charged = core.object_mutation_labels_memory_bytes();
        assert!(charged > 0);
        core.set_reg(0, Value::Object(holder));
        core.collect_garbage();
        assert_eq!(
            core.object_mutation_labels.get(&holder),
            Some(&Label::Secret)
        );
        assert!(!core.object_mutation_labels.contains_key(&garbage));
        assert_eq!(core.object_mutation_labels_memory_bytes(), charged / 2);
    }

    /// Before collections existed the write-barrier remembered set only
    /// grew: one entry per object ever written. A collection clears it.
    #[test]
    fn collection_clears_the_remembered_set() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [RuntimeCapability::HeapAllocate].into_iter().collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        let holder = core.alloc_object_with_prototype(None).expect("holder");
        let garbage = core.alloc_object_with_prototype(None).expect("garbage");
        core.gc_write_barrier(holder);
        core.gc_write_barrier(garbage);
        assert_eq!(core.gc_remembered_set_size(), 2);
        core.set_reg(0, Value::Object(holder));
        core.collect_garbage();
        assert_eq!(core.gc_remembered_set_size(), 0);
        assert!(
            core.heap.get(holder.0 as usize).is_some(),
            "holder reclaimed"
        );
    }

    /// A dead arrow closure used to stay charged forever: its 32-byte entry
    /// plus its lexical-`this` side-table entry (48+ bytes), so 8,000 of them
    /// (at least 640 KB) could not fit a 256 KiB budget with nothing live. Now
    /// the loop completes, the side table holds only live closures, and fully
    /// dead closure chunks are released.
    #[test]
    fn dead_closures_release_their_charge_side_tables_and_chunks() {
        let source =
            "let s = 0; for (let i = 0; i < 8000; i++) { const f = () => i; s += f() & 1; } s";
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "gc-unit.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "gc-unit.js"),
            &LoweringContext::new("gc-trace", "gc-decision", "gc-policy"),
        )
        .expect("lower")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.max_total_memory_bytes = 256 * 1024;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        let result = core.execute(&module).expect("execute");
        assert_eq!(result.value, Value::Int(4000));
        let stats = core.gc_stats();
        assert!(stats.reclaimed_closures >= 6_000, "{stats:?}");
        assert!(core.closures.len() >= 8_000);
        assert!(
            core.arrow_lexical_this.len() < 2 * CLOSURE_CHUNK_SLOTS,
            "lexical-this entries of dead closures kept: {}",
            core.arrow_lexical_this.len()
        );
        let resident = core.closures.chunks.iter().flatten().count();
        assert!(
            resident <= 3 && core.closures.chunks.len() >= 8,
            "{resident} of {} closure chunks resident",
            core.closures.chunks.len()
        );
    }

    /// `ReclaimableTable`: ids are never reused, a reclaimed id reads as
    /// `None`, a fully reclaimed chunk is released, popping back into a
    /// released chunk works, and the running byte total re-measures entries
    /// borrowed mutably since the last read.
    #[test]
    fn reclaimable_table_releases_chunks_and_tracks_bytes() {
        // An entry's "size" is its value.
        fn measure(value: &u64) -> u64 {
            *value
        }
        let mut table: ReclaimableTable<u64> = ReclaimableTable::new("entry", measure);
        for _ in 0..3 * TABLE_CHUNK_SLOTS {
            table.push(2);
        }
        assert_eq!(table.estimated_bytes(), 6 * TABLE_CHUNK_SLOTS as u64);
        table[5] += 1;
        assert_eq!(table.estimated_bytes(), 6 * TABLE_CHUNK_SLOTS as u64 + 1);
        for id in TABLE_CHUNK_SLOTS..2 * TABLE_CHUNK_SLOTS {
            assert!(table.reclaim(id).is_some());
        }
        assert!(table.chunks[1].is_none(), "fully reclaimed chunk kept");
        assert!(table.get(TABLE_CHUNK_SLOTS).is_none());
        assert_eq!(table.len(), 3 * TABLE_CHUNK_SLOTS);
        assert_eq!(table.estimated_bytes(), 4 * TABLE_CHUNK_SLOTS as u64 + 1);
        assert_eq!(table.iter().count(), 2 * TABLE_CHUNK_SLOTS);
        // Roll back into the released chunk, then keep allocating.
        while table.len() > TABLE_CHUNK_SLOTS + 3 {
            table.pop();
        }
        assert!(table.get(TABLE_CHUNK_SLOTS + 1).is_none());
        table.push(7);
        assert_eq!(table[TABLE_CHUNK_SLOTS + 3], 7);
        assert_eq!(table.estimated_bytes(), 2 * TABLE_CHUNK_SLOTS as u64 + 8);
    }

    /// Completed async-function records are reclaimed: an await loop keeps
    /// only the records still running or suspended.
    #[test]
    fn completed_async_function_records_are_reclaimed() {
        let source = "let s = 0; async function f(i) { return i; } \
                      (async () => { for (let i = 0; i < 3000; i++) { s += await f(i); } })(); s";
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "gc-unit.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "gc-unit.js"),
            &LoweringContext::new("gc-trace", "gc-decision", "gc-policy"),
        )
        .expect("lower")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        core.set_gc_stress_interval(Some(64));
        core.execute(&module).expect("execute");
        let stats = core.gc_stats();
        assert!(core.async_functions.len() >= 3000);
        assert!(
            stats.reclaimed_async_functions >= 2000,
            "reclaimed only {} async records",
            stats.reclaimed_async_functions
        );
        assert!(core.async_functions.live < core.async_functions.len() / 2);
    }

    /// Every object written after allocation is listed as dirty for the
    /// running heap byte total. A loop that never re-derives memory used to
    /// grow that list by one id per iteration forever; each collection now
    /// drains it.
    #[test]
    fn collections_drain_the_heap_dirty_list() {
        let source = "let s = 0; for (let i = 0; i < 20000; i++) { \
                      const o = { p: { i } }; s += o.p.i & 1; } s";
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "gc-unit.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "gc-unit.js"),
            &LoweringContext::new("gc-trace", "gc-decision", "gc-policy"),
        )
        .expect("lower")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.max_heap_objects = 2_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        let result = core.execute(&module).expect("execute");
        assert_eq!(result.value, Value::Int(10000));
        assert!(core.gc_stats().collections >= 10);
        // Bounded by what was written since the last collection, not by the
        // 40,000 objects allocated.
        let dirty = core.heap.dirty.borrow().len();
        assert!(dirty < 2_000, "{dirty} dirty heap ids retained");
    }

    /// Each `await` registered an internal reaction promise as the key of
    /// its resumption context and never settled it, so it stayed a root:
    /// one promise record per await, retained after every collection. Once
    /// the awaiting code resumes, the carrier is removed.
    #[test]
    fn resumed_awaits_leave_no_promise_records_behind() {
        let source = "async function f(i) { return i; } (async () => { let s = 0; \
                      for (let i = 0; i < 3000; i++) { s += await f(i); } })(); 0";
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "gc-unit.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("parse");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "gc-unit.js"),
            &LoweringContext::new("gc-trace", "gc-decision", "gc-policy"),
        )
        .expect("lower")
        .ir3;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "gc-unit");
        core.execute(&module).expect("execute");
        assert!(core.promise_store.slot_count() >= 6_000);
        core.collect_garbage();
        let retained = core.promise_store.len();
        assert!(retained < 16, "{retained} promise records retained");
        assert!(core.async_resumption_contexts.is_empty());
    }

    #[test]
    fn json_live_intervals_require_all_marks_across_words_and_chunks() {
        let n = HEAP_CHUNK_SLOTS;
        let mut marks = ChunkedMarks::new(3 * n + 4);
        for id in (61..=n + 64).chain(3 * n..3 * n + 4) {
            if id != n - 1 {
                marks.mark(id);
            }
        }
        assert!(marks.covers(61..=63));
        assert!(marks.covers(64..=n - 2));
        assert!(marks.covers(n..=n + 64));
        assert!(marks.covers(3 * n + 3..=3 * n + 3));
        assert!(!marks.covers(60..=61));
        assert!(!marks.covers(61..=n + 64));
        assert!(!marks.covers(2 * n..=2 * n));
        assert!(!marks.covers(3 * n..=3 * n + 4));
        marks.mark(n - 1);
        assert!(marks.covers(61..=n + 64));
        assert!(!marks.covers(61..=n + 65));
    }

    #[test]
    fn full_mark_chunks_skip_live_rows_but_reclaim_dirty_neighbors_and_tails() {
        let n = HEAP_CHUNK_SLOTS;
        let mut heap = Heap::new();
        for _ in 0..3 * n + 4 {
            heap.push_plain_empty(None, None, false, 1);
        }
        // A stale edge to a hole can make a mark count equal to the live
        // count even when the last live row is unreachable.
        heap.sweep(|id| id != n + 63, |_, _| {});
        for id in [63, 2 * n - 1, 3 * n + 3] {
            heap.get_mut(id)
                .unwrap()
                .properties
                .insert("s".to_string(), Value::str("x".repeat(id)));
        }
        let mut marks = ChunkedMarks::new(heap.len());
        for id in 0..2 * n - 1 {
            marks.mark(id);
        }
        marks.mark(3 * n);
        let mut reference = heap.clone();
        let mut expected = Vec::new();
        reference.sweep(|id| marks.is_marked(id), |_, bytes| expected.push(bytes));

        let mut released = Vec::new();
        let mut visited = 0;
        heap.sweep_chunks(
            |chunk| marks.fully_marked(chunk),
            |id| {
                assert!(id >= n, "fully live first chunk was scanned");
                visited += 1;
                marks.is_marked(id)
            },
            |_, bytes| released.push(bytes),
        );
        assert_eq!(visited, 2 * n + 3);
        assert_eq!(released.len(), n + 4);
        assert_eq!(released, expected);
        assert_eq!(heap, reference);
        assert_eq!(heap.live_len(), reference.live_len());
        assert_eq!(heap.estimated_bytes(), reference.estimated_bytes());
        assert!(heap.chunks[2].is_none());
    }

    #[test]
    fn map_keys_remain_strong_edges_when_only_the_map_is_rooted() {
        let mut core = carrier_core();
        let module = carrier_module("var m = new Map(); m.set({x: 1}, 42); m;");
        let Value::Object(map) = core.execute(&module).expect("execute Map").value else {
            panic!("expected a Map");
        };
        let storage = core.collection_storage_id(map, "Map").unwrap();
        let key = core.heap[storage.0 as usize]
            .properties
            .keys()
            .find_map(
                |repr| match InterpreterCore::collection_key_from_repr(repr) {
                    Value::Object(id) => Some(id),
                    _ => None,
                },
            )
            .expect("object key");
        let mut marker = core.gc_new_marker();
        marker.object(map);
        core.gc_drain(&mut marker);
        assert!(marker.is_marked(storage.0));
        assert!(marker.is_marked(key.0));
    }

    /// Reclaimed slots must fit within the original pointer-sized bound.
    #[test]
    fn reclaimed_slot_is_pointer_sized() {
        assert_eq!(
            std::mem::size_of::<Option<Box<HeapObject>>>(),
            std::mem::size_of::<usize>()
        );
        let mut heap = Heap::new();
        for _ in 0..HEAP_CHUNK_SLOTS {
            heap.push_plain_empty(None, None, false, 1);
        }
        heap.sweep(
            |id| !id.is_multiple_of(3) || id == HEAP_CHUNK_SLOTS - 1,
            |_, _| {},
        );
        let chunk = heap.chunks[0].as_ref().unwrap();
        assert!(chunk.slots.capacity() * 7 <= chunk.slots.len() * 8);
        heap.sweep(|id| id == HEAP_CHUNK_SLOTS - 1, |_, _| {});
        let chunk = heap.chunks[0].as_ref().unwrap();
        assert_eq!(chunk.positions.len(), HEAP_CHUNK_SLOTS);
        assert_eq!(std::mem::size_of_val(&chunk.positions[0]), 2);
        assert!(
            chunk.positions[..HEAP_CHUNK_SLOTS - 1]
                .iter()
                .all(|&row| row == HeapChunk::RECLAIMED)
        );
        assert_eq!(chunk.positions[HEAP_CHUNK_SLOTS - 1], 0);
        assert_eq!(chunk.slots.len(), 1);
        assert!(
            chunk.slots.capacity() <= 2,
            "one survivor pinned a full chunk"
        );
    }

    #[test]
    fn heap_compaction_preserves_sparse_ids_charges_and_snapshot_order() {
        let mut heap = Heap::new();
        let mut expected = Vec::new();
        for id in 0..83 {
            let mut object = HeapObject::default();
            object
                .properties
                .insert("serial".to_string(), Value::Int(id));
            expected.push(Some(object.clone()));
            heap.push(object);
        }
        for divisor in [3, 5, 2, 7] {
            let mut visited = Vec::new();
            let mut freed = Vec::new();
            let mut live_ids = Vec::new();
            let mut dead = Vec::new();
            for (id, object) in expected.iter_mut().enumerate() {
                let Some(value) = object else { continue };
                live_ids.push(id);
                // Leave both dirty survivors and dirty reclaimed objects
                // between previously measured, untouched neighbors.
                if id % 4 != 1 {
                    let text = Value::str("a".repeat(17 + id));
                    value.properties.insert("note".to_string(), text.clone());
                    heap.get_mut(id)
                        .unwrap()
                        .properties
                        .insert("note".to_string(), text);
                }
                heap.set_slot_shape_id(id, 1 + id as u32);
                if id.is_multiple_of(divisor) {
                    dead.push((
                        value.clone(),
                        InterpreterCore::estimate_heap_object_bytes(value),
                    ));
                    *object = None;
                }
            }
            heap.sweep(
                |id| {
                    visited.push(id);
                    !id.is_multiple_of(divisor)
                },
                |object, bytes| freed.push((object.clone(), bytes)),
            );
            assert_eq!(visited, live_ids);
            assert_eq!(freed, dead);
            let survivors: Vec<_> = expected
                .iter()
                .enumerate()
                .filter_map(|(id, value)| value.as_ref().map(|value| (id, value)))
                .collect();
            assert_eq!(heap.len(), expected.len());
            assert_eq!(heap.live_len(), survivors.len());
            assert_eq!(heap.iter_live().collect::<Vec<_>>(), survivors);
            assert!(heap.iter().rev().eq(expected.iter().rev().flatten()));
            assert_eq!(
                heap.estimated_bytes(),
                expected
                    .iter()
                    .flatten()
                    .map(InterpreterCore::estimate_heap_object_bytes)
                    .sum::<u64>()
            );
            assert_eq!(
                serde_json::to_vec(&heap).unwrap(),
                serde_json::to_vec(&expected).unwrap()
            );
            let clone = heap.clone();
            assert_eq!(heap, clone);
            for (id, object) in expected.iter().enumerate() {
                assert_eq!(heap.get(id), object.as_ref());
                assert_eq!(heap.is_reclaimed(id), object.is_none());
                assert_eq!(
                    heap.slot_shape_id(id),
                    object.as_ref().map(|_| 1 + id as u32)
                );
                assert_eq!(
                    clone.slot_shape_id(id),
                    object.as_ref().map(|_| shape_ic::SHAPE_ID_UNVERIFIED)
                );
            }
            assert!(heap.get_mut(expected.len()).is_none());
            let fresh = HeapObject::default();
            heap.push(fresh.clone());
            expected.push(Some(fresh));
        }
    }

    #[test]
    fn heap_compaction_materializes_positions_only_for_holes_and_recovers_on_rollback() {
        let mut heap = Heap::new();
        let n = HEAP_CHUNK_SLOTS;
        // Cross the smaller first vector's capacity and leave a partial
        // tail on which dropping the last hole can restore direct offsets.
        for id in 0..n + 9 {
            heap.push_plain_empty(None, Some(id as u32), false, id as u32 + 1);
        }
        let before = heap.estimated_bytes();
        let mut visited = Vec::new();
        heap.sweep(
            |id| {
                visited.push(id);
                true
            },
            |_, _| unreachable!(),
        );
        assert_eq!(visited, (0..n + 9).collect::<Vec<_>>());
        assert_eq!(heap.estimated_bytes(), before);
        for (index, chunk) in heap.chunks.iter().flatten().enumerate() {
            assert_eq!(chunk.positions.capacity(), 0);
            assert_eq!(chunk.logical_len(), if index == 0 { n } else { 9 });
        }
        assert!(
            heap.iter_live()
                .all(|(id, obj)| obj.constructor_function == Some(id as u32))
        );
        heap.sweep(|id| id != n + 4 && id != n + 8, |_, _| {});
        assert_eq!(heap.chunks[1].as_ref().unwrap().logical_len(), 9);
        assert!(heap.pop().is_none());
        assert_eq!(
            heap.pop().unwrap().constructor_function,
            Some((n + 7) as u32)
        );
        heap.push_plain_empty(None, Some(77), false, 17);
        assert_eq!(heap.get(n + 7).unwrap().constructor_function, Some(77));
        assert_eq!(heap.slot_shape_id(n + 7), Some(17));
        assert!(heap.is_reclaimed(n + 4));
        heap.truncate(n + 4);
        let chunk = heap.chunks[1].as_ref().unwrap();
        assert!(chunk.positions.is_empty());
        assert_eq!(chunk.logical_len(), 4);
        for id in n + 4..n + 9 {
            heap.push_plain_empty(None, Some(id as u32), false, id as u32 + 1);
        }
        assert_eq!(heap.live_len(), n + 9);
        assert_eq!(heap.estimated_bytes(), before);
        assert_eq!(
            heap.iter_live()
                .map(|(id, o)| (id, o.constructor_function))
                .collect::<Vec<_>>(),
            (0..n + 9)
                .map(|id| (id, Some(id as u32)))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn remembered_ranges_match_individual_writes_across_words_and_reuse() {
        let mut batch = RememberedSet::default();
        let mut scalar = RememberedSet::default();
        for ids in [
            319..320,
            3..3,
            63..64,
            64..65,
            127..193,
            13..148,
            0..256,
            8..9,
        ] {
            batch.insert_range(ids.clone());
            for id in ids {
                scalar.insert(ObjectId(id));
            }
            assert_eq!(batch, scalar);
            assert_eq!(batch.remove(&ObjectId(64)), scalar.remove(&ObjectId(64)));
        }
        batch.clear();
        batch.insert_range(64..128);
        assert_eq!(batch.len(), 64);
        assert_eq!(
            batch.iter().collect::<Vec<_>>(),
            (64..128).map(ObjectId).collect::<Vec<_>>()
        );
    }

    #[test]
    fn heap_compaction_batched_literals_match_single_rows_across_holes_and_rollback() {
        let n = HEAP_CHUNK_SLOTS;
        for width in [2, 4, 9] {
            let shape = ShapeDescriptor::new(
                17,
                None,
                dense_elems::ShapeDescriptorFlags {
                    is_array: false,
                    is_frozen: false,
                    is_builtin_prototype: false,
                    all_indices_writable: true,
                },
                (0..width).map(|i| Arc::new(format!("f{i}"))).collect(),
                vec![dense_elems::SHAPE_FLAG_DEFAULT_DATA; width],
            );
            let tags = (0..width * (2 * n + 3))
                .map(|i| TaggedVal::from_smi(i as i32))
                .collect::<Vec<_>>();
            let mut batch = Heap::new();
            let mut scalar = Heap::new();
            for count in [n - 3, 2 * n + 3, 1, n] {
                let first = batch.len();
                let fields = &tags[..width * count];
                batch.push_plain_literal_rows(&shape, fields);
                for row in fields.chunks_exact(width) {
                    scalar.push_plain_literal(None, Arc::clone(&shape), row);
                }
                assert!(batch == scalar);
                assert_eq!(batch.live_len(), scalar.live_len());
                assert_eq!(batch.estimated_bytes(), scalar.estimated_bytes());
                for id in first..first + count {
                    assert_eq!(batch.slot_shape_id(id), Some(shape.id));
                }
                for heap in [&mut batch, &mut scalar] {
                    heap.sweep(|i| i.is_multiple_of(5), |_, _| {});
                    if count > n {
                        heap.truncate(2 * n - 1);
                    }
                }
            }
            while !batch.is_empty() {
                assert_eq!(batch.pop(), scalar.pop());
                assert_eq!(batch.estimated_bytes(), scalar.estimated_bytes());
                assert_eq!(batch.live_len(), scalar.live_len());
            }
            assert_eq!(batch.resident_chunks(), 0);
        }
    }

    #[test]
    fn heap_compaction_plain_rows_match_owned_objects_across_a_partial_tail() {
        let mut fast = Heap::new();
        let mut owned = Heap::new();
        let n = HEAP_CHUNK_SLOTS;
        for id in 0..2 * n + 3 {
            if id == n + 32 {
                for heap in [&mut fast, &mut owned] {
                    heap.sweep(|i| i.is_multiple_of(5), |_, _| {});
                }
            }
            let prototype = (id != 0 && id % 3 == 1).then_some(ObjectId(0));
            let constructor_function = (id % 3 == 1).then_some(id as u32);
            let is_array = id % 3 == 2;
            let shape = 1 + (id % 3) as u32;
            fast.push_plain_empty(prototype, constructor_function, is_array, shape);
            owned.push(HeapObject {
                prototype,
                constructor_function,
                is_array,
                cached_dense_length: is_array.then_some(0),
                ..HeapObject::default()
            });
            assert_eq!(fast.slot_shape_id(id), Some(shape));
            assert_eq!(fast.estimated_bytes(), owned.estimated_bytes());
            assert_eq!(fast.get(id), owned.get(id));
        }
        assert!(fast == owned);
        while !fast.is_empty() {
            assert_eq!(fast.pop(), owned.pop());
            assert_eq!(fast.estimated_bytes(), owned.estimated_bytes());
            assert_eq!(fast.live_len(), owned.live_len());
        }
        assert_eq!(fast.resident_chunks(), 0);
    }

    #[test]
    fn heap_compaction_tail_rollback_can_cross_released_chunks_and_reuse_a_suffix() {
        let mut heap = Heap::new();
        let n = HEAP_CHUNK_SLOTS;
        for id in 0..3 * n + 4 {
            heap.push_plain_empty(None, Some(id as u32), false, 1);
        }
        heap.sweep(
            |id| id == 8 || id == 2 * n + 9 || id == 3 * n + 2,
            |_, _| {},
        );
        assert!(heap.chunks[1].is_none());
        assert!(heap.pop().is_none());
        assert_eq!(
            heap.pop().unwrap().constructor_function,
            Some((3 * n + 2) as u32)
        );
        heap.truncate(n + 11);
        assert_eq!(heap.live_len(), 1);
        assert!(heap.is_reclaimed(n + 10));
        for id in n + 11..2 * n + 2 {
            heap.push_plain_empty(None, Some(id as u32), false, 7);
        }
        heap.sweep(|id| id == 8 || id == n + 11 || id >= 2 * n, |_, _| {});
        let survivors = [8, n + 11, 2 * n, 2 * n + 1];
        assert_eq!(
            heap.iter_live().map(|(id, _)| id).collect::<Vec<_>>(),
            survivors
        );
        for id in survivors {
            assert_eq!(heap[id].constructor_function, Some(id as u32));
        }
        assert_eq!(heap.slot_shape_id(n + 11), Some(7));
        assert_eq!(
            heap.estimated_bytes(),
            4 * MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES
        );
        heap.truncate(0);
        assert_eq!(heap.resident_chunks(), 0);
        assert_eq!(heap.estimated_bytes(), 0);
    }

    #[test]
    fn async_store_lives_through_pending_reaction_dispatch_and_only_until_restoration() {
        let mut core = carrier_core();
        let store = core.alloc_object_with_prototype(None).unwrap();
        let head = core.alloc_object_with_prototype(None).unwrap();
        core.set_object_property(head, "value".into(), Value::Object(store))
            .unwrap();
        let source = core.create_promise().unwrap();
        core.event_loop.microtasks.async_frame = Some(head.0);
        core.register_promise_then(source, None, None, Label::Public)
            .unwrap();
        core.event_loop.microtasks.async_frame = None;
        core.collect_garbage();
        assert!(core.heap.get(store.0 as usize).is_some());
        core.fulfill_promise(source, crate::object_model::JsValue::Int(1), Label::Public)
            .unwrap();
        core.collect_garbage();
        assert!(core.heap.get(store.0 as usize).is_some());
        let outer = core.alloc_object_with_prototype(None).unwrap();
        core.event_loop.microtasks.async_frame = Some(outer.0);
        core.gc_arm_event_loop(None);
        let suspended = core.enter_job_frame(None);
        core.collect_garbage();
        assert!(core.heap.get(outer.0 as usize).is_some());
        core.leave_job_frame(suspended);
        core.set_gc_stress_interval(Some(1));
        core.drain_microtasks(None).unwrap();
        core.gc_disarm_event_loop();
        assert_eq!(core.event_loop.microtasks.async_frame, Some(outer.0));
        core.collect_garbage();
        assert!(core.heap.get(outer.0 as usize).is_some());
        for id in [store, head] {
            assert!(core.heap.is_reclaimed(id.0 as usize));
        }
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    /// A key deleted during a `for..in` is skipped, with other iterators and
    /// other loops alive. Node 26.15.1 prints the value. The index that finds
    /// those loops names exactly the table's `for..in` iterators, also after
    /// a collection.
    #[test]
    fn for_in_index_follows_deletions_and_collections() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1_000_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "for-in-index");
        let module = carrier_module(
            "const out = []; for (const v of [1, 2]) out.push(v);\n\
             function truncate(a) { for (const k in a) { out.push('t' + k); a.length = 1; } }\n\
             function pop(a) { for (const k in a) { out.push('p' + k); a.pop(); } }\n\
             function shift(a) { for (const k in a) { out.push('s' + k); a.shift(); } }\n\
             function other(a, b) { for (const k in a) { out.push('o' + k); b.pop(); b.length = 0; } }\n\
             function remove(o) { for (const k in o) { out.push('d' + k); delete o.y; } }\n\
             for (let i = 0; i < 3; i++) {\n\
               truncate([1, 2, 3]); pop([1, 2, 3]); shift([1, 2, 3]);\n\
               other([1, 2, 3], [7, 8]); remove({ x: 1, y: 2 });\n\
               if (i < 2) out.length = 2;\n\
             }\n\
             out.join(',')",
        );
        let result = core.execute(&module).expect("the loops run");
        assert_eq!(result.value, Value::str("1,2,t0,p0,p1,s0,s1,o0,o1,o2,dx"));

        let in_table = |core: &InterpreterCore| {
            let mut found = BTreeMap::<ObjectId, BTreeSet<u32>>::new();
            for (id, iterator) in core.iterators.iter_live() {
                if let RuntimeIteratorState::ForIn(state) = iterator {
                    found.entry(state.object_id).or_default().insert(id as u32);
                }
            }
            found
        };
        let created = in_table(&core);
        assert_eq!(created.len(), 15, "one loop per call");
        assert_eq!(core.for_in_iterators, created);
        core.collect_garbage();
        assert!(core.for_in_iterators.len() < created.len());
        assert_eq!(core.for_in_iterators, in_table(&core));
    }

    #[test]
    fn collect_garbage_preserves_scalar_microtask_enqueue_witness() {
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "gc-witness");
        let expected_hash = ContentHash::compute(b"microtask-witness-rc-a0");
        core.microtask_enqueue_witness = Some((7, expected_hash));
        core.collect_garbage();
        assert_eq!(core.microtask_enqueue_witness, Some((7, expected_hash)));
    }

    #[test]
    fn adaptive_gc_triggers_reclaim_short_lived_churn_and_scale_with_live_set() {
        // Small budgets retain the exact 3/4 hard-budget trigger ceiling.
        let mut small_cfg = InterpreterConfig::quickjs_defaults();
        small_cfg.max_heap_objects = 2_000;
        small_cfg.max_total_memory_bytes = 256 * 1024;
        let small_core = InterpreterCore::new(small_cfg, "gc-adaptive-small");
        assert_eq!(small_core.gc.trigger_objects, 1_500);
        assert_eq!(small_core.gc.trigger_bytes, 192 * 1024);

        // Large budgets start at the cache-warm adaptive nursery floor and
        // actively reclaim short-lived object churn before approaching OOM.
        let mut large_cfg = InterpreterConfig::quickjs_defaults();
        large_cfg.instruction_budget = 1_000_000_000;
        large_cfg.max_heap_objects = 2_000_000;
        large_cfg.max_total_memory_bytes = 512 * 1024 * 1024;
        large_cfg.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(large_cfg, "gc-adaptive-churn");
        assert_eq!(
            core.gc.trigger_objects,
            InterpreterCore::ADAPTIVE_GC_FLOOR_OBJECTS
        );
        assert_eq!(
            core.gc.trigger_bytes,
            InterpreterCore::ADAPTIVE_GC_FLOOR_BYTES
        );
        let module = carrier_module(
            "let sum = 0; \
             for (let i = 0; i < 45000; i++) { \
               const tmp = { a: i, b: i + 1 }; \
               sum += tmp.a & 3; \
             } \
             sum",
        );
        let result = core.execute(&module).expect("short-lived churn succeeds");
        assert_eq!(result.value, Value::Int(67_500));
        let stats = core.gc_stats();
        assert!(
            stats.collections >= 1 && stats.reclaimed_objects >= 30_000,
            "expected adaptive GC to reclaim short-lived churn under 512 MiB budget: {stats:?}"
        );
        assert!(
            core.heap.live_len() < InterpreterCore::ADAPTIVE_GC_FLOOR_OBJECTS,
            "live set should remain bounded after reclamation, got {}",
            core.heap.live_len()
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        // Growing live sets (>50% survival) back off immediately to the
        // hard-budget midpoint after a single probe collection so full
        // stop-the-world traces do not repeatedly rescan a retained graph.
        let retained_mod = carrier_module(
            "const keep = []; \
             for (let i = 0; i < 40000; i++) { keep[i] = { v: i }; } \
             keep.length",
        );
        let mut grow_cfg = InterpreterConfig::quickjs_defaults();
        grow_cfg.instruction_budget = 1_000_000_000;
        grow_cfg.max_heap_objects = 2_000_000;
        grow_cfg.max_total_memory_bytes = 512 * 1024 * 1024;
        grow_cfg.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut grow_core = InterpreterCore::new(grow_cfg, "gc-adaptive-grow");
        let grow_res = grow_core
            .execute(&retained_mod)
            .expect("live growth succeeds");
        assert_eq!(grow_res.value, Value::Int(40_000));
        assert!(
            grow_core.gc.trigger_objects >= 500_000,
            "high-survival live heap should back off to budget midpoint, got trigger_objects={}",
            grow_core.gc.trigger_objects,
        );
        assert_eq!(
            grow_core.gc_stats().collections,
            1,
            "high-survival live heap must perform only one probe collection: {:?}",
            grow_core.gc_stats()
        );
    }

    #[test]
    fn popped_callee_register_frames_do_not_retain_dead_objects_or_strings() {
        let module = carrier_module(
            "(() => { \
               const deadObj = { a: 1, b: 2 }; \
               const deadStr = 'x'.repeat(4096); \
               return deadObj.a + deadStr.length; \
             })()",
        );
        let mut core = carrier_core();
        let res = core.execute(&module).expect("iife succeeds");
        assert_eq!(res.value, Value::Int(4097));
        let active_end = core.gc_active_register_end();
        assert!(
            core.registers.len() > active_end,
            "callee frame should have extended the register file past active_end={active_end}"
        );
        let dead_callee_obj = core.registers[active_end..]
            .iter()
            .find_map(|v| match v {
                Value::Object(id) => Some(*id),
                _ => None,
            })
            .expect("popped callee frame should hold at least one dead object before GC");
        let bytes_before = core.estimated_memory_bytes();
        core.collect_garbage();
        assert!(
            core.heap.is_reclaimed(dead_callee_obj.0 as usize),
            "dead object in popped callee register frame must be reclaimed"
        );
        assert!(
            core.registers[active_end..]
                .iter()
                .all(|v| matches!(v, Value::Undefined)),
            "dead popped callee registers must be scrubbed to Undefined during GC"
        );
        assert!(
            core.estimated_memory_bytes() < bytes_before,
            "dead callee objects/strings must release accounted memory"
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn wave16_gc_sweep_uses_exact_cached_and_dirty_remeasured_bytes() {
        let mut core = carrier_core();
        // Execute a loop that creates shaped shared-key objects and static-length
        // arrays (clean / non-dirty slots) as well as JSON-parsed arrays, then
        // explicitly dirty one extra unreachable object via `heap.get_mut` so
        // GC sweep exercises BOTH the O(1) non-dirty cached path and the dirty
        // re-measurement path in the same collection.
        let module = carrier_module(
            "(() => { \
               let sum = 0; \
               for (let i = 0; i < 64; i++) { \
                 const o = { a: i, b: 's' + i, c: i + 2 }; \
                 const a = [i, i + 1]; \
                 sum += o.a + o.c + a[0] + a.length; \
               } \
               const parsed = JSON.parse('[10,20,30]'); \
               return sum + parsed.length; \
             })()",
        );
        let res = core.execute(&module).expect("loop + json succeeds");
        assert!(matches!(res.value, Value::Int(v) if v > 0));

        // Add one unreachable clean shaped object and one unreachable dirty object
        // whose size grew after `heap.get_mut`, keeping `estimated_memory_bytes`
        // synchronized so we prove exact reclamation across both paths.
        let clean_idx = core.heap.len();
        core.heap.value.push_plain_empty(None, None, false, 0);
        let key_arc = std::sync::Arc::new("shared_k".to_string());
        let val = Value::str("payload_clean");
        let clean_prop_bytes = InterpreterCore::estimate_property_entry_bytes(&key_arc, &val);
        assert!(
            core.heap
                .value
                .insert_plain_property_shared_with_delta(
                    clean_idx,
                    key_arc,
                    val,
                    clean_prop_bytes,
                    0,
                    1,
                )
                .is_some()
        );
        let clean_exact = InterpreterCore::estimate_heap_object_bytes(
            core.heap.get(clean_idx).expect("clean object live"),
        );

        let dirty_idx = core.heap.len();
        core.heap.value.push_plain_empty(None, None, false, 0);
        {
            let obj = core
                .heap
                .value
                .get_mut(dirty_idx)
                .expect("dirty object live");
            obj.properties
                .insert("dirty_big".to_string(), Value::str("d".repeat(256)));
        }
        let dirty_exact = InterpreterCore::estimate_heap_object_bytes(
            core.heap.get(dirty_idx).expect("dirty object live"),
        );
        core.sync_estimated_memory_bytes()
            .expect("sync base estimate after direct heap setup");
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "pre-sweep estimated_memory_bytes must match exact recomputation"
        );

        let reclaimed_before = core.gc_stats().reclaimed_bytes;
        core.collect_garbage();
        let reclaimed_delta = core
            .gc_stats()
            .reclaimed_bytes
            .saturating_sub(reclaimed_before);
        assert!(core.heap.is_reclaimed(clean_idx));
        assert!(core.heap.is_reclaimed(dirty_idx));
        assert!(
            reclaimed_delta >= clean_exact.saturating_add(dirty_exact),
            "reclaimed_delta={reclaimed_delta} must cover clean={clean_exact} + dirty={dirty_exact}"
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "post-sweep estimated_memory_bytes must match exact recomputation"
        );
    }
}
