//! Inline calls of one invariant arithmetic function into a straight-line
//! loop in an admitted Tier-I quantum. Validate every read in source
//! order, including overlapping argument and result registers. A failed
//! operation discards the entire scratch window. No VM state is touched until
//! both the caller and the last callee can be published together.

use super::super::shape_ic::{IpIcSlot, ModuleIcTable};
use super::{
    CompactLoopQuantum, CompactTier1Program, FastOp, FastOpcode as Op, InterpreterCore, Ir3Module,
    MAX_SAFE_INTEGER, MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES,
    MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES, MIN_SAFE_INTEGER, Value, all_static_registers,
    register_file_slot_limit,
};

// One mask covers both windows. The frame sizes and register operands are
// verified independently. Larger frames continue through the usual executor.
const CALLER: usize = 48;
const CALLER_MASK: u64 = (1_u64 << CALLER) - 1;
const SLOTS: usize = u64::BITS as usize;
const MAX_STEPS: usize = 32;
const MIN_TRIPS: u64 = 8;

#[derive(Clone, Copy)]
pub(super) struct Limits<'a> {
    pub iterations: u64,
    pub calls: u64,
    pub ticks: u64,
    pub bytes: u64,
    pub special_closures: u8,
    pub checkpoint: Option<&'a crate::checkpoint::CheckpointGuard>,
}

pub(super) struct Batch {
    pub function: u32,
    pub iterations: u64,
    pub calls: u64,
    pub ticks: u64,
    pub writes: u64,
    pub dirty_end: usize,
    #[cfg(test)]
    pub reduced: u64,
}

/// Caller registers and code with guarded global bindings projected into
/// private slots. The physical frame and all fuel still use the original IR.
pub(super) struct Projection<'a> {
    pub registers: &'a mut [Value],
    pub ops: &'a [FastOp],
    pub extra_ticks: u64,
}

#[derive(Clone, Copy)]
struct Frame {
    first: usize,
    len: usize,
}

impl Frame {
    fn slot(self, reg: u16) -> Option<usize> {
        (usize::from(reg) < self.len).then_some(self.first + usize::from(reg))
    }
}

struct Body {
    values: [i64; SLOTS],
    defined: u64,
    written: u64,
    steps: [FastOp; MAX_STEPS],
    count: usize,
}

impl Body {
    fn new(registers: &[Value], condition: usize) -> Self {
        let mut body = Self {
            values: [0; SLOTS],
            defined: 0,
            written: 0,
            steps: [FastOp::BASELINE; MAX_STEPS],
            count: 0,
        };
        for (i, reg) in registers.iter().enumerate() {
            // The comparison has overwritten this slot with a Boolean. It
            // can be an integer temporary only after an explicit assignment.
            if i != condition
                && let Value::Int(value) = reg
                && (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(value)
            {
                body.values[i] = *value;
                body.defined |= 1 << i;
            }
        }
        body
    }

    fn emit(&mut self, op: Op, dst: usize, lhs: usize, rhs: usize, literal: u64) -> Option<()> {
        let step = FastOp::new(op, 0, dst as u16, lhs as u16, rhs as u16, literal);
        let required = step.integer_inputs()?;
        if self.defined & required != required {
            return None;
        }
        *self.steps.get_mut(self.count)? = step;
        self.count += 1;
        self.written |= 1 << dst;
        self.defined |= 1 << dst;
        Some(())
    }

    fn block(&mut self, ops: &[FastOp], frame: Frame) -> Option<()> {
        for op in ops {
            self.emit(
                op.opcode,
                frame.slot(op.dst)?,
                frame.slot(op.lhs)?,
                frame.slot(op.rhs)?,
                op.payload,
            )?;
        }
        Some(())
    }

    /// The caller and callee use disjoint scratch slots, so argument copies
    /// see their pre-call values even when the return replaces an argument.
    fn inline(
        &mut self,
        caller: Frame,
        callee: Frame,
        call: FastOp,
        arity: usize,
        leaf: &[FastOp],
    ) -> Option<()> {
        let (ret, ops) = leaf.split_last()?;
        if ret.opcode != Op::Return
            || arity > 8
            || arity as u64 > call.payload
            || usize::from(call.rhs) + arity > caller.len
            || arity > callee.len
        {
            return None;
        }
        // Every call starts a fresh window, even if a previous site used
        // exactly the same physical registers. Earlier operations still run
        // in order, but only the last invocation publishes callee slots.
        self.defined &= CALLER_MASK;
        self.written &= CALLER_MASK;
        for arg in 0..arity {
            self.emit(
                Op::Move,
                callee.first + arg,
                usize::from(call.rhs) + arg,
                0,
                0,
            )?;
        }
        self.block(ops, callee)?;
        self.emit(
            Op::Move,
            caller.slot(call.dst)?,
            callee.slot(ret.lhs)?,
            0,
            0,
        )
    }

    #[inline]
    fn evaluate(&mut self) -> Option<()> {
        for op in &self.steps[..self.count] {
            let x = self.values[usize::from(op.lhs)];
            let y = self.values[usize::from(op.rhs)];
            self.values[usize::from(op.dst)] = op.integer_result(x, y)?;
        }
        Some(())
    }

    #[inline]
    fn run(&mut self, cap: u64, comparison: FastOp, jump_on_true: bool) -> Option<u64> {
        let mut trips = 0;
        while trips < cap {
            let a = self.values[usize::from(comparison.lhs)];
            let b = self.values[usize::from(comparison.rhs)];
            let condition = match comparison.opcode {
                Op::Lt => a < b,
                Op::Lte => a <= b,
                Op::Gt => a > b,
                Op::Gte => a >= b,
                _ => return None,
            };
            // Leave the final failing test to ordinary dispatch at the header.
            if condition != jump_on_true {
                break;
            }
            self.evaluate()?;
            trips += 1;
        }
        Some(trips)
    }
}

// Both kinds of leaf require an already provisioned callee window.
// No allocation, dynamic release, implicit label clear or dirty tail
// above the callee can be skipped. Charge both scopes as in compact Call.
fn warm_frame(
    core: &InterpreterCore,
    meta: super::FastCallFnMeta,
    depth: usize,
    dirty_end: usize,
) -> Option<std::ops::Range<usize>> {
    let width = usize::from(meta.frame_size);
    let max_regs = core.config.max_registers as usize;
    if meta.starts_with_sloppy_this
        || width > max_regs.min(SLOTS - CALLER)
        || core.effective_call_depth() >= core.config.max_call_depth
        || depth >= core.config.max_scope_depth as usize
    {
        return None;
    }
    let next = core.register_base.checked_add(core.register_width)?;
    let end = next.checked_add(width)?;
    let physical = next.checked_add(max_regs)?;
    if physical > register_file_slot_limit(core.config.max_call_depth, max_regs)
        || physical > core.registers.len().min(core.register_labels.len())
        || dirty_end > end
        || !all_static_registers(&core.registers.value[next..end])
    {
        return None;
    }
    Some(next..end)
}

/// A nullary arithmetic call may advance a numeric binding that the
/// enclosing array loop never touches. Slot zero is the private copy of
/// that binding. Only this slot may be read before its first assignment.
pub(super) struct Producer {
    body: Body,
    result: usize,
    window: std::ops::Range<usize>,
    entry: usize,
    reads: u32,
    pub slot: usize,
    pub closure: u32,
    pub function: u32,
    pub cap: u64,
    pub frame_bytes: u64,
}

impl Producer {
    pub(super) fn prepare(
        core: &InterpreterCore,
        module: &Ir3Module,
        program: &CompactTier1Program,
        ic: &ModuleIcTable,
        closure: u32,
        limits: &super::shape_loop::Limits<'_>,
    ) -> Option<Self> {
        let callee = core.closures.get(closure as usize)?;
        let function = callee.function_index;
        let meta = program.fast_call_fn(function)?;
        if meta.arity != 0
            || !core.mapped_argument_aliases.is_empty()
            || core.closure_has_special_call_meta(
                module,
                closure,
                core.special_closure_meta_mask(module),
            )
        {
            return None;
        }
        let depth = callee.captured_env.len();
        let window = warm_frame(core, meta, depth, limits.dirty_end)?;
        // The array grows between calls. Reserve the peak even on the last trip.
        let frame_bytes = core.fast_frame_bytes(core.scope_chain.depth(), depth, 0);
        let pending = match limits.pending_calls {
            Some((other, _)) if other != function => return None,
            Some((_, count)) => count,
            None => 0,
        };
        let heat = core
            .jit_function_call_counts
            .get(&function)
            .copied()
            .unwrap_or(0);
        let cap = limits.calls_remaining.min(before_promotion(
            heat.checked_add(pending)?,
            core.jit_hot_threshold,
        ));
        let ops = program.fast_ops_slice();
        let entry = meta.entry as usize;
        let last = module
            .function_table
            .get(function as usize + 1)
            .map_or(ops.len(), |f| f.entry as usize);
        let [steps @ .., ret] = ops.get(entry..last)? else {
            return None;
        };
        if cap < MIN_TRIPS || steps.len() > MAX_STEPS || ret.opcode != Op::Return {
            return None;
        }
        let global = core.name_resolving_global_object()?;
        let (shape, object) = core.heap.value.get_with_shape(global.0 as usize)?;
        let descriptor = core.shape_table.meta(shape)?;
        let stamp = core.scope_chain.structural_stamp();
        let mut slot = None;
        let mut reads = 0;
        let mut body = Body::new(&[], usize::MAX);
        let frame = Frame {
            first: 1,
            len: window.len(),
        };
        for (i, op) in steps.iter().enumerate() {
            if !matches!(op.opcode, Op::LoadName | Op::PutName) {
                body.block(std::slice::from_ref(op), frame)?;
                continue;
            }
            let IpIcSlot::GlobalName {
                global_id,
                global_shape_id,
                scope_stamp,
                closure_id: Some(id),
                slot: current,
                writable: true,
                ..
            } = ic.slots.get(entry + i)?
            else {
                return None;
            };
            let key = module.constant_pool.get(op.payload as usize)?.as_str()?;
            if *global_id != global
                || *global_shape_id != shape
                || *scope_stamp != stamp
                || *id != closure
                || descriptor.data_slot(key) != Some((*current, true))
                || *slot.get_or_insert(*current) != *current
            {
                return None;
            }
            if op.opcode == Op::LoadName {
                reads |= 1 << i;
                body.defined |= 1;
                body.emit(Op::Move, frame.slot(op.dst)?, 0, 0, 0)?;
            } else {
                body.emit(Op::Move, 0, frame.slot(op.lhs)?, 0, 0)?;
            }
        }
        let slot = slot?;
        let result = frame.slot(ret.lhs)?;
        let Value::Int(initial) = object.properties.get_ordinary_slot_value(slot)? else {
            return None;
        };
        if reads == 0
            || body.written & 1 == 0
            || body.defined & (1 << result) == 0
            || !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&initial)
            || (object.properties.is_shaped()
                && object
                    .properties
                    .get_ordinary_slot_tagged(slot)?
                    .as_side_table()
                    .is_some())
        {
            return None;
        }
        body.values[0] = initial;
        Some(Self {
            body,
            result,
            window,
            entry,
            reads,
            slot,
            closure,
            function,
            cap,
            frame_bytes,
        })
    }

    pub(super) fn read_sites(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.body.count)
            .filter(|i| self.reads & (1 << i) != 0)
            .map(|i| self.entry + i)
    }

    pub(super) fn opcodes(&self) -> u64 {
        self.body.count as u64 + 1
    }

    pub(super) fn observations(&self) -> u64 {
        u64::from(self.reads.count_ones())
    }

    #[inline]
    pub(super) fn call(&mut self) -> Option<i64> {
        self.body.evaluate()?;
        Some(self.body.values[self.result])
    }

    pub(super) fn publish(
        &self,
        core: &mut InterpreterCore,
        global: super::ObjectId,
        shape: u32,
    ) -> usize {
        let ok = core.heap.value.overwrite_plain_ordinary_slot_with_shape(
            global.0 as usize,
            shape,
            self.slot,
            &Value::Int(self.body.values[0]),
        );
        debug_assert_eq!(ok, Some(true));
        for (i, dest) in core.registers.value[self.window.clone()]
            .iter_mut()
            .enumerate()
        {
            *dest = if self.body.written & (1 << (i + 1)) == 0 {
                Value::Undefined
            } else {
                Value::Int(self.body.values[i + 1])
            };
        }
        self.window.end
    }
}

pub(super) fn before_promotion(count: u64, threshold: u64) -> u64 {
    if count < threshold {
        threshold - count - 1
    } else {
        u64::MAX - count
    }
}

pub(super) fn attempt(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    quantum: CompactLoopQuantum,
    limits: Limits<'_>,
) -> Option<Batch> {
    execute(core, module, program, quantum, limits, None)
}

pub(super) fn execute(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    quantum: CompactLoopQuantum,
    limits: Limits<'_>,
    mut projection: Option<Projection<'_>>,
) -> Option<Batch> {
    let lo = quantum.scc_lo as usize;
    let header = core.ip;
    let length = quantum.scc_contiguous_len as usize;
    let extra = projection.as_ref().map_or(0, |p| p.extra_ticks);
    if !(3..=MAX_STEPS).contains(&length)
        || lo.checked_add(length)?
            != header.checked_add(if projection.is_some() { 3 } else { 2 })?
        || limits.iterations < MIN_TRIPS
        || limits.calls < MIN_TRIPS
        || !core.inline_callback_start_probes.is_empty()
    {
        return None;
    }
    let ops = program.fast_ops_slice();
    let trace = match &projection {
        Some(plan) => plan.ops,
        None => ops.get(lo..lo + length)?,
    };
    let [body @ .., comparison, branch] = trace else {
        return None;
    };
    let (comparison, branch) = (*comparison, *branch);
    if branch.lhs != comparison.dst
        || branch.payload != lo as u64
        || !matches!(branch.opcode, Op::JumpIf | Op::JumpIfNot)
        || !matches!(comparison.opcode, Op::Lt | Op::Lte | Op::Gt | Op::Gte)
    {
        return None;
    }
    let mut sites = body.iter().filter(|op| op.opcode == Op::Call);
    let call = *sites.next()?;
    let calls_per_trip = 1 + sites.count() as u64;
    let base = core.register_base;
    let width = core.register_width;
    let max_regs = core.config.max_registers as usize;
    let registers = match &projection {
        Some(plan) if plan.registers.len() <= CALLER => &*plan.registers,
        Some(_) => return None,
        None => core
            .registers
            .value
            .get(base..base.checked_add(CALLER.min(width).min(max_regs))?)?,
    };
    let caller = Frame {
        first: 0,
        len: registers.len(),
    };
    let function_reg = caller.slot(call.lhs)?;
    let (function, depth, captured) = match registers[function_reg] {
        Value::Function(f) => (f, core.scope_chain.depth(), 0),
        Value::Closure(id) => {
            if limits.special_closures != 0
                && core.closure_has_special_call_meta(module, id, limits.special_closures)
            {
                return None;
            }
            let closure = core.closures.get(id as usize)?;
            // This scalar loop cannot grow the heap. Check the temporary
            // snapshot against the actual budget once. Only the activation
            // remains live at the next collection point.
            core.preflight_scope_chain_snapshot_with_temporary_budget(
                InterpreterCore::estimate_scope_chain_bytes(&closure.captured_env),
            )
            .ok()?;
            let depth = closure.captured_env.len();
            (closure.function_index, depth, depth)
        }
        _ => return None,
    };
    let meta = program.fast_call_fn(function)?;
    let callee = Frame {
        first: CALLER,
        len: usize::from(meta.frame_size),
    };
    if !meta.scope_inert_leaf && !meta.uses_scoped_ops {
        return None;
    }
    let window = warm_frame(core, meta, depth, core.register_dirty_end)?;
    // Keep the batch's existing margin for scoped calls. An inert closure
    // still needs all captured slots and the home-object slot.
    let frames = if meta.scope_inert_leaf {
        1
    } else {
        1 + depth as u64 + core.scope_chain.depth() as u64
    };
    let frame_bytes = (MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES
        + frames * MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES)
        .max(InterpreterCore::fast_live_frame_bytes(captured));
    if core.estimated_memory_bytes.checked_add(frame_bytes)? > limits.bytes {
        return None;
    }
    let std::ops::Range { start: next, end } = window;
    let entry = meta.entry as usize;
    let last = module
        .function_table
        .get(function as usize + 1)
        .map_or(ops.len(), |f| f.entry as usize);
    let mut leaf = ops.get(entry..last)?;
    if leaf.is_empty() || leaf.len() > MAX_STEPS {
        return None;
    }
    // Both instruction spans are bounded by MAX_STEPS. Calls are
    // sequential, so they share the peak frame charge but never the fuel.
    let opcodes = length as u64 + calls_per_trip * leaf.len() as u64;
    let per_trip = opcodes + extra;
    let calls = core
        .jit_function_call_counts
        .get(&function)
        .copied()
        .unwrap_or(0);
    let backedges = core.jit_loop_iteration_counts.get(lo + length - 1);
    let cap = limits
        .iterations
        .min(limits.ticks / per_trip)
        .min(
            limits
                .calls
                .min(before_promotion(calls, core.jit_hot_threshold))
                / calls_per_trip,
        )
        .min(before_promotion(backedges, core.jit_hot_threshold));
    if cap < MIN_TRIPS {
        return None;
    }

    // The callee starts with an empty local scope. Resolve each read in
    // the actual closure, once per attempt. No cell or value survives a
    // checkpoint exit, caller assignment or change of closure. The normal
    // integer plan still validates the entire body, so a StoreScoped (even
    // through another alias), call or non-integer operation rejects it.
    let mut resolved;
    if !meta.scope_inert_leaf {
        let Value::Closure(id) = registers[function_reg] else {
            return None;
        };
        if !core.mapped_argument_aliases.is_empty() {
            return None;
        }
        let scopes = &core.closures.get(id as usize)?.captured_env;
        resolved = [FastOp::BASELINE; MAX_STEPS];
        let scratch = &mut resolved[..leaf.len()];
        scratch.copy_from_slice(leaf);
        for op in scratch.iter_mut() {
            if op.opcode != Op::LoadScoped {
                continue;
            }
            let name = module.constant_pool.get(op.payload as usize)?.as_str()?;
            let binding = scopes.iter().rev().find_map(|frame| frame.get(name))?;
            let state = binding.state.try_borrow().ok()?;
            if !state.initialized
                || state.label != super::Label::Public
                || state.live_export.is_some()
            {
                return None;
            }
            let Value::Int(value) = state.value else {
                return None;
            };
            // integer_inputs checks the safe range. One LoadInt has the
            // same one-tick, one-write cost as this Public LoadScoped.
            *op = FastOp::with_dst(Op::LoadInt, u32::from(op.dst), value as u64)?;
        }
        leaf = scratch;
    }

    let condition = caller.slot(comparison.dst)?;
    let sources =
        (1_u64 << caller.slot(comparison.lhs)?) | (1_u64 << caller.slot(comparison.rhs)?);
    let mut plan = Body::new(registers, condition);
    if plan.defined & sources != sources {
        return None;
    }
    let mut start = 0;
    for (site, &op) in body.iter().enumerate() {
        if op.opcode != Op::Call {
            continue;
        }
        // The common target must also survive every write in the body,
        // including intermediate assignments and the loop test below.
        if op.lhs != call.lhs {
            return None;
        }
        plan.block(&body[start..site], caller)?;
        plan.inline(caller, callee, op, usize::from(meta.arity), leaf)?;
        start = site + 1;
    }
    plan.block(&body[start..], caller)?;
    let mut outputs = (plan.written | (1 << condition)) & CALLER_MASK;
    if outputs & (1 << function_reg) != 0 {
        return None;
    }
    for (i, value) in registers.iter().enumerate() {
        if outputs & (1 << i) != 0 && !InterpreterCore::static_register_value(value) {
            return None;
        }
    }
    let jump_on_true = branch.opcode == Op::JumpIf;
    // The entire plan operates on private scalars. Poll at least as often
    // as the dispatch guard requires, including at the end of a partial
    // chunk. A pending epoch discards all speculative work and leaves the
    // guard and VM at the original header for normal cancellation handling.
    // Only the quantum epilogue may advance the guard for committed ticks.
    let interval = if limits.checkpoint.is_some() {
        core.config.checkpoint_density / per_trip
    } else {
        cap
    };
    if interval == 0 {
        return None;
    }
    let skip = if cap >= 64 {
        super::super::integer_loop::reduce_inlined_prefix(
            registers,
            &plan.steps[..plan.count],
            [comparison, branch],
            super::super::integer_loop::Entry { body: lo, header },
            cap,
            &mut plan.values,
        )
        .unwrap_or(0)
    } else {
        0
    };
    let mut iterations = 0;
    while iterations < cap {
        let wanted = interval.min(cap - iterations);
        // Even a closed-form prefix crosses the original poll boundaries.
        // Run the last taken trip with all Moves and Loads to recover the
        // complete caller and callee registers before publication.
        let proved = wanted.min(skip.saturating_sub(iterations));
        let completed = proved + plan.run(wanted - proved, comparison, jump_on_true)?;
        if limits
            .checkpoint
            .is_some_and(crate::checkpoint::CheckpointGuard::is_cancel_pending)
        {
            return None;
        }
        iterations += completed;
        if completed < wanted {
            break;
        }
    }
    if iterations < MIN_TRIPS {
        return None;
    }

    // Commit the state just before the next header, including the last
    // callee's unused registers (the ordinary call clears them to undefined).
    let caller_out = match projection.as_mut() {
        Some(p) => &mut *p.registers,
        None => &mut core.registers.value[base..base + caller.len],
    };
    while outputs != 0 {
        let i = outputs.trailing_zeros() as usize;
        outputs &= outputs - 1;
        caller_out[i] = if plan.written & (1 << i) == 0 {
            Value::Bool(jump_on_true)
        } else {
            Value::Int(plan.values[i])
        };
    }
    for (i, slot) in core.registers.value[next..end].iter_mut().enumerate() {
        *slot = if plan.written & (1 << (CALLER + i)) == 0 {
            Value::Undefined
        } else {
            Value::Int(plan.values[CALLER + i])
        };
    }
    // Each Call replaces one opcode write with one frame clear, plus one
    // write per parameter. Each Return writes a caller result. Only the
    // conditional jump has no corresponding write.
    Some(Batch {
        function,
        iterations,
        calls: iterations * calls_per_trip,
        ticks: iterations * per_trip,
        writes: iterations * (opcodes - 1 + calls_per_trip * u64::from(meta.arity)),
        dirty_end: end,
        #[cfg(test)]
        reduced: skip,
    })
}
