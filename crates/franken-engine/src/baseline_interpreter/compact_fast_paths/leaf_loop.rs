//! Inline one invariant, scope-inert arithmetic function into a straight-line
//! loop in an already admitted Tier-I quantum. Validate every read in source
//! order, including overlapping argument and result registers. A failed
//! operation discards the entire scratch window. No VM state is touched until
//! both the caller and the last callee can be published together.

use super::{
    CompactLoopQuantum, CompactTier1Program, FastOp, FastOpcode as Op, FastScalar, InterpreterCore,
    Ir3Module, MAX_SAFE_INTEGER, MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES,
    MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES, MIN_SAFE_INTEGER, Value, all_static_registers,
    fast_js_int_add, fast_js_int_mod, fast_js_int_mul, fast_js_int_sub, register_file_slot_limit,
};

// One mask covers both windows. The frame sizes and register operands are
// verified independently. Larger frames continue through the usual executor.
const CALLER: usize = 48;
const SLOTS: usize = u64::BITS as usize;
const MAX_STEPS: usize = 32;
const MIN_TRIPS: u64 = 8;

pub(super) struct Limits<'a> {
    pub iterations: u64,
    pub ticks: u64,
    pub bytes: u64,
    pub special_closures: u8,
    pub checkpoint: Option<&'a crate::checkpoint::CheckpointGuard>,
}

pub(super) struct Batch {
    pub function: u32,
    pub iterations: u64,
    pub ticks: u64,
    pub writes: u64,
    pub dirty_end: usize,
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
        let required = match op {
            Op::LoadInt if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&(literal as i64)) => 0,
            Op::Move | Op::Inc | Op::Dec => 1 << lhs,
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::Mod
            | Op::BitXor
            | Op::BitOr
            | Op::BitAnd
            | Op::Shl
            | Op::Shr
            | Op::Ushr => (1 << lhs) | (1 << rhs),
            _ => return None,
        };
        if self.defined & required != required {
            return None;
        }
        *self.steps.get_mut(self.count)? =
            FastOp::new(op, 0, dst as u16, lhs as u16, rhs as u16, literal);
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
    fn run(&mut self, cap: u64, comparison: FastOp, jump_on_true: bool) -> Option<u64> {
        let registers = &mut self.values;
        let mut trips = 0;
        while trips < cap {
            let a = registers[usize::from(comparison.lhs)];
            let b = registers[usize::from(comparison.rhs)];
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
            for op in &self.steps[..self.count] {
                let x = registers[usize::from(op.lhs)];
                let y = registers[usize::from(op.rhs)];
                let value = match op.opcode {
                    Op::LoadInt => op.payload as i64,
                    Op::Move => x,
                    Op::Inc => integer(fast_js_int_add(x, 1))?,
                    Op::Dec => integer(fast_js_int_sub(x, 1))?,
                    Op::Add => integer(fast_js_int_add(x, y))?,
                    Op::Sub => integer(fast_js_int_sub(x, y))?,
                    Op::Mul => integer(fast_js_int_mul(x, y))?,
                    Op::Mod => integer(fast_js_int_mod(x, y))?,
                    Op::BitXor => i64::from((x as i32) ^ (y as i32)),
                    Op::BitAnd => i64::from((x as i32) & (y as i32)),
                    Op::BitOr => i64::from((x as i32) | (y as i32)),
                    Op::Shl => i64::from((x as i32).wrapping_shl(y as u32 & 31)),
                    Op::Shr => i64::from((x as i32).wrapping_shr(y as u32 & 31)),
                    Op::Ushr => i64::from((x as u32).wrapping_shr(y as u32 & 31)),
                    _ => return None,
                };
                registers[usize::from(op.dst)] = value;
            }
            trips += 1;
        }
        Some(trips)
    }
}

#[inline]
fn integer(scalar: FastScalar) -> Option<i64> {
    match scalar {
        FastScalar::Int(n) => Some(n),
        // Includes overflow, negative zero and NaN. Replay from the original
        // header to preserve the operation that produced the first double.
        _ => None,
    }
}

fn before_promotion(count: u64, threshold: u64) -> u64 {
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
    let lo = quantum.scc_lo as usize;
    let header = core.ip;
    let length = quantum.scc_contiguous_len as usize;
    if !(3..=MAX_STEPS).contains(&length)
        || lo.checked_add(length)? != header.checked_add(2)?
        || limits.iterations < MIN_TRIPS
        || !core.inline_callback_start_probes.is_empty()
    {
        return None;
    }
    let ops = program.fast_ops_slice();
    let comparison = *ops.get(header)?;
    let branch = *ops.get(header + 1)?;
    if branch.lhs != comparison.dst
        || branch.payload != lo as u64
        || !matches!(branch.opcode, Op::JumpIf | Op::JumpIfNot)
        || !matches!(comparison.opcode, Op::Lt | Op::Lte | Op::Gt | Op::Gte)
    {
        return None;
    }
    let body = ops.get(lo..header)?;
    let site = body.iter().position(|op| op.opcode == Op::Call)?;
    let call = body[site];
    let base = core.register_base;
    let width = core.register_width;
    let max_regs = core.config.max_registers as usize;
    let caller = Frame {
        first: 0,
        len: CALLER.min(width).min(max_regs),
    };
    let registers = core
        .registers
        .value
        .get(base..base.checked_add(caller.len)?)?;
    let function_reg = caller.slot(call.lhs)?;
    let (function, depth) = match registers[function_reg] {
        Value::Function(f) => (f, core.scope_chain.depth()),
        Value::Closure(id) => {
            if limits.special_closures != 0
                && core.closure_has_special_call_meta(module, id, limits.special_closures)
            {
                return None;
            }
            let closure = core.closures.get(id as usize)?;
            (closure.function_index, closure.captured_env.len())
        }
        _ => return None,
    };
    let meta = program.fast_call_fn(function)?;
    let callee = Frame {
        first: CALLER,
        len: usize::from(meta.frame_size),
    };
    if !meta.scope_inert_leaf
        || meta.starts_with_sloppy_this
        || callee.len > SLOTS - CALLER
        || callee.len > max_regs
        || depth >= core.config.max_scope_depth as usize
        || core.effective_call_depth() >= core.config.max_call_depth
    {
        return None;
    }
    let peak = core.estimated_memory_bytes.checked_add(
        MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES + MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES,
    )?;
    if peak > limits.bytes {
        return None;
    }
    // Only reuse a warm physical window. No allocation, dynamic release,
    // implicit label clear or dirty tail above the callee can be skipped.
    let next = base.checked_add(width)?;
    let end = next.checked_add(callee.len)?;
    let physical = next.checked_add(max_regs)?;
    if physical > register_file_slot_limit(core.config.max_call_depth, max_regs)
        || physical > core.registers.len().min(core.register_labels.len())
        || core.register_dirty_end > end
        || !all_static_registers(&core.registers.value[next..end])
    {
        return None;
    }
    let entry = meta.entry as usize;
    let last = module
        .function_table
        .get(function as usize + 1)
        .map_or(ops.len(), |f| f.entry as usize);
    let leaf = ops.get(entry..last)?;
    if leaf.is_empty() || leaf.len() > MAX_STEPS {
        return None;
    }
    let per_trip = (length + leaf.len()) as u64;
    let calls = core
        .jit_function_call_counts
        .get(&function)
        .copied()
        .unwrap_or(0);
    let backedges = core.jit_loop_iteration_counts.get(header + 1);
    let cap = limits
        .iterations
        .min(limits.ticks / per_trip)
        .min(before_promotion(calls, core.jit_hot_threshold))
        .min(before_promotion(backedges, core.jit_hot_threshold));
    if cap < MIN_TRIPS {
        return None;
    }

    let condition = caller.slot(comparison.dst)?;
    let sources =
        (1_u64 << caller.slot(comparison.lhs)?) | (1_u64 << caller.slot(comparison.rhs)?);
    let mut plan = Body::new(registers, condition);
    if plan.defined & sources != sources {
        return None;
    }
    plan.block(&body[..site], caller)?;
    plan.inline(caller, callee, call, usize::from(meta.arity), leaf)?;
    plan.block(&body[site + 1..], caller)?;
    let mut outputs = (plan.written | (1 << condition)) & ((1_u64 << CALLER) - 1);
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
    let mut iterations = 0;
    while iterations < cap {
        let wanted = interval.min(cap - iterations);
        let completed = plan.run(wanted, comparison, jump_on_true)?;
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
    while outputs != 0 {
        let i = outputs.trailing_zeros() as usize;
        outputs &= outputs - 1;
        core.registers.value[base + i] = if plan.written & (1 << i) == 0 {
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
    // Every op writes except the branch and Call. The call adds one frame
    // clear and one write per argument. Return writes the caller result.
    Some(Batch {
        function,
        iterations,
        ticks: iterations * per_trip,
        writes: iterations * (per_trip - 1 + u64::from(meta.arity)),
        dirty_end: end,
    })
}
