//! Bounded reuse inside a single integer self-call. Callees must be this
//! very closure, reached through a public captured cell or one warmed own
//! global property. No writes escape until all paths, limits, and the final
//! stack windows have been proved.
use crate::checkpoint::CheckpointGuard;
use crate::deterministic_replay::{DeterministicEventWitness, WitnessMode};

use super::super::shape_ic::{
    IpIcSlot, ModuleIcTable, SHAPE_ID_UNVERIFIED, fold_witness_words_repeated,
};
use super::{
    CompactTier1Program, FastOp, FastOpcode as Op, InterpreterCore, Ir3Module, MAX_SAFE_INTEGER,
    MIN_SAFE_INTEGER, TaggedVal, Value, all_static_registers, register_file_slot_limit,
};

// Bound compilation work, private stack use and replay work independently.
// A miss simply runs the ordinary call at its original IP.
const WIDTH: usize = 16;
const STATES: usize = 48;
const MAX_TICKS: u64 = 1 << 20;

#[cfg(test)]
thread_local! {
    pub(super) static REUSED_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    pub(super) static REUSED_TAGGED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

// Do the cheap, immutable exclusions once. Keep the binding, exact
// operands, taken path and all resource limits as live checks.
pub(super) fn candidate(ops: &[FastOp]) -> bool {
    if ops.len() > 64 {
        return false;
    }
    let mut calls = 0;
    let mut loads = false;
    for op in ops {
        match op.opcode {
            Op::Call if op.payload == 1 => calls += 1,
            Op::LoadName | Op::LoadScoped => loads = true,
            Op::PutName | Op::StoreScoped | Op::CallMethod | Op::Construct => return false,
            _ => {}
        }
    }
    loads && calls >= 2
}

#[derive(Clone, Copy)]
enum Slot {
    Empty,
    Integer(i64),
    Boolean(bool),
    Callee,
}

impl Slot {
    fn number(self) -> Option<i64> {
        match self {
            Self::Integer(n) => Some(n),
            _ => None,
        }
    }

    fn value(self, closure: u32) -> Value {
        match self {
            Self::Empty => Value::Undefined,
            Self::Integer(n) => Value::Int(n),
            Self::Boolean(b) => Value::Bool(b),
            Self::Callee => Value::Closure(closure),
        }
    }

    fn tagged(self, closure: u32) -> TaggedVal {
        match self {
            Self::Empty => TaggedVal::UNDEFINED,
            Self::Integer(n) => TaggedVal::from_js_int(n),
            Self::Boolean(b) => TaggedVal::from_bool(b),
            Self::Callee => TaggedVal::from_closure(closure),
        }
    }
}

struct Row {
    argument: i64,
    result: i64,
    registers: [Slot; WIDTH],
    // A call clears its callee window and all prior dirty slots above it.
    // Thus precisely the last child at each depth survives the return.
    last_child: Option<usize>,
    depth: usize,
    ticks: u64,
    writes: u64,
    calls: u64,
    reads: u64,
}

struct Plan<'a> {
    ops: &'a [FastOp],
    entry: usize,
    width: usize,
    rows: Vec<Row>,
}

impl Plan<'_> {
    fn evaluate(&mut self, argument: i64, active: usize) -> Option<usize> {
        if let Some(index) = self.rows.iter().position(|row| row.argument == argument) {
            return Some(index);
        }
        // Re-entry with the same argument before return cannot hit a
        // completed row. Bound even non-terminating or mutually repeating paths.
        if self.rows.len() + active >= STATES {
            return None;
        }
        let mut row = Row {
            argument,
            result: 0,
            registers: [Slot::Empty; WIDTH],
            last_child: None,
            depth: 1,
            ticks: 1,  // initiating Call
            writes: 2, // clear frame, copy argument
            calls: 1,
            reads: 0,
        };
        row.registers[0] = Slot::Integer(argument);
        let mut pc = 0;
        loop {
            let op = *self.ops.get(pc)?;
            let frame = &mut row.registers[..self.width];
            let lhs = *frame.get(usize::from(op.lhs))?;
            let rhs = *frame.get(usize::from(op.rhs))?;
            pc += 1;
            if op.opcode == Op::Call {
                if op.payload != 1 || !matches!(lhs, Slot::Callee) {
                    return None;
                }
                let index = self.evaluate(rhs.number()?, active + 1)?;
                let child = &self.rows[index];
                row.ticks += child.ticks;
                if row.ticks > MAX_TICKS {
                    return None;
                }
                row.calls += child.calls;
                row.writes += child.writes;
                row.reads += child.reads;
                row.depth = row.depth.max(1 + child.depth);
                row.last_child = Some(index);
                *frame.get_mut(usize::from(op.dst))? = Slot::Integer(child.result);
                continue;
            }

            row.ticks += 1;
            if matches!(op.opcode, Op::Jump | Op::JumpIf | Op::JumpIfNot) {
                let taken = match (op.opcode, lhs) {
                    (Op::Jump, _) => true,
                    (Op::JumpIf, Slot::Boolean(b)) => b,
                    (Op::JumpIfNot, Slot::Boolean(b)) => !b,
                    _ => return None,
                };
                if taken {
                    let target = usize::try_from(op.payload).ok()?.checked_sub(self.entry)?;
                    if target < pc {
                        return None;
                    }
                    pc = target;
                }
                continue;
            }

            row.writes += 1;
            let value = match op.opcode {
                Op::Return => {
                    // This write is the return into the caller, including for
                    // a cached child. It is not a second write by the Call.
                    row.result = lhs.number()?;
                    let index = self.rows.len();
                    self.rows.push(row);
                    return Some(index);
                }
                Op::LoadName => {
                    row.ticks += 2;
                    row.reads += 1;
                    Slot::Callee
                }
                // A captured cell is a single instruction and no property
                // event. The exact live binding is checked before evaluation.
                Op::LoadScoped => Slot::Callee,
                Op::LoadInt => {
                    let n = op.payload as i64;
                    if !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) {
                        return None;
                    }
                    Slot::Integer(n)
                }
                Op::Move => lhs,
                Op::Inc | Op::Dec => Slot::Integer(op.integer_result(lhs.number()?, 0)?),
                Op::Lt
                | Op::Lte
                | Op::Gt
                | Op::Gte
                | Op::Eq
                | Op::StrictEq
                | Op::NotEq
                | Op::StrictNotEq => {
                    let (x, y) = (lhs.number()?, rhs.number()?);
                    Slot::Boolean(match op.opcode {
                        Op::Lt => x < y,
                        Op::Lte => x <= y,
                        Op::Gt => x > y,
                        Op::Gte => x >= y,
                        Op::Eq | Op::StrictEq => x == y,
                        _ => x != y,
                    })
                }
                _ => Slot::Integer(op.integer_result(lhs.number()?, rhs.number()?)?),
            };
            *frame.get_mut(usize::from(op.dst))? = value;
        }
    }
}

pub(super) enum Destination<'a> {
    Registers {
        dirty_end: usize,
    },
    Tagged {
        stack: &'a mut Vec<TaggedVal>,
        first_base: usize,
    },
}

pub(super) struct Call<'a> {
    pub closure: u32,
    pub argument: i64,
    pub base: usize,
    pub destination: Destination<'a>,
    pub ticks: u64,
    pub calls: u64,
    pub depth: usize,
    pub checkpoint: Option<&'a CheckpointGuard>,
    pub witness: DeterministicEventWitness,
}

pub(super) struct Completed {
    pub result: i64,
    pub ticks: u64,
    pub calls: u64,
    pub extra_ticks: u64,
    pub writes: u64,
    pub dirty_end: usize,
    pub peak_physical_end: usize,
    pub witness: DeterministicEventWitness,
}

pub(super) fn attempt(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    cache: &ModuleIcTable,
    call: Call<'_>,
) -> Option<Completed> {
    if call.calls < 2
        || call.depth < 2
        || !core.inline_callback_start_probes.is_empty()
        || !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&call.argument)
        || call
            .checkpoint
            .is_some_and(CheckpointGuard::is_cancel_pending)
    {
        return None;
    }
    let active = core.closures.get(call.closure as usize)?;
    let function = active.function_index;
    let meta = program.fast_call_fn(function)?;
    let width = usize::from(meta.frame_size);
    let max_regs = core.config.max_registers as usize;
    if !meta.repeated_calls
        || meta.arity != 1
        || meta.starts_with_sloppy_this
        || !(1..=WIDTH.min(max_regs)).contains(&width)
    {
        return None;
    }
    let entry = meta.entry as usize;
    let code = program.fast_ops_slice();
    let end = module
        .function_table
        .get(function as usize + 1)
        .map_or(code.len(), |f| f.entry as usize);
    let ops = code.get(entry..end)?;
    // Guard every site, including untaken branches. A value may have
    // changed without a structural change to the captured environment.
    // Resolve against the active closure, as in populate_scoped_cell_ic.
    // No instruction accepted by Plan can write a cell or enter guest code
    // other than the verified self-call.
    let mut scoped = false;
    for op in ops.iter().filter(|op| op.opcode == Op::LoadScoped) {
        let name = module.constant_pool.get(op.payload as usize)?.as_str()?;
        let binding = active
            .captured_env
            .iter()
            .rev()
            .find_map(|frame| frame.get(name))?;
        let state = binding.state.try_borrow().ok()?;
        if !state.initialized
            || !matches!(state.label, crate::ifc_artifacts::Label::Public)
            || state.value != Value::Closure(call.closure)
        {
            return None;
        }
        scoped = true;
    }
    let mode = core.config.witness_mode;
    let stamp = core.scope_chain.structural_stamp();
    let mut binding = None;
    let mut global = None;
    let mut words = [0; 32];
    let mut len = 0;
    for (offset, op) in ops.iter().enumerate() {
        if op.opcode != Op::LoadName {
            continue;
        }
        // Lexical-only recursion doesn't depend on a global object. All
        // property reads, when present, must still name one and the same slot.
        let (gid, shape, object, shape_meta) = if let Some(guarded) = global {
            guarded
        } else {
            let gid = core.name_resolving_global_object()?;
            let (shape, object) = core.heap.value.get_with_shape(gid.0 as usize)?;
            let meta = core.shape_table.meta(shape)?;
            if shape == SHAPE_ID_UNVERIFIED || meta.is_array || meta.is_builtin_prototype {
                return None;
            }
            let guarded = (gid, shape, object, meta);
            global = Some(guarded);
            guarded
        };
        let IpIcSlot::GlobalName {
            global_id,
            global_shape_id,
            scope_stamp,
            closure_id,
            slot,
            writable,
            witness,
        } = cache.slots.get(entry + offset)?
        else {
            return None;
        };
        let name = module.constant_pool.get(op.payload as usize)?.as_str()?;
        if *global_id != gid
            || *global_shape_id != shape
            || *scope_stamp != stamp
            || *closure_id != Some(call.closure)
            || shape_meta.data_slot(name) != Some((*slot, *writable))
        {
            return None;
        }
        if let Some(previous) = binding {
            if previous != name {
                return None;
            }
        } else {
            if object.properties.get_ordinary_slot_value(*slot)? != Value::Closure(call.closure)
                || (mode != WitnessMode::BoundaryOnly
                    && !witness.append_mix_words_into(mode, &mut words, &mut len))
            {
                return None;
            }
            binding = Some(name);
        }
    }
    if binding.is_none() && !scoped {
        return None;
    }

    let mut plan = Plan {
        ops,
        entry,
        width,
        rows: Vec::new(),
    };
    let root = plan.evaluate(call.argument, 0)?;
    let row = &plan.rows[root];
    if row.calls <= plan.rows.len() as u64
        || row.ticks > call.ticks.min(MAX_TICKS)
        || row.calls > call.calls
        || row.depth > call.depth
    {
        return None;
    }
    // Both paths reserve max_registers at the deepest physical base.
    // The tagged epilogue owns all resizing and releases of old values.
    let deepest = call.base.checked_add((row.depth - 1) * width)?;
    let physical = deepest.checked_add(max_regs)?;
    if physical > register_file_slot_limit(core.config.max_call_depth, max_regs) {
        return None;
    }
    match &call.destination {
        Destination::Registers { dirty_end } => {
            let end = (*dirty_end).max(deepest + width);
            if physical > core.registers.len().min(core.register_labels.len())
                || !all_static_registers(core.registers.value.get(call.base..end)?)
            {
                return None;
            }
        }
        Destination::Tagged { stack, first_base } => {
            if call.base.checked_sub(*first_base)? > stack.len() {
                return None;
            }
        }
    }

    let mut witness = call.witness;
    let words = &words[..len];
    let cached = program
        .witness_folds
        .segment(mode, words, row.reads, witness.digest);
    // Keep cancellation latency bounded during the serial canonical fold.
    // Even on a hit, poll at every original boundary before publishing.
    let density = core.config.checkpoint_density.max(1);
    let interval = if call.checkpoint.is_some() {
        density.min(4096)
    } else {
        row.ticks
    };
    let mut ticks = 0;
    let mut reads = 0;
    while ticks < row.ticks {
        ticks = row.ticks.min(ticks + interval);
        if cached.is_none() {
            let next = row.reads * ticks / row.ticks;
            fold_witness_words_repeated(mode, &mut witness, words, 1, next - reads);
            reads = next;
        }
        if call
            .checkpoint
            .is_some_and(CheckpointGuard::is_cancel_pending)
        {
            return None;
        }
    }
    if let Some(digest) = cached {
        witness.digest = digest;
        witness.event_count = witness.event_count.saturating_add(row.reads);
    } else {
        program.witness_folds.remember_segment(
            mode,
            words,
            row.reads,
            call.witness.digest,
            witness.digest,
        );
    }

    let mut base = call.base;
    let mut next = Some(root);
    // A return retains the last child's register image, even if a
    // previous sibling went deeper. Discard only the overwritten tail.
    match call.destination {
        Destination::Registers { dirty_end } => {
            while let Some(index) = next {
                let saved = &plan.rows[index];
                for (dst, slot) in core.registers.value[base..base + width]
                    .iter_mut()
                    .zip(saved.registers)
                {
                    *dst = slot.value(call.closure);
                }
                base += width;
                next = saved.last_child;
            }
            core.registers.value[base..dirty_end.max(deepest + width)].fill(Value::Undefined);
        }
        Destination::Tagged { stack, first_base } => {
            stack.truncate(base - first_base);
            while let Some(index) = next {
                let saved = &plan.rows[index];
                stack.extend(
                    saved.registers[..width]
                        .iter()
                        .map(|slot| slot.tagged(call.closure)),
                );
                base += width;
                next = saved.last_child;
            }
            #[cfg(test)]
            REUSED_TAGGED.with(|count| count.set(count.get() + row.calls - plan.rows.len() as u64));
        }
    }
    #[cfg(test)]
    REUSED_CALLS.with(|count| count.set(count.get() + row.calls - plan.rows.len() as u64));
    Some(Completed {
        result: row.result,
        ticks: row.ticks,
        calls: row.calls,
        extra_ticks: row.reads * 2,
        writes: row.writes,
        dirty_end: base,
        peak_physical_end: physical,
        witness,
    })
}
