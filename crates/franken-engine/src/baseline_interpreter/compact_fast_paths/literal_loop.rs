//! Fresh object literals inside a projected counted loop. A row is still
//! allocated for every trip. Only scalar field calculations, name lookups
//! and checks shared by all the allocations may be hoisted.
use std::sync::Arc;

use super::super::LITERAL_INLINE_LIMIT;
use super::{
    AttemptOutcome, Batch, Calls, CompactTier1Program, DeterministicEventWitness, FastOp,
    InterpreterCore, IpIcSlot, Ir3Module, Limits, MAX_PROP_SLOTS, MAX_STEPS, MIN_TRIPS,
    ModuleIcTable, ObjectId, Op, Value, WitnessMode, fold_witness_words_repeated, integer_loop,
};
use crate::baseline_interpreter::{
    MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES, ShapeDescriptor, TaggedVal,
    shape_ic::{SegmentKey, WitnessFolds, fold_own_string_property_found_mode},
};

#[path = "instance_loop.rs"]
mod instance_loop;
use instance_loop::Instance;

/// An integral expression in the incoming loop counter. Arithmetic in the
/// projected register program must independently pass the JS number checks.
#[derive(Clone, Copy, Default)]
struct Series {
    first: i64,
    slope: i64,
}

impl Series {
    fn bound(&mut self, stride: i64, count: u64) -> Option<()> {
        self.slope = self.slope.checked_mul(stride)?;
        let last = self
            .first
            .checked_add(self.slope.checked_mul(count as i64 - 1)?)?;
        i32::try_from(self.first).ok()?;
        i32::try_from(last).ok()?;
        Some(())
    }

    fn at(self, i: u64) -> i64 {
        self.first + self.slope * i as i64
    }

    fn combine(self, op: Op, other: Self) -> Option<Self> {
        let combine = match op {
            Op::Add => i64::checked_add,
            Op::Sub => i64::checked_sub,
            _ => return None,
        };
        Some(Self {
            first: combine(self.first, other.first)?,
            slope: combine(self.slope, other.slope)?,
        })
    }
}

#[derive(Clone, Copy)]
enum Input {
    Unavailable,
    Number(Option<Series>),
    Fresh,
}

impl Input {
    fn number(self) -> Option<Option<Series>> {
        match self {
            Self::Number(number) => Some(number),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Read {
    slot: Option<usize>,
    words: usize,
    names: u64,
}

pub(super) struct Projection<'a> {
    pub program: &'a CompactTier1Program,
    pub ic_table: &'a ModuleIcTable,
    pub dirty_end: usize,
    pub registers: &'a [Value],
    pub frame: &'a [Value],
    pub written: u32,
    pub caches: &'a [IpIcSlot],
    pub name_prefixes: &'a [(usize, usize)],
    pub empty_shape: u32,
}

pub(super) struct Plan {
    instance: Option<Instance>,
    shape: Arc<ShapeDescriptor>,
    fields: [Series; LITERAL_INLINE_LIMIT],
    reads: [Read; LITERAL_INLINE_LIMIT],
    read_count: usize,
    objects: u32,
}

impl Plan {
    /// Replace captures and reads by moves in a private register window.
    /// No identity can escape except to a register or a verified binding.
    pub(super) fn project(
        core: &InterpreterCore,
        module: &Ir3Module,
        input: Projection<'_>,
        code: &mut [FastOp],
    ) -> Option<Self> {
        let [body @ .., update, compare, _] = code else {
            return None;
        };
        let alloc = body
            .iter()
            .position(|op| matches!(op.opcode, Op::NewObject | Op::Construct))?;
        let new = body[alloc];
        let constructing = new.opcode == Op::Construct;
        let count = if constructing {
            0
        } else {
            usize::try_from(new.payload).ok()?
        };
        let temp = input.frame.len();
        if count > LITERAL_INLINE_LIMIT
            || temp + if constructing { 2 } else { count } > integer_loop::WINDOW
        {
            return None;
        }
        let fields = alloc + 1..alloc + 1 + count;
        let (shape, instance) = if constructing {
            let (shape, call) = Instance::prepare(core, module, &input, body, alloc)?;
            (shape, Some(call))
        } else {
            let entries = body.get(fields.clone())?;
            if entries.iter().any(|op| input.written & (1 << op.lhs) != 0) {
                return None;
            }
            let shape = core.cached_literal_shape(
                input.empty_shape,
                new.dst,
                input.registers,
                entries,
                input.caches.get(fields.clone())?,
            )?;
            (Arc::clone(shape), None)
        };
        let mut plan = Self {
            shape,
            instance,
            fields: [Series::default(); LITERAL_INLINE_LIMIT],
            reads: [Read::default(); LITERAL_INLINE_LIMIT],
            read_count: 0,
            objects: 0,
        };
        let counter = update.dst;
        // An elided object move must never be able to change a bound
        // or a step register behind the numeric projection's back.
        for reg in [update.lhs, update.rhs, compare.lhs, compare.rhs] {
            if reg != counter && input.written & (1 << reg) != 0 {
                return None;
            }
        }
        let width = input.registers.len();
        let mut sources = [Input::Unavailable; integer_loop::WINDOW];
        for (reg, value) in input.frame.iter().enumerate() {
            let Value::Int(first) = value else { continue };
            if reg == usize::from(counter) {
                sources[reg] = Input::Number(Some(Series {
                    first: *first,
                    slope: 1,
                }));
            } else if input.written & (1 << reg) == 0 {
                sources[reg] = Input::Number(Some(Series {
                    first: *first,
                    slope: 0,
                }));
            } else if reg >= width
                || !body.iter().any(|op| {
                    usize::from(op.dst) == reg
                        && matches!(op.opcode, Op::Move | Op::NewObject | Op::Construct)
                })
            {
                // A carried number may affect a reduction, never the fields.
                // A register that may have held a fresh identity must first
                // be redefined, even if an earlier trip left an integer here.
                sources[reg] = Input::Number(None);
            }
        }
        for (ip, op) in body.iter_mut().enumerate() {
            let lhs = sources[usize::from(op.lhs)];
            let rhs = sources[usize::from(op.rhs)];
            let value = match op.opcode {
                Op::Construct if ip == alloc => {
                    if op.dst == counter {
                        return None;
                    }
                    let initial = rhs.number()??;
                    plan.instance.as_mut()?.initial = initial;
                    sources[usize::from(op.dst)] = Input::Fresh;
                    plan.objects |= 1 << op.dst;
                    *op = copy(temp as u16, op.rhs);
                    Input::Number(Some(initial))
                }
                Op::NewObject if ip == alloc => Input::Fresh,
                Op::CreateDataProperty if fields.contains(&ip) => {
                    let slot = ip - fields.start;
                    let field = rhs.number()??;
                    plan.fields[slot] = field;
                    *op = copy((temp + slot) as u16, op.rhs);
                    Input::Number(Some(field))
                }
                Op::GetPropertyStatic if constructing && matches!(lhs, Input::Fresh) => {
                    let call = plan.instance.as_ref()?;
                    if ip != call.lookup || op.dst == counter || op.dst == compare.dst {
                        return None;
                    }
                    let (words, names) = input.name_prefixes[ip];
                    for index in 0..=call.reads {
                        *plan.reads.get_mut(index)? = Read {
                            slot: (index > 0).then_some(0),
                            words,
                            names: names as u64,
                        };
                    }
                    plan.read_count = call.reads + 1;
                    sources[usize::from(op.dst)] = Input::Unavailable;
                    plan.objects &= !(1 << op.dst);
                    *op = FastOp::BASELINE;
                    continue;
                }
                Op::CallMethod if matches!(lhs, Input::Fresh) => {
                    let call = plan.instance.as_mut()?;
                    if ip != call.lookup + 1 || plan.read_count == 0 {
                        return None;
                    }
                    *op = call.inline(op.dst, temp as u16)?;
                    plan.fields[0] = if call.stored {
                        call.result
                    } else {
                        call.initial
                    };
                    Input::Number(Some(call.result))
                }
                Op::GetPropertyStatic if matches!(lhs, Input::Fresh) => {
                    let IpIcSlot::PropRead {
                        shape_id,
                        key,
                        slot,
                        ..
                    } = input.caches.get(ip)?
                    else {
                        return None;
                    };
                    let slot = *slot as usize;
                    if *shape_id != plan.shape.id
                        || key != module.constant_pool.get(op.payload as usize)?
                        || plan.shape.key_at(slot)? != key.as_str()?
                    {
                        return None;
                    }
                    let (words, names) = input.name_prefixes[ip];
                    *plan.reads.get_mut(plan.read_count)? = Read {
                        slot: Some(slot),
                        words,
                        names: names as u64,
                    };
                    plan.read_count += 1;
                    *op = copy(op.dst, (temp + slot) as u16);
                    Input::Number(Some(plan.fields[slot]))
                }
                Op::Move if !matches!(lhs, Input::Unavailable) => lhs,
                Op::Add | Op::Sub | Op::Mul | Op::Mod => {
                    let line = lhs
                        .number()?
                        .zip(rhs.number()?)
                        .and_then(|(a, b)| a.combine(op.opcode, b));
                    Input::Number(line)
                }
                _ => return None,
            };
            let dst = usize::from(op.dst);
            let fresh = matches!(value, Input::Fresh);
            if op.dst == counter
                || (dst >= width
                    && dst < temp
                    && fresh != matches!(input.frame[dst], Value::Object(_)))
            {
                return None;
            }
            sources[dst] = value;
            plan.objects &= !(1 << dst);
            if fresh {
                plan.objects |= 1 << dst;
                *op = FastOp::BASELINE;
            }
        }
        Some(plan)
    }

    pub(super) fn bytes(&self) -> u64 {
        MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES + (self.shape.len() * size_of::<TaggedVal>()) as u64
    }

    pub(super) fn extend_frame(&self, frame: &mut [Value], end: usize) -> usize {
        if let Some(call) = &self.instance {
            frame[end + 1] = Value::Int(i64::from(call.constant));
            end + 2
        } else {
            end + self.shape.len()
        }
    }

    pub(super) fn overhead(&self) -> (u64, u64, u64) {
        // The per-op count already covers the destination register of
        // NewObject and one write for each CreateDataProperty. Tier R also
        // publishes the heap object and joins a mutation label per field.
        // Constructor plans account for their own allocation in call.cost.
        self.instance
            .as_ref()
            .map_or((0, 0, 1 + self.shape.len() as u64), |call| call.cost)
    }

    pub(super) fn callee_end(&self) -> usize {
        self.instance.as_ref().map_or(0, |call| call.end)
    }

    /// Keep a full-trip margin before a GC safepoint or sampled hook.
    /// Bound both endpoints of every progression before allocating.
    pub(super) fn admit(
        &mut self,
        limits: &Limits<'_>,
        frame: &[Value],
        code: &[FastOp],
        lo: usize,
        cap: u64,
    ) -> Option<u64> {
        let (room, stack) = if let Some(call) = &self.instance {
            (cap.min(limits.calls_remaining / 2), call.stack)
        } else {
            (cap, 0)
        };
        let room = room
            .min(limits.new_objects)
            .min(limits.heap_headroom.checked_sub(stack)? / self.bytes());
        let (stride, count) = integer_loop::projected_range(frame, code, lo, room)?;
        if count == 0 {
            return None;
        }
        if let Some(call) = &mut self.instance {
            call.initial.bound(stride, count)?;
            call.result.bound(stride, count)?;
        }
        for field in &mut self.fields[..self.shape.len()] {
            field.bound(stride, count)?;
        }
        Some(count)
    }

    /// Encode the invariant part of a batch without relying on shape IDs,
    /// which are local to an interpreter. The variable part is a consecutive
    /// range of object IDs. Oversize keys just use the ordinary fold.
    fn record_words<'a>(&self, names: &[u64], out: &'a mut [u64]) -> Option<&'a [u64]> {
        *out.first_mut()? = names.len() as u64;
        let mut end = 1 + names.len();
        out.get_mut(1..end)?.copy_from_slice(names);
        for read in &self.reads[..self.read_count] {
            *out.get_mut(end)? = read.words as u64;
            end += 1;
            if let Some(slot) = read.slot {
                let key = self.shape.key_at(slot)?.as_bytes();
                *out.get_mut(end)? = key.len() as u64;
                end += 1;
                for chunk in key.chunks(8) {
                    let mut bytes = [0; 8];
                    bytes[..chunk.len()].copy_from_slice(chunk);
                    *out.get_mut(end)? = u64::from_le_bytes(bytes);
                    end += 1;
                }
            } else {
                // A prototype read has a fixed owner, not the fresh ID.
                *out.get_mut(end)? = u64::MAX;
                let length = end + 1;
                end += 2;
                if !self.instance.as_ref()?.witness.append_mix_words_into(
                    WitnessMode::CanonicalPropertyResolution,
                    out,
                    &mut end,
                ) {
                    return None;
                }
                *out.get_mut(length)? = (end - length - 1) as u64;
            }
        }
        out.get(..end)
    }

    pub(super) fn publish(
        self,
        core: &mut InterpreterCore,
        output: &mut [Value],
        iterations: u64,
        folds: &WitnessFolds,
        replay: (WitnessMode, &mut DeterministicEventWitness),
        names: (&[u64], u64),
    ) {
        let (mode, witness) = replay;
        let mut tags = [TaggedVal::UNDEFINED; LITERAL_INLINE_LIMIT];
        let fields = &self.fields[..self.shape.len()];
        let first = core.heap.value.len() as u32;
        let reads = &self.reads[..self.read_count];
        let proto = self.instance.as_ref().map(|call| call.prototype);
        let constructor = self.instance.as_ref().map(|call| call.constructor);
        let mut words = [0; 256];
        let key = if !reads.is_empty() && mode == WitnessMode::CanonicalPropertyResolution {
            self.record_words(names.0, &mut words).and_then(|words| {
                SegmentKey::records(mode, words, first, iterations, witness.digest)
            })
        } else {
            None
        };
        let cached = key.and_then(|key| folds.lookup(key));
        let fold_reads = cached.is_none() && !reads.is_empty() && mode != WitnessMode::BoundaryOnly;
        for i in 0..iterations {
            let id = ObjectId(first + i as u32);
            for (tag, field) in tags.iter_mut().zip(fields) {
                *tag = TaggedVal::from_smi(field.at(i) as i32);
            }
            core.heap.value.push_plain_record(
                proto,
                constructor,
                Arc::clone(&self.shape),
                &tags[..fields.len()],
            );
            core.gc_remembered_set.insert(id);
            if fold_reads {
                let (mut cursor, mut count) = (0, 0);
                for read in reads {
                    fold_witness_words_repeated(
                        mode,
                        witness,
                        &names.0[cursor..read.words],
                        read.names - count,
                        1,
                    );
                    if let Some(slot) = read.slot {
                        let key = self
                            .shape
                            .key_at(slot)
                            .expect("validated own data property");
                        fold_own_string_property_found_mode(mode, witness, key, id);
                    } else {
                        self.instance
                            .as_ref()
                            .expect("validated prototype read")
                            .witness
                            .fold_into_mode(mode, witness);
                    }
                    cursor = read.words;
                    count = read.names;
                }
                fold_witness_words_repeated(mode, witness, &names.0[cursor..], names.1 - count, 1);
            }
        }
        if let Some(digest) = cached {
            witness.digest = digest;
            let events = names.1 + reads.len() as u64;
            witness.event_count = witness
                .event_count
                .saturating_add(iterations.saturating_mul(events));
        } else if let Some(key) = key {
            folds.remember(key, witness.digest);
        } else if reads.is_empty() {
            folds.fold_interrupted(mode, witness, names.0, names.1, iterations);
        }
        let mut objects = self.objects;
        while objects != 0 {
            let reg = objects.trailing_zeros() as usize;
            output[reg] = Value::Object(ObjectId(first + iterations as u32 - 1));
            objects &= objects - 1;
        }
        if let Some(call) = self.instance {
            call.publish(
                core,
                output,
                iterations - 1,
                ObjectId(first + iterations as u32 - 1),
            );
            #[cfg(test)]
            INSTANCE_BATCH_TRIPS.with(|total| total.set(total.get() + iterations));
        } else {
            #[cfg(test)]
            LITERAL_BATCH_TRIPS.with(|total| total.set(total.get() + iterations));
        }
    }
}

/// Lexical bindings in modules and function bodies already occupy physical
/// registers. Use the same literal projection, with no synthetic name slots.
pub(super) fn attempt_registers(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    ic_table: &ModuleIcTable,
    span: std::ops::Range<usize>,
    mut witness: DeterministicEventWitness,
    limits: Limits<'_>,
) -> AttemptOutcome {
    let lo = span.start;
    let (Some(ops), Some(caches)) = (
        program.fast_ops_slice().get(span.clone()),
        ic_table.slots.get(span),
    ) else {
        return AttemptOutcome::Ineligible;
    };
    let width = ops
        .iter()
        .map(|op| usize::from(op.dst.max(op.lhs).max(op.rhs)) + 1)
        .max()
        .unwrap_or(0);
    let base = core.register_base;
    if width > integer_loop::WINDOW
        || width > core.register_width
        || width > core.config.max_registers as usize
        || width > core.register_labels.len().saturating_sub(base)
        || width > core.registers.value.len().saturating_sub(base)
    {
        return AttemptOutcome::Ineligible;
    }
    let registers = &core.registers.value[base..base + width];
    let mut frame: [Value; integer_loop::WINDOW] = std::array::from_fn(|_| Value::Undefined);
    let mut code = [FastOp::BASELINE; MAX_STEPS];
    let mut written = 0u32;
    for (ip, op) in ops.iter().enumerate() {
        if ip + 1 != ops.len() {
            if !InterpreterCore::static_register_value(&registers[usize::from(op.dst)]) {
                return AttemptOutcome::Ineligible;
            }
            written |= 1 << op.dst;
        }
        code[ip] = if op.opcode == Op::Move {
            copy(op.dst, op.lhs)
        } else {
            *op
        };
    }
    if limits.new_objects < MIN_TRIPS
        || ops.iter().zip(caches).any(|(op, cache)| {
            matches!(op.opcode, Op::CreateDataProperty | Op::GetPropertyStatic)
                && matches!(cache, IpIcSlot::Empty)
        })
    {
        return limits.defer();
    }
    for (dst, src) in frame.iter_mut().zip(registers) {
        if let Value::Int(n) = src {
            *dst = Value::Int(*n);
        }
    }
    let input = Projection {
        program,
        ic_table,
        dirty_end: limits.dirty_end,
        registers,
        frame: &frame[..width],
        written,
        caches,
        name_prefixes: &[(0, 0); MAX_STEPS],
        empty_shape: core.shape_table.empty_plain_shape_id(),
    };
    let Some(mut plan) = Plan::project(core, module, input, &mut code[..ops.len()]) else {
        return AttemptOutcome::Ineligible;
    };
    let (callee_ticks, extra, record_writes) = plan.overhead();
    let ticks = ops.len() as u64 + callee_ticks + extra;
    let Some(mut window) = limits.window(core, ticks) else {
        return limits.defer();
    };
    let end = plan.extend_frame(&mut frame, width);
    let mut len = 0;
    for ip in 0..ops.len() {
        if code[ip].opcode != Op::Baseline {
            code[len] = code[ip];
            len += 1;
        }
    }
    let projected = &code[..len];
    let Some(cap) = plan.admit(&limits, &frame[..end], projected, lo, window.cap) else {
        return AttemptOutcome::Ineligible;
    };
    if cap < MIN_TRIPS {
        return limits.defer();
    }
    window.cap = cap;
    let batch = match window.project(&mut frame[..end], projected, lo, limits.checkpoint) {
        Ok(batch) => batch,
        Err(exit) => return exit.into(),
    };
    let iterations = batch.iterations;
    let heap_delta = (plan.bytes() * iterations) as i64;
    let writes = (ops.len() as u64 - 1 + record_writes) * iterations;
    let callee_end = plan.callee_end();
    plan.publish(
        core,
        &mut frame[..end],
        iterations,
        &program.witness_folds,
        (limits.witness_mode, &mut witness),
        (&[], 0),
    );
    let mut dirty_end = base;
    while written != 0 {
        let reg = written.trailing_zeros() as usize;
        core.registers.value[base + reg] = frame[reg].clone();
        dirty_end = base + reg + 1;
        written &= written - 1;
    }
    AttemptOutcome::Ran(Batch {
        iterations,
        allocations: iterations,
        heap_delta,
        register_delta: 0,
        calls: (callee_end != 0).then_some(Calls::Receiver(2 * iterations)),
        #[cfg(test)]
        reduced: batch.reduced,
        ticks: ticks * iterations,
        extra_ticks: extra * iterations,
        writes,
        dirty_end: dirty_end.max(callee_end),
        det_witness: witness,
        written_oids: [ObjectId(0); MAX_PROP_SLOTS],
        written_oid_len: 0,
    })
}

fn copy(dst: u16, src: u16) -> FastOp {
    FastOp::new(Op::Move, 0, dst, src, src, 0)
}

#[test]
fn repeated_witness_record_words_preserve_key_length_order_and_name_offsets() {
    use crate::baseline_interpreter::dense_elems::{SHAPE_FLAG_DEFAULT_DATA, ShapeDescriptorFlags};

    let mut plan = Plan {
        instance: None,
        shape: ShapeDescriptor::new(
            1,
            None,
            ShapeDescriptorFlags {
                is_array: false,
                is_frozen: false,
                is_builtin_prototype: false,
                all_indices_writable: true,
            },
            vec![Arc::new("x".into()), Arc::new("x\0".into())],
            vec![SHAPE_FLAG_DEFAULT_DATA; 2],
        ),
        fields: [Series::default(); LITERAL_INLINE_LIMIT],
        reads: [Read::default(); LITERAL_INLINE_LIMIT],
        read_count: 2,
        objects: 0,
    };
    plan.reads[0].slot = Some(0);
    plan.reads[1].slot = Some(1);
    let names = [3, 5];
    let mut words = [0; 16];
    let key = plan.record_words(&names, &mut words).unwrap().to_vec();
    assert!(
        plan.record_words(&names, &mut words[..key.len() - 1])
            .is_none()
    );
    assert_eq!(
        plan.record_words(&names, &mut words[..key.len()]),
        Some(key.as_slice())
    );
    assert_ne!(plan.record_words(&[5, 3], &mut words).unwrap(), key);
    plan.reads.swap(0, 1);
    assert_ne!(plan.record_words(&names, &mut words).unwrap(), key);
    plan.reads.swap(0, 1);
    plan.reads[1].words = 2;
    assert_ne!(plan.record_words(&names, &mut words).unwrap(), key);
}

#[cfg(test)]
thread_local! {
    pub(in crate::baseline_interpreter::compact_fast_paths) static INSTANCE_BATCH_TRIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    pub(in crate::baseline_interpreter::compact_fast_paths) static LITERAL_BATCH_TRIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
