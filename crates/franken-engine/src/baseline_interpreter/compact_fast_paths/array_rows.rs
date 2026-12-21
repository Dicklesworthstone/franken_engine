//! Build short inline rows for a straight-line loop ending in a native
//! array push. Stage each record's actual field tags. The first lookup,
//! sampled allocation, representation change and failed admission always
//! remain observable through ordinary dispatch.
use super::super::TripWindow;
use super::{
    AttemptOutcome, Batch, Cell, CompactTier1Program, DENSE_INDEX_LIMIT, DeterministicEventWitness,
    Edit, InterpreterCore, IpIcSlot, Limits, MAX_PROP_SLOTS, MIN_TRIPS, ObjectId, Op, Plan, STAGED,
    TaggedVal, fast_js_int_add, fast_js_int_sub, integer,
};
use crate::baseline_interpreter::{
    MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES, Value, compact_fast_paths::LITERAL_INLINE_LIMIT,
};
use std::sync::Arc;

impl Cell {
    fn field(self) -> Option<TaggedVal> {
        match self {
            Self::Integer(i) => Some(TaggedVal::from_smi(i32::try_from(i).ok()?)),
            Self::Boolean(b) => Some(TaggedVal::from_bool(b)),
            Self::Inline(tag) => Some(tag),
            _ => None,
        }
    }

    fn join(self, other: Self, ceiling: usize) -> Option<Self> {
        let (tag, number, first) = match (self, other) {
            (Self::Inline(s), Self::Integer(n)) => (s, n, true),
            (Self::Integer(n), Self::Inline(s)) => (s, n, false),
            _ => return None,
        };
        tag.join_inline_i32(i32::try_from(number).ok()?, first, ceiling)
            .map(Self::Inline)
    }
}

/// A field is either invariant or depends only on the current counter.
/// Record and Length can be copied into temporaries but cannot feed a field
/// or the induction. The ordinary final trip supplies their actual values.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Fixed(Cell),
    Counter(i64),
    Decimal(TaggedVal, i64, bool),
    Record,
    Length,
}

impl Source {
    #[inline]
    fn tag(self, counter: i64, ceiling: usize) -> Option<TaggedVal> {
        match self {
            Self::Fixed(cell) => cell.field(),
            Self::Counter(delta) => Some(TaggedVal::from_smi(i32::try_from(counter + delta).ok()?)),
            Self::Decimal(text, delta, first) => {
                text.join_inline_i32(i32::try_from(counter + delta).ok()?, first, ceiling)
            }
            Self::Record | Self::Length => None,
        }
    }
}

struct RowProjection {
    counter: usize,
    stride: i64,
    fields: [Source; LITERAL_INLINE_LIMIT],
}

impl Plan {
    /// Symbolically execute the straight-line body once. Reject every
    /// read of a carried temporary except the counter, even if its current
    /// value happens to be the same as a constant in the loop.
    fn project_rows(&self, written: u64, cap: u64, ceiling: usize) -> Option<RowProjection> {
        use Source::{Counter, Decimal, Fixed, Length, Record};
        let test = self.code[self.len - 2];
        let counter = usize::from(self.code[self.header].lhs);
        let bound = if self.header + 4 == self.len {
            self.code[self.header + 1].lhs
        } else {
            test.rhs
        };
        if written & (1u64 << bound) != 0 {
            return None;
        }
        let start = self.frame[counter].number()?;
        // The stride is checked below. Prove every intermediate addition
        // and decimal join, including overwritten temporaries, throughout
        // the window. Signed decimal width is maximal at one of the ends.
        let ends = [
            start.checked_sub(cap as i64)?,
            start.checked_add(cap as i64)?,
        ];
        let unknown = Fixed(Cell::Unknown);
        let mut frame = self.frame.map(Fixed);
        let mut mask = written;
        while mask != 0 {
            frame[mask.trailing_zeros() as usize] = unknown;
            mask &= mask - 1;
        }
        frame[counter] = Counter(0);
        for op in &self.code[self.header..self.len - 2] {
            frame[usize::from(op.dst)] = frame[usize::from(op.lhs)];
        }
        frame[usize::from(test.dst)] =
            Fixed(Cell::Boolean(self.code[self.len - 1].opcode == Op::JumpIf));
        if frame[counter] != Counter(0) || ends.iter().any(|&n| i32::try_from(n).is_err()) {
            return None;
        }
        let mut fields = [unknown; LITERAL_INLINE_LIMIT];
        let mut slot = 0;
        let array = Fixed(Cell::Array(self.edit?.array));
        for (ip, op) in self.code[..self.header].iter().enumerate() {
            let lhs = frame[usize::from(op.lhs)];
            let rhs = frame[usize::from(op.rhs)];
            let dst = usize::from(op.dst);
            let result = match op.opcode {
                Op::LoadInt => Fixed(Cell::Integer(op.payload as i64)),
                Op::Move | Op::LoadName if lhs != unknown => lhs,
                Op::PutName if matches!(lhs, Counter(_)) => lhs,
                Op::GetPropertyStatic if lhs == array && self.properties[ip] == Cell::Push => {
                    Fixed(Cell::Push)
                }
                Op::NewObject => Record,
                Op::CreateDataProperty if frame[dst] == Record => {
                    *fields.get_mut(slot)? = rhs;
                    slot += 1;
                    continue;
                }
                Op::CallMethod
                    if lhs == array
                        && rhs == Fixed(Cell::Push)
                        && op.payload >> 32 == 1
                        && frame[op.payload as u32 as usize] == Record =>
                {
                    Length
                }
                Op::Inc | Op::Dec => {
                    let Counter(d) = lhs else { return None };
                    Counter(d + if op.opcode == Op::Inc { 1 } else { -1 })
                }
                Op::Add | Op::Sub => match (lhs, rhs) {
                    (Counter(d), Fixed(Cell::Integer(n))) if i32::try_from(n).is_ok() => {
                        Counter(if op.opcode == Op::Add { d + n } else { d - n })
                    }
                    (Fixed(Cell::Inline(s)), Counter(d)) if op.opcode == Op::Add => {
                        Decimal(s, d, true)
                    }
                    (Counter(d), Fixed(Cell::Inline(s))) if op.opcode == Op::Add => {
                        Decimal(s, d, false)
                    }
                    _ => return None,
                },
                _ => return None,
            };
            if matches!(result, Counter(_) | Decimal(..)) {
                for n in ends {
                    result.tag(n, ceiling)?;
                }
            }
            frame[dst] = result;
        }
        let Counter(stride @ (-1 | 1)) = frame[counter] else {
            return None;
        };
        Some(RowProjection {
            counter,
            stride,
            fields,
        })
    }

    /// The property keys were proven invariant against the warm shape chain.
    /// No operation can follow a fresh object into the heap before the push.
    fn stage_row(
        &mut self,
        edit: Edit,
        id: ObjectId,
        length: u32,
        fields: &mut [TaggedVal],
        ceiling: usize,
    ) -> Option<()> {
        let mut slot = 0;
        let mut made = false;
        let mut pushed = false;
        for ip in 0..self.header {
            let op = self.code[ip];
            let lhs = self.frame[usize::from(op.lhs)];
            let rhs = self.frame[usize::from(op.rhs)];
            let dst = usize::from(op.dst);
            let result = match op.opcode {
                Op::LoadInt => Cell::Integer(op.payload as i64),
                Op::Move | Op::LoadName if lhs != Cell::Unknown => lhs,
                Op::PutName => Cell::Integer(i64::from(i32::try_from(lhs.number()?).ok()?)),
                Op::GetPropertyStatic
                    if lhs == Cell::Array(edit.array) && self.properties[ip] == Cell::Push =>
                {
                    Cell::Push
                }
                Op::NewObject if !made => {
                    made = true;
                    Cell::Fresh(id)
                }
                Op::CreateDataProperty if self.frame[dst] == Cell::Fresh(id) => {
                    *fields.get_mut(slot)? = rhs.field()?;
                    slot += 1;
                    continue;
                }
                Op::CallMethod
                    if !pushed
                        && slot == fields.len()
                        && lhs == Cell::Array(edit.array)
                        && rhs == Cell::Push
                        && op.payload >> 32 == 1
                        && self.frame[op.payload as u32 as usize] == Cell::Fresh(id) =>
                {
                    pushed = true;
                    Cell::Integer(i64::from(length))
                }
                Op::Add if matches!(lhs, Cell::Inline(_)) || matches!(rhs, Cell::Inline(_)) => {
                    lhs.join(rhs, ceiling)?
                }
                Op::Inc => Cell::Integer(integer(fast_js_int_add(lhs.number()?, 1))?),
                Op::Dec => Cell::Integer(integer(fast_js_int_sub(lhs.number()?, 1))?),
                Op::Add | Op::Sub | Op::Mul | Op::Mod => {
                    Cell::Integer(op.integer_result(lhs.number()?, rhs.number()?)?)
                }
                _ => return None,
            };
            self.frame[dst] = result;
        }
        pushed.then_some(())
    }

    #[inline(never)]
    pub(super) fn append_rows(
        &mut self,
        core: &mut InterpreterCore,
        program: &CompactTier1Program,
        caches: &[IpIcSlot],
        limits: &Limits<'_>,
        window: TripWindow,
        mut witness: DeterministicEventWitness,
    ) -> Option<AttemptOutcome> {
        if self.branches.count_ones() != 1 || self.stores != 0 || self.calls.count_ones() != 1 {
            return None;
        }
        let edit = self.edit?;
        let path = u32::MAX >> (32 - self.len);
        let written = self.written(path);
        let body = &self.code[..self.header];
        let alloc = body.iter().position(|op| op.opcode == Op::NewObject)?;
        let new = body[alloc];
        let width = usize::try_from(new.payload).ok()?;
        if !(2..=LITERAL_INLINE_LIMIT).contains(&width) {
            return None;
        }
        let fields = alloc + 1..alloc + 1 + width;
        let entries = body.get(fields.clone())?;
        if entries.iter().any(|op| written & (1u64 << op.lhs) != 0) {
            return None;
        }
        let empty = core.shape_table.empty_plain_shape_id();
        let registers = &core.registers.value[core.register_base..core.register_base + self.regs];
        let shape = Arc::clone(core.cached_literal_shape(
            empty,
            new.dst,
            registers,
            entries,
            caches.get(fields)?,
        )?);
        let before = core
            .heap
            .value
            .get(edit.array.0 as usize)?
            .cached_dense_length?;
        let first = u32::try_from(core.heap.value.len()).ok()?;

        // Reserve the peak of all transient strings and method registers,
        // even those overwritten before the next header. A string still
        // live at the last header is charged once when published below.
        let scratch =
            (InterpreterCore::estimate_string_bytes("") + 6) * u64::from(written.count_ones());
        let bytes =
            MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES + ((width + 1) * size_of::<TaggedVal>()) as u64;
        let cap = window
            .cap
            .min(limits.new_objects)
            .min(limits.heap_headroom.saturating_sub(scratch) / bytes)
            .min((STAGED / width) as u64)
            .min(u64::from(DENSE_INDEX_LIMIT.checked_sub(before)?))
            .min(u64::from(u32::MAX - first));
        if cap < MIN_TRIPS {
            return Some(limits.defer());
        }
        let mut tags = [TaggedVal::UNDEFINED; STAGED];
        let ceiling = core.config.max_string_size;
        let projection = self.project_rows(written, cap, ceiling);
        let mut iterations = 0;
        let mut poll = window.first_interval;
        while iterations < cap {
            if iterations == poll {
                if limits
                    .checkpoint
                    .is_some_and(|guard| guard.is_cancel_pending())
                {
                    return Some(AttemptOutcome::CancelPending);
                }
                poll = poll.saturating_add(window.interval);
            }
            if !self.begin_trip()? {
                break;
            }
            let start = iterations as usize * width;
            let row = &mut tags[start..start + width];
            if let Some(plan) = &projection {
                let n = self.frame[plan.counter].number()?;
                for (field, source) in row.iter_mut().zip(plan.fields.iter()) {
                    *field = source.tag(n, ceiling)?;
                }
                self.frame[plan.counter] = Cell::Integer(n + plan.stride);
            } else {
                self.stage_row(
                    edit,
                    ObjectId(first + iterations as u32),
                    before + iterations as u32 + 1,
                    row,
                    ceiling,
                )?;
            }
            iterations += 1;
        }
        if iterations < MIN_TRIPS {
            return None;
        }
        if let Some(plan) = &projection {
            // begin_trip leaves the last taken header intact on exit. Replay
            // just that body to publish every temporary and the final push
            // result exactly as the row-by-row path would.
            let last = iterations as usize - 1;
            let n = self.frame[plan.counter].number()?;
            self.frame[plan.counter] = Cell::Integer(n - plan.stride);
            self.stage_row(
                edit,
                ObjectId(first + last as u32),
                before + iterations as u32,
                &mut tags[last * width..][..width],
                ceiling,
            )?;
        }
        let mut changed = written;
        let mut register_delta = 0i64;
        while changed != 0 {
            let reg = changed.trailing_zeros() as usize;
            changed &= changed - 1;
            let value = self.frame[reg];
            if value == Cell::Unknown
                || (value == Cell::Push) != (self.builtin_registers & (1u64 << reg) != 0)
            {
                return None;
            }
            // The call result can overwrite a different temporary from
            // the last field. Preserve the final string across a checkpoint
            // even when the counter changed sign or decimal width.
            if let Cell::Inline(tag) = value {
                if reg >= self.regs {
                    return None;
                }
                let (_, len) = tag.as_inline_str_bytes()?;
                register_delta += (InterpreterCore::estimate_string_bytes("") + len as u64) as i64;
            }
            if let Some(Value::Str(prior)) = registers.get(reg) {
                register_delta -= InterpreterCore::estimate_js_string_bytes(prior) as i64;
            }
        }
        if limits
            .checkpoint
            .is_some_and(|guard| guard.is_cancel_pending())
        {
            return Some(AttemptOutcome::CancelPending);
        }
        self.witness(program, limits.witness_mode, path, iterations, &mut witness);
        if limits
            .checkpoint
            .is_some_and(|guard| guard.is_cancel_pending())
        {
            return Some(AttemptOutcome::CancelPending);
        }
        let ids = core.heap.value.append_packed_literal_rows(
            edit.array.0 as usize,
            before,
            edit.shape,
            &shape,
            &tags[..iterations as usize * width],
        )?;
        for id in ids {
            core.gc_remembered_set.insert(ObjectId(id));
        }
        let dirty_end = self.publish(core, written);
        let mut written_oids = [edit.array; MAX_PROP_SLOTS];
        if let Some((id, _)) = self.global {
            written_oids[1] = id;
        }
        let extra = 2 * u64::from(self.names.count_ones());
        #[cfg(test)]
        super::ARRAY_ROW_TRIPS.with(|total| total.set(total.get() + iterations));
        #[cfg(test)]
        if projection.is_some() {
            super::super::super::PROJECTED_ROW_TRIPS
                .with(|total| total.set(total.get() + iterations));
        }
        Some(AttemptOutcome::Ran(Batch {
            iterations,
            allocations: iterations,
            heap_delta: (iterations * bytes) as i64,
            register_delta,
            calls: None,
            #[cfg(test)]
            reduced: 0,
            ticks: (self.len as u64 + extra) * iterations,
            extra_ticks: extra * iterations,
            // One branch, an extra heap write for NewObject and each field,
            // then both mutation and label writes for push.
            writes: (self.len as u64 + width as u64 + 2) * iterations,
            dirty_end,
            det_witness: witness,
            written_oids,
            written_oid_len: if written >> self.regs == 0 { 1 } else { 2 },
        }))
    }
}
