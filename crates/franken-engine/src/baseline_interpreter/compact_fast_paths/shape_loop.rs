//! General counted integer + shaped-object `ShapeSlots` + dense `PackedSmi`
//! array loop executor inside an already-admitted Compact Tier-I quantum
//! (`RC-1210-4B`, `bd-rc-2026-12-10-epic-jjbob.16`).
//!
//! Runs any straight-line post-test loop (with a 2-op `Cmp+Branch` header or a
//! 3-op property or global name test such as `for (i < arr.length)`) whose
//! body performs exact safe-integer register operations, monomorphic (or
//! per-call-invariant polymorphic) reads from ordinary objects and user functions,
//! guarded UTF-16 reads on invariant strings, SMI writes to shaped
//! `ShapeSlots`, and/or zero-copy bounds-checked reads
//! from verified `DenseElems::PackedSmi` arrays on loop-invariant receivers.
//! A loop over numeric global bindings can instead run in the integer-loop
//! executor after mapping the guarded own slots to private registers.
//!
//! Soundness & rollback contract (`#![forbid(unsafe_code)]`):
//! - All execution runs on private stack arrays (`[i64; 64]` registers and
//!   `[i32; 16]` deduplicated `(ObjectId, slot)` shadows) plus read-only
//!   `&[i32]` slices borrowed from verified `DenseElems::PackedSmi` arrays
//!   (whose receivers are forbidden from `SetProp` mutation in the same loop).
//!   Aliasing between shaped receivers is exact because shadows are keyed by
//!   `(ObjectId, slot)`.
//! - Any overflow past JS safe integers, `-0.0` mul/mod edge case, `SetProp`
//!   value outside `i32` SMI bounds, or negative/out-of-bounds array or string
//!   index stops cleanly before the failing iteration and rolls back scratch
//!   (including any per-iteration witness state) via exact replay of the
//!   completed trip count so ordinary dispatch executes the failing iteration
//!   from `header_ip`.
//! - Cancellation checkpoints are polled in scratch at least as frequently as
//!   `checkpoint_density`; a pending cancellation discards all scratch work.
//! - `DeterministicEventWitness` in every replay mode, `instructions_executed`
//!   (including `SetProperty` `+4` observation ticks), `seed_epoch`,
//!   `jit_loop_iteration_counts`, `tier_promotion` threshold, and
//!   `gc_remembered_set` remain bit-for-bit identical to Tier-R (`--safe-mode`).

use crate::checkpoint::CheckpointGuard;
use crate::deterministic_replay::{DeterministicEventWitness, WitnessMode};

use super::super::integer_loop;
use super::super::shape_ic::{
    IpIcSlot, ModuleIcTable, PropertyWitnessWords, SHAPE_ID_UNVERIFIED,
    fold_own_index_property_found_mode, fold_witness_words_repeated,
};
use super::{
    BuiltinFunctionKind, CompactLoopQuantum, CompactTier1Program, FastOp, FastOpcode as Op,
    FastScalar, InterpreterCore, Ir3Module, JsString, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, ObjectId,
    Value, fast_js_int_add, fast_js_int_mod, fast_js_int_mul, fast_js_int_sub, leaf_loop,
};

#[path = "array_loop.rs"]
mod array_loop;
#[cfg(test)]
pub(super) use array_loop::ARRAY_ROW_TRIPS;
#[cfg(test)]
pub(super) use array_loop::ARRAY_SCAN_TRIPS;
#[cfg(test)]
pub(super) use array_loop::{ARRAY_BATCH_TRIPS, PRODUCER_TRIPS};
#[path = "literal_loop.rs"]
mod literal_loop;
#[cfg(test)]
pub(super) use literal_loop::{INSTANCE_BATCH_TRIPS, LITERAL_BATCH_TRIPS};
#[path = "regexp_loop.rs"]
mod regexp_loop;
#[cfg(test)]
pub(super) use regexp_loop::REGEXP_BATCH_TRIPS;

#[cfg(test)]
thread_local! {
    pub(super) static GUARDED_GLOBAL_TRIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

const SLOTS: usize = u64::BITS as usize;
const MAX_STEPS: usize = 32;
const MAX_PROP_SLOTS: usize = 16;
const MAX_ARR_SLOTS: usize = 8;
const MAX_WITNESS_WORDS: usize = 128;
const MIN_TRIPS: u64 = 8;

pub(super) struct Limits<'a> {
    pub iterations: u64,
    /// Bytes available before either an allocation or GC boundary.
    pub heap_headroom: u64,
    pub new_objects: u64,
    // A cold constructor can warm after the first trip of this quantum.
    // Use the live cursor for sequential method frames and hook allowance.
    pub calls_remaining: u64,
    /// Direct calls since the last heat-counter commit in this quantum.
    pub pending_calls: Option<(u32, u64)>,
    pub dirty_end: usize,
    pub leaf: Option<leaf_loop::Limits<'a>>,
    pub checkpoint: Option<&'a CheckpointGuard>,
    pub ticks: u64,
    pub max_iter_cost: u64,
    pub ticks_until_checkpoint: u64,
    pub current_backedges: u64,
    pub witness_mode: WitnessMode,
}

pub(super) enum Calls {
    Direct(u32, u64),
    Receiver(u64),
}

pub(super) struct Batch {
    pub iterations: u64,
    pub allocations: u64,
    pub heap_delta: i64,
    /// Retained register bytes also contribute to the cached frame size.
    pub register_delta: i64,
    pub calls: Option<Calls>,
    #[cfg(test)]
    pub reduced: u64,
    pub ticks: u64,
    pub extra_ticks: u64,
    pub writes: u64,
    pub dirty_end: usize,
    pub det_witness: DeterministicEventWitness,
    written_oids: [ObjectId; MAX_PROP_SLOTS],
    written_oid_len: usize,
}

impl Batch {
    #[inline]
    pub(super) fn written_oids(&self) -> &[ObjectId] {
        &self.written_oids[..self.written_oid_len]
    }
}

pub(super) enum AttemptOutcome {
    Ran(Batch),
    Defer,
    CancelPending,
    Ineligible,
}

#[derive(Clone, Copy)]
enum Step<'a> {
    LoadInt { dst: u8, val: i64 },
    Move { dst: u8, src: u8 },
    Inc { dst: u8, src: u8 },
    Dec { dst: u8, src: u8 },
    Add { dst: u8, lhs: u8, rhs: u8 },
    Sub { dst: u8, lhs: u8, rhs: u8 },
    Mul { dst: u8, lhs: u8, rhs: u8 },
    Mod { dst: u8, lhs: u8, rhs: u8 },
    BitAnd { dst: u8, lhs: u8, rhs: u8 },
    BitOr { dst: u8, lhs: u8, rhs: u8 },
    BitXor { dst: u8, lhs: u8, rhs: u8 },
    Shl { dst: u8, lhs: u8, rhs: u8 },
    Shr { dst: u8, lhs: u8, rhs: u8 },
    Ushr { dst: u8, lhs: u8, rhs: u8 },
    GetProp { dst: u8, prop_idx: u8 },
    SetProp { prop_idx: u8, val_reg: u8 },
    GetDenseSmi { dst: u8, arr_idx: u8, idx_reg: u8 },
    StringCode(StringCode<'a>),
}

#[derive(Clone, Copy)]
struct StringCode<'a> {
    text: &'a JsString,
    dst: u8,
    index: u8,
    point: bool,
}

impl StringCode<'_> {
    #[inline]
    fn at(self, index: usize) -> Option<i64> {
        if self.point {
            self.text.code_point_at(index).map(i64::from)
        } else {
            self.text.code_unit_at(index).map(i64::from)
        }
    }
}

#[derive(Clone, Copy)]
struct PropSlotBinding {
    oid: ObjectId,
    shape_id: u32,
    slot: usize,
}

fn bind_write(
    core: &InterpreterCore,
    oid: ObjectId,
    expected: &JsString,
    cache: &IpIcSlot,
) -> Option<(PropSlotBinding, i32)> {
    let IpIcSlot::PropWrite {
        shape_id,
        key,
        slot,
    } = cache
    else {
        return None;
    };
    let (current, object) = core.heap.value.get_with_shape(oid.0 as usize)?;
    if current == SHAPE_ID_UNVERIFIED
        || current != *shape_id
        || key != expected
        || !object.properties.is_shaped()
    {
        return None;
    }
    let smi = object
        .properties
        .get_ordinary_slot_tagged(*slot)?
        .as_smi()?;
    Some((
        PropSlotBinding {
            oid,
            shape_id: current,
            slot: *slot,
        },
        smi,
    ))
}

// Receiver and key registers must be invariant for the whole batch. No guest
// calls or descriptor changes are admitted between this check and write-back.
// As in scalar dispatch the property witness names the current backing, even
// when another receiver with the same shape populated the cache.
fn bind_read(
    core: &InterpreterCore,
    module: &Ir3Module,
    receiver: &Value,
    expected_key: &JsString,
    cache: &IpIcSlot,
    mode: WitnessMode,
    (words, len): (&mut [u64], &mut usize),
) -> Option<(PropSlotBinding, i32)> {
    let oid = match receiver {
        Value::Object(id) => *id,
        Value::Function(_) | Value::Closure(_) => {
            core.fast_function_read_owner(module, receiver, expected_key)?
        }
        _ => return None,
    };
    let (shape_id, obj) = core.heap.value.get_with_shape(oid.0 as usize)?;
    if shape_id == SHAPE_ID_UNVERIFIED {
        return None;
    }
    let (slot, cached) = match cache {
        IpIcSlot::PropRead {
            shape_id: cached_shape,
            key,
            slot,
            last_obj_id,
            witness,
        } if *cached_shape == shape_id && key == expected_key => {
            (*slot as usize, (*last_obj_id == oid).then_some(witness))
        }
        IpIcSlot::PolyPropRead(entries) => {
            let entry = entries
                .iter()
                .find(|e| e.shape_id == shape_id && &e.key == expected_key)?;
            (entry.slot, None)
        }
        _ => return None,
    };
    let smi = if obj.properties.is_shaped() {
        obj.properties.get_ordinary_slot_tagged(slot)?.as_smi()?
    } else if matches!(receiver, Value::Function(_) | Value::Closure(_)) {
        // The non-default descriptors on length and name can leave a function
        // in dictionary storage. Read the verified data slot directly. Writes
        // still require an ordinary object with shaped storage.
        i32::try_from(obj.properties.get_ordinary_slot_int(slot)?).ok()?
    } else {
        return None;
    };
    if mode != WitnessMode::BoundaryOnly {
        let computed;
        let witness = if let Some(witness) = cached {
            witness
        } else {
            computed = PropertyWitnessWords::for_own_string_mode(mode, expected_key.as_str()?, oid);
            &computed
        };
        if !witness.append_mix_words_into(mode, words, len) {
            return None;
        }
    }
    Some((
        PropSlotBinding {
            oid,
            shape_id,
            slot,
        },
        smi,
    ))
}

/// A prototype method can be overwritten between batches. Check the
/// actual method that the scalar IC hit would copy.
fn stable_string_method(
    core: &InterpreterCore,
    cache: &IpIcSlot,
    key: &JsString,
    target: &Value,
) -> bool {
    let IpIcSlot::StringProtoMethod(method) = cache else {
        return false;
    };
    if method.key != *key || method.proto_id != core.builtin_prototypes.get("String").copied() {
        return false;
    }
    let Value::BuiltinFunction(builtin) = target else {
        return false;
    };
    if builtin.bound_object.is_some()
        || !matches!(
            builtin.kind,
            BuiltinFunctionKind::StringCharCodeAt | BuiltinFunctionKind::StringCodePointAt
        )
    {
        return false;
    }
    if let Some(id) = method.proto_id {
        return core.materialized_string_method(id, key).as_ref() == Some(target);
    }
    method.value == *target
}

#[derive(Clone, Copy)]
enum HeaderValue {
    Slot(u8),
    StringLength(i64),
}

impl HeaderValue {
    #[inline(always)]
    fn read(self, slots: &[i32; MAX_PROP_SLOTS]) -> i64 {
        match self {
            Self::Slot(index) => i64::from(slots[usize::from(index)]),
            Self::StringLength(length) => length,
        }
    }
}

#[derive(Clone, Copy)]
struct LoopCond {
    op: Op,
    lhs: usize,
    rhs: usize,
    jump_on_true: bool,
    /// Optional 3-op header property load executed
    /// before the comparison (e.g. `r_len = arr.length; cmp = i < r_len; jump`).
    header_prop: Option<(u8, HeaderValue)>,
}

struct WitnessPlan<'a> {
    mode: WitnessMode,
    words: &'a [u64],
    header_word_len: usize,
    step_word_ranges: &'a [(u8, u8)],
    arr_oids: &'a [ObjectId],
}

impl WitnessPlan<'_> {
    // Both ordinary slots and invariant indices have a pre-encoded range.
    // Variable indices must stay interleaved with these in program order,
    // including when reconstructing a completed prefix after a bailout.
    #[inline]
    fn fold_step(&self, witness: &mut DeterministicEventWitness, step: usize) {
        let (start, end) = self.step_word_ranges[step];
        if end > start {
            fold_witness_words_repeated(
                self.mode,
                witness,
                &self.words[usize::from(start)..usize::from(end)],
                1,
                1,
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkExit {
    Completed,
    LoopConditionFalse,
    Bailed,
}

#[inline(always)]
fn integer(scalar: FastScalar) -> Option<i64> {
    match scalar {
        FastScalar::Int(n) => Some(n),
        _ => None,
    }
}

#[inline(always)]
fn exec_step(
    step: Step<'_>,
    regs: &mut [i64; SLOTS],
    slots: &mut [i32; MAX_PROP_SLOTS],
    arr_slices: &[&[i32]; MAX_ARR_SLOTS],
) -> bool {
    match step {
        Step::LoadInt { dst, val } => {
            regs[usize::from(dst)] = val;
            true
        }
        Step::Move { dst, src } => {
            regs[usize::from(dst)] = regs[usize::from(src)];
            true
        }
        Step::Inc { dst, src } => {
            let Some(v) = integer(fast_js_int_add(regs[usize::from(src)], 1)) else {
                return false;
            };
            regs[usize::from(dst)] = v;
            true
        }
        Step::Dec { dst, src } => {
            let Some(v) = integer(fast_js_int_sub(regs[usize::from(src)], 1)) else {
                return false;
            };
            regs[usize::from(dst)] = v;
            true
        }
        Step::Add { dst, lhs, rhs } => {
            let Some(v) = integer(fast_js_int_add(
                regs[usize::from(lhs)],
                regs[usize::from(rhs)],
            )) else {
                return false;
            };
            regs[usize::from(dst)] = v;
            true
        }
        Step::Sub { dst, lhs, rhs } => {
            let Some(v) = integer(fast_js_int_sub(
                regs[usize::from(lhs)],
                regs[usize::from(rhs)],
            )) else {
                return false;
            };
            regs[usize::from(dst)] = v;
            true
        }
        Step::Mul { dst, lhs, rhs } => {
            let Some(v) = integer(fast_js_int_mul(
                regs[usize::from(lhs)],
                regs[usize::from(rhs)],
            )) else {
                return false;
            };
            regs[usize::from(dst)] = v;
            true
        }
        Step::Mod { dst, lhs, rhs } => {
            let Some(v) = integer(fast_js_int_mod(
                regs[usize::from(lhs)],
                regs[usize::from(rhs)],
            )) else {
                return false;
            };
            regs[usize::from(dst)] = v;
            true
        }
        Step::BitAnd { dst, lhs, rhs } => {
            regs[usize::from(dst)] =
                i64::from((regs[usize::from(lhs)] as i32) & (regs[usize::from(rhs)] as i32));
            true
        }
        Step::BitOr { dst, lhs, rhs } => {
            regs[usize::from(dst)] =
                i64::from((regs[usize::from(lhs)] as i32) | (regs[usize::from(rhs)] as i32));
            true
        }
        Step::BitXor { dst, lhs, rhs } => {
            regs[usize::from(dst)] =
                i64::from((regs[usize::from(lhs)] as i32) ^ (regs[usize::from(rhs)] as i32));
            true
        }
        Step::Shl { dst, lhs, rhs } => {
            regs[usize::from(dst)] = i64::from(
                (regs[usize::from(lhs)] as i32).wrapping_shl((regs[usize::from(rhs)] as u32) & 31),
            );
            true
        }
        Step::Shr { dst, lhs, rhs } => {
            regs[usize::from(dst)] = i64::from(
                (regs[usize::from(lhs)] as i32).wrapping_shr((regs[usize::from(rhs)] as u32) & 31),
            );
            true
        }
        Step::Ushr { dst, lhs, rhs } => {
            regs[usize::from(dst)] = i64::from(
                (regs[usize::from(lhs)] as u32).wrapping_shr((regs[usize::from(rhs)] as u32) & 31),
            );
            true
        }
        Step::GetProp { dst, prop_idx } => {
            regs[usize::from(dst)] = i64::from(slots[usize::from(prop_idx)]);
            true
        }
        Step::SetProp { prop_idx, val_reg } => {
            let Ok(smi) = i32::try_from(regs[usize::from(val_reg)]) else {
                return false;
            };
            slots[usize::from(prop_idx)] = smi;
            true
        }
        Step::StringCode(code) => {
            let Ok(i) = usize::try_from(regs[usize::from(code.index)]) else {
                return false;
            };
            // NaN and undefined require the original instruction and its
            // downstream coercions. Commit only the preceding complete trips.
            let Some(value) = code.at(i) else {
                return false;
            };
            regs[usize::from(code.dst)] = value;
            true
        }
        Step::GetDenseSmi {
            dst,
            arr_idx,
            idx_reg,
        } => {
            let raw_idx = regs[usize::from(idx_reg)];
            let Ok(idx) = usize::try_from(raw_idx) else {
                return false;
            };
            let Some(&smi) = arr_slices[usize::from(arr_idx)].get(idx) else {
                return false;
            };
            regs[usize::from(dst)] = i64::from(smi);
            true
        }
    }
}

#[inline(always)]
fn eval_header_cond(
    regs: &[i64; SLOTS],
    slots: &[i32; MAX_PROP_SLOTS],
    cond_spec: LoopCond,
) -> Option<bool> {
    let (a, b) = if let Some((dst, value)) = cond_spec.header_prop {
        let v = value.read(slots);
        let a = if cond_spec.lhs == usize::from(dst) {
            v
        } else {
            regs[cond_spec.lhs]
        };
        let b = if cond_spec.rhs == usize::from(dst) {
            v
        } else {
            regs[cond_spec.rhs]
        };
        (a, b)
    } else {
        (regs[cond_spec.lhs], regs[cond_spec.rhs])
    };
    let cond = match cond_spec.op {
        Op::Lt => a < b,
        Op::Lte => a <= b,
        Op::Gt => a > b,
        Op::Gte => a >= b,
        _ => return None,
    };
    Some(cond == cond_spec.jump_on_true)
}

/// An exact sum of UTF-16 reads with a periodic index. For a nonnegative
/// induction, % k and & (2^n - 1) visit all k positions in either direction.
/// Check every position once, including lone/trailing surrogates. The partial
/// sums are monotone, so checking the final sum proves all intermediate sums.
#[inline(never)]
fn reduce_string_prefix(
    steps: &[Step<'_>],
    cond: LoopCond,
    outputs: u64,
    cap: u64,
    first_poll: u64,
    regs: &mut [i64; SLOTS],
) -> Option<u64> {
    let [prefix @ .., Step::StringCode(code), combine, update] = steps else {
        return None;
    };
    let (counter, stride) = match *update {
        Step::Inc { dst, src } if dst == src => (dst, 1),
        Step::Dec { dst, src } if dst == src => (dst, -1),
        _ => return None,
    };
    let (acc, sign) = match *combine {
        Step::Add { dst, lhs, rhs }
            if (dst == lhs && rhs == code.dst) || (dst == rhs && lhs == code.dst) =>
        {
            (dst, 1)
        }
        Step::Sub { dst, lhs, rhs } if dst == lhs && rhs == code.dst => (dst, -1),
        _ => return None,
    };
    let (scale, mask) = match *prefix.last()? {
        Step::Mod { dst, lhs, rhs } if dst == code.index && lhs == counter => (rhs, false),
        Step::BitAnd { dst, lhs, rhs } if dst == code.index && lhs == counter => (rhs, true),
        Step::BitAnd { dst, lhs, rhs } if dst == code.index && rhs == counter => (lhs, true),
        _ => return None,
    };
    // Both carried inputs survive the index calculation and method call.
    // The optional literal is the loop-invariant length of a string.
    if acc == counter
        || [code.dst, code.index, scale]
            .iter()
            .any(|&r| r == counter || r == acc)
    {
        return None;
    }
    let divisor = match *prefix {
        [_] if outputs & (1u64 << scale) == 0 => regs[usize::from(scale)],
        [Step::LoadInt { dst, val }, _] if dst == scale => val,
        _ => return None,
    };
    let period = if mask {
        let period = u32::try_from(divisor).ok()?.checked_add(1)?;
        if !period.is_power_of_two() {
            return None;
        }
        u64::from(period)
    } else {
        u64::try_from(divisor).ok()?
    };
    if !(64..=4096).contains(&cap)
        || period == 0
        || period > first_poll.min(cap / 2)
        || period > code.text.utf16_len() as u64
    {
        return None;
    }
    let counter = usize::from(counter);
    let acc = usize::from(acc);
    let bound = if cond.lhs == counter {
        cond.rhs
    } else if cond.rhs == counter {
        cond.lhs
    } else {
        return None;
    };
    if cond.header_prop.is_some() || outputs & (1u64 << bound) != 0 {
        return None;
    }
    // With a unit stride, an invariant bound, and a relational test, both
    // endpoints passing proves that every skipped branch would be taken.
    let skip = cap - 1;
    let start = regs[counter];
    let last = start + stride * skip as i64;
    let mut end = *regs;
    end[counter] = last;
    let slots = [0; MAX_PROP_SLOTS];
    if start.min(last) < 0
        || last > MAX_SAFE_INTEGER
        || !eval_header_cond(regs, &slots, cond)?
        || !eval_header_cond(&end, &slots, cond)?
    {
        return None;
    }
    let mut position = start % period as i64;
    let mut sum = 0;
    let mut tail = 0;
    let remainder = skip % period;
    for i in 0..period {
        let value = code.at(position as usize)?;
        sum += value;
        if i < remainder {
            tail += value;
        }
        position += stride;
        if position == period as i64 {
            position = 0;
        } else if position < 0 {
            position = period as i64 - 1;
        }
    }
    // At most 4095 Unicode scalars, each at most 0x10ffff, on a safe seed.
    let value = regs[acc] + sign * (sum * (skip / period) as i64 + tail);
    if !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value) {
        return None;
    }
    regs[acc] = value;
    regs[counter] = last;
    Some(skip)
}

/// Project stable slots onto the integer loop proof. A store of the counter
/// dominates all later reads of that slot, including reads through aliases.
/// A read before that store would depend on the *previous* trip, so decline.
/// The last taken trip always runs normally and reconstructs every dirty slot.
#[inline(never)]
fn reduce_property_prefix(
    registers: &[Value],
    ops: &[FastOp],
    steps: &[Step<'_>],
    slots: &[i32; MAX_PROP_SLOTS],
    dirty: u16,
    cap: u64,
    scratch: &mut [i64; SLOTS],
) -> Option<u64> {
    let [body @ .., compare, branch] = ops else {
        return None;
    };
    if body.len() != steps.len() || !(64..=4096).contains(&cap) {
        return None;
    }
    let update = body.last()?;
    if dirty != 0 {
        // Every skipped store has to fit in the original SMI representation.
        // The induction proof below also rejects any earlier counter change.
        let stride = match update.opcode {
            Op::Inc => 1,
            Op::Dec => -1,
            _ => return None,
        };
        let first = *scratch.get(usize::from(update.dst))?;
        i32::try_from(first).ok()?;
        i32::try_from(first + stride * (i64::try_from(cap).ok()? - 1)).ok()?;
    }
    let mut trace = [FastOp::BASELINE; MAX_STEPS];
    let mut len = 0;
    let mut stored = 0_u16;
    for (&op, &step) in body.iter().zip(steps) {
        let projected = match step {
            Step::LoadInt { dst, val } => {
                FastOp::new(Op::LoadInt, 0, u16::from(dst), 0, 0, val as u64)
            }
            Step::GetProp { dst, prop_idx } if dirty & (1 << prop_idx) == 0 => {
                let value = i64::from(*slots.get(usize::from(prop_idx))?);
                FastOp::new(Op::LoadInt, 0, u16::from(dst), 0, 0, value as u64)
            }
            Step::GetProp { dst, prop_idx } if stored & (1 << prop_idx) != 0 => {
                FastOp::new(Op::Move, 0, u16::from(dst), update.dst, 0, 0)
            }
            Step::SetProp { prop_idx, val_reg } if u16::from(val_reg) == update.dst => {
                stored |= 1 << prop_idx;
                continue;
            }
            Step::GetProp { .. }
            | Step::SetProp { .. }
            | Step::GetDenseSmi { .. }
            | Step::StringCode(_) => return None,
            _ => op,
        };
        *trace.get_mut(len)? = projected;
        len += 1;
    }
    let lo = usize::try_from(branch.payload).ok()?;
    integer_loop::reduce_inlined_prefix(
        registers,
        trace.get(..len)?,
        [*compare, *branch],
        integer_loop::Entry {
            body: lo,
            header: lo.checked_add(body.len())?,
        },
        cap,
        scratch,
    )
}

#[inline]
fn run_chunk(
    steps: &[Step<'_>],
    regs: &mut [i64; SLOTS],
    slots: &mut [i32; MAX_PROP_SLOTS],
    arr_slices: &[&[i32]; MAX_ARR_SLOTS],
    cap: u64,
    cond_spec: LoopCond,
) -> (u64, ChunkExit) {
    let mut trips = 0u64;
    while trips < cap {
        let Some(continue_loop) = eval_header_cond(regs, slots, cond_spec) else {
            return (trips, ChunkExit::Bailed);
        };
        // Leave the final failing test (and any 3-op header load) to ordinary dispatch.
        if !continue_loop {
            return (trips, ChunkExit::LoopConditionFalse);
        }
        if let Some((dst, value)) = cond_spec.header_prop {
            regs[usize::from(dst)] = value.read(slots);
        }
        for &step in steps {
            if !exec_step(step, regs, slots, arr_slices) {
                return (trips, ChunkExit::Bailed);
            }
        }
        trips += 1;
    }
    (trips, ChunkExit::Completed)
}

#[inline]
fn run_chunk_witnessed(
    steps: &[Step<'_>],
    regs: &mut [i64; SLOTS],
    slots: &mut [i32; MAX_PROP_SLOTS],
    arr_slices: &[&[i32]; MAX_ARR_SLOTS],
    witness: &mut DeterministicEventWitness,
    plan: &WitnessPlan<'_>,
    cap_and_cond: (u64, LoopCond),
) -> (u64, ChunkExit) {
    let (cap, cond_spec) = cap_and_cond;
    let mut trips = 0u64;
    while trips < cap {
        let Some(continue_loop) = eval_header_cond(regs, slots, cond_spec) else {
            return (trips, ChunkExit::Bailed);
        };
        if !continue_loop {
            return (trips, ChunkExit::LoopConditionFalse);
        }
        if let Some((dst, value)) = cond_spec.header_prop {
            regs[usize::from(dst)] = value.read(slots);
            if plan.header_word_len > 0 {
                fold_witness_words_repeated(
                    plan.mode,
                    witness,
                    &plan.words[..plan.header_word_len],
                    1,
                    1,
                );
            }
        }
        for (step_idx, &step) in steps.iter().enumerate() {
            if let Step::GetDenseSmi {
                dst,
                arr_idx,
                idx_reg,
            } = step
            {
                let raw_idx = regs[usize::from(idx_reg)];
                let Ok(idx) = usize::try_from(raw_idx) else {
                    return (trips, ChunkExit::Bailed);
                };
                let Some(&smi) = arr_slices[usize::from(arr_idx)].get(idx) else {
                    return (trips, ChunkExit::Bailed);
                };
                regs[usize::from(dst)] = i64::from(smi);
                fold_own_index_property_found_mode(
                    plan.mode,
                    witness,
                    idx as u32,
                    plan.arr_oids[usize::from(arr_idx)],
                );
            } else {
                if !exec_step(step, regs, slots, arr_slices) {
                    return (trips, ChunkExit::Bailed);
                }
                plan.fold_step(witness, step_idx);
            }
        }
        trips += 1;
    }
    (trips, ChunkExit::Completed)
}

#[cold]
#[inline(never)]
fn replay_exact(
    steps: &[Step<'_>],
    init_regs: &[i64; SLOTS],
    init_slots: &[i32; MAX_PROP_SLOTS],
    regs: &mut [i64; SLOTS],
    slots: &mut [i32; MAX_PROP_SLOTS],
    arr_slices: &[&[i32]; MAX_ARR_SLOTS],
    replay_spec: (
        u64,
        LoopCond,
        Option<(
            DeterministicEventWitness,
            &mut DeterministicEventWitness,
            &WitnessPlan<'_>,
        )>,
    ),
) {
    let (trips, cond_spec, mut witness_replay) = replay_spec;
    *regs = *init_regs;
    *slots = *init_slots;
    if let Some((init_witness, ref mut target, _)) = witness_replay {
        **target = init_witness;
    }
    for _ in 0..trips {
        if let Some((dst, value)) = cond_spec.header_prop {
            regs[usize::from(dst)] = value.read(slots);
            if let Some((_, ref mut witness, plan)) = witness_replay
                && plan.header_word_len > 0
            {
                fold_witness_words_repeated(
                    plan.mode,
                    witness,
                    &plan.words[..plan.header_word_len],
                    1,
                    1,
                );
            }
        }
        for (step_idx, &step) in steps.iter().enumerate() {
            if let Some((_, ref mut witness, plan)) = witness_replay {
                if let Step::GetDenseSmi {
                    dst,
                    arr_idx,
                    idx_reg,
                } = step
                {
                    let idx = usize::try_from(regs[usize::from(idx_reg)])
                        .expect("replaying completed GetDenseSmi index");
                    let smi = arr_slices[usize::from(arr_idx)][idx];
                    regs[usize::from(dst)] = i64::from(smi);
                    fold_own_index_property_found_mode(
                        plan.mode,
                        witness,
                        idx as u32,
                        plan.arr_oids[usize::from(arr_idx)],
                    );
                } else {
                    let ok = exec_step(step, regs, slots, arr_slices);
                    debug_assert!(ok, "replaying already-completed trips must succeed");
                    plan.fold_step(witness, step_idx);
                }
            } else {
                let ok = exec_step(step, regs, slots, arr_slices);
                debug_assert!(ok, "replaying already-completed trips must succeed");
            }
        }
    }
}

#[inline]
fn before_promotion(count: u64, threshold: u64) -> u64 {
    if count < threshold {
        threshold - count - 1
    } else {
        u64::MAX - count
    }
}

struct TripWindow {
    cap: u64,
    first_interval: u64,
    interval: u64,
}

enum ProjectionStop {
    Cancelled,
    Unsupported,
}

impl From<ProjectionStop> for AttemptOutcome {
    fn from(stop: ProjectionStop) -> Self {
        match stop {
            ProjectionStop::Cancelled => Self::CancelPending,
            ProjectionStop::Unsupported => Self::Ineligible,
        }
    }
}

impl TripWindow {
    /// Scale checkpoint intervals by completed trips, even when the
    /// projected register sequence is shorter than the guest body.
    fn project(
        &self,
        frame: &mut [Value],
        code: &[FastOp],
        lo: usize,
        checkpoint: Option<&CheckpointGuard>,
    ) -> Result<integer_loop::Batch, ProjectionStop> {
        let mut cancelled = false;
        let width = code.len() as u64;
        let result = integer_loop::attempt(
            frame,
            code,
            integer_loop::Entry {
                body: lo,
                header: lo + code.len() - 2,
            },
            self.cap,
            self.first_interval.saturating_mul(width),
            self.interval.saturating_mul(width),
            || {
                cancelled = checkpoint.is_some_and(CheckpointGuard::is_cancel_pending);
                cancelled
            },
        );
        if cancelled || checkpoint.is_some_and(CheckpointGuard::is_cancel_pending) {
            return Err(ProjectionStop::Cancelled);
        }
        result.ok_or(ProjectionStop::Unsupported)
    }
}

impl Limits<'_> {
    fn window(&self, core: &InterpreterCore, ticks_per_trip: u64) -> Option<TripWindow> {
        // Leave at least one full trip so ordinary dispatch observes the
        // exact budget-exhaustion instruction or promotion backedge.
        let reserve = self.max_iter_cost.max(ticks_per_trip).max(8);
        let cap = self
            .iterations
            .min(self.ticks.saturating_sub(reserve) / ticks_per_trip)
            .min(before_promotion(
                self.current_backedges,
                core.jit_hot_threshold,
            ));
        if cap < MIN_TRIPS {
            return None;
        }
        let (first_interval, interval) = if let Some(guard) = self.checkpoint {
            let full = core.config.checkpoint_density / ticks_per_trip;
            if full == 0 {
                return None;
            }
            let first = self.ticks_until_checkpoint / ticks_per_trip;
            if first == 0 {
                // Poll now if even one trip would cross the next checkpoint.
                if guard.is_cancel_pending() {
                    return None;
                }
                (full, full)
            } else {
                (first.min(full), full)
            }
        } else {
            (cap, cap)
        };
        Some(TripWindow {
            cap,
            first_interval,
            interval,
        })
    }

    fn defer(&self) -> AttemptOutcome {
        if self
            .checkpoint
            .is_some_and(CheckpointGuard::is_cancel_pending)
        {
            AttemptOutcome::CancelPending
        } else {
            AttemptOutcome::Defer
        }
    }
}

// A field of a stable global receiver is an invariant only when its key
// also stays fixed. The global object itself may be written by PutName.
fn invariant_field(
    core: &InterpreterCore,
    module: &Ir3Module,
    ops: &[FastOp],
    op: FastOp,
    cache: &IpIcSlot,
    mode: WitnessMode,
    (words, len): (&mut [u64], &mut usize),
) -> Option<i32> {
    let registers = &core.registers.value[core.register_base..];
    let receiver = registers.get(usize::from(op.lhs))?;
    let key = if op.opcode == Op::GetPropertyStatic {
        module.constant_pool.get(op.payload as usize)?
    } else {
        if ops.iter().any(|write| {
            !matches!(write.opcode, Op::PutName | Op::JumpIf | Op::JumpIfNot) && write.dst == op.rhs
        }) {
            return None;
        }
        let key = registers.get(usize::from(op.rhs))?;
        if let Some(index) = super::numeric_array_index(key) {
            let Value::Object(oid) = receiver else {
                return None;
            };
            let (shape, obj) = core.heap.value.get_with_shape(oid.0 as usize)?;
            if shape == SHAPE_ID_UNVERIFIED || !obj.is_array {
                return None;
            }
            let smi = *obj.properties.packed_smi_slice()?.get(index as usize)?;
            // The first scalar miss verifies the shape but can leave the
            // evidence slot empty. We already verified the invariant pair
            // and its current own element, so encode that exact read here.
            if matches!(cache, IpIcSlot::Empty) {
                if mode == WitnessMode::BoundaryOnly {
                    return Some(smi);
                }
                return PropertyWitnessWords::for_own_index_mode(mode, index, *oid)
                    .append_mix_words_into(mode, words, len)
                    .then_some(smi);
            }
            let IpIcSlot::IndexRead {
                last_obj_id,
                last_index,
                witness,
                ..
            } = cache
            else {
                return None;
            };
            if last_obj_id != oid || *last_index != index {
                return None;
            }
            return witness
                .append_mix_words_into(mode, words, len)
                .then_some(smi);
        }
        let Value::Str(name) = key else {
            return None;
        };
        name
    };
    let (_, value) = bind_read(core, module, receiver, key, cache, mode, (words, len))?;
    Some(value)
}

// The header runs first. The projected counter update occupies the IP of
// the original tail LoadName and thus records that read at its true position.
#[inline(never)]
fn observe_cycles(
    batch: &super::branch_loop::GlobalCycles,
    header: usize,
    loads: u32,
    names: (&[u64], &[(usize, usize); MAX_STEPS]),
    program: &CompactTier1Program,
    mode: WitnessMode,
    witness: &mut DeterministicEventWitness,
) -> Option<u64> {
    let (words, ranges) = names;
    let mut cycle = [0; MAX_WITNESS_WORDS * 4];
    let mut len = 0usize;
    let mut events = 0;
    for path in &batch.visited[..batch.period] {
        let mut sites = path & loads;
        events += 1 + u64::from(sites.count_ones());
        let mut ip = header;
        loop {
            let (start, end) = ranges[ip];
            let next = len + (end - start);
            cycle
                .get_mut(len..next)?
                .copy_from_slice(&words[start..end]);
            len = next;
            if sites == 0 {
                break;
            }
            ip = sites.trailing_zeros() as usize;
            sites &= sites - 1;
        }
    }
    program
        .witness_folds
        .fold(mode, witness, &cycle[..len], events, batch.cycles);
    Some(events * batch.cycles)
}

// The temporary holding a function may be forwarded only to a call which
// overwrites it. Reject arguments or intervening uses that need the copy.
fn forward_target(body: &[FastOp], ip: usize, target: u16, code: &mut [FastOp]) -> bool {
    let temp = body[ip].dst;
    for (site, op) in body.iter().enumerate().skip(ip + 1) {
        if op.opcode == Op::Call {
            if op.lhs != temp
                || op.dst != temp
                || (u64::from(op.rhs)..u64::from(op.rhs).saturating_add(op.payload))
                    .contains(&u64::from(temp))
            {
                return false;
            }
            code[site] = FastOp { lhs: target, ..*op };
            return true;
        }
        if op.dst == temp || op.lhs == temp || op.rhs == temp {
            return false;
        }
    }
    false
}

// The compiler reuses the register holding a receiver as soon as its
// store finishes. Forward only a single use killed by another name load,
// including the load at the start of the induction update.
fn receiver_store(ops: &[FastOp], ip: usize) -> Option<usize> {
    let temp = ops[ip].dst;
    let mut store = None;
    for (site, op) in ops.iter().enumerate().skip(ip + 1) {
        match op.opcode {
            Op::LoadName if op.dst == temp => return store,
            Op::LoadName => {}
            Op::SetPropertyStatic | Op::SetPropertySloppyStatic => {
                if op.rhs == temp {
                    return None;
                }
                if op.dst == temp && store.replace(site).is_some() {
                    return None;
                }
            }
            _ if op.dst == temp || op.lhs == temp || op.rhs == temp => return None,
            _ => {}
        }
    }
    None
}

// A script-level var is an own property, even when every use is numeric.
// Project each distinct warmed global slot onto one extra register. The
// arithmetic executor then sees the same aliases, including store-to-load
// forwarding. Only proven read-only arithmetic callees are admitted.
#[inline(never)]
fn attempt_globals(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    ic_table: &ModuleIcTable,
    program: &CompactTier1Program,
    quantum: CompactLoopQuantum,
    mut witness: DeterministicEventWitness,
    limits: Limits<'_>,
) -> AttemptOutcome {
    use integer_loop::WINDOW;
    let path = if quantum.scc_contiguous_len == 0 {
        let Some(path) =
            super::branch_loop::GuardedPath::prepare(core, program, quantum.header_scc_id)
        else {
            return AttemptOutcome::Ineligible;
        };
        Some(path)
    } else {
        None
    };
    let (lo, ops) = if let Some(path) = &path {
        (path.body, path.ops())
    } else {
        let lo = quantum.scc_lo as usize;
        let Some(ops) = program.fast_ops_slice().get(lo..core.ip + 3) else {
            return AttemptOutcome::Ineligible;
        };
        (lo, ops)
    };
    let [body @ .., load, update, store, test, compare, jump] = ops else {
        return AttemptOutcome::Ineligible;
    };
    // Both loads name the counter. The test immediately overwrites its
    // scratch register. Postfix updates may keep both the old and new value.
    let calls = body.iter().any(|op| op.opcode == Op::Call);
    let constructing = body.iter().any(|op| op.opcode == Op::Construct);
    let literal = constructing || body.iter().any(|op| op.opcode == Op::NewObject);
    let testing = !constructing && body.iter().any(|op| op.opcode == Op::CallMethod);
    let branching = body
        .iter()
        .any(|op| matches!(op.opcode, Op::JumpIf | Op::JumpIfNot));
    let stores = body
        .iter()
        .filter(|op| {
            matches!(
                op.opcode,
                Op::SetPropertyStatic | Op::SetPropertySloppyStatic
            )
        })
        .count();
    if (literal && (calls || branching || stores != 0 || path.is_some()))
        || (testing && (!branching || calls || literal || stores != 0 || path.is_some()))
        || (calls && limits.leaf.is_none())
        || (calls && branching)
        || (stores > 0
            && (calls
                || branching
                || stores >= MAX_PROP_SLOTS
                || body
                    .iter()
                    .any(|op| matches!(op.opcode, Op::GetProperty | Op::GetPropertyStatic))))
        || load.opcode != Op::LoadName
        || test.opcode != Op::LoadName
        || store.opcode != Op::PutName
        || load.payload != test.payload
        || store.payload != test.payload
        || store.lhs != update.dst
        || compare.dst != test.dst
        || match update.opcode {
            Op::Add | Op::Sub => load.dst != update.dst,
            Op::Inc | Op::Dec => update.lhs != load.dst,
            _ => true,
        }
        || !matches!(compare.opcode, Op::Lt | Op::Lte | Op::Gt | Op::Gte)
        || !matches!(jump.opcode, Op::JumpIf | Op::JumpIfNot)
    {
        return AttemptOutcome::Ineligible;
    }
    let empty_shape = if literal {
        if limits.new_objects < MIN_TRIPS
            || body.iter().enumerate().any(|(i, op)| {
                matches!(op.opcode, Op::CreateDataProperty | Op::GetPropertyStatic)
                    && matches!(ic_table.slots.get(lo + i), Some(IpIcSlot::Empty))
            })
        {
            return limits.defer();
        }
        core.shape_table.empty_plain_shape_id()
    } else {
        SHAPE_ID_UNVERIFIED
    };
    let Some(gid) = core.name_resolving_global_object() else {
        return AttemptOutcome::Ineligible;
    };
    let Some((shape, object)) = core.heap.value.get_with_shape(gid.0 as usize) else {
        return AttemptOutcome::Ineligible;
    };
    let Some(meta) = core.shape_table.meta(shape) else {
        return AttemptOutcome::Ineligible;
    };
    if shape == SHAPE_ID_UNVERIFIED || meta.is_array || meta.is_builtin_prototype {
        return AttemptOutcome::Ineligible;
    }
    let stamp = core.scope_chain.structural_stamp();
    let base = core.register_base;
    let width = ops
        .iter()
        .map(|op| usize::from(op.dst.max(op.lhs).max(op.rhs)) + 1)
        .max()
        .unwrap_or(WINDOW);
    if width >= WINDOW
        || width > core.register_width
        || width > core.config.max_registers as usize
        || width > core.register_labels.len().saturating_sub(base)
        || width > core.registers.value.len().saturating_sub(base)
    {
        return AttemptOutcome::Ineligible;
    }
    let registers = &core.registers.value[base..base + width];
    let result_copy = path.as_ref().and_then(|path| path.result).map(usize::from);
    if result_copy
        .is_some_and(|dst| dst >= width || !InterpreterCore::static_register_value(&registers[dst]))
    {
        return AttemptOutcome::Ineligible;
    }
    let mut frame: [Value; WINDOW] = std::array::from_fn(|_| Value::Undefined);
    for (i, value) in registers.iter().enumerate() {
        if matches!(value, Value::Int(_) | Value::Float(_))
            || (testing && matches!(value, Value::Str(_) | Value::Object(_)))
        {
            frame[i] = value.clone();
        }
    }
    // The sentinel also distinguishes projected property constants from
    // global slots during later lookups of the same (real) slot.
    let mut slots = [usize::MAX; WINDOW];
    let mut store_owners = [None; MAX_STEPS];
    let mut fields = [None; WINDOW];
    let mut written_oids = [gid; MAX_PROP_SLOTS];
    let mut written_oid_len = 1;
    let mut end = width;
    let mut written = 0u32;
    let mut receivers = 0u32;
    let mut words = [0; MAX_WITNESS_WORDS];
    let mut word_len = 0;
    let mut reads = 0u64;
    let mut field_reads = 0u64;
    let mut name_ranges = [(0, 0); MAX_STEPS];
    let mut name_loads = 0u32;
    let mut code = [FastOp::BASELINE; MAX_STEPS];
    let header = ops.len() - 3;
    // The test executes first on every charged trip. Record its witness
    // before those of the body, even though its IP is numerically higher.
    for ip in std::iter::once(header).chain(0..header) {
        let op = ops[ip];
        if !matches!(
            op.opcode,
            Op::PutName
                | Op::Jump
                | Op::JumpIf
                | Op::JumpIfNot
                | Op::SetPropertyStatic
                | Op::SetPropertySloppyStatic
        ) {
            let prior = &registers[usize::from(op.dst)];
            if !InterpreterCore::static_register_value(prior)
                && !(testing && regexp_loop::dynamic_register(prior))
            {
                return AttemptOutcome::Ineligible;
            }
            written |= 1 << op.dst;
        }
        match op.opcode {
            Op::LoadName | Op::PutName => {
                let site = path.as_ref().map_or(lo + ip, |path| path.sites[ip]);
                let Some(cache) = ic_table.slots.get(site) else {
                    return AttemptOutcome::Ineligible;
                };
                // In a conditional body a cold arm may use a binding that's
                // already proven at another site in this very loop.
                let cache = if branching && matches!(cache, IpIcSlot::Empty) {
                    let Some(warm) = ops.iter().enumerate().find_map(|(i, other)| {
                        if other.opcode != op.opcode || other.payload != op.payload {
                            return None;
                        }
                        ic_table
                            .slots
                            .get(lo + i)
                            .filter(|c| matches!(c, IpIcSlot::GlobalName { .. }))
                    }) else {
                        // Keep the unresolved operation intact. The RegExp
                        // projection rejects name operations in its prefix
                        // and executed suffix. Only an arm skipped on every
                        // staged trip may contain one. A change in the match
                        // stops the batch before that trip.
                        if testing && ip < body.len() {
                            code[ip] = op;
                            continue;
                        }
                        return AttemptOutcome::Defer;
                    };
                    warm
                } else if matches!(cache, IpIcSlot::Empty) {
                    return AttemptOutcome::Defer;
                } else {
                    cache
                };
                let IpIcSlot::GlobalName {
                    global_id,
                    global_shape_id,
                    scope_stamp,
                    closure_id: None,
                    slot,
                    writable,
                    witness: name_witness,
                } = cache
                else {
                    return AttemptOutcome::Ineligible;
                };
                let binding = module
                    .constant_pool
                    .get(op.payload as usize)
                    .and_then(|key| key.as_str())
                    .and_then(|key| meta.data_slot(key));
                if *global_id != gid
                    || *global_shape_id != shape
                    || *scope_stamp != stamp
                    || binding != Some((*slot, *writable))
                    || (op.opcode == Op::PutName && !writable)
                {
                    return AttemptOutcome::Ineligible;
                }
                let reg = if let Some(index) = slots[width..end].iter().position(|s| s == slot) {
                    width + index
                } else {
                    let Some(
                        value @ (Value::Int(_)
                        | Value::Float(_)
                        | Value::Str(_)
                        | Value::Object(_)
                        | Value::Function(_)
                        | Value::Closure(_)),
                    ) = object.properties.get_ordinary_slot_value(*slot)
                    else {
                        return AttemptOutcome::Ineligible;
                    };
                    // A side-table slot would require a dynamic memory delta.
                    // Canonical Number results all fit in a plain static slot.
                    if end == WINDOW
                        || (!testing && matches!(value, Value::Str(_)))
                        || (matches!(value, Value::Int(_) | Value::Float(_))
                            && object.properties.is_shaped()
                            && object.properties.get_ordinary_slot_tagged(*slot).is_none())
                    {
                        return AttemptOutcome::Ineligible;
                    }
                    slots[end] = *slot;
                    frame[end] = value;
                    end += 1;
                    end - 1
                };
                let (dst, src) = if op.opcode == Op::LoadName {
                    let start = word_len;
                    if limits.witness_mode != WitnessMode::BoundaryOnly
                        && !name_witness.append_mix_words_into(
                            limits.witness_mode,
                            &mut words,
                            &mut word_len,
                        )
                    {
                        return AttemptOutcome::Ineligible;
                    }
                    if branching {
                        name_loads |= 1 << ip;
                        name_ranges[ip] = (start, word_len);
                    }
                    reads += 1;
                    (op.dst, reg as u16)
                } else {
                    written |= 1 << reg;
                    (reg as u16, op.lhs)
                };
                if let Value::Object(id) = frame[reg] {
                    if literal || testing {
                        if id == gid
                            || (testing && op.opcode != Op::LoadName)
                            || (object.properties.is_shaped()
                                && object
                                    .properties
                                    .get_ordinary_slot_tagged(*slot)
                                    .is_none_or(|tag| tag.as_side_table().is_some()))
                        {
                            return AttemptOutcome::Ineligible;
                        }
                        code[ip] = FastOp::new(Op::Move, 0, dst, src, src, 0);
                        continue;
                    }
                    if stores != 0 {
                        if id == gid || op.opcode != Op::LoadName || ip >= body.len() {
                            return AttemptOutcome::Ineligible;
                        }
                        let Some(site) = receiver_store(&ops[..=body.len()], ip) else {
                            return AttemptOutcome::Ineligible;
                        };
                        store_owners[site] = Some(id);
                        continue;
                    }
                    // Elide only a repeated copy into a register that already
                    // contains this receiver and has no competing definition.
                    // The slot and the receiver stay immutable in this plan.
                    if calls
                        || branching
                        || id == gid
                        || op.opcode != Op::LoadName
                        || registers[usize::from(dst)] != frame[reg]
                        || ops.iter().any(|other| {
                            other.dst == dst
                                && !matches!(other.opcode, Op::PutName | Op::JumpIf | Op::JumpIfNot)
                                && !(other.opcode == Op::LoadName && other.payload == op.payload)
                        })
                    {
                        return AttemptOutcome::Ineligible;
                    }
                    receivers |= 1 << dst;
                    frame[usize::from(dst)] = Value::Object(id);
                    continue;
                }
                if matches!(frame[reg], Value::Function(_) | Value::Closure(_)) {
                    if literal
                        || testing
                        || op.opcode != Op::LoadName
                        || ip >= body.len()
                        || !forward_target(body, ip, src, &mut code)
                    {
                        return AttemptOutcome::Ineligible;
                    }
                    // The load still costs three ticks and contributes the
                    // normal witness. Its value has no other observable use.
                    continue;
                }
                code[ip] = FastOp::new(Op::Move, 0, dst, src, src, 0);
            }
            Op::NewObject | Op::CreateDataProperty if literal => code[ip] = op,
            Op::CallMethod | Op::Construct if constructing => code[ip] = op,
            Op::CallMethod | Op::GetPropertyStatic if testing => code[ip] = op,
            Op::GetPropertyStatic if literal => {
                name_ranges[ip] = (word_len, reads as usize);
                code[ip] = op;
            }
            Op::GetProperty | Op::GetPropertyStatic if receivers & (1 << op.lhs) != 0 => {
                let Some(cache) = ic_table.slots.get(lo + ip) else {
                    return AttemptOutcome::Ineligible;
                };
                if matches!(cache, IpIcSlot::Empty)
                    && !(op.opcode == Op::GetProperty
                        && super::numeric_array_index(&registers[usize::from(op.rhs)]).is_some())
                {
                    return AttemptOutcome::Defer;
                }
                if end == WINDOW {
                    return AttemptOutcome::Ineligible;
                }
                let Some(value) = invariant_field(
                    core,
                    module,
                    ops,
                    op,
                    cache,
                    limits.witness_mode,
                    (&mut words, &mut word_len),
                ) else {
                    return AttemptOutcome::Ineligible;
                };
                field_reads += 1;
                frame[end] = Value::Int(i64::from(value));
                code[ip] = FastOp::new(Op::Move, 0, op.dst, end as u16, end as u16, 0);
                end += 1;
            }
            Op::SetPropertyStatic | Op::SetPropertySloppyStatic => {
                let (Some(id), Some(cache)) = (store_owners[ip], ic_table.slots.get(lo + ip))
                else {
                    return AttemptOutcome::Ineligible;
                };
                if matches!(cache, IpIcSlot::Empty) {
                    return AttemptOutcome::Defer;
                }
                let Some(key) = module.constant_pool.get(op.payload as usize) else {
                    return AttemptOutcome::Ineligible;
                };
                let Some((binding, _)) = bind_write(core, id, key, cache) else {
                    return AttemptOutcome::Ineligible;
                };
                if end == WINDOW {
                    return AttemptOutcome::Ineligible;
                }
                // No field can be read in this body. Give every store its own
                // output so aliases commit in store order even if receiver
                // loads occurred in the opposite order.
                fields[end] = Some(binding);
                written |= 1 << end;
                code[ip] = FastOp::new(Op::Move, 0, end as u16, op.rhs, op.rhs, 0);
                end += 1;
                if !written_oids[..written_oid_len].contains(&id) {
                    written_oids[written_oid_len] = id;
                    written_oid_len += 1;
                }
            }
            Op::Call
                if code[ip].opcode == Op::Call
                    && u64::from(op.rhs).saturating_add(op.payload) <= width as u64 => {}
            Op::Move => code[ip] = FastOp { rhs: op.lhs, ..op },
            Op::Inc | Op::Dec if ip == header - 2 => code[ip] = op,
            Op::Lt
            | Op::Lte
            | Op::Gt
            | Op::Gte
            | Op::Eq
            | Op::NotEq
            | Op::StrictEq
            | Op::StrictNotEq
            | Op::JumpIf
            | Op::JumpIfNot
            | Op::Jump
                if branching =>
            {
                code[ip] = op
            }
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::Div
            | Op::Mod
            | Op::BitAnd
            | Op::BitOr
            | Op::BitXor
            | Op::Shl
            | Op::Shr
            | Op::Ushr => code[ip] = op,
            _ => return AttemptOutcome::Ineligible,
        }
    }
    let counter = code[header].lhs;
    let Value::Int(_) = frame[usize::from(counter)] else {
        return AttemptOutcome::Ineligible;
    };
    // An elided tail scratch value cannot be a loop invariant or a
    // carried input. The executor rejects reads before a body definition.
    frame[usize::from(load.dst)] = Value::Undefined;
    frame[usize::from(update.dst)] = Value::Undefined;
    let replace_temp = |op: &FastOp, temp| FastOp {
        lhs: if op.lhs == temp { counter } else { op.lhs },
        rhs: if op.rhs == temp { counter } else { op.rhs },
        ..*op
    };
    code[body.len()] = FastOp {
        dst: counter,
        ..replace_temp(update, load.dst)
    };
    code[body.len() + 1] = replace_temp(compare, test.dst);
    code[body.len() + 2] = *jump;
    if testing {
        return regexp_loop::attempt(
            core,
            module,
            program,
            limits,
            witness,
            regexp_loop::Projection {
                frame: &mut frame[..end],
                code: &code[..body.len() + 3],
                lo,
                written,
                bindings: Some(regexp_loop::Bindings {
                    owner: gid,
                    shape,
                    slots: &slots[width..end],
                    post: [load.dst, update.dst],
                    words: &words[..word_len],
                    loads: name_loads,
                    spans: &name_ranges,
                }),
            },
        );
    }
    let mut records = if literal {
        let Some(caches) = ic_table.slots.get(lo..lo + body.len()) else {
            return AttemptOutcome::Ineligible;
        };
        let input = literal_loop::Projection {
            program,
            ic_table,
            dirty_end: limits.dirty_end,
            registers,
            frame: &frame[..end],
            written,
            caches,
            name_prefixes: &name_ranges,
            empty_shape,
        };
        let Some(plan) =
            literal_loop::Plan::project(core, module, input, &mut code[..body.len() + 3])
        else {
            return AttemptOutcome::Ineligible;
        };
        end = plan.extend_frame(&mut frame, end);
        Some(plan)
    } else {
        None
    };
    let (callee_ticks, observations, record_writes) = records
        .as_ref()
        .map_or((0, 0, 0), literal_loop::Plan::overhead);
    let extra_ticks = 2 * reads + 4 * stores as u64 + observations;
    let ticks = ops.len() as u64
        + callee_ticks
        + extra_ticks
        + path.as_ref().map_or(0, |p| p.omitted_ticks);
    // Remove forwarded function and receiver loads. Each one still
    // contributes to the original SCC length, write count and read witness.
    let mut len = body.len() + 3;
    if calls || receivers != 0 || stores != 0 || literal {
        len = 0;
        for i in 0..body.len() + 3 {
            if code[i].opcode != Op::Baseline {
                code[len] = code[i];
                len += 1;
            }
        }
    }
    let iterations;
    let mut branch_cost = None;
    #[cfg(test)]
    let reduced;
    let leaf = if branching {
        let Some(window) = limits.window(core, ticks) else {
            return limits.defer();
        };
        let Some(batch) = super::branch_loop::project_globals(
            &mut frame[..end],
            &code[..len],
            lo,
            width,
            window.cap,
        ) else {
            return AttemptOutcome::Ineligible;
        };
        iterations = batch.cycles * batch.period as u64;
        #[cfg(test)]
        {
            reduced = iterations - batch.period as u64 * 2;
        }
        let Some(actual_reads) = observe_cycles(
            &batch,
            header,
            name_loads,
            (&words[..word_len], &name_ranges),
            program,
            limits.witness_mode,
            &mut witness,
        ) else {
            return AttemptOutcome::Ineligible;
        };
        // The test load and the tail load/store pair disappeared from the
        // projected code. Each costs a write and a tick on every path.
        let extra = 2 * actual_reads;
        let elapsed = batch.ticks + 3 * iterations + extra;
        if let Some(guard) = limits.checkpoint {
            let mut next = limits.ticks_until_checkpoint;
            while next <= elapsed {
                if guard.is_cancel_pending() {
                    return AttemptOutcome::CancelPending;
                }
                next = next.saturating_add(core.config.checkpoint_density);
            }
            if guard.is_cancel_pending() {
                return AttemptOutcome::CancelPending;
            }
        }
        written = batch.written | (1 << load.dst) | (1 << update.dst);
        branch_cost = Some((elapsed, extra, batch.writes + 3 * iterations));
        None
    } else if calls {
        let Some(leaf_limits) = limits.leaf else {
            return AttemptOutcome::Ineligible;
        };
        let projected = leaf_loop::Projection {
            registers: &mut frame[..end],
            ops: &code[..len],
            extra_ticks: 2 * reads,
        };
        let Some(batch) =
            leaf_loop::execute(core, module, program, quantum, leaf_limits, Some(projected))
        else {
            if limits
                .checkpoint
                .is_some_and(CheckpointGuard::is_cancel_pending)
            {
                return AttemptOutcome::CancelPending;
            }
            return AttemptOutcome::Ineligible;
        };
        iterations = batch.iterations;
        #[cfg(test)]
        {
            reduced = batch.reduced;
        }
        Some(batch)
    } else {
        let projected = &code[..len];
        let Some(mut window) = limits.window(core, ticks) else {
            return limits.defer();
        };
        window.cap = if let Some(records) = &mut records {
            let Some(cap) = records.admit(&limits, &frame[..end], projected, lo, window.cap) else {
                return AttemptOutcome::Ineligible;
            };
            cap
        } else if let Some(path) = &path {
            let Some(cap) = path.cap(&frame[..end], projected, window.cap) else {
                return AttemptOutcome::Ineligible;
            };
            cap
        } else {
            window.cap
        };
        if window.cap < MIN_TRIPS {
            return limits.defer();
        }
        let batch = match window.project(&mut frame[..end], projected, lo, limits.checkpoint) {
            Ok(batch) => batch,
            Err(exit) => return exit.into(),
        };
        iterations = batch.iterations;
        #[cfg(test)]
        {
            reduced = batch.reduced;
        }
        None
    };
    // Both executors have already checked the exact integer counter.
    // Postfix temporaries keep the value before the final Inc or Dec.
    let mut heap_delta = 0;
    let mut callee_end = 0;
    if let Some(records) = records {
        heap_delta = (records.bytes() * iterations) as i64;
        callee_end = records.callee_end();
        let writes = (ops.len() as u64 - 1 + record_writes) * iterations;
        branch_cost = Some((ticks * iterations, extra_ticks * iterations, writes));
        records.publish(
            core,
            &mut frame[..end],
            iterations,
            &program.witness_folds,
            (limits.witness_mode, &mut witness),
            (&words[..word_len], reads),
        );
    }
    if load.dst != update.dst
        && let Value::Int(last) = frame[usize::from(counter)]
    {
        let stride = if update.opcode == Op::Inc { 1 } else { -1 };
        frame[usize::from(load.dst)] = Value::Int(last - stride);
    }
    frame[usize::from(update.dst)] = frame[usize::from(counter)].clone();
    if let Some(dst) = result_copy {
        frame[dst] = frame[usize::from(counter)].clone();
        written |= 1 << dst;
    }
    #[cfg(test)]
    if path.is_some() {
        GUARDED_GLOBAL_TRIPS.with(|total| total.set(total.get() + iterations));
    }
    let mut dirty_end = base;
    while written != 0 {
        let i = written.trailing_zeros() as usize;
        written &= written - 1;
        if i < width {
            core.registers.value[base + i] = frame[i].clone();
            dirty_end = base + i + 1;
        } else {
            let binding = fields[i].unwrap_or(PropSlotBinding {
                oid: gid,
                shape_id: shape,
                slot: slots[i],
            });
            let ok = core.heap.value.overwrite_plain_ordinary_slot_with_shape(
                binding.oid.0 as usize,
                binding.shape_id,
                binding.slot,
                &frame[i],
            );
            debug_assert_eq!(ok, Some(true), "verified property write-back");
        }
    }
    let (ticks, extra_ticks, writes) = if let Some(cost) = branch_cost {
        cost
    } else {
        program.witness_folds.fold(
            limits.witness_mode,
            &mut witness,
            &words[..word_len],
            reads + field_reads,
            iterations,
        );
        (
            leaf.as_ref().map_or(ticks * iterations, |b| b.ticks),
            extra_ticks * iterations,
            leaf.as_ref().map_or(
                (ops.len() as u64 - 1
                    + stores as u64
                    + path.as_ref().map_or(0, |p| p.omitted_writes))
                    * iterations,
                |b| b.writes,
            ),
        )
    };
    AttemptOutcome::Ran(Batch {
        iterations,
        allocations: if literal { iterations } else { 0 },
        heap_delta,
        register_delta: 0,
        calls: if constructing {
            Some(Calls::Receiver(2 * iterations))
        } else {
            leaf.as_ref().map(|b| Calls::Direct(b.function, b.calls))
        },
        #[cfg(test)]
        reduced,
        ticks,
        extra_ticks,
        writes,
        dirty_end: leaf.map_or(dirty_end.max(callee_end), |b| b.dirty_end),
        det_witness: witness,
        written_oids,
        written_oid_len,
    })
}

pub(super) fn attempt(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    ic_table: &ModuleIcTable,
    quantum: CompactLoopQuantum,
    det_witness: DeterministicEventWitness,
    limits: Limits<'_>,
) -> AttemptOutcome {
    let lo = quantum.scc_lo as usize;
    let header = core.ip;
    let length = quantum.scc_contiguous_len as usize;
    if length == 0 {
        return attempt_globals(
            core,
            module,
            ic_table,
            program,
            quantum,
            det_witness,
            limits,
        );
    }
    if !(3..=MAX_STEPS).contains(&length) {
        return AttemptOutcome::Ineligible;
    }
    let Some(scc_end) = lo.checked_add(length) else {
        return AttemptOutcome::Ineligible;
    };
    let ops = program.fast_ops_slice();
    if header.checked_add(2) == Some(scc_end)
        && let Some(scc) = ops.get(lo..scc_end)
        && (scc.iter().any(|op| op.opcode == Op::Construct)
            || (scc.iter().any(|op| op.opcode == Op::NewObject)
                && !scc.iter().any(|op| op.opcode == Op::CallMethod)))
    {
        return literal_loop::attempt_registers(
            core,
            module,
            program,
            ic_table,
            lo..scc_end,
            det_witness,
            limits,
        );
    }
    if matches!(scc_end.checked_sub(header), Some(2..=4))
        && let Some(scc) = ops.get(lo..scc_end)
        && (scc
            .iter()
            .any(|op| matches!(op.opcode, Op::SetProperty | Op::SetPropertySloppy))
            || array_loop::is_indexed_scan(scc, header.saturating_sub(lo))
            || (scc.iter().any(|op| op.opcode == Op::CallMethod)
                && scc.iter().any(|op| {
                    op.opcode == Op::GetPropertyStatic
                        && matches!(
                            module
                                .constant_pool
                                .get(op.payload as usize)
                                .and_then(|name| name.as_str()),
                            Some("push" | "pop" | "shift")
                        )
                })))
    {
        return array_loop::attempt(
            core,
            module,
            program,
            ic_table,
            quantum,
            det_witness,
            limits,
        );
    }
    if header.checked_add(2) == Some(scc_end)
        && let Some(scc) = ops.get(lo..scc_end)
        && scc.iter().any(|op| op.opcode == Op::CallMethod)
        && scc.iter().any(|op| {
            op.opcode == Op::GetPropertyStatic
                && module
                    .constant_pool
                    .get(op.payload as usize)
                    .and_then(|key| key.as_str())
                    == Some("test")
        })
    {
        return regexp_loop::attempt_registers(core, module, program, limits, det_witness, lo, scc);
    }
    let has_header_prop = if header.checked_add(2) == Some(scc_end) {
        false
    } else if header.checked_add(3) == Some(scc_end) {
        true
    } else {
        return AttemptOutcome::Ineligible;
    };
    let (header_prop_op, cmp_ip, branch_ip) = if has_header_prop {
        let Some(&hp) = ops.get(header) else {
            return AttemptOutcome::Ineligible;
        };
        if hp.opcode == Op::LoadName {
            return attempt_globals(
                core,
                module,
                ic_table,
                program,
                quantum,
                det_witness,
                limits,
            );
        }
        if !matches!(hp.opcode, Op::GetProperty | Op::GetPropertyStatic) {
            return AttemptOutcome::Ineligible;
        }
        (Some(hp), header + 1, header + 2)
    } else {
        (None, header, header + 1)
    };
    let (Some(&comparison), Some(&branch)) = (ops.get(cmp_ip), ops.get(branch_ip)) else {
        return AttemptOutcome::Ineligible;
    };
    if branch.lhs != comparison.dst
        || branch.payload != lo as u64
        || !matches!(branch.opcode, Op::JumpIf | Op::JumpIfNot)
        || !matches!(comparison.opcode, Op::Lt | Op::Lte | Op::Gt | Op::Gte)
    {
        return AttemptOutcome::Ineligible;
    }
    let Some(body) = ops.get(lo..header) else {
        return AttemptOutcome::Ineligible;
    };
    if body.is_empty() {
        return AttemptOutcome::Ineligible;
    }

    let base = core.register_base;
    let frame_limit = core
        .registers
        .value
        .len()
        .saturating_sub(base)
        .min(core.register_labels.len().saturating_sub(base))
        .min(core.config.max_registers as usize)
        .min(SLOTS);
    let Some(reg_end) = base.checked_add(frame_limit) else {
        return AttemptOutcome::Ineligible;
    };
    let Some(registers) = core.registers.value.get(base..reg_end) else {
        return AttemptOutcome::Ineligible;
    };
    let heap = &core.heap.value;

    let cmp_dst = usize::from(comparison.dst);
    let cmp_lhs = usize::from(comparison.lhs);
    let cmp_rhs = usize::from(comparison.rhs);
    if cmp_dst >= frame_limit || cmp_lhs >= frame_limit || cmp_rhs >= frame_limit {
        return AttemptOutcome::Ineligible;
    }

    let mut regs = [0i64; SLOTS];
    let mut defined = 0u64;
    for (i, val) in registers.iter().enumerate() {
        if i != cmp_dst
            && let Value::Int(n) = val
            && (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(n)
        {
            regs[i] = *n;
            defined |= 1u64 << i;
        }
    }

    let mut steps = [Step::LoadInt { dst: 0, val: 0 }; MAX_STEPS];
    let mut step_len = 0usize;
    let mut written = 0u64;
    let mut invariant_regs = 0u64;
    // Warm receiver/method copies leave the exact same value in place.
    // They still advance the seed and the dirty register range.
    let mut stable_writes = 0u64;
    let mut string_call = false;
    let mut prop_bindings = [PropSlotBinding {
        oid: ObjectId(0),
        shape_id: 0,
        slot: 0,
    }; MAX_PROP_SLOTS];
    let mut prop_slots = [0i32; MAX_PROP_SLOTS];
    let mut prop_len = 0usize;
    let mut prop_dirty_mask = 0u16;
    let mut prop_reads_per_iter = 0u64;
    let mut prop_writes_per_iter = 0u64;
    let mut reg_writes_per_iter = 0u64;
    let mut arr_oids = [ObjectId(0); MAX_ARR_SLOTS];
    let mut arr_slices: [&[i32]; MAX_ARR_SLOTS] = [&[]; MAX_ARR_SLOTS];
    let mut arr_len = 0usize;
    let mut variable_index = false;
    let mut witness_words = [0u64; MAX_WITNESS_WORDS];
    let mut witness_word_len = 0usize;
    let mut step_word_ranges = [(0u8, 0u8); MAX_STEPS];

    let intern_prop = |binding: PropSlotBinding,
                       smi: i32,
                       bindings: &mut [PropSlotBinding; MAX_PROP_SLOTS],
                       slots_arr: &mut [i32; MAX_PROP_SLOTS],
                       len: &mut usize|
     -> Option<u8> {
        for (idx, existing) in bindings[..*len].iter().enumerate() {
            if existing.oid == binding.oid && existing.slot == binding.slot {
                return (existing.shape_id == binding.shape_id).then_some(idx as u8);
            }
        }
        if *len >= MAX_PROP_SLOTS {
            return None;
        }
        let idx = *len;
        bindings[idx] = binding;
        slots_arr[idx] = smi;
        *len += 1;
        Some(idx as u8)
    };

    // Resolve optional 3-op header property read (e.g. `arr.length` in `for (i < arr.length)`).
    let mut header_prop = None;
    let mut header_witness_len = 0usize;
    if let Some(hp) = header_prop_op {
        let is_static = hp.opcode == Op::GetPropertyStatic;
        let h_dst = usize::from(hp.dst);
        let h_obj_reg = usize::from(hp.lhs);
        let h_key_reg = usize::from(hp.rhs);
        if h_dst >= frame_limit
            || h_obj_reg >= frame_limit
            || (!is_static && h_key_reg >= frame_limit)
        {
            return AttemptOutcome::Ineligible;
        }
        invariant_regs |= 1u64 << h_obj_reg;
        let expected_key = if is_static {
            let Some(k) = module.constant_pool.get(hp.payload as usize) else {
                return AttemptOutcome::Ineligible;
            };
            k
        } else {
            invariant_regs |= 1u64 << h_key_reg;
            let Value::Str(k) = &registers[h_key_reg] else {
                return AttemptOutcome::Ineligible;
            };
            k
        };
        if let Value::Str(text) = &registers[h_obj_reg] {
            if expected_key.as_str() != Some("length") {
                return AttemptOutcome::Ineligible;
            }
            header_prop = Some((
                h_dst as u8,
                HeaderValue::StringLength(text.utf16_len() as i64),
            ));
        } else {
            let Some(ic_slot) = ic_table.slots.get(header) else {
                return AttemptOutcome::Ineligible;
            };
            if matches!(ic_slot, IpIcSlot::Empty) {
                return AttemptOutcome::Defer;
            }
            let Some((binding, smi)) = bind_read(
                core,
                module,
                &registers[h_obj_reg],
                expected_key,
                ic_slot,
                limits.witness_mode,
                (&mut witness_words, &mut witness_word_len),
            ) else {
                return AttemptOutcome::Ineligible;
            };
            let Some(prop_idx) = intern_prop(
                binding,
                smi,
                &mut prop_bindings,
                &mut prop_slots,
                &mut prop_len,
            ) else {
                return AttemptOutcome::Ineligible;
            };
            header_witness_len = witness_word_len;
            prop_reads_per_iter += 1;
            header_prop = Some((h_dst as u8, HeaderValue::Slot(prop_idx)));
        }
    }

    let cmp_sources = (1u64 << cmp_lhs) | (1u64 << cmp_rhs);
    if let Some((h_dst, _)) = header_prop {
        let h_dst_u = usize::from(h_dst);
        if (cmp_lhs == cmp_dst && h_dst_u != cmp_lhs) || (cmp_rhs == cmp_dst && h_dst_u != cmp_rhs)
        {
            return AttemptOutcome::Ineligible;
        }
        let cmp_defined = defined | (1u64 << h_dst_u);
        if cmp_defined & cmp_sources != cmp_sources {
            return AttemptOutcome::Ineligible;
        }
        if h_dst_u != cmp_dst {
            defined |= 1u64 << h_dst_u;
        }
    } else if cmp_lhs == cmp_dst || cmp_rhs == cmp_dst || (defined & cmp_sources) != cmp_sources {
        return AttemptOutcome::Ineligible;
    }

    for (offset, &op) in body.iter().enumerate() {
        let op_ip = lo + offset;
        match op.opcode {
            Op::LoadInt => {
                let dst = usize::from(op.dst);
                let val = op.payload as i64;
                if dst >= frame_limit || !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&val) {
                    return AttemptOutcome::Ineligible;
                }
                steps[step_len] = Step::LoadInt {
                    dst: dst as u8,
                    val,
                };
                step_len += 1;
                defined |= 1u64 << dst;
                written |= 1u64 << dst;
                reg_writes_per_iter += 1;
            }
            Op::Move | Op::LoadStr
                if op.opcode == Op::LoadStr
                    || matches!(registers.get(usize::from(op.lhs)), Some(Value::Str(_))) =>
            {
                let dst = usize::from(op.dst);
                let Some(current) = registers.get(dst) else {
                    return AttemptOutcome::Ineligible;
                };
                let source = if op.opcode == Op::LoadStr {
                    let Some(text) = module.constant_pool.get(op.payload as usize) else {
                        return AttemptOutcome::Ineligible;
                    };
                    text
                } else {
                    let src = usize::from(op.lhs);
                    let Some(Value::Str(text)) = registers.get(src) else {
                        return AttemptOutcome::Ineligible;
                    };
                    invariant_regs |= 1u64 << src;
                    text
                };
                if !matches!(current, Value::Str(text) if text == source
                    && InterpreterCore::estimate_js_string_bytes(text) == InterpreterCore::estimate_js_string_bytes(source))
                {
                    return AttemptOutcome::Defer;
                }
                invariant_regs |= 1u64 << dst;
                stable_writes |= 1u64 << dst;
                reg_writes_per_iter += 1;
            }
            Op::Move | Op::Inc | Op::Dec => {
                let dst = usize::from(op.dst);
                let src = usize::from(op.lhs);
                if dst >= frame_limit || src >= frame_limit || (defined & (1u64 << src)) == 0 {
                    return AttemptOutcome::Ineligible;
                }
                steps[step_len] = match op.opcode {
                    Op::Move => Step::Move {
                        dst: dst as u8,
                        src: src as u8,
                    },
                    Op::Inc => Step::Inc {
                        dst: dst as u8,
                        src: src as u8,
                    },
                    Op::Dec => Step::Dec {
                        dst: dst as u8,
                        src: src as u8,
                    },
                    _ => unreachable!(),
                };
                step_len += 1;
                defined |= 1u64 << dst;
                written |= 1u64 << dst;
                reg_writes_per_iter += 1;
            }
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::Mod
            | Op::BitAnd
            | Op::BitOr
            | Op::BitXor
            | Op::Shl
            | Op::Shr
            | Op::Ushr => {
                let dst = usize::from(op.dst);
                let lhs = usize::from(op.lhs);
                let rhs = usize::from(op.rhs);
                if dst >= frame_limit
                    || lhs >= frame_limit
                    || rhs >= frame_limit
                    || (defined & ((1u64 << lhs) | (1u64 << rhs)))
                        != ((1u64 << lhs) | (1u64 << rhs))
                {
                    return AttemptOutcome::Ineligible;
                }
                steps[step_len] = match op.opcode {
                    Op::Add => Step::Add {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::Sub => Step::Sub {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::Mul => Step::Mul {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::Mod => Step::Mod {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::BitAnd => Step::BitAnd {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::BitOr => Step::BitOr {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::BitXor => Step::BitXor {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::Shl => Step::Shl {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::Shr => Step::Shr {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    Op::Ushr => Step::Ushr {
                        dst: dst as u8,
                        lhs: lhs as u8,
                        rhs: rhs as u8,
                    },
                    _ => unreachable!(),
                };
                step_len += 1;
                defined |= 1u64 << dst;
                written |= 1u64 << dst;
                reg_writes_per_iter += 1;
            }
            Op::CallMethod => {
                let receiver = usize::from(op.lhs);
                let callee = usize::from(op.rhs);
                let dst = usize::from(op.dst);
                let index = op.payload as u32 as usize;
                if op.payload >> 32 != 1
                    || receiver >= frame_limit
                    || callee >= frame_limit
                    || dst >= frame_limit
                    || index >= frame_limit
                    || defined & (1u64 << index) == 0
                    || !core.inline_callback_start_probes.is_empty()
                {
                    return AttemptOutcome::Ineligible;
                }
                let start = base + index;
                let Some((kind, text, _)) =
                    core.quantum_string_position(base + callee, base + receiver, start..start + 1)
                else {
                    return AttemptOutcome::Ineligible;
                };
                let point = match kind {
                    BuiltinFunctionKind::StringCharCodeAt => false,
                    BuiltinFunctionKind::StringCodePointAt => true,
                    _ => return AttemptOutcome::Ineligible,
                };
                invariant_regs |= (1u64 << receiver) | (1u64 << callee);
                string_call = true;
                steps[step_len] = Step::StringCode(StringCode {
                    text,
                    dst: dst as u8,
                    index: index as u8,
                    point,
                });
                step_len += 1;
                defined |= 1u64 << dst;
                written |= 1u64 << dst;
                reg_writes_per_iter += 1;
            }
            Op::GetProperty | Op::GetPropertyStatic => {
                let is_static = op.opcode == Op::GetPropertyStatic;
                let dst = usize::from(op.dst);
                let obj_reg = usize::from(op.lhs);
                let key_reg = usize::from(op.rhs);
                if dst >= frame_limit
                    || obj_reg >= frame_limit
                    || (!is_static && key_reg >= frame_limit)
                {
                    return AttemptOutcome::Ineligible;
                }
                invariant_regs |= 1u64 << obj_reg;
                if !is_static && (defined & (1u64 << key_reg)) != 0 {
                    // Indexed read on a verified `DenseElems::PackedSmi` receiver.
                    let Value::Object(oid) = registers[obj_reg] else {
                        return AttemptOutcome::Ineligible;
                    };
                    let Some((cur_shape, obj)) = heap.get_with_shape(oid.0 as usize) else {
                        return AttemptOutcome::Ineligible;
                    };
                    if cur_shape == SHAPE_ID_UNVERIFIED {
                        return AttemptOutcome::Ineligible;
                    }
                    let Some(slice) = obj.properties.packed_smi_slice() else {
                        return AttemptOutcome::Ineligible;
                    };
                    if slice.is_empty() {
                        return AttemptOutcome::Ineligible;
                    }
                    let arr_idx =
                        if let Some(pos) = arr_oids[..arr_len].iter().position(|&id| id == oid) {
                            pos as u8
                        } else {
                            if arr_len >= MAX_ARR_SLOTS {
                                return AttemptOutcome::Ineligible;
                            }
                            let idx = arr_len;
                            arr_oids[idx] = oid;
                            arr_slices[idx] = slice;
                            arr_len += 1;
                            idx as u8
                        };
                    // A fixed subscript in a straight-line body is either
                    // defined by a literal before this use, or held in a
                    // register untouched by the entire loop. Keep the
                    // receiver in arr_oids so aliasing stores still refuse.
                    let index = match body[..offset].iter().rfind(|word| word.dst == op.rhs) {
                        Some(word) if word.opcode == Op::LoadInt => {
                            u32::try_from(word.payload).ok()
                        }
                        None if ops[op_ip..scc_end].iter().all(|word| word.dst != op.rhs) => {
                            u32::try_from(regs[key_reg]).ok()
                        }
                        _ => None,
                    };
                    let mut end = witness_word_len;
                    if let Some(index) = index
                        && let Some(&smi) = slice.get(index as usize)
                        && PropertyWitnessWords::for_own_index_mode(limits.witness_mode, index, oid)
                            .append_mix_words_into(
                                limits.witness_mode,
                                &mut witness_words,
                                &mut end,
                            )
                    {
                        step_word_ranges[step_len] = (witness_word_len as u8, end as u8);
                        witness_word_len = end;
                        prop_reads_per_iter += 1;
                        steps[step_len] = Step::LoadInt {
                            dst: dst as u8,
                            val: i64::from(smi),
                        };
                    } else {
                        variable_index = true;
                        steps[step_len] = Step::GetDenseSmi {
                            dst: dst as u8,
                            arr_idx,
                            idx_reg: key_reg as u8,
                        };
                    }
                    step_len += 1;
                    defined |= 1u64 << dst;
                    written |= 1u64 << dst;
                    reg_writes_per_iter += 1;
                    continue;
                }
                let expected_key = if is_static {
                    let Some(k) = module.constant_pool.get(op.payload as usize) else {
                        return AttemptOutcome::Ineligible;
                    };
                    k
                } else {
                    invariant_regs |= 1u64 << key_reg;
                    let Value::Str(k) = &registers[key_reg] else {
                        return AttemptOutcome::Ineligible;
                    };
                    k
                };
                if let Value::Str(text) = &registers[obj_reg] {
                    if expected_key.as_str() == Some("length") {
                        steps[step_len] = Step::LoadInt {
                            dst: dst as u8,
                            val: text.utf16_len() as i64,
                        };
                        step_len += 1;
                        defined |= 1u64 << dst;
                        written |= 1u64 << dst;
                        reg_writes_per_iter += 1;
                        continue;
                    }
                    let Some(ic_slot) = ic_table.slots.get(op_ip) else {
                        return AttemptOutcome::Ineligible;
                    };
                    if matches!(ic_slot, IpIcSlot::Empty) {
                        return AttemptOutcome::Defer;
                    }
                    let IpIcSlot::StringProtoMethod(method) = ic_slot else {
                        return AttemptOutcome::Ineligible;
                    };
                    if !stable_string_method(core, ic_slot, expected_key, &registers[dst]) {
                        return AttemptOutcome::Ineligible;
                    }
                    if let Some(witness) = &method.witness {
                        if limits.witness_mode != WitnessMode::BoundaryOnly
                            && !witness.append_mix_words_into(
                                limits.witness_mode,
                                &mut witness_words,
                                &mut witness_word_len,
                            )
                        {
                            return AttemptOutcome::Ineligible;
                        }
                        prop_reads_per_iter += 1;
                    }
                    invariant_regs |= 1u64 << dst;
                    stable_writes |= 1u64 << dst;
                    reg_writes_per_iter += 1;
                    continue;
                }
                let Some(ic_slot) = ic_table.slots.get(op_ip) else {
                    return AttemptOutcome::Ineligible;
                };
                if matches!(ic_slot, IpIcSlot::Empty) {
                    return AttemptOutcome::Defer;
                }
                let word_start = witness_word_len;
                let Some((binding, smi)) = bind_read(
                    core,
                    module,
                    &registers[obj_reg],
                    expected_key,
                    ic_slot,
                    limits.witness_mode,
                    (&mut witness_words, &mut witness_word_len),
                ) else {
                    return AttemptOutcome::Ineligible;
                };
                let Some(prop_idx) = intern_prop(
                    binding,
                    smi,
                    &mut prop_bindings,
                    &mut prop_slots,
                    &mut prop_len,
                ) else {
                    return AttemptOutcome::Ineligible;
                };
                step_word_ranges[step_len] = (word_start as u8, witness_word_len as u8);
                steps[step_len] = Step::GetProp {
                    dst: dst as u8,
                    prop_idx,
                };
                step_len += 1;
                defined |= 1u64 << dst;
                written |= 1u64 << dst;
                prop_reads_per_iter += 1;
                reg_writes_per_iter += 1;
            }
            Op::SetProperty
            | Op::SetPropertySloppy
            | Op::SetPropertyStatic
            | Op::SetPropertySloppyStatic => {
                let is_static = matches!(
                    op.opcode,
                    Op::SetPropertyStatic | Op::SetPropertySloppyStatic
                );
                let obj_reg = usize::from(op.dst);
                let key_reg = usize::from(op.lhs);
                let val_reg = usize::from(op.rhs);
                if obj_reg >= frame_limit
                    || val_reg >= frame_limit
                    || (!is_static && key_reg >= frame_limit)
                    || (defined & (1u64 << val_reg)) == 0
                {
                    return AttemptOutcome::Ineligible;
                }
                let Value::Object(oid) = registers[obj_reg] else {
                    return AttemptOutcome::Ineligible;
                };
                invariant_regs |= 1u64 << obj_reg;
                let expected_key = if is_static {
                    let Some(k) = module.constant_pool.get(op.payload as usize) else {
                        return AttemptOutcome::Ineligible;
                    };
                    k
                } else {
                    invariant_regs |= 1u64 << key_reg;
                    let Value::Str(k) = &registers[key_reg] else {
                        return AttemptOutcome::Ineligible;
                    };
                    k
                };
                let Some(ic_slot) = ic_table.slots.get(op_ip) else {
                    return AttemptOutcome::Ineligible;
                };
                let Some((binding, smi)) = bind_write(core, oid, expected_key, ic_slot) else {
                    if matches!(ic_slot, IpIcSlot::Empty) {
                        return AttemptOutcome::Defer;
                    }
                    return AttemptOutcome::Ineligible;
                };
                let Some(prop_idx) = intern_prop(
                    binding,
                    smi,
                    &mut prop_bindings,
                    &mut prop_slots,
                    &mut prop_len,
                ) else {
                    return AttemptOutcome::Ineligible;
                };
                prop_dirty_mask |= 1u16 << prop_idx;
                steps[step_len] = Step::SetProp {
                    prop_idx,
                    val_reg: val_reg as u8,
                };
                step_len += 1;
                prop_writes_per_iter += 1;
            }
            _ => return AttemptOutcome::Ineligible,
        }
    }

    // A dense read needs interleaved witnesses. A store could change the
    // prototype. Restrict string method hoisting to read-only batches.
    if (string_call || stable_writes != 0) && (arr_len != 0 || prop_dirty_mask != 0) {
        return AttemptOutcome::Ineligible;
    }

    // Never allow `SetProp` to mutate any receiver whose `PackedSmi` elements
    // are read in the same loop (e.g. writing `arr.length` mid-loop).
    if arr_len > 0 && prop_dirty_mask != 0 {
        for (k, binding) in prop_bindings[..prop_len].iter().enumerate() {
            if (prop_dirty_mask & (1u16 << k)) != 0 && arr_oids[..arr_len].contains(&binding.oid) {
                return AttemptOutcome::Ineligible;
            }
        }
    }

    let header_prop_dst_bit = header_prop.map_or(0u64, |(dst, _)| 1u64 << usize::from(dst));
    let outputs = written | (1u64 << cmp_dst) | header_prop_dst_bit;
    if outputs & invariant_regs != 0 {
        return AttemptOutcome::Ineligible;
    }
    for (i, val) in registers.iter().enumerate() {
        if (outputs & (1u64 << i)) != 0 && !InterpreterCore::static_register_value(val) {
            return AttemptOutcome::Ineligible;
        }
    }

    // Exact per-iteration tick & write weights matching `execute_hoisted_fast_tarjan_quantum`.
    let extra_ticks_per_trip = 4u64.saturating_mul(prop_writes_per_iter);
    let ticks_per_trip = (length as u64).saturating_add(extra_ticks_per_trip);
    let header_reg_writes = if header_prop.is_some() { 2u64 } else { 1u64 };
    let writes_per_trip = reg_writes_per_iter
        .saturating_add(header_reg_writes)
        .saturating_add(2u64.saturating_mul(prop_writes_per_iter));

    let Some(TripWindow {
        cap,
        first_interval,
        interval,
    }) = limits.window(core, ticks_per_trip)
    else {
        return limits.defer();
    };

    let jump_on_true = branch.opcode == Op::JumpIf;
    let cond_spec = LoopCond {
        op: comparison.opcode,
        lhs: cmp_lhs,
        rhs: cmp_rhs,
        jump_on_true,
        header_prop,
    };
    let init_regs = regs;
    let init_slots = prop_slots;
    let active_steps = &steps[..step_len];
    let reduced = if string_call && cap >= 64 {
        reduce_string_prefix(
            active_steps,
            cond_spec,
            outputs,
            cap,
            first_interval,
            &mut regs,
        )
        .unwrap_or(0)
    } else if cap >= 64
        && (prop_len != 0 || arr_len != 0)
        && !has_header_prop
        && !variable_index
        && stable_writes == 0
    {
        reduce_property_prefix(
            registers,
            &ops[lo..scc_end],
            active_steps,
            &prop_slots,
            prop_dirty_mask,
            cap,
            &mut regs,
        )
        .unwrap_or(0)
    } else {
        0
    };
    let use_witnessed_chunk = variable_index && limits.witness_mode != WitnessMode::BoundaryOnly;
    let witness_plan = WitnessPlan {
        mode: limits.witness_mode,
        words: &witness_words[..witness_word_len],
        header_word_len: header_witness_len,
        step_word_ranges: &step_word_ranges[..step_len],
        arr_oids: &arr_oids[..arr_len],
    };
    let mut trial_witness = det_witness;
    let mut iterations = 0u64;
    let mut bailed = false;
    let mut exited_loop = false;

    while iterations < cap {
        let chunk_limit = if iterations == 0 {
            first_interval
        } else {
            interval
        };
        let wanted = chunk_limit.min(cap - iterations);
        // Count the proven prefix at the same poll boundaries. Its reads
        // remain part of the ordered witness and its writes still cost ticks.
        let skipped = wanted.min(reduced.saturating_sub(iterations));
        let (completed, exit) = if use_witnessed_chunk {
            run_chunk_witnessed(
                active_steps,
                &mut regs,
                &mut prop_slots,
                &arr_slices,
                &mut trial_witness,
                &witness_plan,
                (wanted, cond_spec),
            )
        } else {
            run_chunk(
                active_steps,
                &mut regs,
                &mut prop_slots,
                &arr_slices,
                wanted - skipped,
                cond_spec,
            )
        };
        if limits
            .checkpoint
            .is_some_and(CheckpointGuard::is_cancel_pending)
        {
            return AttemptOutcome::CancelPending;
        }
        iterations += skipped + completed;
        match exit {
            ChunkExit::Completed => {}
            ChunkExit::LoopConditionFalse => {
                exited_loop = true;
                break;
            }
            ChunkExit::Bailed => {
                bailed = true;
                break;
            }
        }
    }

    if iterations < MIN_TRIPS {
        return if exited_loop {
            AttemptOutcome::Ineligible
        } else {
            AttemptOutcome::Defer
        };
    }

    if bailed {
        replay_exact(
            active_steps,
            &init_regs,
            &init_slots,
            &mut regs,
            &mut prop_slots,
            &arr_slices,
            (
                iterations,
                cond_spec,
                use_witnessed_chunk.then_some((det_witness, &mut trial_witness, &witness_plan)),
            ),
        );
    }

    // Commit written registers once.
    let mut max_written_rel = SLOTS - stable_writes.leading_zeros() as usize;
    let mut mask = outputs;
    while mask != 0 {
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        max_written_rel = max_written_rel.max(i + 1);
        core.registers.value[base + i] = if (written & (1u64 << i)) != 0 {
            Value::Int(regs[i])
        } else if i == cmp_dst {
            Value::Bool(jump_on_true)
        } else {
            Value::Int(regs[i])
        };
    }

    // Commit dirty shaped property slots once and record unique written OIDs.
    let mut written_oids = [ObjectId(0); MAX_PROP_SLOTS];
    let mut written_oid_len = 0usize;
    let mut pmask = prop_dirty_mask;
    while pmask != 0 {
        let k = pmask.trailing_zeros() as usize;
        pmask &= pmask - 1;
        let binding = prop_bindings[k];
        let ok = core.heap.value.overwrite_plain_ordinary_slot_with_shape(
            binding.oid.0 as usize,
            binding.shape_id,
            binding.slot,
            &Value::Int(i64::from(prop_slots[k])),
        );
        debug_assert_eq!(ok, Some(true), "verified shaped SMI write-back");
        if !written_oids[..written_oid_len].contains(&binding.oid) {
            written_oids[written_oid_len] = binding.oid;
            written_oid_len += 1;
        }
    }

    // Commit exact property-resolution witness digest once.
    let next_witness = if use_witnessed_chunk {
        trial_witness
    } else {
        let mut w = det_witness;
        if prop_reads_per_iter > 0 && limits.witness_mode != WitnessMode::BoundaryOnly {
            program.witness_folds.fold(
                limits.witness_mode,
                &mut w,
                &witness_words[..witness_word_len],
                prop_reads_per_iter,
                iterations,
            );
        }
        w
    };

    AttemptOutcome::Ran(Batch {
        iterations,
        allocations: 0,
        heap_delta: 0,
        register_delta: 0,
        calls: None,
        #[cfg(test)]
        reduced,
        ticks: iterations.saturating_mul(ticks_per_trip),
        extra_ticks: iterations.saturating_mul(extra_ticks_per_trip),
        writes: iterations.saturating_mul(writes_per_trip),
        dirty_end: base + max_written_rel,
        det_witness: next_witness,
        written_oids,
        written_oid_len,
    })
}
