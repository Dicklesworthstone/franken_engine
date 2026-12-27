//! Integer-controlled counted loops inside an already admitted Tier-I quantum.
//!
//! The induction variable moves by one, the bound is invariant, and the
//! straight-line body has no observable effects except register writes. The
//! arithmetic runs in source order unless a range and degree proof permits
//! reduction or an exact ToInt32 projection permits bitwise fusion. Mixed Number
//! bodies use the same integer trip and checkpoint proof, with one binary64
//! operation per source arithmetic instruction. Until publication
//! every change lives on the stack, so a failed guard resumes at the original
//! header with the original registers and accounting.

use super::compact_fast_paths::{FastOp, FastOpcode as Op, bitwise_float};
use super::{InterpreterCore, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, Value, js_number_to_value};

pub(super) const WINDOW: usize = 32;
// A projected four-field literal can have fifteen operations after
// forwarding the fresh object's identity and its property reads.
const MAX_BODY: usize = 16;
const MIN_BATCH: u64 = 8;

/// Instructions are stored from the first arithmetic operation through
/// the conditional branch. Control can enter at either the body or its test.
#[derive(Clone, Copy)]
pub(super) struct Entry {
    pub(super) body: usize,
    pub(super) header: usize,
}

#[cfg(test)]
thread_local! {
    pub(super) static PUBLISHED_ITERATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(super) struct Batch {
    pub(super) iterations: u64,
    pub(super) exited: bool,
    pub(super) dirty_end: usize,
    #[cfg(test)]
    word_fused: bool,
    #[cfg(test)]
    number_steps: usize,
    #[cfg(test)]
    pub(super) reduced: u64,
}

// The register interval is checked before running. Its width is at most
// WINDOW, so the low bits give a one-to-one mapping even at a high frame index.
#[inline]
fn slot(reg: u16) -> usize {
    usize::from(reg) & (WINDOW - 1)
}

fn integer(registers: &[Value], reg: u16) -> Option<i64> {
    match registers.get(usize::from(reg))? {
        Value::Int(value) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(value) => Some(*value),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct Induction {
    counter: u16,
    bound: u16,
    condition: u16,
    jump_on_true: bool,
    stride: i64,
    start: i64,
    until_exit: u64,
}

impl Induction {
    fn recognize(
        registers: &[Value],
        body: &[FastOp],
        update: FastOp,
        compare: FastOp,
        jump: FastOp,
        entry: Entry,
    ) -> Option<Self> {
        let counter = update.dst;
        let condition = compare.dst;
        if jump.lhs != condition || jump.payload != entry.body as u64 {
            return None;
        }
        let ascending = match update.opcode {
            Op::Inc | Op::Dec if update.lhs == counter => update.opcode == Op::Inc,
            // An explicit i = i + step can use the same proof as ++i
            // only if neither the body nor its test can replace step.
            Op::Add | Op::Sub => {
                let step = if update.lhs == counter {
                    update.rhs
                } else if update.opcode == Op::Add && update.rhs == counter {
                    update.lhs
                } else {
                    return None;
                };
                if step == counter || step == condition || body.iter().any(|op| op.dst == step) {
                    return None;
                }
                match integer(registers, step)? {
                    1 => update.opcode == Op::Add,
                    -1 => update.opcode == Op::Sub,
                    _ => return None,
                }
            }
            _ => return None,
        };
        let jump_on_true = match jump.opcode {
            Op::JumpIf => true,
            Op::JumpIfNot => false,
            _ => return None,
        };
        let (less, inclusive) = match compare.opcode {
            Op::Lt => (true, false),
            Op::Lte => (true, true),
            Op::Gt => (false, false),
            Op::Gte => (false, true),
            _ => return None,
        };
        let (bound, reversed) = match (compare.lhs == counter, compare.rhs == counter) {
            (true, false) => (compare.rhs, false),
            (false, true) => (compare.lhs, true),
            _ => return None,
        };
        // Normalize B > i to i < B, and !(i >= B) to i < B. Reject a
        // condition that can never stop an induction in this direction.
        if (less ^ reversed ^ !jump_on_true) != ascending
            || condition == counter
            || condition == bound
            || !InterpreterCore::static_register_value(registers.get(usize::from(condition))?)
        {
            return None;
        }
        let start = integer(registers, counter)?;
        let end = integer(registers, bound)?;
        let stride = if ascending { 1 } else { -1 };
        // Both inputs are exact JS integers. Their difference fits i64,
        // even at opposite ends of the safe integer range. Only a body-first
        // loop executes once when the entry condition is already false.
        let distance = (end - start) * stride + i64::from(inclusive ^ !jump_on_true);
        Some(Self {
            counter,
            bound,
            condition,
            jump_on_true,
            stride,
            start,
            until_exit: distance.max(i64::from(entry.body == entry.header)) as u64,
        })
    }
}

/// Bound a test-first projection with forward branches by the same exact
/// unit-stride proof as a straight-line integer loop. The induction update
/// must be reached on every path (checked by the caller).
pub(super) fn projected_range(
    registers: &[Value],
    ops: &[FastOp],
    lo: usize,
    limit: u64,
) -> Option<(i64, u64)> {
    let [body @ .., update, compare, jump] = ops else {
        return None;
    };
    let induction = Induction::recognize(
        registers,
        body,
        *update,
        *compare,
        *jump,
        Entry {
            body: lo,
            header: lo.checked_add(body.len() + 1)?,
        },
    )?;
    if body.iter().any(|op| {
        !matches!(op.opcode, Op::Jump | Op::JumpIf | Op::JumpIfNot)
            && (op.dst == induction.counter || op.dst == induction.bound)
    }) {
        return None;
    }
    let count = limit.min(induction.until_exit).min(4096);
    let last = induction.start + induction.stride * count as i64;
    (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER)
        .contains(&last)
        .then_some((induction.stride, count))
}

// All inputs are exact JS integers. The sum and difference therefore fit
// i64, but the product may overflow. A result that would change the Value
// tag (including negative zero) must be evaluated by the ordinary interpreter.
#[inline(always)]
fn binary(op: Op, a: i64, b: i64) -> Option<i64> {
    let value = match op {
        Op::Move => a,
        Op::Add => a + b,
        Op::Sub => a - b,
        Op::Mul => {
            if (a == 0 && b < 0) || (b == 0 && a < 0) {
                return None;
            }
            a.checked_mul(b)?
        }
        Op::Mod => {
            let rem = a.checked_rem(b)?;
            if rem == 0 && a < 0 {
                return None;
            }
            rem
        }
        Op::BitAnd => i64::from((a & b) as i32),
        Op::BitOr => i64::from((a | b) as i32),
        Op::BitXor => i64::from((a ^ b) as i32),
        Op::Shl => i64::from((a as i32).wrapping_shl(b as u32)),
        Op::Shr => i64::from((a as i32).wrapping_shr(b as u32)),
        Op::Ushr => i64::from((a as u32).wrapping_shr(b as u32)),
        _ => return None,
    };
    (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER)
        .contains(&value)
        .then_some(value)
}

#[inline]
fn execute_body(body: &[FastOp], values: &mut [i64; WINDOW]) -> Option<()> {
    for op in body {
        values[slot(op.dst)] = binary(op.opcode, values[slot(op.lhs)], values[slot(op.rhs)])?;
    }
    Some(())
}

// Integer inputs have already passed the safe-integer guard. Converting
// them to binary64 is exact. Every subsequent arithmetic instruction sees
// the same Number whether its predecessor held an exact integer or a float.
// Retag only the final writes. No reassociation or fused multiply-add is
// valid here. Tier I leaves on NaN even if the next op overwrites that slot.
#[inline]
fn execute_number_body(body: &[FastOp], values: &mut [f64; WINDOW]) -> Option<()> {
    for op in body {
        let lhs = values[slot(op.lhs)];
        let rhs = values[slot(op.rhs)];
        let value = match op.opcode {
            Op::Move => lhs,
            Op::Add => lhs + rhs,
            Op::Sub => lhs - rhs,
            Op::Mul => lhs * rhs,
            Op::Div => lhs / rhs,
            Op::Mod => lhs % rhs,
            Op::BitAnd | Op::BitOr | Op::BitXor | Op::Shl | Op::Shr | Op::Ushr => {
                // Every result fits exactly in a Number, including the
                // unsigned right shift's full 0..=u32::MAX range.
                binary(
                    op.opcode,
                    i64::from(bitwise_float(lhs)),
                    i64::from(bitwise_float(rhs)),
                )? as f64
            }
            _ => return None,
        };
        if value.is_nan() {
            return None;
        }
        values[slot(op.dst)] = value;
    }
    Some(())
}

// A numeric body can copy the accumulator through several temporaries
// (including projected script bindings). When every arithmetic result feeds
// the very next operation, keep that value in one local. The other input
// must be an original operand, never an overwritten intermediate.
#[derive(Clone, Copy)]
enum NumberStep {
    Add(u16),
    Sub(u16),
    ReverseSub(u16),
    Mul(u16),
    Div(u16),
    ReverseDiv(u16),
    Mod(u16),
    ReverseMod(u16),
}

impl NumberStep {
    // Keep exactly one IEEE operation per source operation. In particular,
    // division stays division and no multiply-add fuses.
    #[inline(always)]
    fn apply(self, value: f64, frame: &[f64; WINDOW]) -> f64 {
        match self {
            Self::Add(r) => value + frame[slot(r)],
            Self::Sub(r) => value - frame[slot(r)],
            Self::ReverseSub(r) => frame[slot(r)] - value,
            Self::Mul(r) => value * frame[slot(r)],
            Self::Div(r) => value / frame[slot(r)],
            Self::ReverseDiv(r) => frame[slot(r)] / value,
            Self::Mod(r) => value % frame[slot(r)],
            Self::ReverseMod(r) => frame[slot(r)] % value,
        }
    }
}

struct NumberChain {
    accumulator: usize,
    first: usize,
    steps: [NumberStep; MAX_BODY],
    len: usize,
}

impl NumberChain {
    fn prove(body: &[FastOp], carried: u32) -> Option<Self> {
        if carried.count_ones() != 1 || body.len() < 3 {
            return None;
        }
        let accumulator = carried.trailing_zeros() as usize;
        // Versions 0..WINDOW are the incoming slots. Every arithmetic
        // result gets a fresh version even when its destination is reused.
        let mut origin: [usize; WINDOW] = std::array::from_fn(|i| i);
        let mut steps = [NumberStep::Add(0); MAX_BODY];
        let mut first = 0;
        let mut len = 0;
        for op in body {
            let lhs = origin[slot(op.lhs)];
            let rhs = origin[slot(op.rhs)];
            if op.opcode == Op::Move {
                origin[slot(op.dst)] = lhs;
                continue;
            }
            let reverse = if len == 0 {
                first = lhs;
                false
            } else if lhs == WINDOW + len - 1 {
                false
            } else if rhs == WINDOW + len - 1 {
                true
            } else {
                // In particular, never discard an unrelated operation
                // that could have caused a NaN exit.
                return None;
            };
            let other = if reverse { lhs } else { rhs };
            if other >= WINDOW {
                return None;
            }
            let r = other as u16;
            *steps.get_mut(len)? = match (op.opcode, reverse) {
                (Op::Add, _) => NumberStep::Add(r),
                (Op::Sub, false) => NumberStep::Sub(r),
                (Op::Sub, true) => NumberStep::ReverseSub(r),
                (Op::Mul, _) => NumberStep::Mul(r),
                (Op::Div, false) => NumberStep::Div(r),
                (Op::Div, true) => NumberStep::ReverseDiv(r),
                (Op::Mod, false) => NumberStep::Mod(r),
                (Op::Mod, true) => NumberStep::ReverseMod(r),
                _ => return None,
            };
            origin[slot(op.dst)] = WINDOW + len;
            len += 1;
        }
        (len != 0 && origin[accumulator] == WINDOW + len - 1).then_some(Self {
            accumulator,
            first,
            steps,
            len,
        })
    }

    fn advance(&self, frame: &mut [f64; WINDOW], induction: Induction, trips: u64) -> Option<()> {
        // A chain repeats the same sequence of opcodes every trip. Give
        // adjacent operations separate dispatch sites while keeping the
        // accumulator dependency and every original rounding point.
        let (groups, tail) = self.steps[..self.len].as_chunks::<4>();
        for _ in 0..trips {
            let mut value = frame[self.first];
            for [a, b, c, d] in groups {
                value = a.apply(value, frame);
                value = b.apply(value, frame);
                value = c.apply(value, frame);
                value = d.apply(value, frame);
            }
            for step in tail {
                value = step.apply(value, frame);
            }
            // Every allowed operation propagates NaN. No intermediate can
            // escape the chain, so a single test covers the whole trip.
            if value.is_nan() {
                return None;
            }
            frame[self.accumulator] = value;
            frame[slot(induction.counter)] += induction.stride as f64;
        }
        Some(())
    }
}

// Abstract value carry * C + P(k), where C is the incoming accumulator
// and k starts at zero at this header. Keep the coefficient nonnegative
// and bound P separately, including for overwritten temporary registers.
#[derive(Clone, Copy)]
struct Term {
    carry: i64,
    degree: u8,
    low: i64,
    high: i64,
}

impl Term {
    fn induction(induction: Induction, count: u64) -> Self {
        let end = induction.start + (count as i64 - 1) * induction.stride;
        Self {
            carry: 0,
            degree: 1,
            low: induction.start.min(end),
            high: induction.start.max(end),
        }
    }

    fn constant(value: i64) -> Self {
        Self {
            carry: 0,
            degree: 0,
            low: value,
            high: value,
        }
    }

    fn combine(self, op: Op, rhs: Self) -> Option<Self> {
        if op == Op::Move {
            return Some(self);
        }
        let degree = self.degree.max(rhs.degree);
        let (carry, low, high, degree) = match op {
            Op::Add => (
                self.carry + rhs.carry,
                self.low + rhs.low,
                self.high + rhs.high,
                degree,
            ),
            Op::Sub if rhs.carry == 0 => {
                (self.carry, self.low - rhs.high, self.high - rhs.low, degree)
            }
            Op::Mul if self.carry != 0 || rhs.carry != 0 => {
                let (term, scale) = if self.carry == 0 {
                    (rhs, self)
                } else {
                    (self, rhs)
                };
                // A strictly positive invariant cannot produce negative zero
                // from an exact integer or change the polynomial degree.
                if scale.carry != 0 || scale.low <= 0 || scale.low != scale.high {
                    return None;
                }
                (
                    term.carry.checked_mul(scale.low)?,
                    term.low.checked_mul(scale.low)?,
                    term.high.checked_mul(scale.low)?,
                    term.degree,
                )
            }
            Op::Mul if self.degree + rhs.degree <= 2 => {
                let contains_zero = |x: Self| x.low <= 0 && x.high >= 0;
                if (contains_zero(self) && rhs.low < 0) || (contains_zero(rhs) && self.low < 0) {
                    return None; // A possible -0 is observable even if later discarded.
                }
                let products = [
                    self.low.checked_mul(rhs.low)?,
                    self.low.checked_mul(rhs.high)?,
                    self.high.checked_mul(rhs.low)?,
                    self.high.checked_mul(rhs.high)?,
                ];
                (
                    0,
                    *products.iter().min()?,
                    *products.iter().max()?,
                    self.degree + rhs.degree,
                )
            }
            _ => return None,
        };
        (carry <= MAX_SAFE_INTEGER && low >= MIN_SAFE_INTEGER && high <= MAX_SAFE_INTEGER)
            .then_some(Self {
                carry,
                degree,
                low,
                high,
            })
    }
}

/// The body has one carried integer. Copies can preserve earlier versions
/// of its operands, so identify every arithmetic result by its definition.
struct IntegerFold {
    accumulator: usize,
    operation: FoldOperation,
}

#[derive(Clone, Copy)]
enum FoldOperation {
    AddWord {
        delta: u32,
        stride: u32,
        keep: u32,
        flip: u32,
    },
    XorCounter {
        keep: u32,
        flip: u32,
    },
    SumResidues {
        divisor: i64,
        sign: i64,
    },
}

impl IntegerFold {
    #[inline(never)]
    fn prove(
        body: &[FastOp],
        induction: Induction,
        values: &[i64; WINDOW],
        carried: u32,
        count: u64,
    ) -> Option<Self> {
        let accumulator = slot(body.last()?.dst);
        if carried != 1 << accumulator {
            return None;
        }
        let counter = slot(induction.counter);
        // 0..WINDOW are the incoming slots. Every other live-in is
        // invariant by the carried mask. Results start at WINDOW, even
        // when they overwrite the same physical scratch register.
        let invariant = |r: usize| r < WINDOW && r != counter && r != accumulator;
        let mut origin: [usize; WINDOW] = std::array::from_fn(|i| i);
        let mut steps = [(Op::Baseline, 0, 0); MAX_BODY];
        let mut len = 0;
        for op in body {
            let lhs = origin[slot(op.lhs)];
            let rhs = origin[slot(op.rhs)];
            origin[slot(op.dst)] = if op.opcode == Op::Move {
                lhs
            } else {
                steps[len] = (op.opcode, lhs, rhs);
                len += 1;
                WINDOW + len - 1
            };
        }
        if len == 0 || origin[accumulator] != WINDOW + len - 1 {
            return None;
        }
        let mut chain = &steps[..len];
        if let &[(Op::Mod, index, fixed), (combine, left, right)] = chain
            && index == counter
            && invariant(fixed)
        {
            let sign = match (combine, left, right) {
                (Op::Add, a, WINDOW) | (Op::Add, WINDOW, a) if a == accumulator => 1,
                (Op::Sub, a, WINDOW) if a == accumulator => -1,
                _ => return None,
            };
            let divisor = values[fixed].abs();
            let end = induction.start + (count as i64 - 1) * induction.stride;
            // A negative dividend at a multiple can produce -0. All
            // admitted increments have one sign, so checking the full
            // sum bounds every intermediate Number as well.
            if divisor == 0 || induction.start.min(end) < 0 {
                return None;
            }
            let operation = FoldOperation::SumResidues { divisor, sign };
            operation.advance(values[accumulator], induction, 0, count)?;
            return Some(Self {
                accumulator,
                operation,
            });
        }
        let mut source = accumulator;
        let (mut delta, mut stride) = (0_i64, 0_i64);
        let mut xor_counter = false;
        if let &[(opcode @ (Op::Add | Op::Sub), lhs, rhs), ref rest @ ..] = chain {
            let term = if lhs == accumulator {
                rhs
            } else if opcode == Op::Add && rhs == accumulator {
                lhs
            } else {
                return None;
            };
            let sign = if opcode == Op::Add { 1 } else { -1 };
            if term == counter {
                delta = sign * induction.start;
                stride = sign * induction.stride;
            } else if invariant(term) {
                delta = sign * values[term];
            } else {
                return None;
            }
            // After the first trip the accumulator is a signed 32-bit
            // result. The seed can be anywhere in the safe Number range.
            let end = delta + stride * (count as i64 - 1);
            let seed = values[accumulator];
            if seed.min(i64::from(i32::MIN)) + delta.min(end) < MIN_SAFE_INTEGER
                || seed.max(i64::from(i32::MAX)) + delta.max(end) > MAX_SAFE_INTEGER
            {
                return None;
            }
            source = WINDOW;
            chain = rest;
        }
        if chain.is_empty() {
            return None;
        }
        // Every subsequent per-bit operation copies, inverts or forces
        // each bit. Keep one mask pair for the entire chain.
        let (mut keep, mut flip) = (u32::MAX, 0);
        for &(opcode, lhs, rhs) in chain {
            let other = if lhs == source {
                rhs
            } else if rhs == source {
                lhs
            } else {
                return None;
            };
            if other == counter && source == accumulator && opcode == Op::BitXor {
                xor_counter = true;
                source = WINDOW;
                continue;
            }
            if !invariant(other) {
                return None;
            }
            let bits = values[other] as u32;
            match opcode {
                Op::BitAnd => {
                    keep &= bits;
                    flip &= bits;
                }
                Op::BitOr => {
                    keep &= !bits;
                    flip |= bits;
                }
                Op::BitXor => flip ^= bits,
                _ => return None,
            }
            source = if source == accumulator {
                WINDOW
            } else {
                source + 1
            };
        }
        let operation = if xor_counter {
            FoldOperation::XorCounter { keep, flip }
        } else {
            FoldOperation::AddWord {
                delta: delta as u32,
                stride: stride as u32,
                keep,
                flip,
            }
        };
        Some(Self {
            accumulator,
            operation,
        })
    }
}

impl FoldOperation {
    fn advance(self, seed: i64, induction: Induction, from: u64, to: u64) -> Option<i64> {
        if from == to {
            return Some(seed);
        }
        let first = induction.start + induction.stride * from as i64;
        let last = induction.start + induction.stride * (to as i64 - 1);
        let lo = first.min(last);
        let end = first.max(last) + 1;
        let word = match self {
            Self::SumResidues { divisor, sign } => {
                // Sum complete periods and the remaining triangular tail.
                // The endpoints and modulus are safe integers, so all
                // products (even for a huge start) fit in i128.
                let d = i128::from(divisor);
                let prefix = |n: i64| {
                    let n = i128::from(n);
                    let r = n % d;
                    ((n - r) * (d - 1) + r * (r - 1)) / 2
                };
                let value = i128::from(seed) + i128::from(sign) * (prefix(end) - prefix(lo));
                let value = i64::try_from(value).ok()?;
                return (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER)
                    .contains(&value)
                    .then_some(value);
            }
            Self::XorCounter { keep, flip } => {
                // XOR of 0..n. Each aligned group of four cancels,
                // including a complete 32-bit wrap in either direction.
                let prefix = |n: u32| match n & 3 {
                    0 => 0,
                    1 => n - 1,
                    2 => 1,
                    _ => n,
                };
                let indices = prefix(end as u32) ^ prefix(lo as u32);
                let flips = if (to - from) & 1 == 0 { 0 } else { flip };
                // Forced bits always have their last-trip value.
                ((seed as u32 ^ indices ^ flips) & keep) | (flip & !keep)
            }
            Self::AddWord {
                delta,
                stride,
                keep,
                flip,
            } => {
                let mut word = seed as u32;
                let mut term = delta.wrapping_add(stride.wrapping_mul(from as u32));
                for _ in from..to {
                    word = (word.wrapping_add(term) & keep) ^ flip;
                    term = term.wrapping_add(stride);
                }
                word
            }
        };
        Some(i64::from(word as i32))
    }
}

struct Reduction {
    accumulator: usize,
    factor: i64,
    samples: [i64; 3],
    modulus: Option<i64>,
}

// Bound the extra proof work and stack space independent of register width.
const MAX_REDUCTIONS: usize = 4;

impl Reduction {
    /// Walk backwards from each value carried to the next trip. A scratch
    /// slot can have several definitions, and the same expression (such as
    /// i*i) can feed several independent sums. Each slice must depend only
    /// on its own incoming accumulator, the counter and invariant inputs.
    #[inline(never)]
    fn prove_group(
        body: &[FastOp],
        induction: Induction,
        values: &[i64; WINDOW],
        carried: u32,
        count: u64,
    ) -> Option<[Option<Self>; MAX_REDUCTIONS]> {
        let mut proofs = [const { None }; MAX_REDUCTIONS];
        if carried == 0 || body.len() > MAX_BODY {
            return None;
        }
        let mut slice = [*body.first()?; MAX_BODY];
        let mut covered = 0_u32;
        let mut remaining = carried;
        for proof in proofs.get_mut(..carried.count_ones() as usize)? {
            let output = 1_u32 << remaining.trailing_zeros();
            let mut needed = output;
            let mut first = slice.len();
            for (index, op) in body.iter().enumerate().rev() {
                let dst = 1_u32 << slot(op.dst);
                if needed & dst == 0 {
                    continue;
                }
                needed = (needed & !dst) | (1 << slot(op.lhs)) | (1 << slot(op.rhs));
                covered |= 1 << index;
                first -= 1;
                slice[first] = *op;
            }
            if needed & carried != output {
                return None;
            }
            *proof = Some(Self::prove(
                &slice[first..],
                induction,
                values,
                output,
                count,
            )?);
            remaining &= !output;
        }
        // Even a dead operation can overflow or produce -0. Do not
        // skip it unless at least one proof bounded that operation.
        (covered.count_ones() as usize == body.len()).then_some(proofs)
    }

    // A body whose writes are all killed before their first read needs only
    // the final trip. Prove every intervening result stays an exact integer,
    // including temporaries which never reach the end of a trip.
    fn independent(
        body: &[FastOp],
        induction: Induction,
        values: &[i64; WINDOW],
        count: u64,
    ) -> bool {
        let mut terms = values.map(Term::constant);
        terms[slot(induction.counter)] = Term::induction(induction, count);
        for op in body {
            let Some(result) = terms[slot(op.lhs)].combine(op.opcode, terms[slot(op.rhs)]) else {
                return false;
            };
            terms[slot(op.dst)] = result;
        }
        true
    }

    #[inline(never)]
    fn prove(
        body: &[FastOp],
        induction: Induction,
        values: &[i64; WINDOW],
        carried: u32,
        count: u64,
    ) -> Option<Self> {
        let (last, prefix) = body.split_last()?;
        let accumulator = slot(last.dst);
        // All other destinations must be defined before their first read.
        if carried != 1 << accumulator {
            return None;
        }
        let counter = slot(induction.counter);
        let mut terms = values.map(Term::constant);
        terms[counter] = Term::induction(induction, count);
        terms[accumulator] = Term {
            carry: 1,
            ..Term::constant(0)
        };
        let (arithmetic, result) = if last.opcode == Op::Mod {
            (prefix, slot(last.lhs))
        } else {
            (body, accumulator)
        };
        let (mut least, mut most, mut max_factor) = (0, 0, 1);
        for op in arithmetic {
            let term = terms[slot(op.lhs)].combine(op.opcode, terms[slot(op.rhs)])?;
            if term.carry != 0 {
                max_factor = max_factor.max(term.carry);
                least = least.min(term.low);
                most = most.max(term.high);
            }
            terms[slot(op.dst)] = term;
        }
        let delta = terms[result];
        if delta.carry == 0 {
            return None;
        }
        let initial = values[accumulator];
        let (min_carry, max_carry, modulus) = if last.opcode == Op::Mod {
            let divisor = terms[slot(last.rhs)];
            if initial < 0
                || delta.low < 0
                || divisor.carry != 0
                || divisor.low <= 0
                || divisor.low != divisor.high
            {
                return None;
            }
            // A residue is in [0, divisor), except for the very first
            // iteration which can consume a larger, unreduced seed.
            let peak = initial.max(divisor.high - 1).checked_mul(max_factor)?;
            (0, peak, Some(divisor.high))
        } else {
            if max_factor != 1 {
                return None;
            }
            let steps = count as i64 - 1;
            (
                initial.checked_add(steps.checked_mul(delta.low.min(0))?)?,
                initial.checked_add(steps.checked_mul(delta.high.max(0))?)?,
                None,
            )
        };
        if min_carry < MIN_SAFE_INTEGER - least || max_carry > MAX_SAFE_INTEGER - most {
            return None;
        }
        // Evaluate the proven degree <= 2 increment at k = 0, 1, 2.
        let mut samples = [0; 3];
        for (k, sample) in samples.iter_mut().enumerate() {
            let mut work = *values;
            work[accumulator] = 0;
            work[counter] = induction.start + k as i64 * induction.stride;
            execute_body(arithmetic, &mut work)?;
            *sample = work[result];
        }
        Some(Self {
            accumulator,
            factor: delta.carry,
            samples,
            modulus,
        })
    }

    fn after(&self, seed: i64, steps: u64) -> Option<i64> {
        if steps == 0 {
            return Some(seed);
        }
        if self.factor != 1 {
            return self.scaled_after(seed, steps);
        }
        // Sum the Newton forward differences. Three safe-integer samples
        // and at most 4096 iterations leave ample headroom in i128.
        let n = i128::from(steps);
        let [a, b, c] = self.samples.map(i128::from);
        let sum = i128::from(seed)
            + a * n
            + (b - a) * n * (n - 1) / 2
            + (c - 2 * b + a) * n * (n - 1) * (n - 2) / 6;
        i64::try_from(self.modulus.map_or(sum, |m| sum % i128::from(m))).ok()
    }

    // At offset k a span h maps C to f*C + b + k*d + choose(k,2)*e.
    // Doubling composes that map at k and k+h. Consume the selected spans
    // in order, without dividing by f-1 (it may have no modular inverse).
    // Even the first product of a safe integer and a second difference
    // fits in 109 bits. Later coefficients are reduced after each doubling.
    fn scaled_after(&self, seed: i64, mut steps: u64) -> Option<i64> {
        let m = i128::from(self.modulus?);
        let [a, b, c] = self.samples.map(i128::from);
        let (mut bias, mut slope, mut curve) = (a, b - a, c - 2 * b + a);
        let mut factor = i128::from(self.factor);
        let mut value = i128::from(seed);
        let (mut offset, mut span) = (0_i128, 1_i128);
        let pairs = |n: i128| n * (n - 1) / 2;
        loop {
            if steps & 1 != 0 {
                value =
                    (factor * value + bias + offset * slope + pairs(offset) * curve).rem_euclid(m);
                offset += span;
            }
            steps >>= 1;
            if steps == 0 {
                return i64::try_from(value).ok();
            }
            bias = ((factor + 1) * bias + span * slope + pairs(span) * curve).rem_euclid(m);
            slope = ((factor + 1) * slope + span * curve).rem_euclid(m);
            curve = ((factor + 1) * curve).rem_euclid(m);
            factor = (factor * factor) % m;
            span *= 2;
        }
    }
}

/// Try the same reduction on a validated, inlined integer call trace.
/// The trace uses a 64-slot caller/callee scratch file. Project its reads
/// to the smaller proof window without treating two uses of a callee slot
/// as the same value. Only a proved prefix changes the private scratch.
/// The caller still executes the final trip and owns every backedge poll.
#[inline(never)]
pub(super) fn reduce_inlined_prefix(
    registers: &[Value],
    steps: &[FastOp],
    [compare, jump]: [FastOp; 2],
    entry: Entry,
    limit: u64,
    scratch: &mut [i64; u64::BITS as usize],
) -> Option<u64> {
    let (update, body) = steps.split_last()?;
    if limit < 64 || entry.header == entry.body {
        return None;
    }
    let induction = Induction::recognize(registers, body, *update, compare, jump, entry)?;
    let count = limit.min(induction.until_exit);
    if !(64..=4096).contains(&count) {
        return None;
    }
    let counter = usize::from(induction.counter);
    let mut inputs = 0_u64;
    let mut written = 0_u64;
    for op in body {
        inputs |= op.integer_inputs()? & !written;
        written |= 1_u64 << op.dst;
    }
    let carried = inputs & written;
    if carried.count_ones() != 1 || written & ((1_u64 << counter) | (1_u64 << induction.bound)) != 0
    {
        return None;
    }
    let accumulator = carried.trailing_zeros() as usize;
    // Slot zero is the induction, slot one the initial accumulator. Each
    // remaining input, literal and arithmetic result gets a fresh slot.
    // A move copies the slot number, preserving aliases across overwrites.
    let mut aliases = [0_u16; u64::BITS as usize];
    let mut values = [0_i64; WINDOW];
    values[0] = induction.start;
    values[1] = scratch[accumulator];
    aliases[accumulator] = 1;
    let mut next = 2;
    inputs &= !(carried | (1_u64 << counter));
    while inputs != 0 {
        let index = inputs.trailing_zeros() as usize;
        inputs &= inputs - 1;
        *values.get_mut(next)? = scratch[index];
        aliases[index] = next as u16;
        next += 1;
    }
    let mut trace = [*update; MAX_BODY];
    let mut length = 0;
    for op in body {
        let dst = usize::from(op.dst);
        let lhs = aliases[usize::from(op.lhs)];
        if op.opcode == Op::Move {
            aliases[dst] = lhs;
            continue;
        }
        let slot = values.get_mut(next)?;
        match op.opcode {
            Op::LoadInt => *slot = op.payload as i64,
            Op::Add | Op::Sub | Op::Mul | Op::Mod => {
                let emitted = trace.get_mut(length)?;
                *emitted = *op;
                emitted.lhs = lhs;
                emitted.rhs = aliases[usize::from(op.rhs)];
                emitted.dst = next as u16;
                length += 1;
            }
            _ => return None,
        }
        aliases[dst] = next as u16;
        next += 1;
    }
    // Preserve all intermediate arithmetic, even if its value is dead.
    // Only the very last result may become the next trip's accumulator.
    let trace = &mut trace[..length];
    let last = trace.last_mut()?;
    if last.dst != aliases[accumulator] {
        return None;
    }
    last.dst = 1;
    let proof = Reduction::prove(
        trace,
        Induction {
            counter: 0,
            ..induction
        },
        &values,
        1 << 1,
        count,
    )?;
    let skip = count - 1;
    scratch[accumulator] = proof.after(values[1], skip)?;
    scratch[counter] = induction.start + skip as i64 * induction.stride;
    Some(skip)
}

/// `limit` is bounded by the quantum budget and the distance to the next
/// promotion event. Poll only at the same completed backedges as Tier I.
#[inline(never)]
pub(super) fn attempt(
    registers: &mut [Value],
    ops: &[FastOp],
    entry: Entry,
    limit: u64,
    first_checkpoint: u64,
    density: u64,
    mut cancelled: impl FnMut() -> bool,
) -> Option<Batch> {
    let [body @ .., update, compare, jump] = ops else {
        return None;
    };
    if limit < MIN_BATCH || body.len() > MAX_BODY {
        return None;
    }
    let test_first = entry.header != entry.body;
    if test_first && entry.header.checked_sub(entry.body)? != ops.len() - 2 {
        return None;
    }
    let induction = Induction::recognize(registers, body, *update, *compare, *jump, entry)?;
    let count = induction.until_exit.min(limit);
    if count < MIN_BATCH || count > 4096 {
        return None;
    }
    let last = induction.start + induction.stride * count as i64;
    if !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&last) {
        return None;
    }
    let mut values = [0i64; WINDOW];
    let mut defined = 0u32;
    let mut inputs = 0u32;
    let mut writes = 0u32;
    let mut low = induction.counter;
    let mut high = low;
    let mut dirty = induction.counter.max(induction.condition);
    let mut numbers = false;
    for op in body {
        numbers |= op.opcode == Op::Div;
        if op.dst == induction.counter
            || op.dst == induction.bound
            || !InterpreterCore::static_register_value(registers.get(usize::from(op.dst))?)
        {
            return None;
        }
        low = low.min(op.dst).min(op.lhs).min(op.rhs);
        high = high.max(op.dst).max(op.lhs).max(op.rhs);
        if usize::from(high - low) >= WINDOW {
            return None;
        }
        // A projected name load/store is a copy, not a Number conversion.
        // Arithmetic results are canonical. For a live-in copy preserve the
        // exact tag, including Float(-0), or decline the entire batch.
        if op.opcode == Op::Move {
            if op.lhs != op.rhs {
                return None;
            }
            if writes & (1 << slot(op.lhs)) == 0
                && let Value::Float(value) = registers.get(usize::from(op.lhs))?
                && !matches!(js_number_to_value(value.inner()), Value::Float(_))
            {
                return None;
            }
        }
        for src in [op.lhs, op.rhs] {
            let index = slot(src);
            if defined & (1 << index) == 0 {
                // Every taken jump leaves a Boolean in this slot. A body
                // can reuse it as scratch only if it writes before reading.
                if src == induction.condition {
                    return None;
                }
                if let Some(value) = integer(registers, src) {
                    values[index] = value;
                } else if matches!(registers.get(usize::from(src)), Some(Value::Float(f)) if !f.inner().is_nan())
                {
                    numbers = true;
                } else {
                    return None;
                }
                inputs |= 1 << index;
                defined |= 1 << index;
            }
        }
        defined |= 1 << slot(op.dst);
        writes |= 1 << slot(op.dst);
        dirty = dirty.max(op.dst);
    }

    let width = ops.len() as u64;
    let mut next = first_checkpoint;
    let mut iterations = 0;
    values[slot(induction.counter)] = induction.start;
    let mut numeric = if numbers {
        let mut frame = values.map(|n| n as f64);
        for reg in low..=high {
            if inputs & (1 << slot(reg)) != 0
                && let Value::Float(value) = &registers[usize::from(reg)]
            {
                frame[slot(reg)] = value.inner();
            }
        }
        Some(frame)
    } else {
        None
    };
    let chain = if numbers && count >= 64 {
        NumberChain::prove(body, inputs & writes)
    } else {
        None
    };
    let fold = if !numbers
        && count >= 64
        && body
            .iter()
            .any(|op| matches!(op.opcode, Op::BitAnd | Op::BitOr | Op::BitXor | Op::Mod))
    {
        IntegerFold::prove(body, induction, &values, inputs & writes, count)
    } else {
        None
    };
    let carried = inputs & writes;
    let can_reduce = !numbers && count >= 64 && fold.is_none();
    let reduction = if can_reduce && carried.is_power_of_two() {
        Reduction::prove(body, induction, &values, carried, count)
    } else {
        None
    };
    let group = if can_reduce && (2..=MAX_REDUCTIONS).contains(&(carried.count_ones() as usize)) {
        Reduction::prove_group(body, induction, &values, carried, count)
    } else {
        None
    };
    let independent =
        can_reduce && carried == 0 && Reduction::independent(body, induction, &values, count);
    let reconstruct = independent || reduction.is_some() || group.is_some() || fold.is_some();
    while iterations < count {
        let stop = count.min(next.div_ceil(width));
        if stop <= iterations {
            return None;
        }
        if let Some(frame) = &mut numeric {
            if let Some(chain) = &chain {
                // Any poll may be the last. Leave its final trip to
                // reconstruct all overwritten slots in the original order.
                chain.advance(frame, induction, stop - 1 - iterations.saturating_sub(1))?;
            } else {
                for _ in iterations..stop {
                    execute_number_body(body, frame)?;
                    frame[slot(induction.counter)] += induction.stride as f64;
                }
            }
        } else if let Some(fold) = &fold {
            // Any poll may be the last one. Retain the seed for the
            // last trip, including when the first poll follows one trip.
            let acc = fold.accumulator;
            values[acc] = fold.operation.advance(
                values[acc],
                induction,
                iterations.saturating_sub(1),
                stop - 1,
            )?;
        } else if !reconstruct {
            for _ in iterations..stop {
                execute_body(body, &mut values)?;
                values[slot(induction.counter)] += induction.stride;
            }
        }
        iterations = stop;
        if iterations == count || cancelled() {
            break;
        }
        // The scalar poll advances from the completed backedge, even
        // when a single iteration crosses multiple checkpoint intervals.
        let ticks = iterations * width;
        let elapsed = (ticks - first_checkpoint).checked_rem(density)?;
        next = ticks.saturating_add(density - elapsed);
    }
    if let Some(frame) = &mut numeric
        && chain.is_some()
    {
        execute_number_body(body, frame)?;
    }
    if reconstruct {
        // Run the final body normally to reconstruct all live temporaries.
        if let Some(reduction) = &reduction {
            let acc = reduction.accumulator;
            values[acc] = reduction.after(values[acc], iterations - 1)?;
        }
        if let Some(proofs) = &group {
            for proof in proofs.iter().flatten() {
                let acc = proof.accumulator;
                values[acc] = proof.after(values[acc], iterations - 1)?;
            }
        }
        values[slot(induction.counter)] =
            induction.start + (iterations as i64 - 1) * induction.stride;
        execute_body(body, &mut values)?;
        values[slot(induction.counter)] += induction.stride;
    }
    // At a test-first header each charged trip starts with a taken jump.
    // Resume at the comparison and leave the final untaken branch to the
    // dispatcher. If the body reuses the condition as a temporary its last
    // write must win, including at a cancellation or budget boundary.
    let exited = !test_first && iterations == induction.until_exit;
    let condition = usize::from(induction.condition);
    if test_first {
        registers[condition] = Value::Bool(induction.jump_on_true);
    }
    for op in body {
        let dst = slot(op.dst);
        registers[usize::from(op.dst)] = match &numeric {
            Some(frame) => js_number_to_value(frame[dst]),
            None => Value::Int(values[dst]),
        };
    }
    if numbers {
        values[slot(induction.counter)] = induction.start + induction.stride * iterations as i64;
    }
    registers[usize::from(induction.counter)] = Value::Int(values[slot(induction.counter)]);
    if !test_first {
        registers[condition] = Value::Bool(induction.jump_on_true != exited);
    }
    #[cfg(test)]
    PUBLISHED_ITERATIONS.with(|trips| trips.set(trips.get() + iterations));
    Some(Batch {
        iterations,
        exited,
        dirty_end: usize::from(dirty) + 1,
        #[cfg(test)]
        number_steps: chain.as_ref().map_or(0, |chain| chain.len),
        #[cfg(test)]
        word_fused: fold
            .as_ref()
            .is_some_and(|f| !matches!(f.operation, FoldOperation::SumResidues { .. })),
        #[cfg(test)]
        reduced: if reconstruct { iterations - 1 } else { 0 },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY_FIRST: Entry = Entry { body: 0, header: 0 };

    fn instruction(opcode: Op, dst: u16, lhs: u16, rhs: u16) -> FastOp {
        FastOp {
            opcode,
            flags: 0,
            dst,
            lhs,
            rhs,
            payload: 0,
        }
    }

    fn sum() -> [FastOp; 4] {
        [
            instruction(Op::Add, 0, 0, 1),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ]
    }

    fn registers() -> [Value; 4] {
        [
            Value::Int(3),
            Value::Int(8),
            Value::Int(100),
            Value::Bool(true),
        ]
    }

    fn advance(regs: &mut [Value], ops: &[FastOp], cap: u64) -> Option<Batch> {
        attempt(regs, ops, BODY_FIRST, cap, u64::MAX, 0, || {
            panic!("unexpected poll")
        })
    }

    #[test]
    fn integer_loop_inlined_prefix_preserves_each_version_of_the_callee_slots() {
        let literal = FastOp {
            payload: 2,
            ..instruction(Op::LoadInt, 49, 0, 0)
        };
        for descending in [false, true] {
            let (start, bound, stride, comparison, update) = if descending {
                (4096, 0, -1, Op::Gt, Op::Dec)
            } else {
                (0, 4096, 1, Op::Lt, Op::Inc)
            };
            let steps = [
                instruction(Op::Move, 48, 1, 0),
                instruction(Op::Move, 49, 1, 0),
                instruction(Op::Mul, 50, 48, 49),
                instruction(Op::Move, 7, 50, 0),
                instruction(Op::Move, 48, 1, 0),
                literal,
                instruction(Op::Add, 50, 48, 49),
                instruction(Op::Move, 8, 50, 0),
                instruction(Op::Mul, 9, 0, 4),
                instruction(Op::Add, 9, 9, 7),
                instruction(Op::Add, 9, 9, 8),
                instruction(Op::Mod, 0, 9, 5),
                instruction(update, 1, 1, 0),
            ];
            let test = [
                instruction(comparison, 3, 1, 2),
                instruction(Op::JumpIf, 0, 3, 0),
            ];
            let entry = Entry {
                body: 0,
                header: steps.len(),
            };
            let registers = [
                Value::Int(4),
                Value::Int(start),
                Value::Int(bound),
                Value::Bool(true),
                Value::Int(19),
                Value::Int(65519),
            ];
            let mut initial = [0_i64; 64];
            initial[..6].copy_from_slice(&[4, start, bound, 0, 19, 65519]);
            let mut expected = 4;
            let mut i = start;
            for cap in 1..=4096 {
                let mut scratch = initial;
                let result =
                    reduce_inlined_prefix(&registers, &steps, test, entry, cap, &mut scratch);
                if cap < 64 {
                    assert_eq!(result, None);
                    assert_eq!(scratch, initial);
                } else {
                    assert_eq!(result, Some(cap - 1));
                    assert_eq!(
                        (scratch[0], scratch[1]),
                        (expected, i),
                        "{cap} {descending}"
                    );
                    assert_eq!(scratch[2..], initial[2..]);
                }
                expected = (expected * 19 + i * i + (i + 2)) % 65519;
                i += stride;
            }
        }
    }

    #[test]
    fn integer_loop_inlined_prefix_declines_unproved_work_without_a_partial_write() {
        let test = [
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let entry = Entry { body: 0, header: 3 };
        let registers = [
            Value::Int(4),
            Value::Int(0),
            Value::Int(4096),
            Value::Bool(true),
            Value::Int(-1),
            Value::Int(MAX_SAFE_INTEGER),
        ];
        let mut initial = [0_i64; 64];
        initial[..6].copy_from_slice(&[4, 0, 4096, 0, -1, MAX_SAFE_INTEGER]);
        for first in [
            instruction(Op::Mul, 48, 1, 4), // Would create negative zero.
            instruction(Op::Add, 48, 1, 5), // Dead overflow after the first trip.
            instruction(Op::Move, 2, 1, 0), // Changes the loop bound.
            instruction(Op::Move, 1, 4, 0), // Second induction write.
            instruction(Op::Add, 4, 4, 1),  // Second recurrence.
            instruction(Op::BitXor, 48, 0, 1),
        ] {
            let steps = [
                first,
                instruction(Op::Add, 0, 0, 1),
                instruction(Op::Inc, 1, 1, 0),
            ];
            let mut scratch = initial;
            assert_eq!(
                reduce_inlined_prefix(&registers, &steps, test, entry, 4096, &mut scratch),
                None
            );
            assert_eq!(scratch, initial);
        }
    }

    #[test]
    fn integer_loop_accepts_invariant_unit_addends_in_both_directions() {
        for (opcode, lhs, rhs, unit, stride) in [
            (Op::Add, 1, 4, 1, 1),
            (Op::Add, 4, 1, 1, 1),
            (Op::Sub, 1, 4, -1, 1),
            (Op::Add, 1, 4, -1, -1),
            (Op::Add, 4, 1, -1, -1),
            (Op::Sub, 1, 4, 1, -1),
        ] {
            let mut ops = sum();
            ops[1] = instruction(opcode, 1, lhs, rhs);
            let start = if stride > 0 { 8 } else { 100 };
            let bound = if stride > 0 { 100 } else { 8 };
            ops[2].opcode = if stride > 0 { Op::Lt } else { Op::Gt };
            for entry in [BODY_FIRST, Entry { body: 0, header: 2 }] {
                for cap in [8, 63, 64, 91, 92, 4096] {
                    let mut regs = [
                        Value::Int(3),
                        Value::Int(start),
                        Value::Int(bound),
                        Value::Undefined,
                        Value::Int(unit),
                    ];
                    let batch =
                        attempt(&mut regs, &ops, entry, cap, u64::MAX, 0, || false).unwrap();
                    let n = cap.min(92);
                    let exit = entry.header == 0 && n == 92;
                    let expected = 3 + (0..n as i64).map(|k| start + k * stride).sum::<i64>();
                    assert_eq!(
                        (batch.iterations, batch.exited, batch.dirty_end),
                        (n, exit, 4)
                    );
                    assert_eq!(
                        regs,
                        [
                            Value::Int(expected),
                            Value::Int(start + n as i64 * stride),
                            Value::Int(bound),
                            Value::Bool(!exit),
                            Value::Int(unit)
                        ]
                    );
                }
            }
        }
    }

    #[test]
    fn integer_loop_never_treats_reassigned_or_nonunit_steps_as_increments() {
        for (lhs, rhs, unit, opcode) in [
            (1, 0, 1, Op::Add),
            (1, 1, 1, Op::Add),
            (1, 3, 1, Op::Add),
            (1, 4, 0, Op::Add),
            (1, 4, 2, Op::Add),
            (4, 1, 1, Op::Sub),
            (1, 4, -1, Op::Add),
            (1, 5, 1, Op::Add),
        ] {
            let mut ops = sum();
            ops[1] = instruction(opcode, 1, lhs, rhs);
            let mut regs = [
                Value::Int(1),
                Value::Int(1),
                Value::Int(32),
                Value::Int(1),
                Value::Int(unit),
            ];
            let initial = regs.clone();
            assert!(advance(&mut regs, &ops, 64).is_none());
            assert_eq!(regs, initial);
        }
    }

    #[test]
    fn integer_loop_preserves_control_polarity_and_exact_resume_point() {
        let mut regs = registers();
        let mut polls = 0;
        let batch = attempt(&mut regs, &sum(), BODY_FIRST, 120, 9, 17, || {
            polls += 1;
            polls == 3
        })
        .unwrap();
        // After the backedges at ticks 12, 28 and 44.
        assert_eq!((polls, batch.iterations, batch.exited), (3, 11, false));
        assert_eq!(batch.dirty_end, 4);
        assert_eq!(regs[0], Value::Int(3 + (8..19).sum::<i64>()));
        assert_eq!(regs[1], Value::Int(19));
        assert_eq!(regs[3], Value::Bool(true));
        let more = advance(&mut regs, &sum(), 120).unwrap();
        assert_eq!((more.iterations, more.exited), (81, true));
        assert_eq!(regs[0], Value::Int(3 + (8..100).sum::<i64>()));
        assert_eq!(regs[1], Value::Int(100));
        assert_eq!(regs[3], Value::Bool(false));

        // Continue while !(low > counter), inclusive and descending.
        let mut down = sum();
        down[1] = instruction(Op::Dec, 1, 1, 0);
        down[2] = instruction(Op::Gt, 3, 2, 1);
        down[3].opcode = Op::JumpIfNot;
        regs[2] = Value::Int(-9);
        let batch = advance(&mut regs, &down, 107).unwrap();
        assert_eq!((batch.iterations, batch.exited), (107, false));
        assert_eq!(regs[1], Value::Int(-7));
        assert_eq!(regs[3], Value::Bool(false));
        regs[2] = Value::Int(-16);
        let batch = advance(&mut regs, &down, 10).unwrap();
        assert_eq!((batch.iterations, batch.exited), (10, true));
        assert_eq!(regs[1], Value::Int(-17));
        assert_eq!(regs[3], Value::Bool(true));
    }

    #[test]
    fn integer_loop_bitwise_projection_at_every_cancelled_prefix() {
        let count = 173_u64;
        for (start, stride, seed, xor, force, mask) in [
            (0, 1, 12345, 99, 0, 4095),
            (-257, 1, 1_i64 << 47, -3, 0x8000_0000, -4),
            (179, -1, -3, 0x1_0000_0001, 0x8800, 0x8000_8001),
            (1, -1, -(1_i64 << 43), -1, 1_i64 << 42, -1),
        ] {
            let (step, test, arithmetic) = if stride > 0 {
                (Op::Inc, Op::Lt, Op::Add)
            } else {
                (Op::Dec, Op::Gt, Op::Sub)
            };
            let ops = [
                instruction(arithmetic, 3, 0, 1),
                instruction(Op::BitXor, 7, 4, 3),
                instruction(Op::BitOr, 8, 7, 5),
                instruction(Op::BitAnd, 0, 6, 8),
                instruction(step, 1, 1, 0),
                instruction(test, 3, 1, 2),
                instruction(Op::JumpIf, 0, 3, 0),
            ];
            let width = ops.len() as u64;
            let entry = Entry {
                body: 0,
                header: ops.len() - 2,
            };
            let bound = start + stride * count as i64;
            let mut expected = seed;
            for stop in 1..=count {
                let i = start + stride * (stop as i64 - 1);
                let sum = if stride > 0 {
                    expected + i
                } else {
                    expected - i
                };
                let mixed = i64::from((sum ^ xor) as i32);
                let forced = i64::from((mixed | force) as i32);
                expected = i64::from((forced & mask) as i32);
                let mut regs = [
                    Value::Int(seed),
                    Value::Int(start),
                    Value::Int(bound),
                    Value::Bool(true),
                    Value::Int(xor),
                    Value::Int(force),
                    Value::Int(mask),
                    Value::Undefined,
                    Value::Undefined,
                ];
                let mut polls = 0;
                let batch = attempt(&mut regs, &ops, entry, count, width, width, || {
                    polls += 1;
                    polls == stop
                })
                .unwrap();
                assert!(batch.word_fused);
                assert_eq!(
                    (batch.iterations, batch.exited, batch.dirty_end),
                    (stop, false, 9)
                );
                assert_eq!(polls, stop.min(count - 1));
                assert_eq!(
                    regs,
                    [
                        Value::Int(expected),
                        Value::Int(i + stride),
                        Value::Int(bound),
                        Value::Int(sum),
                        Value::Int(xor),
                        Value::Int(force),
                        Value::Int(mask),
                        Value::Int(mixed),
                        Value::Int(forced),
                    ]
                );
            }
        }
    }

    #[test]
    fn integer_loop_bitwise_projection_requires_exact_arithmetic_and_invariants() {
        let mut ops = [
            instruction(Op::Add, 3, 1, 0),
            instruction(Op::BitXor, 0, 3, 4),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let mut regs = [
            Value::Int(MAX_SAFE_INTEGER),
            Value::Int(1),
            Value::Int(100),
            Value::Undefined,
            Value::Int(0x8000_0000),
        ];
        let initial = regs.clone();
        assert!(advance(&mut regs, &ops, 100).is_none());
        assert_eq!(regs, initial);

        for varying in [0, 1, 3] {
            ops[1].rhs = varying;
            let mut regs = initial.clone();
            regs[0] = Value::Int(13);
            let batch = advance(&mut regs, &ops, 100).unwrap();
            assert!(!batch.word_fused);
            let mut x = 13_i64;
            for i in 1..100 {
                let sum = x + i;
                let rhs = if varying == 0 {
                    x
                } else if varying == 1 {
                    i
                } else {
                    sum
                };
                x = i64::from((sum ^ rhs) as i32);
            }
            assert_eq!(regs[0], Value::Int(x));
            assert_eq!(regs[3], Value::Bool(false));
        }
    }

    #[test]
    fn integer_loop_copied_xor_and_residue_preserve_each_partial_trip() {
        let count = 129_u64;
        // Cross zero, a u32 wrap and the high end of the safe integer
        // range. Copy both live-ins and keep a pre-operation version.
        for (start, stride, operand, mask, seed, xor) in [
            (-71_i64, 1_i64, 0x8000_0055_i64, -513_i64, -3_i64, true),
            ((1_i64 << 32) + 77, -1, -3, 0xffff, 1 << 43, true),
            (MAX_SAFE_INTEGER - 140, 1, 0, -1, 123, true),
            (0, 1, 13, 0, -200, false),
            (251, -1, -23, 0, 15, false),
            (MAX_SAFE_INTEGER - 140, 1, 101, 0, 37, false),
            (129, -1, MAX_SAFE_INTEGER, 0, -20, false),
        ] {
            let bound = start + stride * count as i64;
            let mut ops = vec![
                instruction(Op::Move, 6, 0, 0),
                instruction(Op::Move, 7, 1, 1),
                instruction(Op::Move, 8, 6, 6),
            ];
            if xor {
                ops.extend([
                    instruction(Op::BitXor, 6, 7, 6),
                    instruction(Op::BitOr, 7, 4, 6),
                    instruction(Op::BitAnd, 6, 7, 5),
                    instruction(Op::BitXor, 6, 6, 4),
                ]);
            } else {
                ops.extend([
                    instruction(Op::Mod, 7, 7, 4),
                    if stride > 0 {
                        instruction(Op::Add, 6, 7, 6)
                    } else {
                        instruction(Op::Sub, 6, 6, 7)
                    },
                ]);
            }
            ops.extend([
                instruction(Op::Move, 0, 6, 6),
                instruction(if stride > 0 { Op::Inc } else { Op::Dec }, 1, 1, 0),
                instruction(if stride > 0 { Op::Lt } else { Op::Gt }, 3, 1, 2),
                instruction(Op::JumpIf, 0, 3, 0),
            ]);
            let width = ops.len() as u64;
            let mut prior = seed;
            for stop in 1..=count {
                let i = start + stride * (stop as i64 - 1);
                let (tmp, output) = if xor {
                    let forced = (prior as i32 ^ i as i32) | operand as i32;
                    (
                        i64::from(forced),
                        i64::from((forced & mask as i32) ^ operand as i32),
                    )
                } else {
                    (i % operand, prior + stride * (i % operand))
                };
                let mut regs = [
                    Value::Int(seed),
                    Value::Int(start),
                    Value::Int(bound),
                    Value::Bool(true),
                    Value::Int(operand),
                    Value::Int(mask),
                    Value::Undefined,
                    Value::Undefined,
                    Value::Undefined,
                ];
                let mut single = regs.clone();
                let mut polls = 0;
                let result = attempt(&mut regs, &ops, BODY_FIRST, count, width, width, || {
                    polls += 1;
                    polls == stop
                })
                .unwrap();
                assert_eq!(polls, stop.min(count - 1));
                assert_eq!(
                    (result.iterations, result.reduced, result.word_fused),
                    (stop, stop - 1, xor)
                );
                assert_eq!((result.dirty_end, result.exited), (9, stop == count));
                assert_eq!(
                    regs,
                    [
                        Value::Int(output),
                        Value::Int(i + stride),
                        Value::Int(bound),
                        Value::Bool(stop != count),
                        Value::Int(operand),
                        Value::Int(mask),
                        Value::Int(output),
                        Value::Int(tmp),
                        Value::Int(prior),
                    ]
                );
                let batched = attempt(
                    &mut single,
                    &ops,
                    BODY_FIRST,
                    count,
                    width * stop,
                    width,
                    || true,
                )
                .unwrap();
                assert_eq!((batched.iterations, batched.reduced), (stop, stop - 1));
                assert_eq!(single, regs, "single poll at {stop}, start {start}");
                prior = output;
            }
        }
    }

    #[test]
    fn integer_loop_copied_operands_reject_invalid_trajectory_or_stale_version() {
        let mut ops = [
            instruction(Op::Move, 5, 0, 0),
            instruction(Op::Mod, 6, 1, 4),
            instruction(Op::Add, 5, 5, 6),
            instruction(Op::Move, 0, 5, 5),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        for (start, divisor, seed) in [
            (-20, 7, 0),                    // -0
            (32, 0, 16),                    // NaN
            (5, 64, MAX_SAFE_INTEGER - 21), // late rounding
        ] {
            let mut regs = [
                Value::Int(seed),
                Value::Int(start),
                Value::Int(start + 129),
                Value::Bool(true),
                Value::Int(divisor),
                Value::Undefined,
                Value::Undefined,
            ];
            let initial = regs.clone();
            assert!(advance(&mut regs, &ops, 129).is_none());
            assert_eq!(regs, initial);
        }
        // The last copy deliberately bypasses the mask. Only the XOR
        // survives the backedge, but the mask still writes scratch.
        ops[1] = instruction(Op::BitXor, 6, 1, 5);
        ops[2] = instruction(Op::BitAnd, 5, 6, 4);
        ops[3] = instruction(Op::Move, 0, 6, 6);
        let mut regs = [
            Value::Int(519),
            Value::Int(0),
            Value::Int(129),
            Value::Bool(true),
            Value::Int(31),
            Value::Undefined,
            Value::Undefined,
        ];
        let result = advance(&mut regs, &ops, 129).unwrap();
        assert_eq!(result.reduced, 0);
        let expected = (0..129).fold(519, |a, b| a ^ b);
        assert_eq!(regs[0], Value::Int(expected));
        assert_eq!(regs[5], Value::Int(expected & 31));
        assert_eq!(regs[6], Value::Int(expected));
    }

    #[test]
    fn integer_loop_exact_reduction_matches_each_prefix_and_rebuilds_scratch() {
        for (start, stride, count, seed, modulus) in [
            (0, 1, 64_u64, 13, 1),
            (100, -1, 99, 12345, 37),
            (173, 1, 211, 0, 97),
            (89237, -1, 4096, 4893, 1048583),
            (45000000, 1, 4096, 0, 900719925),
        ] {
            let end = start + stride * count as i64;
            let mut regs = [
                Value::Int(seed),
                Value::Int(start),
                Value::Int(end),
                Value::Bool(true),
                Value::Int(11),
                Value::Undefined,
                Value::Undefined,
                Value::Int(modulus),
            ];
            let (step, test) = if stride > 0 {
                (Op::Inc, Op::Lt)
            } else {
                (Op::Dec, Op::Gt)
            };
            let ops = [
                instruction(Op::Mul, 5, 1, 1),
                instruction(Op::Add, 5, 5, 4),
                instruction(Op::Add, 6, 5, 0),
                instruction(Op::Mod, 0, 6, 7),
                instruction(step, 1, 1, 0),
                instruction(test, 3, 1, 2),
                instruction(Op::JumpIf, 0, 3, 0),
            ];
            let induction =
                Induction::recognize(&regs, &ops[..4], ops[4], ops[5], ops[6], BODY_FIRST).unwrap();
            let mut values = [0; WINDOW];
            values[..8].copy_from_slice(&[seed, start, end, 0, 11, 0, 0, modulus]);
            let proof = Reduction::prove(&ops[..4], induction, &values, 1, count).unwrap();
            let mut expected = seed;
            let (mut delta, mut total) = (0, 0);
            assert_eq!(proof.after(seed, 0), Some(seed));
            for k in 0..count {
                let i = start + stride * k as i64;
                delta = i * i + 11;
                total = expected + delta;
                expected = total % modulus;
                assert_eq!(proof.after(seed, k + 1), Some(expected), "k={k}");
            }
            let batch = advance(&mut regs, &ops, count).unwrap();
            assert_eq!(
                (batch.iterations, batch.exited, batch.dirty_end),
                (count, true, 7)
            );
            assert_eq!(regs[0], Value::Int(expected));
            assert_eq!(regs[1], Value::Int(end));
            assert_eq!(regs[3], Value::Bool(false));
            assert_eq!(regs[5], Value::Int(delta));
            assert_eq!(regs[6], Value::Int(total));
            assert_eq!(regs[7], Value::Int(modulus));
        }
    }

    #[test]
    fn integer_loop_scaled_reduction_matches_every_prefix_and_cancelled_scratch() {
        let count = 4096_u64;
        // The divisor need not be prime or coprime to either the multiplier
        // or its predecessor. Descending squares have a negative first difference.
        for (start, stride, factor, seed, modulus) in [
            (0, 1, 83, 7, 777037),
            (4100, -1, 21, 1000000, 140),
            (5102, -1, 65537, 2, 1),
            (0, 1, 1000003, 73, 4000000000),
            (90000000, -1, 2, 1, 1000),
        ] {
            let end = start + stride * count as i64;
            let (step, test) = if stride > 0 {
                (Op::Inc, Op::Lt)
            } else {
                (Op::Dec, Op::Gt)
            };
            let ops = [
                instruction(Op::Mul, 5, 1, 1),
                instruction(Op::Mul, 6, 4, 0),
                instruction(Op::Add, 6, 6, 5),
                instruction(Op::Mod, 0, 6, 7),
                instruction(step, 1, 1, 0),
                instruction(test, 3, 1, 2),
                instruction(Op::JumpIf, 0, 3, 0),
            ];
            let mut values = [0; WINDOW];
            values[..8].copy_from_slice(&[seed, start, end, 0, factor, 0, 0, modulus]);
            let mut regs = values[..8]
                .iter()
                .copied()
                .map(Value::Int)
                .collect::<Vec<_>>();
            let induction =
                Induction::recognize(&regs, &ops[..4], ops[4], ops[5], ops[6], BODY_FIRST).unwrap();
            let proof = Reduction::prove(&ops[..4], induction, &values, 1, count).unwrap();
            assert_eq!(proof.factor, factor);
            assert_eq!(proof.after(seed, 0), Some(seed));
            let mut expected = seed;
            for k in 0..count {
                let i = start + stride * k as i64;
                let full = expected * factor + i * i;
                expected = full % modulus;
                assert_eq!(proof.after(seed, k + 1), Some(expected), "k={k}");
                if k == 136 {
                    let tick = (k + 1) * ops.len() as u64 - 1;
                    let batch =
                        attempt(&mut regs, &ops, BODY_FIRST, count, tick, 41, || true).unwrap();
                    assert_eq!((batch.iterations, batch.exited), (k + 1, false));
                    assert_eq!(regs[0], Value::Int(expected));
                    assert_eq!(regs[1], Value::Int(i + stride));
                    assert_eq!(regs[3], Value::Bool(true));
                    assert_eq!(regs[5], Value::Int(i * i));
                    assert_eq!(regs[6], Value::Int(full));
                }
            }
            let batch = advance(&mut regs, &ops, count).unwrap();
            assert_eq!(batch.iterations, count - 137);
            assert!(batch.exited);
            assert_eq!(regs[0], Value::Int(expected));
            assert_eq!(regs[1], Value::Int(end));
        }
    }

    #[test]
    fn integer_loop_interleaved_reductions_restore_every_slot_at_each_exit() {
        // The two recurrences share i*i. The second sum overwrites the
        // first sum's temporary after that value has been consumed.
        let ops = [
            instruction(Op::Mul, 5, 1, 1),
            instruction(Op::Mul, 6, 4, 8),
            instruction(Op::Add, 3, 0, 5),
            instruction(Op::Add, 6, 6, 5),
            instruction(Op::Mod, 0, 3, 7),
            instruction(Op::Add, 3, 6, 1),
            instruction(Op::Mod, 4, 3, 9),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let initial = [7, 0, 256, 0, 11, 0, 0, 143, 17, 510];
        let (mut a, mut b) = (7, 11);
        for i in 0..256 {
            let square = i * i;
            let intermediate = b * 17 + square;
            a = (a + square) % 143;
            b = (intermediate + i) % 510;
            let mut regs = initial.map(Value::Int);
            let steps = (i + 1) as u64;
            let tick = steps * ops.len() as u64 - 1;
            let batch = attempt(&mut regs, &ops, BODY_FIRST, 4096, tick, 41, || true).unwrap();
            assert_eq!(batch.iterations, steps);
            assert_eq!(batch.reduced, steps - 1);
            assert_eq!(batch.exited, i == 255);
            let mut expected =
                [a, i + 1, 256, 0, b, square, intermediate, 143, 17, 510].map(Value::Int);
            expected[3] = Value::Bool(i != 255);
            assert_eq!(regs, expected);
        }
    }

    #[test]
    fn integer_loop_descending_reductions_bound_the_group_and_wrap_slots() {
        for width in 2..=5_u16 {
            let mut regs = vec![Value::Int(1); 40];
            regs[31] = Value::Int(128);
            regs[32] = Value::Int(0);
            let mut ops = Vec::new();
            for reg in 33..33 + width {
                ops.push(instruction(Op::Add, reg, reg, 31));
            }
            ops.extend([
                instruction(Op::Dec, 31, 31, 0),
                instruction(Op::Gt, 39, 31, 32),
                instruction(Op::JumpIf, 0, 39, 0),
            ]);
            let batch = advance(&mut regs, &ops, 128).unwrap();
            assert!(batch.exited);
            assert_eq!(batch.reduced, if width <= 4 { 127 } else { 0 });
            assert_eq!(regs[31], Value::Int(0));
            assert_eq!(regs[39], Value::Bool(false));
            for value in &regs[33..33 + usize::from(width)] {
                assert_eq!(*value, Value::Int(1 + 128 * 129 / 2));
            }
        }
    }

    #[test]
    fn integer_loop_rejects_cross_iteration_dependencies_and_unproved_writes() {
        let mut ops = [
            instruction(Op::Add, 0, 0, 1),
            instruction(Op::Add, 4, 4, 0),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let initial = [3, 0, 128, 0, 7, MAX_SAFE_INTEGER, 2, 0];
        for backwards in [false, true] {
            if backwards {
                ops.swap(0, 1);
            }
            let mut regs = initial.map(Value::Int);
            let batch = advance(&mut regs, &ops, 128).unwrap();
            assert_eq!(batch.reduced, 0);
            let (mut a, mut b) = (3, 7);
            for i in 0..128 {
                b += if backwards { a } else { a + i };
                a += i;
            }
            assert_eq!(regs[0], Value::Int(a));
            assert_eq!(regs[4], Value::Int(b));
        }
        let mut body = vec![
            instruction(Op::Mul, 7, 5, 6),
            instruction(Op::Add, 0, 0, 1),
            instruction(Op::Add, 4, 4, 1),
        ];
        body.extend_from_slice(&ops[2..]);
        let mut regs = initial.map(Value::Int);
        let before = regs.clone();
        assert!(advance(&mut regs, &body, 128).is_none());
        assert_eq!(regs, before);
        regs[5] = Value::Int(3);
        let batch = advance(&mut regs, &body, 128).unwrap();
        assert_eq!(batch.reduced, 0);
        assert_eq!(regs[7], Value::Int(6));
    }

    #[test]
    fn integer_loop_scaled_reduction_requires_an_exact_nonnegative_trajectory() {
        let ops = [
            instruction(Op::Mul, 3, 0, 4),
            instruction(Op::Add, 3, 3, 1),
            instruction(Op::Mod, 0, 3, 5),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let induction =
            Induction::recognize(&registers(), &ops[..3], ops[3], ops[4], ops[5], BODY_FIRST)
                .unwrap();
        for (seed, factor, modulus) in [
            (-1, 7, 73),
            (9, -1, 73),
            (9, 0, 73),
            (9, 4, 0),
            (9, 4, -1),
            (1, 3, MAX_SAFE_INTEGER),
            (MAX_SAFE_INTEGER / 2, 2, 19),
        ] {
            let mut values = [0; WINDOW];
            values[..6].copy_from_slice(&[seed, 8, 100, 0, factor, modulus]);
            assert!(Reduction::prove(&ops[..3], induction, &values, 1, 92).is_none());
        }
        let mut regs = registers().to_vec();
        regs[0] = Value::Int(MAX_SAFE_INTEGER / 2);
        regs.extend([Value::Int(2), Value::Int(19)]);
        let original = regs.clone();
        assert!(advance(&mut regs, &ops, 92).is_none());
        assert_eq!(regs, original);
        let mut values = [0; WINDOW];
        values[..6].copy_from_slice(&[3, 8, 100, 0, 7, 73]);
        let mut unbounded = ops;
        unbounded[1].dst = 0;
        assert!(Reduction::prove(&unbounded[..2], induction, &values, 1, 92).is_none());
    }

    #[test]
    fn integer_loop_condition_first_stops_before_the_last_test_and_keeps_body_scratch() {
        let entry = Entry {
            body: 7,
            header: 11,
        };
        let mut ops = [
            instruction(Op::Mul, 3, 1, 1),
            instruction(Op::Add, 3, 0, 3),
            instruction(Op::Mod, 0, 3, 4),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        ops[5].payload = entry.body as u64;
        for bound in [7, 8, 15, 16, 71, 72, 131, 4104, 4105] {
            let mut initial = registers().to_vec();
            initial[2] = Value::Int(bound);
            initial.push(Value::Int(977));
            for cap in [8, 63, 64, 67, 110, 4096] {
                let mut regs = initial.clone();
                let batch = attempt(&mut regs, &ops, entry, cap, u64::MAX, 0, || false);
                let n = (bound - 8).min(cap as i64);
                if n < MIN_BATCH as i64 {
                    assert!(batch.is_none());
                    assert_eq!(regs, initial);
                    continue;
                }
                let batch = batch.unwrap();
                assert_eq!((batch.iterations, batch.exited), (n as u64, false));
                let mut expected = 3;
                let mut temp = 0;
                for i in 8..8 + n {
                    temp = expected + i * i;
                    expected = temp % 977;
                }
                assert_eq!(regs[0], Value::Int(expected));
                assert_eq!(regs[1], Value::Int(8 + n));
                assert_eq!(regs[2], Value::Int(bound));
                assert_eq!(regs[3], Value::Int(temp));
                assert_eq!(regs[4], Value::Int(977));
            }
        }
    }

    #[test]
    fn integer_loop_condition_first_only_accepts_the_comparison_entry_and_exact_jump() {
        let mut ops = sum();
        ops[2] = instruction(Op::Gte, 3, 1, 2);
        ops[3].opcode = Op::JumpIfNot;
        let entry = Entry { body: 0, header: 2 };
        let mut regs = registers();
        let batch = attempt(&mut regs, &ops, entry, 100, 31, 31, || true).unwrap();
        assert_eq!((batch.iterations, batch.exited), (8, false));
        assert_eq!(regs[0], Value::Int(3 + (8..16).sum::<i64>()));
        assert_eq!(regs[1], Value::Int(16));
        assert_eq!(regs[3], Value::Bool(false));
        for header in [1, 3, 4, usize::MAX] {
            let mut regs = registers();
            let wrong = Entry { header, ..entry };
            assert!(attempt(&mut regs, &ops, wrong, 100, 31, 31, || false).is_none());
            assert_eq!(regs, registers());
        }
        ops[3].payload = 1;
        let mut regs = registers();
        assert!(attempt(&mut regs, &ops, entry, 100, 31, 31, || false).is_none());
        assert_eq!(regs, registers());
    }

    #[test]
    fn integer_loop_polls_only_at_completed_backedges_even_at_high_density() {
        for (first, density) in [(1, 1), (2, 3), (3, 7), (4, 4), (12, 17), (300, 11)] {
            for cancel_at in [1, 2, 11, 30, 95] {
                let mut regs = registers();
                let mut polls = 0;
                let batch = attempt(&mut regs, &sum(), BODY_FIRST, 4096, first, density, || {
                    polls += 1;
                    polls == cancel_at
                })
                .unwrap();
                let (mut i, mut total, mut expected_polls, mut next) = (8, 3, 0, first);
                while i < 100 {
                    total += i;
                    i += 1;
                    let ticks = 4 * (i - 8) as u64;
                    if i < 100 && ticks >= next {
                        expected_polls += 1;
                        if expected_polls == cancel_at {
                            break;
                        }
                        while next <= ticks {
                            next += density;
                        }
                    }
                }
                assert_eq!(polls, expected_polls);
                assert_eq!(batch.iterations, (i - 8) as u64);
                assert_eq!(batch.exited, i == 100);
                assert_eq!(regs[0], Value::Int(total));
                assert_eq!(regs[1], Value::Int(i));
                assert_eq!(regs[3], Value::Bool(i != 100));
            }
        }
    }

    #[test]
    fn integer_loop_rejects_transient_overflow_even_when_the_final_sum_fits() {
        let ops = [
            instruction(Op::Add, 3, 0, 1),
            instruction(Op::Sub, 0, 3, 1),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let mut regs = registers();
        regs[0] = Value::Int(MAX_SAFE_INTEGER - 98);
        let before = regs.clone();
        assert!(advance(&mut regs, &ops, 4096).is_none());
        assert_eq!(regs, before);
        regs[0] = Value::Int(MAX_SAFE_INTEGER - 99);
        assert!(advance(&mut regs, &ops, 4096).unwrap().exited);
        assert_eq!(regs[0], Value::Int(MAX_SAFE_INTEGER - 99));
    }

    #[test]
    fn integer_loop_chain_reuses_the_condition_and_reduces_multiple_live_values() {
        let mut regs = vec![Value::Undefined; 41];
        regs[33] = Value::Int(-3);
        regs[34] = Value::Int(7);
        regs[35] = Value::Int(2);
        regs[36] = Value::Int(171);
        regs[37] = Value::Int(107);
        regs[38] = Value::Int(3);
        regs[39] = Value::Bool(true);
        let ops = [
            instruction(Op::Mul, 39, 35, 38),
            instruction(Op::Add, 39, 39, 33),
            instruction(Op::Mod, 33, 39, 37),
            instruction(Op::BitXor, 34, 33, 34),
            instruction(Op::Inc, 35, 35, 0),
            instruction(Op::Lte, 39, 35, 36),
            instruction(Op::JumpIf, 0, 39, 0),
        ];
        let batch = advance(&mut regs, &ops, 500).unwrap();
        assert_eq!(
            (batch.iterations, batch.exited, batch.dirty_end),
            (170, true, 40)
        );
        let (mut value, mut bits) = (-3, 7);
        for i in 2..=171 {
            value = (value + i * 3) % 107;
            bits ^= value;
        }
        assert_eq!(regs[33], Value::Int(value));
        assert_eq!(regs[34], Value::Int(bits));
        assert_eq!(regs[35], Value::Int(172));
        assert_eq!(regs[39], Value::Bool(false));
        assert_eq!(regs[40], Value::Undefined);
    }

    #[test]
    fn integer_loop_number_body_matches_every_poll_and_final_scratch_bit() {
        let ops = [
            instruction(Op::Mul, 3, 1, 4),
            instruction(Op::Div, 3, 3, 5),
            instruction(Op::Add, 0, 0, 3),
            instruction(Op::Mul, 6, 0, 7),
            instruction(Op::Sub, 0, 6, 8),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let initial = [
            js_number_to_value(-0.25),
            Value::Int(-13),
            Value::Int(115),
            Value::Undefined,
            js_number_to_value(0.0625),
            js_number_to_value(11.25),
            Value::Undefined,
            js_number_to_value(0.9997),
            js_number_to_value(0.0001),
        ];
        for entry in [BODY_FIRST, Entry { body: 0, header: 6 }] {
            let mut accumulator = -0.25;
            for n in 1..=128u64 {
                let i = -13 + n as i64 - 1;
                let quotient = (i as f64 * 0.0625) / 11.25;
                let product = (accumulator + quotient) * 0.9997;
                accumulator = product - 0.0001;
                let mut registers = initial.clone();
                let mut polls = 0;
                let batch = attempt(&mut registers, &ops, entry, 4096, 1, 8, || {
                    polls += 1;
                    polls == n
                })
                .unwrap();
                let exited = n == 128 && entry.header == 0;
                assert_eq!(batch.number_steps, 5);
                assert_eq!(
                    (batch.iterations, batch.exited, batch.dirty_end),
                    (n, exited, 7)
                );
                assert_eq!(polls, n.min(127));
                let mut expected = initial.clone();
                expected[0] = js_number_to_value(accumulator);
                expected[1] = Value::Int(i + 1);
                expected[3] = if entry.header == 0 {
                    Value::Bool(!exited)
                } else {
                    js_number_to_value(quotient)
                };
                expected[6] = js_number_to_value(product);
                assert_eq!(registers, expected, "prefix {n}");
            }
        }
    }

    #[test]
    fn integer_loop_number_chain_preserves_operand_order_versions_and_every_exit() {
        for operation in [Op::Add, Op::Sub, Op::Mul, Op::Div, Op::Mod] {
            for reversed in [false, true] {
                let (lhs, rhs) = if reversed { (7, 6) } else { (6, 7) };
                let ops = [
                    instruction(Op::Move, 6, 1, 1),
                    instruction(Op::Mul, 6, 6, 4),
                    instruction(Op::Add, 6, 6, 5),
                    instruction(Op::Move, 7, 0, 0),
                    instruction(operation, 7, lhs, rhs),
                    instruction(Op::Move, 8, 7, 7),
                    instruction(Op::Add, 0, 8, 9),
                    instruction(Op::Dec, 1, 1, 0),
                    instruction(Op::Gt, 3, 1, 2),
                    instruction(Op::JumpIf, 0, 3, 0),
                ];
                let mut reference = [0.0; WINDOW];
                reference[0] = 0.25;
                reference[1] = 92.0;
                reference[4] = 0.25;
                reference[5] = 3.625;
                reference[9] = 0.75;
                let initial = reference.map(js_number_to_value);
                for n in 1..=92 {
                    execute_number_body(&ops[..7], &mut reference).unwrap();
                    reference[1] -= 1.0;
                    let mut expected = reference.map(js_number_to_value);
                    expected[3] = Value::Bool(n < 92);
                    let mut frame = initial.clone();
                    let mut polls = 0;
                    let result = attempt(&mut frame, &ops, BODY_FIRST, 92, 1, 10, || {
                        polls += 1;
                        polls == n
                    })
                    .unwrap();
                    assert_eq!((result.number_steps, result.iterations), (4, n));
                    assert_eq!(frame, expected, "{operation:?}, reversed={reversed}, n={n}");
                }
            }
        }
    }

    #[test]
    fn integer_loop_number_chain_matches_scalar_groups_and_tails_bit_for_bit() {
        let induction = Induction {
            counter: 1,
            bound: 2,
            condition: 3,
            jump_on_true: true,
            stride: -1,
            start: 63,
            until_exit: 64,
        };
        for len in 1..=MAX_BODY {
            let mut body = Vec::new();
            for i in 0..len {
                let (op, lhs, rhs) = match i % 8 {
                    0 => (Op::Add, 0, 1),
                    1 => (Op::Mul, 0, 4),
                    2 => (Op::Sub, 5, 0),
                    3 => (Op::Div, 0, 6),
                    4 => (Op::Mod, 0, 7),
                    5 => (Op::Sub, 0, 5),
                    6 => (Op::Div, 6, 0),
                    _ => (Op::Mod, 7, 0),
                };
                body.push(instruction(op, 0, lhs, rhs));
            }
            // Copies can make the original body longer than the chain.
            while body.len() < 3 {
                body.push(instruction(Op::Move, 0, 0, 0));
            }
            let chain = NumberChain::prove(&body, 1).unwrap();
            assert_eq!(chain.len, len);
            let mut reference = [0.0; WINDOW];
            reference[..8].copy_from_slice(&[-0.0, 63.0, -1.0, 0.0, 0.25, 100.125, 3.75, 4.5]);
            let initial = reference;
            for n in 1..=64 {
                execute_number_body(&body, &mut reference).unwrap();
                reference[1] -= 1.0;
                let mut actual = initial;
                chain.advance(&mut actual, induction, n).unwrap();
                assert_eq!(
                    actual.map(f64::to_bits),
                    reference.map(f64::to_bits),
                    "{len} steps, {n} trips"
                );
            }
        }
    }

    #[test]
    fn integer_loop_number_chain_never_publishes_a_prefix_with_nan() {
        let ops = [
            instruction(Op::Sub, 6, 1, 4),
            instruction(Op::Div, 6, 5, 6),
            instruction(Op::Add, 0, 0, 6),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let mut frame = registers().to_vec();
        frame.extend([Value::Int(69), Value::Int(0), Value::Undefined]);
        let original = frame.clone();
        assert!(NumberChain::prove(&ops[..3], 1).is_some());
        assert!(advance(&mut frame, &ops, 92).is_none());
        assert_eq!(frame, original);
        let batch = attempt(&mut frame, &ops, BODY_FIRST, 92, 61 * 6, 6, || true).unwrap();
        assert_eq!((batch.iterations, batch.number_steps), (61, 3));
        assert_eq!(frame[0], Value::Int(3));
        assert_eq!(frame[1], Value::Int(69));
        assert!(matches!(&frame[6], Value::Float(zero)
            if zero.inner().to_bits() == (-0.0f64).to_bits()));
    }

    #[test]
    fn integer_loop_copies_preserve_number_tags_or_leave_the_frame_untouched() {
        let mut ops = sum();
        ops[0] = instruction(Op::Move, 0, 4, 4);
        for value in [-0.0, 0.125, f64::INFINITY, f64::NEG_INFINITY] {
            let mut regs = registers().to_vec();
            regs.push(js_number_to_value(value));
            let batch = advance(&mut regs, &ops, 64).unwrap();
            assert_eq!(batch.iterations, 64);
            let Value::Float(actual) = &regs[0] else {
                panic!("lost float tag for {value:?}");
            };
            assert_eq!(actual.inner().to_bits(), value.to_bits());
        }
        for value in [0.0, 2.0, f64::NAN] {
            let mut regs = registers().to_vec();
            regs.push(Value::Float(super::super::Float64::new(value)));
            let initial = regs.clone();
            assert!(advance(&mut regs, &ops, 64).is_none());
            assert_eq!(regs, initial);
        }
    }

    #[test]
    fn integer_loop_number_body_preserves_signed_zero_infinity_and_exact_results() {
        for (opcode, a, b, expected) in [
            (Op::Div, 1.0, -0.0, f64::NEG_INFINITY),
            (Op::Div, 7.0, 2.0, 3.5),
            (Op::Mul, -0.0, 4.0, -0.0),
            (Op::Mul, f64::MAX, 2.0, f64::INFINITY),
            (Op::Mod, -7.5, 2.5, -0.0),
            (Op::Sub, 0.5, 0.5, 0.0),
            (Op::Add, 0.25, 1.75, 2.0),
            (
                Op::Add,
                0.5,
                MAX_SAFE_INTEGER as f64,
                9_007_199_254_740_992.0,
            ),
        ] {
            let mut ops = sum();
            ops[0] = instruction(opcode, 0, 4, 5);
            let mut regs = registers().to_vec();
            regs.extend([js_number_to_value(a), js_number_to_value(b)]);
            let batch = advance(&mut regs, &ops, 64).unwrap();
            assert_eq!(batch.iterations, 64);
            assert_eq!(regs[0], js_number_to_value(expected));
            if let Value::Float(value) = &regs[0] {
                assert_eq!(value.inner().to_bits(), expected.to_bits());
            }
        }
    }

    #[test]
    fn integer_loop_number_body_deoptimizes_before_publishing_even_overwritten_nan() {
        let ops = [
            instruction(Op::Sub, 5, 1, 4),
            instruction(Op::Div, 0, 5, 5),
            instruction(Op::Add, 0, 1, 4),
            instruction(Op::Inc, 1, 1, 0),
            instruction(Op::Lt, 3, 1, 2),
            instruction(Op::JumpIf, 0, 3, 0),
        ];
        let mut regs = registers().to_vec();
        regs.extend([Value::Int(69), Value::Undefined]);
        let initial = regs.clone();
        assert!(advance(&mut regs, &ops, 64).is_none());
        assert_eq!(regs, initial);
        for input in [
            Value::str("3.5"),
            js_number_to_value(f64::NAN),
            Value::Int(MAX_SAFE_INTEGER + 1),
        ] {
            regs[4] = input;
            let before = regs.clone();
            assert!(advance(&mut regs, &ops, 32).is_none());
            assert_eq!(regs, before);
        }
        let mut mixed = ops;
        mixed[2].opcode = Op::BitXor;
        let mut regs = initial.clone();
        // The zero divisor occurs on trip 62. A shorter prefix can now
        // execute through XOR, but even an overwritten NaN must decline.
        assert!(advance(&mut regs, &mixed, 64).is_none());
        assert_eq!(regs, initial);
        assert_eq!(advance(&mut regs, &mixed, 32).unwrap().iterations, 32);
        assert_eq!(regs[0], Value::Int(39 ^ 69));
        assert_eq!(regs[1], Value::Int(40));
        assert_eq!(regs[5], Value::Int(-30));
        // An unsupported result type still refuses the original prefix.
        mixed[2].opcode = Op::StrictEq;
        let mut regs = initial.clone();
        assert!(advance(&mut regs, &mixed, 32).is_none());
        assert_eq!(regs, initial);
    }

    #[test]
    fn integer_loop_number_body_matches_js_bitwise_at_every_prefix() {
        for opcode in [
            Op::BitAnd,
            Op::BitOr,
            Op::BitXor,
            Op::Shl,
            Op::Shr,
            Op::Ushr,
        ] {
            let ops = [
                instruction(Op::Add, 5, 1, 4),
                instruction(Op::Div, 6, 1, 7),
                instruction(opcode, 0, 5, 6),
                instruction(Op::Inc, 1, 1, 0),
                instruction(Op::Lt, 3, 1, 2),
                instruction(Op::JumpIf, 0, 3, 0),
            ];
            for offset in [
                -0.75,
                -4_294_967_296.5,
                3_000_000_000.25,
                1e22,
                f64::INFINITY,
            ] {
                for n in MIN_BATCH..=92 {
                    let mut regs = registers().to_vec();
                    regs.extend([
                        js_number_to_value(offset),
                        Value::Undefined,
                        Value::Undefined,
                        Value::Int(-2),
                    ]);
                    let batch = advance(&mut regs, &ops, n).unwrap();
                    let last = (7 + n) as f64;
                    let a = InterpreterCore::js_to_int32(last + offset);
                    let b = InterpreterCore::js_to_int32(last / -2.0);
                    let shift = (b as u32) & 31;
                    let expected = match opcode {
                        Op::BitAnd => i64::from(a & b),
                        Op::BitOr => i64::from(a | b),
                        Op::BitXor => i64::from(a ^ b),
                        Op::Shl => i64::from(a << shift),
                        Op::Shr => i64::from(a >> shift),
                        Op::Ushr => i64::from((a as u32) >> shift),
                        _ => unreachable!(),
                    };
                    assert_eq!(batch.iterations, n);
                    assert_eq!(batch.exited, n == 92);
                    assert_eq!(regs[0], Value::Int(expected));
                    assert_eq!(regs[1], Value::Int(8 + n as i64));
                    assert_eq!(regs[3], Value::Bool(n < 92));
                    assert_eq!(regs[5], js_number_to_value(last + offset));
                    assert_eq!(regs[6], js_number_to_value(last / -2.0));
                }
            }
        }
    }

    #[test]
    fn integer_loop_late_numeric_deoptimization_never_publishes_partial_work() {
        for (opcode, initial, start, end) in [
            (Op::Add, MAX_SAFE_INTEGER - 100, 1, 100),
            (Op::Sub, MIN_SAFE_INTEGER + 150, 6, 200),
            (Op::Mul, 12, 1, 50),
            (Op::Mul, 0, -4, 20),
            (Op::Mod, 5, -12, 8),
            (Op::Mod, -10, -13, 11),
            (Op::Add, 0, MAX_SAFE_INTEGER - 9, MAX_SAFE_INTEGER),
        ] {
            let mut ops = sum();
            ops[0].opcode = opcode;
            let mut regs = [
                Value::Int(initial),
                Value::Int(start),
                Value::Int(end),
                Value::Bool(true),
            ];
            let previous = regs.clone();
            assert!(advance(&mut regs, &ops, 200).is_none());
            assert_eq!(regs, previous);
        }
        let mut ops = sum();
        ops[2].opcode = Op::Lte;
        let mut regs = registers();
        regs[1] = Value::Int(MAX_SAFE_INTEGER - 32);
        regs[2] = Value::Int(MAX_SAFE_INTEGER);
        assert!(advance(&mut regs, &ops, 100).is_none());
    }

    #[test]
    fn integer_loop_rejects_nonlocal_dataflow_and_noninteger_values() {
        for replacement in [
            instruction(Op::Add, 0, 3, 1),
            instruction(Op::Add, 2, 0, 1),
            instruction(Op::Sub, 1, 1, 0),
            instruction(Op::Add, 0, 0, 7),
            instruction(Op::Call, 0, 0, 1),
            instruction(Op::JumpIf, 0, 0, 1),
        ] {
            let mut ops = sum();
            ops[0] = replacement;
            let mut regs = registers();
            assert!(advance(&mut regs, &ops, 100).is_none());
            assert_eq!(regs, registers());
        }
        for input in [Value::Bool(false), Value::str("1"), Value::Undefined] {
            let mut regs = registers();
            regs[0] = input;
            let previous = regs.clone();
            assert!(advance(&mut regs, &sum(), 100).is_none());
            assert_eq!(regs, previous);
        }
        assert!(advance(&mut registers(), &[], 100).is_none());
        assert!(advance(&mut registers(), &sum(), MIN_BATCH - 1).is_none());
        let mut regs = registers().to_vec();
        regs.resize(34, Value::Int(13));
        let mut ops = sum();
        ops[0].rhs = 33;
        assert!(advance(&mut regs, &ops, 100).is_none());
    }
}
