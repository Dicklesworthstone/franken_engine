//! Integer-only counted loops inside an already admitted Tier-I quantum.
//!
//! The induction variable moves by one, the bound is invariant, and the
//! straight-line body has no observable effects except register writes. The
//! arithmetic runs in source order unless every intermediate of an additive
//! integer recurrence has an exact range and degree proof. Until publication
//! every change lives on the stack, so a failed guard resumes at the original
//! header with the original registers and accounting.

use super::compact_fast_paths::{FastOp, FastOpcode as Op};
use super::{InterpreterCore, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, Value};

const WINDOW: usize = 32;
const MAX_BODY: usize = 8;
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
        update: FastOp,
        compare: FastOp,
        jump: FastOp,
        entry: Entry,
    ) -> Option<Self> {
        let counter = update.dst;
        let condition = compare.dst;
        if update.lhs != counter || jump.lhs != condition || jump.payload != entry.body as u64 {
            return None;
        }
        let ascending = match update.opcode {
            Op::Inc => true,
            Op::Dec => false,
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

// All inputs are exact JS integers. The sum and difference therefore fit
// i64, but the product may overflow. A result that would change the Value
// tag (including negative zero) must be evaluated by the ordinary interpreter.
#[inline(always)]
fn binary(op: Op, a: i64, b: i64) -> Option<i64> {
    let value = match op {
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

// Abstract value C + P(k) or P(k), where C is the incoming accumulator
// and k starts at zero at this header. Bound the polynomial part separately
// so the proof can check every partial sum, including overwritten registers.
#[derive(Clone, Copy)]
struct Term {
    carry: bool,
    degree: u8,
    low: i64,
    high: i64,
}

impl Term {
    fn constant(value: i64) -> Self {
        Self {
            carry: false,
            degree: 0,
            low: value,
            high: value,
        }
    }

    fn combine(self, op: Op, rhs: Self) -> Option<Self> {
        let degree = self.degree.max(rhs.degree);
        let (low, high, degree) = match op {
            Op::Add if !(self.carry && rhs.carry) => {
                (self.low + rhs.low, self.high + rhs.high, degree)
            }
            Op::Sub if !rhs.carry => (self.low - rhs.high, self.high - rhs.low, degree),
            Op::Mul if !self.carry && !rhs.carry && self.degree + rhs.degree <= 2 => {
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
                    *products.iter().min()?,
                    *products.iter().max()?,
                    self.degree + rhs.degree,
                )
            }
            _ => return None,
        };
        (low >= MIN_SAFE_INTEGER && high <= MAX_SAFE_INTEGER).then_some(Self {
            carry: self.carry || rhs.carry,
            degree,
            low,
            high,
        })
    }
}

struct Reduction {
    accumulator: usize,
    samples: [i64; 3],
    modulus: Option<i64>,
}

impl Reduction {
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
        let end = induction.start + (count as i64 - 1) * induction.stride;
        let mut terms = values.map(Term::constant);
        terms[counter] = Term {
            carry: false,
            degree: 1,
            low: induction.start.min(end),
            high: induction.start.max(end),
        };
        terms[accumulator] = Term {
            carry: true,
            ..Term::constant(0)
        };
        let (arithmetic, result) = if last.opcode == Op::Mod {
            (prefix, slot(last.lhs))
        } else {
            (body, accumulator)
        };
        let (mut least, mut most) = (0, 0);
        for op in arithmetic {
            let term = terms[slot(op.lhs)].combine(op.opcode, terms[slot(op.rhs)])?;
            if term.carry {
                least = least.min(term.low);
                most = most.max(term.high);
            }
            terms[slot(op.dst)] = term;
        }
        let delta = terms[result];
        if !delta.carry {
            return None;
        }
        let initial = values[accumulator];
        let (min_carry, max_carry, modulus) = if last.opcode == Op::Mod {
            let divisor = terms[slot(last.rhs)];
            if initial < 0
                || delta.low < 0
                || divisor.carry
                || divisor.low <= 0
                || divisor.low != divisor.high
            {
                return None;
            }
            (0, initial.max(divisor.high - 1), Some(divisor.high))
        } else {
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
            samples,
            modulus,
        })
    }

    fn after(&self, seed: i64, steps: u64) -> Option<i64> {
        if steps == 0 {
            return Some(seed);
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
    let induction = Induction::recognize(registers, *update, *compare, *jump, entry)?;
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
    for op in body {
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
        for src in [op.lhs, op.rhs] {
            let index = slot(src);
            if defined & (1 << index) == 0 {
                // Every taken jump leaves a Boolean in this slot. A body
                // can reuse it as scratch only if it writes before reading.
                if src == induction.condition {
                    return None;
                }
                values[index] = integer(registers, src)?;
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
    let reduction = if count >= 64 {
        Reduction::prove(body, induction, &values, inputs & writes, count)
    } else {
        None
    };
    while iterations < count {
        let stop = count.min(next.div_ceil(width));
        if stop <= iterations {
            return None;
        }
        if reduction.is_none() {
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
    if let Some(reduction) = reduction {
        // Run the final body normally to reconstruct all live temporaries.
        let acc = reduction.accumulator;
        values[acc] = reduction.after(values[acc], iterations - 1)?;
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
        registers[usize::from(op.dst)] = Value::Int(values[slot(op.dst)]);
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
                Induction::recognize(&regs, ops[4], ops[5], ops[6], BODY_FIRST).unwrap();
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
