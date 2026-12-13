//! Integer-only counted loops inside an already admitted Tier-I quantum.
//!
//! The induction variable moves by one, the bound is invariant, and the
//! straight-line body has no observable effects except register writes. The
//! arithmetic still runs in source order. Only the repeated control transfers
//! and the boxing of intermediate values are eliminated. Until publication
//! every change lives on the stack, so a failed guard resumes at the original
//! header with the original registers and accounting.

use super::compact_fast_paths::{FastOp, FastOpcode as Op};
use super::{InterpreterCore, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, Value};

const WINDOW: usize = 32;
const MAX_BODY: usize = 8;
const MIN_BATCH: u64 = 8;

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
        header: usize,
    ) -> Option<Self> {
        let counter = update.dst;
        let condition = compare.dst;
        if update.lhs != counter || jump.lhs != condition || jump.payload != header as u64 {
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
        // even at opposite ends of the safe integer range. The test follows
        // the update, so the current iteration always executes.
        let distance = (end - start) * stride + i64::from(inclusive ^ !jump_on_true);
        Some(Self {
            counter,
            bound,
            condition,
            jump_on_true,
            stride,
            start,
            until_exit: distance.max(1) as u64,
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

/// `limit` is bounded by the quantum budget and the distance to the next
/// promotion event. Poll only at the same completed backedges as Tier I.
#[inline(never)]
pub(super) fn attempt(
    registers: &mut [Value],
    ops: &[FastOp],
    header: usize,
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
    let induction = Induction::recognize(registers, *update, *compare, *jump, header)?;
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
                defined |= 1 << index;
            }
        }
        defined |= 1 << slot(op.dst);
        dirty = dirty.max(op.dst);
    }

    let width = ops.len() as u64;
    let mut next = first_checkpoint;
    let mut iterations = 0;
    values[slot(induction.counter)] = induction.start;
    while iterations < count {
        let stop = count.min(next.div_ceil(width));
        if stop <= iterations {
            return None;
        }
        for _ in iterations..stop {
            for op in body {
                values[slot(op.dst)] =
                    binary(op.opcode, values[slot(op.lhs)], values[slot(op.rhs)])?;
            }
            values[slot(induction.counter)] += induction.stride;
        }
        iterations = stop;
        if iterations == count || cancelled() {
            break;
        }
        next = next.saturating_add(density);
    }
    let exited = iterations == induction.until_exit;
    for op in body {
        registers[usize::from(op.dst)] = Value::Int(values[slot(op.dst)]);
    }
    registers[usize::from(induction.counter)] = Value::Int(values[slot(induction.counter)]);
    registers[usize::from(induction.condition)] = Value::Bool(induction.jump_on_true != exited);
    Some(Batch {
        iterations,
        exited,
        dirty_end: usize::from(dirty) + 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        attempt(regs, ops, 0, cap, u64::MAX, 0, || panic!("unexpected poll"))
    }

    #[test]
    fn integer_loop_preserves_control_polarity_and_exact_resume_point() {
        let mut regs = registers();
        let mut polls = 0;
        let batch = attempt(&mut regs, &sum(), 0, 120, 9, 17, || {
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
