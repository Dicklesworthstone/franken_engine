//! A register-only loop with acyclic branches inside one compact quantum.
//! Decode backwards so each edge already knows where its chain of jumps
//! lands and how many ticks that path costs. A comparison and its consumer
//! form one step. The Boolean still occupies its own register until replaced.
//!
//! Only the actually taken path defines registers. On a type miss, numeric
//! widening or cancellation, discard the scratch file and resume at the
//! original comparison with every observable counter unchanged.

use super::{FastOp, FastOpcode as Op, InterpreterCore, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, Value};

const SLOTS: usize = u64::BITS as usize;
pub(super) const MAX_BODY: usize = 32;
const MIN_TRIPS: u64 = 8;

#[derive(Clone, Copy, Default)]
struct Edge {
    next: u8,
    cost: u8,
}

impl Edge {
    fn after(self, cost: u8) -> Self {
        Self {
            cost: self.cost + cost,
            ..self
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Step {
    inputs: u64,
    no: Edge,
    yes: Edge,
}

pub(super) struct Batch {
    pub(super) iterations: u64,
    pub(super) ticks: u64,
    pub(super) writes: u64,
    pub(super) dirty_end: usize,
}

#[inline]
fn slot(index: u16) -> usize {
    // All three operands were range checked before executing the plan.
    usize::from(index) & (SLOTS - 1)
}

#[inline(always)]
fn compare(op: Op, a: i64, b: i64) -> Option<bool> {
    Some(match op {
        Op::Lt => a < b,
        Op::Lte => a <= b,
        Op::Gt => a > b,
        Op::Gte => a >= b,
        Op::Eq | Op::StrictEq => a == b,
        Op::NotEq | Op::StrictNotEq => a != b,
        _ => return None,
    })
}

struct Plan {
    steps: [Step; MAX_BODY],
    start: Edge,
    condition: FastOp,
    jump_on_true: bool,
    integers: u64,
    values: [i64; SLOTS],
    written: u64,
    ticks: u64,
    writes: u64,
}

impl Plan {
    fn prepare(registers: &[Value], ops: &[FastOp], lo: usize) -> Option<Self> {
        let [body @ .., condition, jump] = ops else {
            return None;
        };
        let (condition, jump) = (*condition, *jump);
        if body.len() > MAX_BODY
            || !matches!(jump.opcode, Op::JumpIf | Op::JumpIfNot)
            || jump.lhs != condition.dst
            || jump.payload != lo as u64
            || !matches!(condition.opcode, Op::Lt | Op::Lte | Op::Gt | Op::Gte)
            || !body
                .iter()
                .any(|op| matches!(op.opcode, Op::JumpIf | Op::JumpIfNot))
        {
            return None;
        }
        let limit = registers.len().min(SLOTS);
        let valid = |op: FastOp| {
            usize::from(op.dst.max(op.lhs).max(op.rhs)) < limit
                && InterpreterCore::static_register_value(&registers[usize::from(op.dst)])
        };
        if !valid(condition) {
            return None;
        }
        let mut steps = [Step::default(); MAX_BODY];
        // Unset entries forbid jumps into the middle of a fused pair,
        // outside the body, or backwards to another loop.
        let mut entry = [None; MAX_BODY + 1];
        let mut i = body.len();
        entry[i] = Some(Edge {
            next: i as u8,
            cost: 0,
        });
        while i != 0 {
            let suffix = entry[i]?;
            i -= 1;
            let mut op = body[i];
            let step = if matches!(op.opcode, Op::Jump | Op::JumpIf | Op::JumpIfNot) {
                let target = usize::try_from(op.payload).ok()?.checked_sub(lo)?;
                let edge = (*entry.get(target)?)?;
                if op.opcode == Op::Jump {
                    entry[i] = Some(edge.after(1));
                    continue;
                }
                let branch = op;
                i = i.checked_sub(1)?;
                op = body[i];
                if !valid(op) || op.dst != branch.lhs || compare(op.opcode, 0, 0).is_none() {
                    return None;
                }
                let (yes, no) = if branch.opcode == Op::JumpIf {
                    (edge, suffix)
                } else {
                    (suffix, edge)
                };
                Step {
                    inputs: (1 << op.lhs) | (1 << op.rhs),
                    yes: yes.after(2),
                    no: no.after(2),
                }
            } else {
                if !valid(op) {
                    return None;
                }
                Step {
                    inputs: op.integer_inputs()?,
                    no: suffix.after(1),
                    yes: Edge::default(),
                }
            };
            steps[i] = step;
            entry[i] = Some(Edge {
                next: i as u8,
                cost: 0,
            });
        }
        let mut values = [0; SLOTS];
        let mut integers = 0;
        for (i, value) in registers[..limit].iter().enumerate() {
            if let Value::Int(n) = value
                && (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(n)
            {
                integers |= 1 << i;
                values[i] = *n;
            }
        }
        Some(Self {
            steps,
            start: entry[0]?,
            condition,
            jump_on_true: jump.opcode == Op::JumpIf,
            integers,
            values,
            written: 0,
            ticks: 0,
            writes: 0,
        })
    }

    #[inline]
    fn run(&mut self, body: &[FastOp], limit: u64) -> Option<u64> {
        let condition = self.condition;
        let inputs = (1_u64 << condition.lhs) | (1 << condition.rhs);
        let output = 1_u64 << condition.dst;
        let mut trips = 0;
        while trips < limit {
            if self.integers & inputs != inputs {
                return None;
            }
            if compare(
                condition.opcode,
                self.values[slot(condition.lhs)],
                self.values[slot(condition.rhs)],
            )? != self.jump_on_true
            {
                // Leave the final failing test to ordinary dispatch.
                break;
            }
            self.values[slot(condition.dst)] = i64::from(self.jump_on_true);
            self.integers &= !output;
            self.written |= output;
            self.writes += 1;
            self.ticks += 2 + u64::from(self.start.cost);
            let mut ip = usize::from(self.start.next);
            while ip < body.len() {
                let step = self.steps[ip];
                if self.integers & step.inputs != step.inputs {
                    return None;
                }
                let op = body[ip];
                let a = self.values[slot(op.lhs)];
                let b = self.values[slot(op.rhs)];
                let dst = slot(op.dst);
                let bit = 1_u64 << dst;
                let edge = if step.yes.cost == 0 {
                    self.values[dst] = op.integer_result(a, b)?;
                    self.integers |= bit;
                    step.no
                } else {
                    let result = compare(op.opcode, a, b)?;
                    self.values[dst] = i64::from(result);
                    self.integers &= !bit;
                    if result { step.yes } else { step.no }
                };
                self.written |= bit;
                self.writes += 1;
                self.ticks += u64::from(edge.cost);
                ip = usize::from(edge.next);
            }
            trips += 1;
        }
        Some(trips)
    }
}

/// The caller bounds complete trips by the verified worst path, remaining
/// instruction budget, GC eligibility, and distance to the promotion event.
pub(super) fn attempt(
    registers: &mut [Value],
    ops: &[FastOp],
    lo: usize,
    cap: u64,
    mut next_poll: u64,
    density: u64,
    mut cancelled: impl FnMut() -> bool,
) -> Option<Batch> {
    if cap < MIN_TRIPS {
        return None;
    }
    let mut plan = Plan::prepare(registers, ops, lo)?;
    let body = &ops[..ops.len() - 2];
    let mut iterations = 0;
    while iterations < cap {
        // Use the entire SCC width as a conservative bound on a trip. A
        // checkpoint in the middle of a trip is observed at its next header,
        // exactly where the compact dispatch loop polls.
        let before_poll = next_poll.saturating_sub(plan.ticks);
        let chunk = (before_poll / ops.len() as u64)
            .max(1)
            .min(cap - iterations);
        let completed = plan.run(body, chunk)?;
        iterations += completed;
        if plan.ticks >= next_poll {
            if cancelled() {
                return None;
            }
            next_poll = next_poll.saturating_add(density);
        }
        if completed < chunk {
            break;
        }
    }
    if iterations < MIN_TRIPS || cancelled() {
        return None;
    }
    let dirty_end = (u64::BITS - plan.written.leading_zeros()) as usize;
    while plan.written != 0 {
        let i = plan.written.trailing_zeros() as usize;
        plan.written &= plan.written - 1;
        registers[i] = if plan.integers & (1 << i) == 0 {
            Value::Bool(plan.values[i] != 0)
        } else {
            Value::Int(plan.values[i])
        };
    }
    Some(Batch {
        iterations,
        ticks: plan.ticks,
        writes: plan.writes,
        dirty_end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // At IP 20, add the even indices and subtract the odd ones. The same
    // temporary holds a number and two different booleans in every trip.
    const LOOP: [FastOp; 9] = [
        FastOp::new(Op::BitAnd, 0, 4, 1, 2, 0),
        FastOp::new(Op::StrictNotEq, 0, 4, 4, 0, 0),
        FastOp::new(Op::JumpIf, 0, 0, 4, 0, 25),
        FastOp::new(Op::Add, 0, 3, 3, 1, 0),
        FastOp::new(Op::Jump, 0, 0, 0, 0, 26),
        FastOp::new(Op::Sub, 0, 3, 3, 1, 0),
        FastOp::new(Op::Inc, 0, 1, 1, 0, 0),
        FastOp::new(Op::Lt, 0, 4, 1, 5, 0),
        FastOp::new(Op::JumpIf, 0, 0, 4, 0, 20),
    ];

    fn registers() -> [Value; 6] {
        [0, 0, 1, 0, 0, 128].map(Value::Int)
    }

    #[test]
    fn branch_loop_tracks_only_taken_edges_and_polls_at_real_ticks() {
        for cap in [8, 9, 17, 127, 128, 130] {
            let mut values = registers();
            let mut polls = 0;
            let batch = attempt(&mut values, &LOOP, 20, cap, 3, 19, || {
                polls += 1;
                false
            })
            .unwrap();
            let n = cap.min(128);
            assert_eq!(batch.iterations, n);
            assert_eq!(batch.writes, 5 * n);
            assert_eq!(batch.ticks, 8 * n.div_ceil(2) + 7 * (n / 2));
            assert_eq!(batch.dirty_end, 5);
            assert_eq!(polls, 2 + (batch.ticks - 3) / 19);
            let sum = (0..n as i64).map(|i| if i % 2 == 0 { i } else { -i }).sum();
            assert_eq!(
                values,
                [
                    Value::Int(0),
                    Value::Int(n as i64),
                    Value::Int(1),
                    Value::Int(sum),
                    Value::Bool((n - 1) % 2 != 0),
                    Value::Int(128)
                ]
            );
        }
    }

    #[test]
    fn branch_loop_failures_leave_the_original_file_untouched() {
        for fail_at in [1, 2, 17, 50] {
            let mut values = registers();
            let mut polls = 0;
            assert!(
                attempt(&mut values, &LOOP, 20, 128, 3, 19, || {
                    polls += 1;
                    polls == fail_at
                })
                .is_none()
            );
            assert_eq!(polls, fail_at);
            assert_eq!(values, registers());
        }
        let mut values = registers();
        values[3] = Value::Int(MAX_SAFE_INTEGER - 8);
        let initial = values.clone();
        assert!(attempt(&mut values, &LOOP, 20, 128, 3, 19, || false).is_none());
        assert_eq!(values, initial);
        for (site, bad) in [
            (2, FastOp::new(Op::JumpIf, 0, 0, 4, 0, 20)), // another backedge
            (2, FastOp::new(Op::JumpIf, 0, 0, 4, 0, 28)), // mid-pair target
            (2, FastOp::new(Op::JumpIf, 0, 0, 4, 0, 40)), // side exit
            (3, FastOp::new(Op::Add, 0, 3, 3, 4, 0)),     // Boolean operand
            (5, FastOp::new(Op::Sub, 0, 64, 3, 1, 0)),
            (5, FastOp::new(Op::Sub, 0, 3, 3, 6, 0)),
            (5, FastOp::new(Op::GetProperty, 0, 3, 3, 1, 0)),
            (5, FastOp::new(Op::Mod, 0, 3, 3, 0, 0)), // zero divisor
        ] {
            let mut ops = LOOP;
            ops[site] = bad;
            let mut values = registers();
            assert!(
                attempt(&mut values, &ops, 20, 128, 3, 19, || false).is_none(),
                "{bad:?}"
            );
            assert_eq!(values, registers());
        }
    }
}
