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

// A cold exit (including a throw) can leave holes in an otherwise simple
// numeric loop. Project only the path that returns to the header. Each
// surviving instruction retains its real IC site; the skipped control
// instructions still cost ticks, and every temporary still costs a write.
pub(super) struct GuardedPath {
    pub body: usize,
    pub sites: [usize; MAX_BODY],
    code: [FastOp; MAX_BODY],
    len: usize,
    pub omitted_ticks: u64,
    pub omitted_writes: u64,
    pub result: Option<u16>,
    exit: Option<CounterExit>,
}

struct CounterExit {
    equal: i64,
    period: Option<(i64, bool)>,
}

impl CounterExit {
    fn before(&self, start: i64, stride: i64) -> Option<u64> {
        if let Some((period, remainder)) = self.period {
            // A mask gives the Euclidean residue even for negative i.
            // JS remainder does not. Stop at zero when walking backwards.
            if remainder && start < 0 {
                return None;
            }
            let mut n = ((self.equal - start.rem_euclid(period)) * stride).rem_euclid(period);
            if remainder && stride < 0 {
                n = n.min(start + 1);
            }
            Some(n as u64)
        } else {
            // Both are safe JS integers, so the difference fits i64.
            Some(u64::try_from((self.equal - start) * stride).unwrap_or(u64::MAX))
        }
    }
}

impl GuardedPath {
    pub fn ops(&self) -> &[FastOp] {
        &self.code[..self.len]
    }

    fn push(&mut self, ip: usize, op: FastOp) -> Option<()> {
        *self.code.get_mut(self.len)? = op;
        self.sites[self.len] = ip;
        self.len += 1;
        Some(())
    }

    pub fn prepare(
        core: &InterpreterCore,
        program: &super::CompactTier1Program,
        tag: u32,
    ) -> Option<Self> {
        let ops = program.fast_ops_slice();
        let membership = program.fast_loop_scc_ids_slice();
        let header = core.ip;
        let &[test, compare, back] = ops.get(header..header.checked_add(3)?)? else {
            return None;
        };
        let body = usize::try_from(back.payload).ok()?;
        if test.opcode != Op::LoadName
            || !matches!(back.opcode, Op::JumpIf | Op::JumpIfNot)
            || !(1..=4 * MAX_BODY).contains(&header.checked_sub(body)?)
            || tag == 0
            || membership.get(header..header + 3)? != [tag; 3]
        {
            return None;
        }
        let invariant = |r: u16| {
            let i = usize::from(r);
            if i >= core.register_width
                || i >= core.config.max_registers as usize
                || ops[body..=header + 1].iter().any(|op| op.dst == r)
            {
                return None;
            }
            match core
                .registers
                .value
                .get(core.register_base.checked_add(i)?)?
            {
                Value::Int(x) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(x) => Some(*x),
                _ => None,
            }
        };
        let mut path = Self {
            body,
            sites: [0; MAX_BODY],
            code: [FastOp::BASELINE; MAX_BODY],
            len: 0,
            omitted_ticks: 0,
            omitted_writes: 0,
            result: None,
            exit: None,
        };
        let mut depth = 0usize;
        let mut ip = body;
        while ip < header {
            if membership.get(ip) != Some(&tag) {
                return None;
            }
            let op = ops[ip];
            match op.opcode {
                // There is no exceptional edge inside a successfully
                // projected integer prefix. Unbalanced paths, finally
                // handlers and the first failing trip all remain scalar.
                Op::BeginTry if op.flags == 0 => depth += 1,
                Op::EndTry => depth = depth.checked_sub(1)?,
                Op::Jump => {
                    let target = usize::try_from(op.payload).ok()?;
                    if target <= ip || target > header {
                        return None;
                    }
                    path.omitted_ticks += 1;
                    ip = target;
                    continue;
                }
                Op::Eq | Op::NotEq | Op::StrictEq | Op::StrictNotEq if path.exit.is_none() => {
                    // The guard is the first computation of the trip. Keep
                    // its counter load (and witness) in the projected code.
                    let (load, filter) = match *path.ops() {
                        [load] => (load, None),
                        [load, filter] if filter.dst == load.dst && filter.lhs == load.dst => {
                            (load, Some(filter))
                        }
                        _ => return None,
                    };
                    let branch = ops[ip + 1];
                    let target = usize::try_from(branch.payload).ok()?;
                    if load.opcode != Op::LoadName
                        || load.payload != test.payload
                        || op.lhs != load.dst
                        || op.dst != load.dst
                        || membership.get(ip + 1) != Some(&tag)
                        || !matches!(branch.opcode, Op::JumpIf | Op::JumpIfNot)
                        || branch.lhs != op.dst
                        || (branch.opcode == Op::JumpIf)
                            != matches!(op.opcode, Op::NotEq | Op::StrictNotEq)
                        || target <= ip + 1
                        || target >= header
                        // No read may observe the elided Boolean.
                        || ops[target].opcode != Op::LoadName
                        || ops[target].dst != op.dst
                    {
                        return None;
                    }
                    let equal = invariant(op.rhs)?;
                    let period = if let Some(filter) = filter {
                        let operand = invariant(filter.rhs)?;
                        let p = match filter.opcode {
                            Op::BitAnd
                                if (0..=i64::from(i32::MAX)).contains(&operand)
                                    && (operand + 1).count_ones() == 1 =>
                            {
                                operand + 1
                            }
                            Op::Mod if operand > 0 => operand,
                            _ => return None,
                        };
                        if !(0..p).contains(&equal) {
                            return None;
                        }
                        path.len -= 1;
                        path.omitted_ticks += 1;
                        path.omitted_writes += 1;
                        Some((p, filter.opcode == Op::Mod))
                    } else {
                        None
                    };
                    path.exit = Some(CounterExit { equal, period });
                    path.omitted_ticks += 2;
                    path.omitted_writes += 1;
                    ip = target;
                    continue;
                }
                Op::LoadName
                | Op::PutName
                | Op::Move
                | Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Mod
                | Op::BitAnd
                | Op::BitOr
                | Op::BitXor
                | Op::Shl
                | Op::Shr
                | Op::Ushr
                | Op::Inc
                | Op::Dec => {
                    path.push(ip, op)?;
                    ip += 1;
                    continue;
                }
                _ => return None,
            }
            path.omitted_ticks += 1;
            ip += 1;
        }
        if depth != 0 {
            return None;
        }
        // A statement completion value may copy the updated counter
        // after PutName. It must not be a carried input anywhere.
        if let [prior @ .., store, copy] = path.ops()
            && copy.opcode == Op::Move
            && store.opcode == Op::PutName
            && copy.lhs == store.lhs
        {
            let dst = copy.dst;
            if prior.iter().chain([&compare]).any(|op| match op.opcode {
                Op::LoadName => false,
                Op::Move | Op::PutName | Op::Inc | Op::Dec => op.lhs == dst,
                _ => op.lhs == dst || op.rhs == dst,
            }) || dst == copy.lhs
                || dst == test.dst
            {
                return None;
            }
            path.result = Some(dst);
            path.len -= 1;
            path.omitted_ticks += 1;
            path.omitted_writes += 1;
        }
        path.push(header, test)?;
        path.push(header + 1, compare)?;
        path.push(header + 2, back)?;
        Some(path)
    }

    pub fn cap(&self, registers: &[Value], projected: &[FastOp], limit: u64) -> Option<u64> {
        let Some(exit) = &self.exit else {
            return Some(limit);
        };
        let (stride, count) =
            super::super::integer_loop::projected_range(registers, projected, self.body, limit)?;
        let update = projected.get(projected.len().checked_sub(3)?)?;
        let Value::Int(start) = registers.get(usize::from(update.dst))? else {
            return None;
        };
        Some(count.min(exit.before(*start, stride)?))
    }
}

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
    #[cfg(test)]
    pub(super) reduced: u64,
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

/// One side of a branch adds `bias + slope * counter` to an accumulator.
/// A direct edge to the induction update leaves the accumulator untouched.
struct Arm {
    bias: i64,
    slope: i64,
    ticks: u64,
    writes: u64,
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

    /// Collapse complete repetitions of a counter-dependent diamond. Follow
    /// the decoded edges, including any intervening jumps, and charge each
    /// side its own ticks and writes. Keep the final trip for `run` so every
    /// scratch register, including a reused Boolean, has its exact last value.
    #[inline(never)]
    fn periodic_prefix(&mut self, body: &[FastOp], limit: u64, max_period: u64) -> Option<u64> {
        let project_ip = usize::from(self.start.next);
        let project = *body.get(project_ip)?;
        if !matches!(project.opcode, Op::Mod | Op::BitAnd) {
            return None;
        }
        let test_ip = usize::from(self.steps[project_ip].no.next);
        let test = *body.get(test_ip)?;
        let branch = self.steps[test_ip];
        if branch.yes.cost == 0 {
            return None;
        }
        let update = *body.last()?;
        let join = body.len() - 1;
        let counter = update.dst;
        let stride = match update.opcode {
            Op::Inc if update.lhs == counter => 1,
            Op::Dec if update.lhs == counter => -1,
            _ => return None,
        };
        let arm_ip = [branch.yes.next, branch.no.next]
            .into_iter()
            .map(usize::from)
            .find(|&ip| ip != join)?;
        let acc = body.get(arm_ip)?.dst;
        let carried = (1_u64 << counter) | (1 << acc);
        let temporary = (1_u64 << self.condition.dst) | (1 << project.dst) | (1 << test.dst);
        if acc == counter || temporary & carried != 0 || self.integers & carried != carried {
            return None;
        }
        let invariant = |r: u16| {
            let bit = 1_u64 << r;
            (self.integers & bit != 0 && (temporary | carried) & bit == 0)
                .then(|| self.values[slot(r)])
        };
        let other = |op: FastOp, reg: u16| {
            if op.lhs == reg {
                invariant(op.rhs)
            } else if op.rhs == reg {
                invariant(op.lhs)
            } else {
                None
            }
        };
        let bound = other(self.condition, counter)?;
        let threshold = other(test, project.dst)?;
        let divisor = other(project, counter)?;
        let period = match project.opcode {
            Op::Mod if project.lhs == counter => u64::try_from(divisor).ok()?,
            // Even a sparse mask repeats at the next power of two.
            Op::BitAnd => (u64::from(divisor as u32) + 1).next_power_of_two(),
            _ => return None,
        };
        if period == 0 || period > max_period.min(limit / 2) || !(64..=4096).contains(&limit) {
            return None;
        }
        let arm = |edge: Edge| {
            let ip = usize::from(edge.next);
            let mut arm = Arm {
                bias: 0,
                slope: 0,
                ticks: u64::from(edge.cost),
                writes: 0,
            };
            if ip == join {
                return Some(arm);
            }
            let op = *body.get(ip)?;
            let next = self.steps[ip].no;
            if op.dst != acc || usize::from(next.next) != join {
                return None;
            }
            match op.opcode {
                Op::Inc if op.lhs == acc => arm.bias = 1,
                Op::Dec if op.lhs == acc => arm.bias = -1,
                Op::Add | Op::Sub => {
                    let term = if op.lhs == acc {
                        op.rhs
                    } else if op.opcode == Op::Add && op.rhs == acc {
                        op.lhs
                    } else {
                        return None;
                    };
                    let sign = if op.opcode == Op::Add { 1 } else { -1 };
                    if term == counter {
                        arm.slope = sign;
                    } else {
                        arm.bias = sign * invariant(term)?;
                    }
                }
                _ => return None,
            }
            arm.ticks += u64::from(next.cost);
            arm.writes = 1;
            Some(arm)
        };
        let yes = arm(branch.yes)?;
        let no = arm(branch.no)?;
        let test_value = |op: FastOp, reg: u16, value, constant| {
            if op.lhs == reg {
                compare(op.opcode, value, constant)
            } else {
                compare(op.opcode, constant, value)
            }
        };
        let skip = limit - 1;
        let first = self.values[slot(counter)];
        let last = first + stride * skip as i64;
        // A relational guard with a stable bound is monotone. Reject negative
        // remainders (including -0) and any possible transient widening.
        if first.min(last) < 0
            || last > MAX_SAFE_INTEGER
            || test_value(self.condition, counter, first, bound)? != self.jump_on_true
            || test_value(self.condition, counter, last, bound)? != self.jump_on_true
        {
            return None;
        }
        let peak = |arm: &Arm| arm.bias.abs() + arm.slope.abs() * first.max(last);
        let seed = self.values[slot(acc)];
        if peak(&yes).max(peak(&no)).checked_mul(skip as i64)? > MAX_SAFE_INTEGER - seed.abs() {
            return None;
        }
        let mut sum = seed;
        let mut ticks = 0;
        let mut writes = 0;
        for offset in 0..period {
            let start = first + stride * offset as i64;
            let residue = project.integer_result(start, divisor)?;
            let side = if test_value(test, project.dst, residue, threshold)? {
                &yes
            } else {
                &no
            };
            let visits = (skip - offset).div_ceil(period);
            let end = start + stride * ((visits - 1) * period) as i64;
            // The peak bound also bounds twice every partial sum inside i64.
            sum += side.bias * visits as i64 + side.slope * (start + end) * visits as i64 / 2;
            ticks += side.ticks * visits;
            writes += side.writes * visits;
        }
        self.values[slot(counter)] = last;
        self.values[slot(acc)] = sum;
        if writes != 0 {
            self.written |= 1_u64 << acc;
        }
        self.writes += 4 * skip + writes;
        let common =
            2 + self.start.cost + self.steps[project_ip].no.cost + self.steps[join].no.cost;
        self.ticks += u64::from(common) * skip + ticks;
        Some(skip)
    }

    #[inline]
    fn run(&mut self, body: &[FastOp], limit: u64) -> Option<u64> {
        self.run_traced(body, limit, |_| {})
    }

    fn publish(&mut self, registers: &mut [Value]) {
        while self.written != 0 {
            let i = self.written.trailing_zeros() as usize;
            self.written &= self.written - 1;
            registers[i] = if self.integers & (1 << i) == 0 {
                Value::Bool(self.values[i] != 0)
            } else {
                Value::Int(self.values[i])
            };
        }
    }

    fn run_traced(
        &mut self,
        body: &[FastOp],
        limit: u64,
        mut visited: impl FnMut(usize),
    ) -> Option<u64> {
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
                visited(ip);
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

// A projected global loop has no guest calls. Moves stand for name loads
// and stores. Only a fixed numeric input, the counter, or the accumulator
// plus an affine increment may reach an operation on a repeated path.
#[derive(Clone, Copy)]
enum Source {
    Unknown,
    Fixed(i64),
    Counter,
    Sum { bias: i64, slope: i64 },
}

const MAX_PERIOD: usize = 16;

pub(super) struct GlobalCycles {
    pub(super) visited: [u32; MAX_PERIOD],
    pub(super) period: usize,
    pub(super) cycles: u64,
    pub(super) written: u32,
    pub(super) ticks: u64,
    pub(super) writes: u64,
}

struct Phase {
    first: i64,
    last: i64,
    period: i64,
    cycles: u64,
    increment_bound: i128,
}

impl Phase {
    // The projected counter moves by one per trip. In a single residue
    // class it moves by one period. A monotone comparison can change only
    // once, so keep exactly the visits before that change. Testing the
    // bound itself handles either operand order and either direction.
    fn limit_comparison(
        &mut self,
        bound: i64,
        predicate: impl Fn(i64) -> Option<bool>,
    ) -> Option<()> {
        let initial = predicate(self.first)?;
        if predicate(self.last)? != initial {
            let distance = self.first.abs_diff(bound) + u64::from(predicate(bound)? == initial);
            self.cycles = self.cycles.min(distance.div_ceil(self.period as u64));
        }
        Some(())
    }

    /// Certify just the path actually reached. A counter comparison must
    /// agree at both endpoints of this residue class. Equality on a changing
    /// counter could flip twice, so only compare equality on fixed values.
    fn prove(
        &mut self,
        mut inputs: [Source; SLOTS],
        body: &[FastOp],
        mut path: u32,
        acc: usize,
    ) -> Option<i64> {
        use Source::{Counter, Fixed, Sum, Unknown};
        while path != 0 {
            let ip = path.trailing_zeros() as usize;
            path &= path - 1;
            let op = body[ip];
            let a = inputs[slot(op.lhs)];
            let b = inputs[slot(op.rhs)];
            let value = match (op.opcode, a, b) {
                (Op::Move, Unknown, _) => return None,
                (Op::Move, v, _) => v,
                (Op::BitAnd, Counter, Fixed(mask)) | (Op::BitAnd, Fixed(mask), Counter)
                    if (self.period as u64).is_power_of_two()
                        && (0..self.period).contains(&mask) =>
                {
                    Fixed(self.first & mask)
                }
                (Op::Mod, Counter, Fixed(n))
                    if n > 0 && self.period % n == 0 && self.first.min(self.last) >= 0 =>
                {
                    Fixed(self.first % n)
                }
                (Op::Add, Sum { bias, slope }, Fixed(k))
                | (Op::Add, Fixed(k), Sum { bias, slope }) => Sum {
                    bias: bias.checked_add(k)?,
                    slope,
                },
                (Op::Sub, Sum { bias, slope }, Fixed(k)) => Sum {
                    bias: bias.checked_sub(k)?,
                    slope,
                },
                (Op::Add, Sum { bias, slope }, Counter)
                | (Op::Add, Counter, Sum { bias, slope }) => Sum {
                    bias,
                    slope: slope + 1,
                },
                (Op::Sub, Sum { bias, slope }, Counter) => Sum {
                    bias,
                    slope: slope - 1,
                },
                (cmp, Fixed(x), Fixed(y)) => {
                    compare(cmp, x, y)?;
                    Unknown
                }
                (cmp @ (Op::Lt | Op::Lte | Op::Gt | Op::Gte), Counter, Fixed(k)) => {
                    self.limit_comparison(k, |i| compare(cmp, i, k))?;
                    Unknown
                }
                (cmp @ (Op::Lt | Op::Lte | Op::Gt | Op::Gte), Fixed(k), Counter) => {
                    self.limit_comparison(k, |i| compare(cmp, k, i))?;
                    Unknown
                }
                _ => return None,
            };
            if let Sum { bias, slope } = value {
                for i in [self.first, self.last] {
                    let delta = i128::from(bias) + i128::from(slope) * i128::from(i);
                    self.increment_bound = self.increment_bound.max(delta.abs());
                }
            }
            inputs[slot(op.dst)] = value;
        }
        let Sum { slope, .. } = inputs[acc] else {
            return None;
        };
        Some(slope)
    }
}

/// Trace one period through the real forward edges and prove each path
/// repeats. Project complete cycles, then execute the last period to restore
/// every temporary (including values only written on one side of a branch).
pub(super) fn project_globals(
    registers: &mut [Value],
    ops: &[FastOp],
    lo: usize,
    width: usize,
    limit: u64,
) -> Option<GlobalCycles> {
    use Source::{Counter, Fixed, Sum, Unknown};
    let (stride, count) = super::super::integer_loop::projected_range(registers, ops, lo, limit)?;
    let mut plan = Plan::prepare(registers, ops, lo)?;
    let body = &ops[..ops.len() - 2];
    let (update, prefix) = body.split_last()?;
    let counter = slot(update.dst);
    if registers.len() > u32::BITS as usize || counter < width {
        return None;
    }
    let mut changed = 1u64 << plan.condition.dst;
    for op in body {
        if !matches!(op.opcode, Op::Jump | Op::JumpIf | Op::JumpIfNot) {
            changed |= 1 << op.dst;
        }
    }
    let globals = changed & (!0u64 << width) & !(1 << counter);
    if globals.count_ones() != 1 || plan.integers & globals == 0 {
        return None;
    }
    let acc = globals.trailing_zeros() as usize;
    let seed = plan.values[acc];
    let start = plan.values[counter];
    let mut inputs = [Unknown; SLOTS];
    for (i, input) in inputs.iter_mut().enumerate() {
        if (plan.integers & !changed) & (1 << i) != 0 {
            *input = Fixed(plan.values[i]);
        }
    }
    inputs[counter] = Counter;
    inputs[acc] = Sum { bias: 0, slope: 0 };
    let mut period = 1;
    for op in prefix {
        match op.opcode {
            Op::BitAnd => {
                let ((Fixed(k), _) | (_, Fixed(k))) = (inputs[slot(op.lhs)], inputs[slot(op.rhs)])
                else {
                    return None;
                };
                let mask = usize::try_from(k).ok()?;
                if mask >= MAX_PERIOD {
                    return None;
                }
                period = period.max((mask + 1).next_power_of_two());
            }
            Op::Mod => {
                let Fixed(n) = inputs[slot(op.rhs)] else {
                    return None;
                };
                period = period.max(usize::try_from(n).ok()?);
            }
            _ => {}
        }
    }
    if period > MAX_PERIOD || count < MIN_TRIPS.max(2 * period as u64) {
        return None;
    }
    let mut cycles = count / period as u64;
    let step = stride * period as i64;
    let mut visited = [0; MAX_PERIOD];
    let update_bit = 1u32 << prefix.len();
    let mut slope = 0i64;
    for path in &mut visited[..period] {
        let first = plan.values[counter];
        if plan.run_traced(body, 1, |ip| *path |= 1 << ip)? != 1 || *path & update_bit == 0 {
            return None;
        }
        let mut phase = Phase {
            first,
            last: first + step * (cycles - 1) as i64,
            period: period as i64,
            cycles,
            increment_bound: 0,
        };
        slope += phase.prove(inputs, prefix, *path ^ update_bit, acc)?;
        // Earlier phases have already proved a superset of this prefix.
        // Leave the entire first changing cycle for the next dispatch.
        cycles = phase.cycles;
        let trips = period as u64 * cycles;
        if trips < MIN_TRIPS.max(2 * period as u64) {
            return None;
        }
        if i128::from(seed).abs() + phase.increment_bound * i128::from(trips)
            > i128::from(MAX_SAFE_INTEGER)
        {
            return None;
        }
    }
    let result = GlobalCycles {
        visited,
        period,
        cycles,
        written: plan.written as u32,
        ticks: plan.ticks * cycles,
        writes: plan.writes * cycles,
    };
    let delta = i128::from(plan.values[acc] - seed);
    let skipped = (cycles - 1) as i64;
    let pairs = skipped * (skipped - 1) / 2;
    plan.values[acc] = i64::try_from(
        i128::from(seed) + delta * i128::from(skipped) + i128::from(slope * step * pairs),
    )
    .ok()?;
    plan.values[counter] = start + step * skipped;
    if plan.run(body, period as u64)? != period as u64 {
        return None;
    }
    plan.publish(registers);
    Some(result)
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
    #[cfg(test)]
    let mut reduced = 0;
    // Dividing the distance to a poll by the widest path leaves a scalar
    // tail at *every* checkpoint when one arm is shorter. A proven periodic
    // prefix has no guest-visible effects until publish. Its exact tick sum
    // counts the crossed checkpoints if no trip can cross two. Bound the
    // proof itself to a single checkpoint's worth of work, poll for every
    // crossing, and leave the final trip to reconstruct all temporaries.
    let width = ops.len() as u64;
    if cap >= 64
        && next_poll > 0
        && next_poll < cap.saturating_mul(width)
        && density >= width
        && let Some(skipped) = plan.periodic_prefix(body, cap, density / width)
    {
        iterations = skipped;
        #[cfg(test)]
        {
            reduced = skipped;
        }
        while plan.ticks >= next_poll {
            if cancelled() {
                return None;
            }
            next_poll = next_poll.saturating_add(density);
        }
    }
    while iterations < cap {
        // Use the entire SCC width as a conservative bound on a trip. A
        // checkpoint in the middle of a trip is observed at its next header,
        // exactly where the compact dispatch loop polls.
        let before_poll = next_poll.saturating_sub(plan.ticks);
        let chunk = (before_poll / width).max(1).min(cap - iterations);
        let skipped = if chunk >= 64 {
            plan.periodic_prefix(body, chunk, u64::MAX).unwrap_or(0)
        } else {
            0
        };
        #[cfg(test)]
        {
            reduced += skipped;
        }
        let completed = skipped + plan.run(body, chunk - skipped)?;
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
    plan.publish(registers);
    Some(Batch {
        iterations,
        #[cfg(test)]
        reduced,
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

    // The global counter and accumulator have private slots 5 and 6.
    // Both arms reuse the comparison register for arithmetic.
    const GLOBAL: [FastOp; 16] = [
        FastOp::new(Op::Move, 0, 3, 5, 5, 0),
        FastOp::new(Op::BitAnd, 0, 3, 3, 1, 0),
        FastOp::new(Op::StrictNotEq, 0, 3, 3, 0, 0),
        FastOp::new(Op::JumpIf, 0, 0, 3, 0, 29),
        FastOp::new(Op::Move, 0, 3, 6, 6, 0),
        FastOp::new(Op::Move, 0, 4, 5, 5, 0),
        FastOp::new(Op::Add, 0, 3, 3, 4, 0),
        FastOp::new(Op::Move, 0, 6, 3, 3, 0),
        FastOp::new(Op::Jump, 0, 0, 0, 0, 33),
        FastOp::new(Op::Move, 0, 3, 6, 6, 0),
        FastOp::new(Op::Move, 0, 4, 5, 5, 0),
        FastOp::new(Op::Sub, 0, 3, 3, 4, 0),
        FastOp::new(Op::Move, 0, 6, 3, 3, 0),
        FastOp::new(Op::Add, 0, 5, 5, 1, 0),
        FastOp::new(Op::Lt, 0, 3, 5, 2, 0),
        FastOp::new(Op::JumpIf, 0, 0, 3, 0, 20),
    ];

    #[test]
    fn projected_global_cycles_match_each_taken_edge_and_partial_limit() {
        for start in [-11, 0, 9] {
            for cap in [8, 17, 113, 127, 256, 4096] {
                let mut values = [0, 1, 253, 0, 0, start, 13].map(Value::Int);
                let mut reference = values.clone();
                let batch = project_globals(&mut values, &GLOBAL, 20, 5, cap).unwrap();
                assert_eq!(batch.period, 2);
                let trips = cap.min((253 - start) as u64) & !1;
                assert_eq!(batch.cycles * 2, trips);
                assert_eq!(batch.ticks, 23 * batch.cycles);
                assert_eq!(batch.writes, 9 * trips);
                let scalar = attempt(&mut reference, &GLOBAL, 20, trips, 13, 19, || false).unwrap();
                assert_eq!(scalar.reduced, 0);
                assert_eq!(values, reference);
                assert_eq!(batch.ticks, scalar.ticks);
                assert_eq!(batch.writes, scalar.writes);
                for (offset, sites) in batch.visited[..2].iter().enumerate() {
                    let even = (start + offset as i64) & 1 == 0;
                    assert_eq!(
                        *sites,
                        0b111 | (0b1111 << if even { 4 } else { 9 }) | (1 << 13)
                    );
                }
            }
        }
    }

    #[test]
    fn projected_thresholds_stop_before_the_first_changing_cycle() {
        // Preserve the mask to exercise both residues. The branch now tests
        // the counter itself, including crossings inside a two-trip cycle.
        for descending in [false, true] {
            let (start, end, stride) = if descending {
                (70, -50, -1)
            } else {
                (-50, 70, 1)
            };
            for cmp in [Op::Lt, Op::Lte, Op::Gt, Op::Gte] {
                for (left, right) in [(0, 5), (5, 0)] {
                    let mut ops = GLOBAL;
                    ops[2] = FastOp::new(cmp, 0, 3, left, right, 0);
                    if descending {
                        ops[13] = FastOp::new(Op::Sub, 0, 5, 5, 1, 0);
                        ops[14] = FastOp::new(Op::Gt, 0, 3, 5, 2, 0);
                    }
                    for threshold in [-1, 0, 1, 2] {
                        let test = |i| {
                            if left == 0 {
                                compare(cmp, threshold, i).unwrap()
                            } else {
                                compare(cmp, i, threshold).unwrap()
                            }
                        };
                        let stable = (0..120_i64)
                            .take_while(|n| test(start + n * stride) == test(start))
                            .count() as u64;
                        let mut values = [threshold, 1, end, 0, 0, start, 13].map(Value::Int);
                        let mut scalar = values.clone();
                        let batch = project_globals(&mut values, &ops, 20, 5, 120).unwrap();
                        assert_eq!(batch.period, 2);
                        assert_eq!(batch.cycles, stable / 2);
                        let trips = batch.cycles * 2;
                        let reference =
                            attempt(&mut scalar, &ops, 20, trips, 13, 19, || false).unwrap();
                        assert_eq!(values, scalar);
                        assert_eq!(batch.ticks, reference.ticks);
                        assert_eq!(batch.writes, reference.writes);
                    }
                }
            }
        }
    }

    #[test]
    fn projected_global_cycles_reject_crossings_overflow_and_loop_carried_scratch() {
        let initial = [0, 1, 300, 0, 0, 0, 7].map(Value::Int);
        for (site, op) in [
            (1, FastOp::new(Op::Move, 0, 3, 5, 5, 0)), // Nonperiodic equality.
            (2, FastOp::new(Op::Lt, 0, 3, 5, 1, 0)),   // Crossing.
            (5, FastOp::new(Op::Move, 0, 4, 4, 4, 0)), // Cross-trip value.
            (8, FastOp::new(Op::Jump, 0, 0, 0, 0, 34)), // Skips update.
            (12, FastOp::new(Op::Move, 0, 5, 3, 3, 0)), // Rewrites counter.
        ] {
            let mut values = initial.clone();
            let mut ops = GLOBAL;
            ops[site] = op;
            assert!(project_globals(&mut values, &ops, 20, 5, 128).is_none());
            assert_eq!(values, initial);
        }
        let mut values = initial;
        values[6] = Value::Int(MAX_SAFE_INTEGER - 1);
        let before = values.clone();
        assert!(project_globals(&mut values, &GLOBAL, 20, 5, 128).is_none());
        assert_eq!(values, before);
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
    fn branch_loop_periodic_prefix_matches_scalar_edges_and_final_temporaries() {
        for (opcode, divisor, cmp, reverse, descend, one_sided) in [
            (Op::Mod, 3, Op::StrictNotEq, false, false, false),
            (Op::Mod, 11, Op::Lt, true, true, true),
            (Op::BitAnd, 5, Op::Gte, true, false, false),
            (Op::BitAnd, 3, Op::Eq, false, true, false),
        ] {
            let mut ops = LOOP;
            ops[0].opcode = opcode;
            ops[1].opcode = cmp;
            if reverse {
                ops[1].lhs = 0;
                ops[1].rhs = 4;
                ops[2].opcode = Op::JumpIfNot;
            }
            if descend {
                ops[6].opcode = Op::Dec;
                ops[7].opcode = Op::Gt;
            }
            if one_sided {
                ops[2].payload = 26;
            }
            if opcode == Op::Mod {
                ops[3].rhs = 6;
                ops[5].rhs = 7;
                ops[5].opcode = Op::Add;
            }
            let (start, end) = if descend { (5001, 0) } else { (13, 5014) };
            for cap in [64, 65, 127, 256, 4095, 4096] {
                let mut values = [1, start, divisor, -17, 0, end, -5, 13].map(Value::Int);
                let mut reference = Plan::prepare(&values, &ops, 20).unwrap();
                assert_eq!(reference.run(&ops[..7], cap), Some(cap));
                let batch = attempt(&mut values, &ops, 20, cap, u64::MAX, 0, || false).unwrap();
                assert_eq!(batch.reduced, cap - 1);
                assert_eq!(batch.iterations, cap);
                assert_eq!(batch.ticks, reference.ticks);
                assert_eq!(batch.writes, reference.writes);
                assert_eq!(
                    batch.dirty_end,
                    (u64::BITS - reference.written.leading_zeros()) as usize
                );
                for (i, value) in values.iter().enumerate() {
                    let expected = if reference.integers & (1 << i) != 0 {
                        Value::Int(reference.values[i])
                    } else {
                        Value::Bool(reference.values[i] != 0)
                    };
                    assert_eq!(*value, expected, "register {i}, cap {cap}, ops {ops:?}");
                }
            }
        }
    }

    #[test]
    fn branch_loop_weighted_diamond_keeps_exact_poll_indices_across_a_full_batch() {
        let mut ops = LOOP;
        ops[0].opcode = Op::Mod;
        ops[3].rhs = 6;
        ops[5].rhs = 7;
        ops[5].opcode = Op::Add;
        let initial = [0, 7, 3, -17, 0, 5000, 7, 2].map(Value::Int);
        let mut scalar = Plan::prepare(&initial, &ops, 20).unwrap();
        let mut ticks = Vec::new();
        for _ in 0..4096 {
            assert_eq!(scalar.run(&ops[..7], 1), Some(1));
            ticks.push(scalar.ticks);
        }
        let mut expected = initial.clone();
        scalar.publish(&mut expected);
        for (next, density) in [(1, 27), (7, 89), (401, 997), (1024, 1024), (29_999, 4096)] {
            let mut cursor = next;
            let mut expected_polls = 1; // Last check before publishing.
            for &tick in &ticks {
                if tick >= cursor {
                    expected_polls += 1;
                    cursor += density;
                }
            }
            let mut values = initial.clone();
            let mut polls = 0;
            let batch = attempt(&mut values, &ops, 20, 4096, next, density, || {
                polls += 1;
                false
            })
            .unwrap();
            assert_eq!(batch.reduced, 4095);
            assert_eq!(batch.ticks, scalar.ticks);
            assert_eq!(batch.writes, scalar.writes);
            assert_eq!(values, expected);
            assert_eq!(polls, expected_polls);
            for stop in [1, polls / 2, polls] {
                let mut interrupted = initial.clone();
                let mut seen = 0;
                assert!(
                    attempt(&mut interrupted, &ops, 20, 4096, next, density, || {
                        seen += 1;
                        seen == stop
                    })
                    .is_none()
                );
                assert_eq!(seen, stop);
                assert_eq!(interrupted, initial);
            }
        }
    }

    #[test]
    fn branch_loop_periodic_prefix_polls_on_weighted_ticks_and_rejects_mutable_inputs() {
        let initial = [0, 0, 1, 0, 0, 700].map(Value::Int);
        let mut values = initial.clone();
        let mut polls = 0;
        let batch = attempt(&mut values, &LOOP, 20, 600, 997, 997, || {
            polls += 1;
            false
        })
        .unwrap();
        assert_eq!(batch.reduced, 599);
        assert_eq!(
            (batch.iterations, batch.ticks, batch.writes),
            (600, 4500, 3000)
        );
        assert_eq!(polls, 5);
        assert_eq!(
            values,
            [
                Value::Int(0),
                Value::Int(600),
                Value::Int(1),
                Value::Int(-300),
                Value::Bool(true),
                Value::Int(700)
            ]
        );
        for stop in 1..=polls {
            let mut values = initial.clone();
            let mut seen = 0;
            assert!(
                attempt(&mut values, &LOOP, 20, 600, 997, 997, || {
                    seen += 1;
                    seen == stop
                })
                .is_none()
            );
            assert_eq!(seen, stop);
            assert_eq!(values, initial);
        }
        for (site, input) in [(0, 3), (1, 3), (3, 3), (5, 3)] {
            let mut ops = LOOP;
            ops[site].rhs = input;
            let mut plan = Plan::prepare(&initial, &ops, 20).unwrap();
            assert!(plan.periodic_prefix(&ops[..7], 128, u64::MAX).is_none());
            assert_eq!((plan.ticks, plan.writes, plan.written), (0, 0, 0));
        }
        let mut values = initial;
        values[3] = Value::Int(MAX_SAFE_INTEGER - 8);
        let snapshot = values.clone();
        assert!(attempt(&mut values, &LOOP, 20, 600, u64::MAX, 0, || false).is_none());
        assert_eq!(values, snapshot);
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
