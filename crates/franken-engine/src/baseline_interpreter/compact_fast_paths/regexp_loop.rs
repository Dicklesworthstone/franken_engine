//! A capture-free RegExp.test of a short ASCII concatenation in a counted
//! loop. Run the actual matcher for every distinct input, including misses.
//! Only adjacent trips taking the same forward edge share a numeric suffix.
//! No guest callback, lookup or read of RegExp statics can occur between them.
use super::{
    AttemptOutcome, Batch, BuiltinFunctionKind, CompactTier1Program, DeterministicEventWitness,
    FastOp, InterpreterCore, Ir3Module, JsString, Limits, MAX_PROP_SLOTS, MAX_SAFE_INTEGER,
    MAX_STEPS, MAX_WITNESS_WORDS, MIN_SAFE_INTEGER, MIN_TRIPS, ObjectId, Op, PropertyWitnessWords,
    Value, WitnessMode, integer_loop,
};
use crate::baseline_interpreter::{
    BuiltinFunction, RuntimePropertyKey, format_i64_bytes, regexp_backtrack::CompiledRegExp,
};
use crate::ifc_artifacts::Label;
use integer_loop::WINDOW;

#[cfg(test)]
thread_local! {
    pub(in super::super) static REGEXP_BATCH_TRIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

const TEXT_BYTES: usize = 64;

pub(super) fn dynamic_register(value: &Value) -> bool {
    matches!(value, Value::Str(_))
        || matches!(value, Value::BuiltinFunction(b) if b.module_specifier.is_empty())
}

pub(super) struct Bindings<'a> {
    pub owner: ObjectId,
    pub shape: u32,
    pub slots: &'a [usize],
    pub post: [u16; 2],
    pub words: &'a [u64],
    pub loads: u32,
    pub spans: &'a [(usize, usize)],
}

pub(super) struct Projection<'a> {
    pub frame: &'a mut [Value],
    pub code: &'a [FastOp],
    pub lo: usize,
    pub written: u32,
    pub bindings: Option<Bindings<'a>>,
}

pub(super) fn attempt_registers(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    limits: Limits<'_>,
    witness: DeterministicEventWitness,
    lo: usize,
    ops: &[FastOp],
) -> AttemptOutcome {
    let width = ops
        .iter()
        .map(|op| usize::from(op.dst.max(op.lhs).max(op.rhs)) + 1)
        .max()
        .unwrap_or(0);
    let base = core.register_base;
    if width > WINDOW
        || width > core.register_width
        || width > core.config.max_registers as usize
        || width > core.register_labels.len().saturating_sub(base)
        || width > core.registers.value.len().saturating_sub(base)
    {
        return AttemptOutcome::Ineligible;
    }
    let mut code = [FastOp::BASELINE; MAX_STEPS];
    let mut written = 0u32;
    for (out, op) in code.iter_mut().zip(ops) {
        *out = *op;
        if op.opcode == Op::Move {
            out.rhs = op.lhs;
        }
        if !matches!(op.opcode, Op::JumpIf | Op::JumpIfNot) {
            written |= 1 << op.dst;
        }
    }
    let mut frame: [Value; WINDOW] = std::array::from_fn(|_| Value::Undefined);
    for (i, v) in core.registers.value[base..base + width].iter().enumerate() {
        if written & (1 << i) != 0
            && !InterpreterCore::static_register_value(v)
            && !dynamic_register(v)
        {
            return AttemptOutcome::Ineligible;
        }
        if matches!(
            v,
            Value::Int(_) | Value::Float(_) | Value::Str(_) | Value::Object(_)
        ) {
            frame[i] = v.clone();
        }
    }
    attempt(
        core,
        module,
        program,
        limits,
        witness,
        Projection {
            frame: &mut frame[..width],
            code: &code[..ops.len()],
            lo,
            written,
            bindings: None,
        },
    )
}

fn resolve(core: &InterpreterCore, id: ObjectId) -> Option<(ObjectId, CompiledRegExp)> {
    let pid = *core.builtin_prototypes.get("RegExp")?;
    let obj = core.heap.get(id.0 as usize)?;
    let proto = core.heap.get(pid.0 as usize)?;
    let slots = obj.regexp()?;
    if id == pid
        || obj.brand() != Some("RegExp")
        || obj.prototype != Some(pid)
        || obj.is_null_prototype
        || !obj.property_labels_exact_empty()
        || !proto.property_labels_exact_empty()
        || obj.properties.has_exact_only_keys()
        || proto.properties.has_exact_only_keys()
        || obj.properties.len() != 1
        || obj.properties.ordinary_key_at_slot(0) != Some("lastIndex")
        || !matches!(obj.properties.get_ordinary_slot(0), Some(Value::Int(_)))
        || slots.flags.contains(['g', 'y'])
        || !core.object_is_free_of_host_tables(id)
        || !core.object_is_free_of_host_tables(pid)
    {
        return None;
    }
    for (name, method) in [
        ("test", BuiltinFunction::regexp_test()),
        (
            "exec",
            BuiltinFunction::new_kind(BuiltinFunctionKind::RegExpPrototypeExec),
        ),
    ] {
        let key = RuntimePropertyKey::from(name);
        if core.prototype_getter_at(pid, &key).is_some()
            || proto
                .own_runtime_property_value(&key)
                .or_else(|| core.canonical_prototype_virtual_property(pid, &key))
                != Some(Value::BuiltinFunction(method))
        {
            return None;
        }
    }
    // A cold cache, capture groups and backtracking stay on the ordinary
    // path. Recheck both the source and flags even when the shape is stable.
    core.regexp_cache
        .borrow()
        .iter()
        .find_map(|(pattern, flags, compiled)| {
            (pattern == &slots.source
                && flags == &slots.flags
                && matches!(compiled, CompiledRegExp::Automaton(_)))
            .then(|| (pid, compiled.clone()))
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Unknown,
    Fixed(i64),
    Counter,
    Residue(i64),
    Text(u16),
    Joined(usize),
    Receiver(ObjectId),
    Method,
    Matched,
}

impl Input {
    fn number(self, counter: i64) -> Option<i64> {
        match self {
            Self::Fixed(n) => Some(n),
            Self::Counter => Some(counter),
            Self::Residue(d) => Some(counter % d),
            _ => None,
        }
    }
}

struct Plan {
    inputs: [Input; WINDOW],
    prefix: u32,
    pieces: [Input; MAX_STEPS],
    count: usize,
    owner: ObjectId,
    compiled: CompiledRegExp,
    property: usize,
    after: usize,
    target: usize,
    jump_on_match: bool,
}

impl Plan {
    fn prepare(
        core: &InterpreterCore,
        module: &Ir3Module,
        p: &Projection<'_>,
        body: &[FastOp],
        counter: u16,
    ) -> Option<Self> {
        let width = p.frame.len() - p.bindings.as_ref().map_or(0, |b| b.slots.len());
        let mut inputs = [Input::Unknown; WINDOW];
        for (i, value) in p.frame.iter().enumerate() {
            if p.written & (1 << i) == 0 {
                inputs[i] = match value {
                    Value::Int(n) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(n) => {
                        Input::Fixed(*n)
                    }
                    Value::Object(id) => Input::Receiver(*id),
                    Value::Str(s) if s.len() <= TEXT_BYTES && s.is_ascii() => Input::Text(i as u16),
                    _ => Input::Unknown,
                };
            }
        }
        inputs[usize::from(counter)] = Input::Counter;
        let mut pieces = [Input::Unknown; MAX_STEPS];
        let mut count = 0;
        let mut prefix = 0;
        let mut method = None;
        for (ip, op) in body.iter().enumerate() {
            let dst = usize::from(op.dst);
            let lhs = inputs[usize::from(op.lhs)];
            let rhs = inputs[usize::from(op.rhs)];
            if op.dst == counter {
                return None;
            }
            prefix |= 1 << dst;
            inputs[dst] = match op.opcode {
                Op::Move if lhs != Input::Unknown => lhs,
                Op::Mod => {
                    let (Input::Counter, Input::Fixed(d @ 1..)) = (lhs, rhs) else {
                        return None;
                    };
                    Input::Residue(d)
                }
                Op::Add => {
                    if count == 0
                        && (matches!(lhs, Input::Text(_)) || matches!(rhs, Input::Text(_)))
                    {
                        pieces[0] = lhs;
                        count = 1;
                    } else if count == 0 || lhs != Input::Joined(count) {
                        return None;
                    }
                    *pieces.get_mut(count)? = rhs;
                    count += 1;
                    Input::Joined(count)
                }
                Op::GetPropertyStatic if method.is_none() => {
                    let Input::Receiver(id) = lhs else {
                        return None;
                    };
                    if module.constant_pool.get(op.payload as usize)?.as_str()? != "test" {
                        return None;
                    }
                    method = Some((id, ip));
                    Input::Method
                }
                Op::CallMethod => {
                    let (id, property) = method?;
                    let arg = (op.payload as u32) as usize;
                    let branch = body.get(ip + 1)?;
                    let target = usize::try_from(branch.payload).ok()?.checked_sub(p.lo)?;
                    if lhs != Input::Receiver(id)
                        || rhs != Input::Method
                        || op.payload >> 32 != 1
                        || count < 2
                        || arg >= width
                        || inputs[arg] != Input::Joined(count)
                        || !matches!(branch.opcode, Op::JumpIf | Op::JumpIfNot)
                        || branch.lhs != op.dst
                        || !(ip + 2..=body.len()).contains(&target)
                    {
                        return None;
                    }
                    inputs[dst] = Input::Matched;
                    let (owner, compiled) = resolve(core, id)?;
                    return Some(Self {
                        inputs,
                        prefix,
                        pieces,
                        count,
                        owner,
                        compiled,
                        property,
                        after: ip + 2,
                        target,
                        jump_on_match: branch.opcode == Op::JumpIf,
                    });
                }
                _ => return None,
            };
            // Only a completed string may be assigned to a named binding
            // before the call. A numeric suffix may never read it as a number.
            if dst >= width
                && (!matches!(inputs[dst], Input::Joined(_))
                    || !matches!(&p.frame[dst], Value::Str(s) if s.len() > 6))
            {
                return None;
            }
        }
        None
    }
}

// Prefix offsets make every intermediate string in a surviving register
// reconstructible from the last input, even when the argument is a copy.
struct Subject<'a> {
    pieces: &'a [Input],
    bytes: [u8; TEXT_BYTES],
    offsets: [u8; MAX_STEPS + 1],
    counters: u32,
    residues: u32,
}

impl<'a> Subject<'a> {
    fn new(pieces: &'a [Input]) -> Self {
        let mut counters = 0;
        let mut residues = 0;
        for (index, piece) in pieces.iter().enumerate() {
            match piece {
                Input::Counter => counters |= 1 << index,
                Input::Residue(_) => residues |= 1 << index,
                _ => {}
            }
        }
        Self {
            pieces,
            bytes: [0; TEXT_BYTES],
            offsets: [0; MAX_STEPS + 1],
            counters,
            residues,
        }
    }

    fn replace(&mut self, index: usize, digits: &[u8]) -> Option<()> {
        let start = usize::from(self.offsets[index]);
        let end = usize::from(self.offsets[index + 1]);
        let field = &mut self.bytes[start..end];
        if field.len() != digits.len() {
            return None;
        }
        field.copy_from_slice(digits);
        Some(())
    }

    // One subject belongs to one plan. Its text and fixed numbers come
    // from unwritten registers. Reuse those bytes while every changing
    // field still fits its original span, including on a descending loop
    // or when restoring the last input before a change in match outcome.
    fn refresh(&mut self, i: i64) -> Option<usize> {
        let len = self.offsets[self.pieces.len()];
        if len == 0 {
            return None;
        }
        let mut counters = self.counters;
        if counters != 0 {
            let mut decimal = [0; 24];
            let digits = format_i64_bytes(i, &mut decimal);
            while counters != 0 {
                self.replace(counters.trailing_zeros() as usize, digits)?;
                counters &= counters - 1;
            }
        }
        let mut residues = self.residues;
        while residues != 0 {
            let index = residues.trailing_zeros() as usize;
            let n = self.pieces[index].number(i)?;
            self.replace(index, format_i64_bytes(n, &mut [0; 24]))?;
            residues &= residues - 1;
        }
        Some(usize::from(len))
    }

    fn render(&mut self, frame: &[Value], i: i64, size: usize) -> Option<&str> {
        let len = self.refresh(i).or_else(|| self.rebuild(frame, i))?;
        if len > size {
            return None;
        }
        std::str::from_utf8(&self.bytes[..len]).ok()
    }

    // A width change shifts all later fields. Rebuild the entire subject
    // so no partial refresh can reach either the matcher or a live register.
    fn rebuild(&mut self, frame: &[Value], i: i64) -> Option<usize> {
        let mut len = 0;
        for (index, piece) in self.pieces.iter().enumerate() {
            let mut decimal = [0; 24];
            let bytes = if let Input::Text(src) = piece {
                let Value::Str(s) = &frame[usize::from(*src)] else {
                    return None;
                };
                s.as_str()?.as_bytes()
            } else {
                format_i64_bytes(piece.number(i)?, &mut decimal)
            };
            let next = len + bytes.len();
            self.bytes.get_mut(len..next)?.copy_from_slice(bytes);
            len = next;
            self.offsets[index + 1] = len as u8;
        }
        Some(len)
    }

    fn string(&self, end: usize) -> Option<JsString> {
        if end == 0 {
            return None;
        }
        let size = usize::from(*self.offsets.get(end)?);
        Some(JsString::from_well_formed_ascii(
            std::str::from_utf8(&self.bytes[..size]).ok()?,
        ))
    }

    fn value(&self, input: Input, frame: &[Value], matched: bool, counter: i64) -> Option<Value> {
        Some(match input {
            Input::Unknown => return None,
            Input::Joined(end) => Value::Str(self.string(end)?),
            Input::Receiver(id) => Value::Object(id),
            Input::Method => Value::BuiltinFunction(BuiltinFunction::regexp_test()),
            Input::Matched => Value::Bool(matched),
            Input::Text(reg) => frame[usize::from(reg)].clone(),
            other => Value::Int(other.number(counter)?),
        })
    }
}

struct Trace {
    words: [u64; MAX_WITNESS_WORDS],
    len: usize,
    names: u64,
    ticks: u64,
    writes: u64,
}

impl Plan {
    fn trace(&self, mode: WitnessMode, p: &Projection<'_>, resume: usize) -> Option<Trace> {
        let mut trace = Trace {
            words: [0; MAX_WITNESS_WORDS],
            len: 0,
            names: 0,
            ticks: 0,
            writes: 0,
        };
        // The script projection replaced the final load/update/store with one
        // update. It also replaced the header's LoadName with a direct read.
        let header = p.code.len();
        let original = header + if p.bindings.is_some() { 3 } else { 0 };
        for ip in std::iter::once(header).chain(0..header) {
            if (self.after..resume).contains(&ip) {
                continue;
            }
            if let Some(b) = &p.bindings
                && b.loads & (1u32 << ip) != 0
            {
                let (from, to) = b.spans[ip];
                let end = trace.len + to - from;
                trace
                    .words
                    .get_mut(trace.len..end)?
                    .copy_from_slice(&b.words[from..to]);
                trace.len = end;
                trace.names += 1;
            }
            if ip == self.property
                && mode != WitnessMode::BoundaryOnly
                && !PropertyWitnessWords::for_string_at_depth_mode(mode, "test", self.owner, 1)
                    .append_mix_words_into(mode, &mut trace.words, &mut trace.len)
            {
                return None;
            }
        }
        let ops = (original - (resume - self.after)) as u64;
        trace.ticks = ops + 2 * trace.names;
        trace.writes = ops - 2; // The two conditional branches do not write.
        Some(trace)
    }
}

#[inline(never)]
pub(super) fn attempt(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    limits: Limits<'_>,
    mut witness: DeterministicEventWitness,
    p: Projection<'_>,
) -> AttemptOutcome {
    let Some(result) = run(core, module, program, &limits, &mut witness, p) else {
        return AttemptOutcome::Ineligible;
    };
    result
}

fn run(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    limits: &Limits<'_>,
    witness: &mut DeterministicEventWitness,
    p: Projection<'_>,
) -> Option<AttemptOutcome> {
    let [body @ .., update, compare, _] = p.code else {
        return None;
    };
    if !core.public_quantum_context()
        || !core.iterators.is_empty()
        || !core.inline_callback_start_probes.is_empty()
        || core.call_stack.super_label_winner().is_some()
    {
        return None;
    }
    let counter = update.dst;
    let Value::Int(start) = p.frame[usize::from(counter)] else {
        return None;
    };
    // A real comparison always precedes the body. The prior value of its
    // scratch can itself be a string from the preceding trip.
    if compare.dst == counter
        || [update.lhs, update.rhs, compare.lhs, compare.rhs]
            .into_iter()
            .any(|reg| reg != counter && p.written & (1 << reg) != 0)
    {
        return None;
    }
    p.frame[usize::from(compare.dst)] = Value::Undefined;
    let plan = Plan::prepare(core, module, &p, body, counter)?;
    let named = p.bindings.as_ref();
    let width = p.frame.len() - named.map_or(0, |b| b.slots.len());
    let mut text_slot = None;
    if let Some(b) = named {
        let object = core.heap.get(b.owner.0 as usize)?;
        if !object.property_labels_exact_empty() {
            return None;
        }
        for (ip, op) in body[..plan.after - 1].iter().enumerate() {
            let dst = usize::from(op.dst);
            if dst >= width {
                if text_slot.is_some()
                    || plan.inputs[dst] != Input::Joined(plan.count)
                    || op.opcode != Op::Move
                    || b.loads & (1 << ip) != 0
                {
                    return None;
                }
                text_slot = Some((b.owner, b.slots[dst - width], dst));
            }
        }
    }
    // Reserve all simultaneously live strings plus transient copies. The
    // only dynamic binding permitted keeps the same overflow representation
    // throughout the batch. A tighter limit needs per-instruction checks.
    let temporary = InterpreterCore::estimate_string_bytes("") + TEXT_BYTES as u64 + 32;
    if temporary * (u64::from(p.written.count_ones()) + 2) > limits.heap_headroom {
        return None;
    }
    let ticks = p.code.len() as u64 + named.map_or(0, |b| 3 + 2 * u64::from(b.loads.count_ones()));
    let Some(mut window) = limits.window(core, ticks) else {
        return Some(limits.defer());
    };
    let (stride, limit) = integer_loop::projected_range(p.frame, p.code, p.lo, window.cap)?;
    if limit < MIN_TRIPS || start < 0 || start + stride * (limit as i64 - 1) < 0 {
        return None;
    }
    let mut subject = Subject::new(&plan.pieces[..plan.count]);
    let mut span = None;
    let mut poll = window.first_interval;
    let mut count = limit;
    for trip in 0..limit {
        if trip == poll {
            if limits
                .checkpoint
                .is_some_and(|guard| guard.is_cancel_pending())
            {
                return Some(AttemptOutcome::CancelPending);
            }
            poll = poll.saturating_add(window.interval);
        }
        let i = start + stride * trip as i64;
        let text = subject.render(p.frame, i, core.config.max_string_size)?;
        if text_slot.is_some() && text.len() <= 6 {
            return None;
        }
        let current = plan.compiled.find_cached_test_span(text).ok()??;
        if trip != 0 && current.is_some() != span.is_some() {
            if trip < MIN_TRIPS {
                return None;
            }
            count = trip;
            subject.render(p.frame, i - stride, core.config.max_string_size)?;
            break;
        }
        span = current;
    }
    let matched = span.is_some();
    let resume = if matched == plan.jump_on_match {
        plan.target
    } else {
        plan.after
    };
    let mut suffix = 0u32;
    for op in &body[resume..] {
        if !matches!(
            op.opcode,
            Op::Move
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
        ) || ((1u32 << op.lhs) | (1u32 << op.rhs)) & plan.prefix & !suffix != 0
            || text_slot.is_some_and(|(_, _, reg)| reg == usize::from(op.dst))
        {
            return None;
        }
        suffix |= 1 << op.dst;
    }
    let trace = plan.trace(limits.witness_mode, &p, resume)?;
    let mut dead = plan.prefix;
    while dead != 0 {
        p.frame[dead.trailing_zeros() as usize] = Value::Undefined;
        dead &= dead - 1;
    }
    window.cap = count;
    match window.project(p.frame, &p.code[resume..], p.lo, limits.checkpoint) {
        Ok(batch) if batch.iterations == count => {}
        Ok(_) => return None,
        Err(exit) => return Some(exit.into()),
    }
    let i = start + stride * (count as i64 - 1);
    let mut keep = plan.prefix & !suffix;
    while keep != 0 {
        let reg = keep.trailing_zeros() as usize;
        p.frame[reg] = subject.value(plan.inputs[reg], p.frame, matched, i)?;
        keep &= keep - 1;
    }
    let mut written = plan.prefix | suffix | (1 << counter) | (1 << compare.dst);
    if let Some(b) = named {
        let [before, after] = b.post;
        p.frame[usize::from(before)] = Value::Int(i);
        p.frame[usize::from(after)] = Value::Int(i + stride);
        written |= (1 << before) | (1 << after);
    }
    let legacy = match span {
        Some(span) => Some((subject.string(plan.count)?, span)),
        None => None,
    };
    let mut heap_delta = 0i64;
    let mut register_delta = 0i64;
    let mut written_oids = [ObjectId(0); MAX_PROP_SLOTS];
    if let Some(b) = named {
        written_oids[0] = b.owner;
        for (index, &slot) in b.slots.iter().enumerate() {
            let reg = index + width;
            if written & (1 << reg) == 0 || text_slot.is_some_and(|(_, _, r)| r == reg) {
                continue;
            }
            let properties = &core.heap.get(b.owner.0 as usize)?.properties;
            if !matches!(
                properties.get_ordinary_slot_value(slot)?,
                Value::Int(_) | Value::Float(_)
            ) || !matches!(p.frame[reg], Value::Int(_) | Value::Float(_))
                || properties.ordinary_overwrite_delta(slot, &p.frame[reg])? != (0, 0)
            {
                return None;
            }
        }
    }
    if limits
        .checkpoint
        .is_some_and(|guard| guard.is_cancel_pending())
    {
        return Some(AttemptOutcome::CancelPending);
    }
    program.witness_folds.fold(
        limits.witness_mode,
        witness,
        &trace.words[..trace.len],
        trace.names + 1,
        count,
    );
    if limits
        .checkpoint
        .is_some_and(|guard| guard.is_cancel_pending())
    {
        return Some(AttemptOutcome::CancelPending);
    }
    // Commit. All guards and all guest arithmetic have succeeded. The
    // potential dynamic write is first and cannot partially change its slot.
    if let Some((owner, slot, reg)) = text_slot {
        let (old, new) = core
            .heap
            .value
            .overwrite_plain_ordinary_slot_with_delta(owner.0 as usize, slot, p.frame[reg].clone())
            .ok()?;
        heap_delta += new as i64 - old as i64;
        written &= !(1 << reg);
    }
    let base = core.register_base;
    let mut dirty_end = base;
    while written != 0 {
        let reg = written.trailing_zeros() as usize;
        written &= written - 1;
        if reg < width {
            let dst = &mut core.registers.value[base + reg];
            register_delta += InterpreterCore::estimate_value_bytes(&p.frame[reg]) as i64
                - InterpreterCore::estimate_value_bytes(dst) as i64;
            *dst = p.frame[reg].clone();
            dirty_end = base + reg + 1;
        } else {
            let b = named.expect("projected binding");
            let ok = core.heap.value.overwrite_plain_ordinary_slot_with_shape(
                b.owner.0 as usize,
                b.shape,
                b.slots[reg - width],
                &p.frame[reg],
            );
            debug_assert_eq!(ok, Some(true));
        }
    }
    if let Some((text, span)) = legacy {
        core.legacy_regexp_generation = core.legacy_regexp_generation.wrapping_add(count - 1);
        core.record_legacy_regexp_single_span(text, span, Some(Label::Public));
    }
    #[cfg(test)]
    REGEXP_BATCH_TRIPS.with(|total| total.set(total.get() + count));
    Some(AttemptOutcome::Ran(Batch {
        iterations: count,
        allocations: 0,
        heap_delta,
        register_delta,
        calls: None,
        #[cfg(test)]
        reduced: count,
        ticks: trace.ticks * count,
        extra_ticks: trace.names * 2 * count,
        writes: trace.writes * count,
        dirty_end,
        det_witness: *witness,
        written_oids,
        written_oid_len: usize::from(named.is_some()),
    }))
}

#[cfg(test)]
mod tests {
    use super::{Input, JsString, Subject, TEXT_BYTES, Value};

    #[test]
    fn regexp_subject_rebuilds_every_prefix_when_a_decimal_span_changes() {
        let frame = [Value::Str(JsString::from("item"))];
        let pieces = [
            Input::Counter,
            Input::Text(0),
            Input::Counter,
            Input::Residue(13),
            Input::Fixed(-42),
            Input::Residue(101),
        ];
        let mut subject = Subject::new(&pieces);
        for i in (0..=1025).chain((0..1025).rev()) {
            let parts = [
                i.to_string(),
                "item".to_owned(),
                i.to_string(),
                (i % 13).to_string(),
                "-42".to_owned(),
                (i % 101).to_string(),
            ];
            let text = parts.concat();
            assert_eq!(subject.render(&frame, i, text.len()), Some(text.as_str()));
            for end in 1..=parts.len() {
                let expected = parts[..end].concat();
                assert_eq!(
                    subject.string(end).unwrap().as_str(),
                    Some(expected.as_str())
                );
            }
            assert_eq!(subject.render(&frame, i, text.len() - 1), None);
        }
    }

    #[test]
    fn regexp_subject_refreshes_the_last_field_and_declines_overflow() {
        let mut pieces = [Input::Fixed(10); super::MAX_STEPS];
        *pieces.last_mut().unwrap() = Input::Counter;
        let mut subject = Subject::new(&pieces);
        let prefix = "10".repeat(pieces.len() - 1);
        assert_eq!(
            subject.render(&[], 98, TEXT_BYTES),
            Some(format!("{prefix}98").as_str())
        );
        assert_eq!(subject.refresh(99), Some(TEXT_BYTES));
        assert_eq!(
            subject.string(pieces.len()).unwrap().as_str(),
            Some(format!("{prefix}99").as_str())
        );
        assert_eq!(subject.render(&[], 100, usize::MAX), None);
    }
}
