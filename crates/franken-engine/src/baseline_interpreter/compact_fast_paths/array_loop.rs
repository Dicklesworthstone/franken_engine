//! Project warmed global slots onto private registers. Read-only traversals
//! may follow array references and take different branches on each trip.
//! Edits are limited to one packed array, with queue operations on a borrowed
//! interval or staged indexed stores. No reads through a modified array.

use super::{
    AttemptOutcome, Batch, CompactLoopQuantum, CompactTier1Program, DeterministicEventWitness,
    FastOp, FastScalar, InterpreterCore, IpIcSlot, Ir3Module, Limits, MAX_PROP_SLOTS, MAX_STEPS,
    MAX_WITNESS_WORDS, MIN_TRIPS, ModuleIcTable, ObjectId, Op, PropertyWitnessWords,
    SHAPE_ID_UNVERIFIED, Value, WitnessMode, fast_js_int_add, fast_js_int_mod, fast_js_int_mul,
    fast_js_int_sub, fold_own_index_property_found_mode, fold_witness_words_repeated, integer,
};
use super::{Calls, leaf_loop::Producer};
use crate::baseline_interpreter::{
    BuiltinFunction, Float64, RuntimePropertyKey, TaggedVal,
    dense_elems::{DENSE_INDEX_LIMIT, try_encode_lossless_inline_tagged},
};
use std::ops::Range;

const WIDTH: usize = 64;
const STAGED: usize = 1024;
#[path = "array_rows.rs"]
mod array_rows;

// Keep simple invariant-index reductions on the existing constant-folded
// path. This plan handles branches, two named bounds and indirect rows.
pub(super) fn is_indexed_scan(ops: &[FastOp], header: usize) -> bool {
    let Some(body) = ops.get(..header) else {
        return false;
    };
    let mut indexed = false;
    for (ip, op) in body.iter().enumerate() {
        if op.opcode == Op::GetProperty {
            if body[..ip]
                .iter()
                .any(|other| other.opcode == Op::GetProperty && other.dst == op.lhs)
            {
                return true;
            }
            indexed = true;
        }
    }
    indexed
        && (ops.len() == header + 4
            || body
                .iter()
                .any(|op| matches!(op.opcode, Op::JumpIf | Op::JumpIfNot)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cell {
    Unknown,
    Array(ObjectId),
    Closure(u32),
    Fresh(ObjectId),
    Inline(TaggedVal),
    Integer(i64),
    Float(Float64),
    Boolean(bool),
    Push,
    Pop,
    Shift,
}

impl Cell {
    fn numeric(self) -> Option<FastScalar> {
        match self {
            Self::Integer(n) => Some(FastScalar::Int(n)),
            Self::Float(n) => Some(FastScalar::Float(n)),
            _ => None,
        }
    }

    fn from_scalar(value: FastScalar) -> Option<Self> {
        Some(match value {
            FastScalar::Int(n) => Self::Integer(n),
            FastScalar::Float(n) => Self::Float(n),
            FastScalar::Bool(b) => Self::Boolean(b),
            FastScalar::Object(id) => Self::Array(id),
            _ => return None,
        })
    }

    fn number(self) -> Option<i64> {
        if let Self::Integer(n) = self {
            Some(n)
        } else {
            None
        }
    }

    fn value(self) -> Value {
        match self {
            Self::Unknown => unreachable!("only observed writes are published"),
            Self::Inline(tag) => tag.try_to_scalar_value().expect("verified inline ASCII"),
            Self::Array(id) | Self::Fresh(id) => Value::Object(id),
            Self::Closure(id) => Value::Closure(id),
            Self::Integer(n) => Value::Int(n),
            Self::Float(n) => Value::Float(n),
            Self::Boolean(b) => Value::Bool(b),
            Self::Push => Value::BuiltinFunction(BuiltinFunction::array_push()),
            Self::Pop => Value::BuiltinFunction(BuiltinFunction::array_pop()),
            Self::Shift => Value::BuiltinFunction(BuiltinFunction::array_shift()),
        }
    }
}

struct Queue<'a> {
    source: &'a [i32],
    retained: Range<usize>,
    pushed: [i32; STAGED],
    suffix: Range<usize>,
    overwrites: [(u32, i32); STAGED],
    count: usize,
    limit: usize,
}

impl<'a> Queue<'a> {
    fn new(source: &'a [i32], bytes: u64) -> Self {
        Self {
            source,
            retained: 0..source.len(),
            pushed: [0; STAGED],
            suffix: 0..0,
            overwrites: [(0, 0); STAGED],
            count: 0,
            limit: (source.len() as u64 + bytes / 4).min(u64::from(DENSE_INDEX_LIMIT)) as usize,
        }
    }

    fn len(&self) -> usize {
        self.retained.len() + self.suffix.len()
    }

    fn push(&mut self, value: i64) -> Option<()> {
        if self.len() >= self.limit || self.count != 0 {
            return None;
        }
        *self.pushed.get_mut(self.suffix.end)? = i32::try_from(value).ok()?;
        self.suffix.end += 1;
        Some(())
    }

    fn remove(&mut self, front: bool) -> Option<i64> {
        if self.count != 0 || self.len() <= 1 {
            return None;
        }
        let value = if front {
            if let Some(head) = self.retained.next() {
                self.source[head]
            } else {
                self.pushed[self.suffix.next()?]
            }
        } else if let Some(tail) = self.suffix.next_back() {
            self.pushed[tail]
        } else {
            self.source[self.retained.next_back()?]
        };
        Some(i64::from(value))
    }
}

#[derive(Clone, Copy)]
struct Edit {
    array: ObjectId,
    shape: u32,
    proto_steps: u32,
}

struct Plan {
    code: [FastOp; MAX_STEPS],
    frame: [Cell; WIDTH],
    globals: [usize; WIDTH],
    global: Option<(ObjectId, u32)>,
    regs: usize,
    edit: Option<Edit>,
    producer: Option<Producer>,
    properties: [Cell; MAX_STEPS],
    builtin_registers: u64,
    method_destinations: u64,
    words: [u64; MAX_WITNESS_WORDS],
    spans: [(usize, usize); MAX_STEPS],
    // Per-op masks describe the scalar observations and writes. The
    // admitted path is checked on every iteration, including branches.
    names: u32,
    reads: u32,
    calls: u32,
    stores: u32,
    branches: u32,
    header: usize,
    len: usize,
}

// A full descriptor check at batch entry also covers runs with no IC
// payload. The builtin's owner can be virtual until Array.prototype is
// materialized; the implicit witness then identifies the actual receiver.
fn array_property(
    core: &InterpreterCore,
    id: ObjectId,
    name: &str,
    mode: WitnessMode,
) -> Option<(Cell, PropertyWitnessWords)> {
    if name == "length" {
        return Some((
            Cell::Unknown,
            PropertyWitnessWords::for_own_string_mode(mode, name, id),
        ));
    }
    let method = match name {
        "push" => Cell::Push,
        "pop" => Cell::Pop,
        "shift" => Cell::Shift,
        _ => return None,
    };
    let obj = core.heap.get(id.0 as usize)?;
    let key = RuntimePropertyKey::from(name);
    if obj.is_null_prototype || obj.contains_own_runtime_property(&key) {
        return None;
    }
    let owner = if let Some(&pid) = core.builtin_prototypes.get("Array") {
        if core.observable_prototype_link(obj, id) != Some(pid) || id == pid {
            return None;
        }
        let proto = core.heap.get(pid.0 as usize)?;
        if !proto.property_labels_exact_empty()
            || !core.object_is_free_of_host_tables(pid)
            || core.prototype_getter_at(pid, &key).is_some()
            || proto
                .own_runtime_property_value(&key)
                .or_else(|| core.canonical_prototype_virtual_property(pid, &key))
                != Some(method.value())
        {
            return None;
        }
        pid
    } else {
        if obj.prototype.is_some() || core.canonical_virtual_property_deleted("Array", &key) {
            return None;
        }
        id
    };
    Some((
        method,
        PropertyWitnessWords::for_string_at_depth_mode(mode, name, owner, 1),
    ))
}

impl Plan {
    fn prepare(
        core: &InterpreterCore,
        module: &Ir3Module,
        program: &CompactTier1Program,
        ic: &ModuleIcTable,
        lo: usize,
        ops: &[FastOp],
        limits: &Limits<'_>,
    ) -> Option<Self> {
        let header = core.ip.checked_sub(lo)?;
        let len = ops.len();
        if header == 0
            || len > MAX_STEPS
            || !matches!(len.checked_sub(header), Some(2..=4))
            || !core.iterators.is_empty()
            || !core.inline_callback_start_probes.is_empty()
        {
            return None;
        }
        let bindings = if ops
            .iter()
            .any(|op| matches!(op.opcode, Op::LoadName | Op::PutName))
        {
            let global = core.name_resolving_global_object()?;
            let (shape, object) = core.heap.value.get_with_shape(global.0 as usize)?;
            let meta = core.shape_table.meta(shape)?;
            if shape == SHAPE_ID_UNVERIFIED
                || meta.is_array
                || meta.is_builtin_prototype
                || !object.property_labels_exact_empty()
                || core.object_mutation_labels.contains_key(&global)
            {
                return None;
            }
            Some((
                global,
                shape,
                object,
                meta,
                core.scope_chain.structural_stamp(),
            ))
        } else {
            None
        };
        let base = core.register_base;
        let mut regs = 0;
        for op in ops {
            regs = regs.max(usize::from(op.dst.max(op.lhs).max(op.rhs)) + 1);
            if op.opcode == Op::CallMethod {
                let count = op.payload >> 32;
                if count > 1 {
                    return None;
                }
                regs = regs.max((op.payload as u32 as usize).checked_add(count as usize)?);
            }
        }
        if regs >= WIDTH
            || regs > core.register_width
            || regs > core.config.max_registers as usize
            || regs > core.register_labels.len().saturating_sub(base)
        {
            return None;
        }
        let registers = core.registers.value.get(base..base + regs)?;
        let scan = ops.iter().any(|op| op.opcode == Op::GetProperty);
        let rows = ops.iter().any(|op| op.opcode == Op::NewObject);
        let site = ops.iter().position(|op| op.opcode == Op::Call);
        if let Some(ip) = site {
            // The producer and its observations have one fixed position
            // in every taken trip. Its target is loaded from the live slot.
            let load = ops.get(ip.checked_sub(1)?)?;
            if rows
                || scan
                || ip >= header
                || load.opcode != Op::LoadName
                || load.dst != ops[ip].lhs
                || ops[ip].payload != 0
                || ops[..header]
                    .iter()
                    .any(|op| matches!(op.opcode, Op::JumpIf | Op::JumpIfNot))
            {
                return None;
            }
        }
        if rows && scan {
            return None;
        }
        if scan
            && ops.iter().any(|op| {
                matches!(
                    op.opcode,
                    Op::CallMethod
                        | Op::GetPropertyStatic
                        | Op::SetProperty
                        | Op::SetPropertySloppy
                )
            })
        {
            return None;
        }
        // A lexical receiver already lives in a register. Track aliases of
        // one array by identity. Every operation must still find that array
        // in its actual operand after the preceding writes and branches.
        let mut array = if !scan && bindings.is_none() {
            ops[..header].iter().find_map(|op| {
                let reg = match op.opcode {
                    Op::Move | Op::GetPropertyStatic => op.lhs,
                    Op::SetProperty | Op::SetPropertySloppy => op.dst,
                    _ => return None,
                };
                let Value::Object(id) = registers[usize::from(reg)] else {
                    return None;
                };
                core.heap.value.get(id.0 as usize)?.is_array.then_some(id)
            })
        } else {
            None
        };
        let mut frame = [Cell::Unknown; WIDTH];
        let mut builtin_registers = 0;
        for (i, value) in registers.iter().enumerate() {
            frame[i] = match value {
                Value::Object(id) if scan || Some(*id) == array => Cell::Array(*id),
                Value::Int(n) => Cell::Integer(*n),
                Value::Float(n) if scan => Cell::Float(*n),
                Value::Str(s) if rows && s.len() <= 6 => s
                    .as_str()
                    .and_then(TaggedVal::from_inline_str)
                    .map_or(Cell::Unknown, Cell::Inline),
                Value::Bool(b) => Cell::Boolean(*b),
                Value::BuiltinFunction(b) if b.module_specifier.is_empty() => {
                    builtin_registers |= 1u64 << i;
                    Cell::Unknown
                }
                _ => Cell::Unknown,
            };
        }
        let mut code = [FastOp::BASELINE; MAX_STEPS];
        code[..len].copy_from_slice(ops);
        let mut globals = [usize::MAX; WIDTH];
        let mut end = regs;
        let mut names = 0;
        let mut reads = 0;
        let mut calls = 0;
        let mut stores = 0;
        let mut branches = 0;
        // A name's scope stamp and slot must agree with the live receiver.
        // Multiple references to the same numeric slot use one scratch cell.
        for (ip, op) in code[..len].iter_mut().enumerate() {
            let bit = 1u32 << ip;
            if !matches!(
                op.opcode,
                Op::SetProperty | Op::SetPropertySloppy | Op::JumpIf | Op::JumpIfNot | Op::PutName
            ) {
                let prior = &registers[usize::from(op.dst)];
                let row_text = rows && matches!(frame[usize::from(op.dst)], Cell::Inline(_));
                if !InterpreterCore::static_register_value(prior)
                    && !row_text
                    && (scan
                        || !matches!(prior, Value::BuiltinFunction(b) if b.module_specifier.is_empty()))
                {
                    return None;
                }
            }
            match op.opcode {
                Op::LoadName | Op::PutName => {
                    let (global, global_shape, object, meta, stamp) = bindings?;
                    let IpIcSlot::GlobalName {
                        global_id,
                        global_shape_id,
                        scope_stamp,
                        closure_id: None,
                        slot,
                        writable,
                        ..
                    } = ic.slots.get(lo + ip)?
                    else {
                        return None;
                    };
                    let key = module.constant_pool.get(op.payload as usize)?.as_str()?;
                    if *global_id != global
                        || *global_shape_id != global_shape
                        || *scope_stamp != stamp
                        || meta.data_slot(key) != Some((*slot, *writable))
                        || (op.opcode == Op::PutName && !writable)
                    {
                        return None;
                    }
                    let reg = if let Some(i) = globals[regs..end].iter().position(|v| v == slot) {
                        regs + i
                    } else {
                        if end == WIDTH {
                            return None;
                        }
                        frame[end] = match object.properties.get_ordinary_slot_value(*slot)? {
                            Value::Int(n)
                                if !object.properties.is_shaped()
                                    || object
                                        .properties
                                        .get_ordinary_slot_tagged(*slot)
                                        .is_some_and(|tag| tag.as_side_table().is_none()) =>
                            {
                                Cell::Integer(n)
                            }
                            Value::Closure(id) if site == Some(ip + 1) => Cell::Closure(id),
                            Value::Object(id) if scan && id != global => Cell::Array(id),
                            Value::Object(id)
                                if id != global && array.is_none_or(|old| old == id) =>
                            {
                                array = Some(id);
                                Cell::Array(id)
                            }
                            _ => return None,
                        };
                        globals[end] = *slot;
                        end += 1;
                        end - 1
                    };
                    if op.opcode == Op::LoadName {
                        op.lhs = reg as u16;
                        names |= bit;
                        reads |= bit;
                    } else {
                        frame[reg].number()?;
                        op.dst = reg as u16;
                    }
                }
                Op::GetProperty | Op::GetPropertyStatic => reads |= bit,
                Op::CreateDataProperty | Op::NewObject if rows => {}
                Op::Call if site == Some(ip) => reads |= bit,
                Op::CallMethod => calls |= bit,
                Op::SetProperty | Op::SetPropertySloppy => stores |= bit,
                Op::JumpIf | Op::JumpIfNot => {
                    let target = usize::try_from(op.payload).ok()?.checked_sub(lo)?;
                    if ip == len - 1 {
                        if target != 0 {
                            return None;
                        }
                    } else if target <= ip || target > header {
                        return None;
                    }
                    op.payload = target as u64;
                    branches |= bit;
                }
                Op::LoadInt
                | Op::Move
                | Op::Inc
                | Op::Dec
                | Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Mod
                | Op::Lt
                | Op::Lte
                | Op::Gt
                | Op::Gte
                | Op::StrictEq
                | Op::StrictNotEq => {}
                _ => return None,
            }
        }
        let producer = if let Some(ip) = site {
            let Cell::Closure(id) = frame[usize::from(code[ip - 1].lhs)] else {
                return None;
            };
            let producer = Producer::prepare(core, module, program, ic, id, limits)?;
            if globals[regs..end].contains(&producer.slot) {
                return None;
            }
            Some(producer)
        } else {
            None
        };
        let edit = if scan {
            None
        } else {
            let array = array?;
            let (shape, target) = core.heap.value.get_with_shape(array.0 as usize)?;
            let proto_steps = core.array_append_proto_steps(array)?;
            if shape == SHAPE_ID_UNVERIFIED
                || !core.shape_table.meta(shape).is_some_and(|meta| {
                    meta.is_array
                        && !meta.is_builtin_prototype
                        && !meta.is_frozen
                        && meta.all_indices_writable
                })
                || target.rare.is_some()
                || target.is_null_prototype
                || !core.object_is_free_of_host_tables(array)
                || (!rows && target.properties.packed_smi_slice()?.len() != target.cached_dense_length? as usize)
                // A super home object carries an explicit context even
                // when its label is Public, as in scalar method dispatch.
                || calls != 0 && (stores != 0 || core.call_stack.super_label_winner().is_some())
            {
                return None;
            }
            Some(Edit {
                array,
                shape,
                proto_steps,
            })
        };
        let mode = core.config.witness_mode;
        let mut method_destinations = 0;
        let mut properties = [Cell::Unknown; MAX_STEPS];
        let mut words = [0; MAX_WITNESS_WORDS];
        let mut spans = [(0, 0); MAX_STEPS];
        let mut used = 0;
        for ip in (header..len).chain(0..header) {
            let start = used;
            match ops[ip].opcode {
                Op::Call => {
                    for site in producer.as_ref()?.read_sites() {
                        let IpIcSlot::GlobalName { witness, .. } = ic.slots.get(site)? else {
                            return None;
                        };
                        if !witness.append_mix_words_into(mode, &mut words, &mut used) {
                            return None;
                        }
                    }
                }
                Op::LoadName => {
                    let IpIcSlot::GlobalName { witness, .. } = ic.slots.get(lo + ip)? else {
                        return None;
                    };
                    if !witness.append_mix_words_into(mode, &mut words, &mut used) {
                        return None;
                    }
                }
                Op::GetPropertyStatic => {
                    let key = module
                        .constant_pool
                        .get(ops[ip].payload as usize)?
                        .as_str()?;
                    let (property, witness) = array_property(core, array?, key, mode)?;
                    if property != Cell::Unknown {
                        method_destinations |= 1u64 << ops[ip].dst;
                    }
                    properties[ip] = property;
                    if !witness.append_mix_words_into(mode, &mut words, &mut used) {
                        return None;
                    }
                }
                _ => {}
            }
            spans[ip] = (start, used);
        }
        let first = code[header];
        let cmp = code[len - 2];
        let jump = code[len - 1];
        if (len - header > 2 && (first.opcode != Op::LoadName || cmp.lhs != first.dst))
            || jump.lhs != cmp.dst
            || !matches!(cmp.opcode, Op::Lt | Op::Lte | Op::Gt | Op::Gte)
            || !matches!(jump.opcode, Op::JumpIf | Op::JumpIfNot)
            || cmp.rhs == cmp.lhs
            || (len - header == 4
                && (code[header + 1].opcode != Op::LoadName || code[header + 1].dst != cmp.rhs))
        {
            return None;
        }
        Some(Self {
            code,
            frame,
            globals,
            global: bindings.map(|(global, shape, ..)| (global, shape)),
            regs,
            edit,
            producer,
            properties,
            builtin_registers,
            method_destinations,
            words,
            spans,
            names,
            reads,
            calls,
            stores,
            branches,
            header,
            len,
        })
    }
    // The test loads at most two names. Read them without changing the
    // scratch registers first, leaving the failed test for scalar dispatch.
    fn begin_trip(&mut self) -> Option<bool> {
        let first = self.code[self.header];
        let cmp = self.code[self.len - 2];
        let jump = self.code[self.len - 1];
        let lhs = self.frame[usize::from(first.lhs)];
        let reload = (self.header + 4 == self.len).then_some(self.code[self.header + 1]);
        let rhs = self.frame[usize::from(reload.map_or(cmp.rhs, |op| op.lhs))];
        let test = compare(cmp.opcode, lhs.number()?, rhs.number()?)?;
        if test != (jump.opcode == Op::JumpIf) {
            return Some(false);
        }
        if first.opcode == Op::LoadName {
            self.frame[usize::from(first.dst)] = lhs;
        }
        if let Some(load) = reload {
            self.frame[usize::from(load.dst)] = rhs;
        }
        self.frame[usize::from(cmp.dst)] = Cell::Boolean(test);
        Some(true)
    }

    // One bit per original instruction. A forward jump may omit a whole
    // operation, including the method read, result register and its cost.
    fn trip(&mut self, queue: &mut Queue<'_>) -> Option<(u32, u32)> {
        let mut path = u32::MAX.checked_shr((32 - self.len) as u32)? & (u32::MAX << self.header);
        let mut appends = 0;
        let mut ip = 0;
        while ip < self.header {
            let op = self.code[ip];
            let bit = 1u32 << ip;
            path |= bit;
            let lhs = self.frame[usize::from(op.lhs)];
            let rhs = self.frame[usize::from(op.rhs)];
            let dst = usize::from(op.dst);
            let result = match op.opcode {
                Op::LoadInt => Cell::Integer(op.payload as i64),
                Op::Move | Op::LoadName
                    if matches!(
                        lhs,
                        Cell::Array(_) | Cell::Integer(_) | Cell::Boolean(_) | Cell::Closure(_)
                    ) =>
                {
                    lhs
                }
                Op::PutName => Cell::Integer(lhs.number()?),
                Op::Call => {
                    let producer = self.producer.as_mut()?;
                    if lhs != Cell::Closure(producer.closure) {
                        return None;
                    }
                    Cell::Integer(producer.call()?)
                }
                Op::GetPropertyStatic if matches!(lhs, Cell::Array(_)) => match self.properties[ip]
                {
                    Cell::Unknown => Cell::Integer(queue.len() as i64),
                    method => method,
                },
                Op::CallMethod if matches!(lhs, Cell::Array(_)) => {
                    let argc = op.payload >> 32;
                    let result = match (rhs, argc) {
                        (Cell::Push, 1) => {
                            let arg = self.frame[op.payload as u32 as usize].number()?;
                            queue.push(arg)?;
                            queue.len() as i64
                        }
                        (Cell::Pop, 0) => queue.remove(false)?,
                        (Cell::Shift, 0) => queue.remove(true)?,
                        _ => return None,
                    };
                    Cell::Integer(result)
                }
                Op::SetProperty | Op::SetPropertySloppy
                    if matches!(self.frame[dst], Cell::Array(_)) =>
                {
                    let index = u32::try_from(lhs.number()?).ok()?;
                    let value = rhs.number()?;
                    if index as usize == queue.len() {
                        queue.push(value)?;
                        appends |= bit;
                    } else if (index as usize) < queue.source.len() && queue.suffix.is_empty() {
                        *queue.overwrites.get_mut(queue.count)? =
                            (index, i32::try_from(value).ok()?);
                        queue.count += 1;
                    } else {
                        return None;
                    }
                    ip += 1;
                    continue;
                }
                Op::Add => Cell::Integer(integer(fast_js_int_add(lhs.number()?, rhs.number()?))?),
                Op::Sub => Cell::Integer(integer(fast_js_int_sub(lhs.number()?, rhs.number()?))?),
                Op::Mul => Cell::Integer(integer(fast_js_int_mul(lhs.number()?, rhs.number()?))?),
                Op::Mod => Cell::Integer(integer(fast_js_int_mod(lhs.number()?, rhs.number()?))?),
                Op::Inc => Cell::Integer(integer(fast_js_int_add(lhs.number()?, 1))?),
                Op::Dec => Cell::Integer(integer(fast_js_int_sub(lhs.number()?, 1))?),
                Op::Lt | Op::Lte | Op::Gt | Op::Gte | Op::StrictEq | Op::StrictNotEq => {
                    Cell::Boolean(compare(op.opcode, lhs.number()?, rhs.number()?)?)
                }
                Op::JumpIf | Op::JumpIfNot => {
                    let Cell::Boolean(test) = lhs else {
                        return None;
                    };
                    ip = if test == (op.opcode == Op::JumpIf) {
                        op.payload as usize
                    } else {
                        ip + 1
                    };
                    continue;
                }
                _ => return None,
            };
            self.frame[dst] = result;
            ip += 1;
        }
        Some((path, appends))
    }

    fn fold_name(&self, ip: usize, mode: WitnessMode, witness: &mut DeterministicEventWitness) {
        let (start, end) = self.spans[ip];
        if mode == WitnessMode::ComposableV1 {
            witness.append_composable(self.words[start]);
        } else {
            fold_witness_words_repeated(mode, witness, &self.words[start..end], 1, 1);
        }
    }

    // The heap is immutable for this entire projection. Resolve the actual
    // row for every access, including aliases. A hole must return to the
    // interpreter for prototype lookup, even inside a previously seen row.
    fn indexed(core: &InterpreterCore, id: ObjectId, index: u32) -> Option<Cell> {
        let (shape, obj) = core.heap.value.get_with_shape(id.0 as usize)?;
        if shape == SHAPE_ID_UNVERIFIED || !obj.is_array || obj.rare.is_some() {
            return None;
        }
        let tag = obj.properties.get_index_tagged(index)?;
        if let Some(n) = tag.as_smi() {
            return Some(Cell::Integer(i64::from(n)));
        }
        if let Some(row) = tag.as_object_id() {
            return Some(Cell::Array(row));
        }
        // Use the ordinary decoder for packed doubles, including -0.
        Cell::from_scalar(FastScalar::from_value(
            &obj.properties.get_index_value(index)?,
        )?)
    }

    fn scan_trip(
        &mut self,
        core: &InterpreterCore,
        mode: WitnessMode,
        witness: &mut DeterministicEventWitness,
    ) -> Option<u32> {
        let mut path = u32::MAX.checked_shr((32 - self.len) as u32)? & (u32::MAX << self.header);
        for ip in self.header..self.len - 2 {
            self.fold_name(ip, mode, witness);
        }
        let mut ip = 0;
        while ip < self.header {
            let op = self.code[ip];
            path |= 1u32 << ip;
            let lhs = self.frame[usize::from(op.lhs)];
            let rhs = self.frame[usize::from(op.rhs)];
            let result = match op.opcode {
                Op::LoadInt => Cell::Integer(op.payload as i64),
                Op::LoadName => {
                    self.fold_name(ip, mode, witness);
                    lhs
                }
                Op::Move if lhs != Cell::Unknown => lhs,
                Op::PutName => {
                    lhs.numeric()?;
                    try_encode_lossless_inline_tagged(&lhs.value())?;
                    lhs
                }
                Op::GetProperty => {
                    let Cell::Array(id) = lhs else { return None };
                    let index = u32::try_from(rhs.number()?).ok()?;
                    let value = Self::indexed(core, id, index)?;
                    fold_own_index_property_found_mode(mode, witness, index, id);
                    value
                }
                Op::Inc => Cell::from_scalar(fast_js_int_add(lhs.number()?, 1))?,
                Op::Dec => Cell::from_scalar(fast_js_int_sub(lhs.number()?, 1))?,
                Op::JumpIf | Op::JumpIfNot => {
                    let test = match lhs {
                        Cell::Boolean(b) => b,
                        Cell::Integer(n) => n != 0,
                        Cell::Float(f) => f.inner() != 0.0 && !f.is_nan(),
                        _ => return None,
                    };
                    ip = if test == (op.opcode == Op::JumpIf) {
                        op.payload as usize
                    } else {
                        ip + 1
                    };
                    continue;
                }
                _ => Cell::from_scalar(lhs.numeric()?.callback_binary(op.opcode, rhs.numeric()?)?)?,
            };
            self.frame[usize::from(op.dst)] = result;
            ip += 1;
        }
        Some(path)
    }

    fn scan(
        &mut self,
        core: &mut InterpreterCore,
        limits: &Limits<'_>,
        window: super::TripWindow,
        mut witness: DeterministicEventWitness,
    ) -> AttemptOutcome {
        let mut iterations = 0;
        let mut observed = 0;
        let mut poll = window.first_interval;
        let mut ticks = 0;
        let mut extra_ticks = 0;
        let mut writes = 0;
        while iterations < window.cap {
            if iterations == poll {
                if limits
                    .checkpoint
                    .is_some_and(|guard| guard.is_cancel_pending())
                {
                    return AttemptOutcome::CancelPending;
                }
                poll = poll.saturating_add(window.interval);
            }
            match self.begin_trip() {
                Some(true) => {}
                Some(false) => break,
                None => return AttemptOutcome::Ineligible,
            }
            let Some(path) = self.scan_trip(core, limits.witness_mode, &mut witness) else {
                return AttemptOutcome::Ineligible;
            };
            observed |= path;
            ticks += u64::from(path.count_ones());
            extra_ticks += 2 * u64::from((path & self.names).count_ones());
            writes += u64::from((path & !self.branches).count_ones());
            iterations += 1;
        }
        if iterations < MIN_TRIPS || observed & self.reads & !self.names == 0 {
            return AttemptOutcome::Ineligible;
        }
        if limits
            .checkpoint
            .is_some_and(|guard| guard.is_cancel_pending())
        {
            return AttemptOutcome::CancelPending;
        }
        let written = self.written(observed);
        let dirty_end = self.publish(core, written);
        let mut written_oids = [ObjectId(0); MAX_PROP_SLOTS];
        let writes_global = written >> self.regs != 0;
        if let Some((id, _)) = self.global {
            written_oids[0] = id;
        }
        #[cfg(test)]
        ARRAY_SCAN_TRIPS.with(|total| total.set(total.get() + iterations));
        AttemptOutcome::Ran(Batch {
            iterations,
            allocations: 0,
            heap_delta: 0,
            register_delta: 0,
            calls: None,
            #[cfg(test)]
            reduced: 0,
            ticks: ticks + extra_ticks,
            extra_ticks,
            writes,
            dirty_end,
            det_witness: witness,
            written_oids,
            written_oid_len: usize::from(writes_global),
        })
    }

    fn publish(&self, core: &mut InterpreterCore, mut mask: u64) -> usize {
        let base = core.register_base;
        let mut dirty_end = base;
        while mask != 0 {
            let i = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let value = self.frame[i].value();
            if i < self.regs {
                core.registers.value[base + i] = value;
                dirty_end = base + i + 1;
            } else {
                let (global, shape) = self
                    .global
                    .expect("synthetic slots require a global binding");
                let ok = core.heap.value.overwrite_plain_ordinary_slot_with_shape(
                    global.0 as usize,
                    shape,
                    self.globals[i],
                    &value,
                );
                debug_assert_eq!(ok, Some(true), "verified numeric global");
            }
        }
        dirty_end
    }

    fn written(&self, path: u32) -> u64 {
        let mut writes = path & !(self.stores | self.branches);
        let mut registers = 0;
        while writes != 0 {
            let ip = writes.trailing_zeros() as usize;
            writes &= writes - 1;
            registers |= 1u64 << self.code[ip].dst;
        }
        registers
    }

    fn witness(
        &mut self,
        program: &CompactTier1Program,
        mode: WitnessMode,
        path: u32,
        iterations: u64,
        witness: &mut DeterministicEventWitness,
    ) {
        let mut len = 0;
        for ip in (self.header..self.len).chain(0..self.header) {
            if (self.reads & path) & (1 << ip) != 0 {
                let (start, end) = self.spans[ip];
                self.words.copy_within(start..end, len);
                len += end - start;
            }
        }
        // The call occupies one span, with one event for each binding
        // read inside it. All paths containing a producer are straight.
        let extra = self.producer.as_ref().map_or(0, |p| p.observations() - 1);
        // The staging limit can end a batch mid-quantum. Ordinary trips
        // before the next batch interrupt an otherwise identical run.
        program.witness_folds.fold_interrupted(
            mode,
            witness,
            &self.words[..len],
            u64::from((self.reads & path).count_ones()) + extra,
            iterations,
        );
    }
}

fn compare(op: Op, lhs: i64, rhs: i64) -> Option<bool> {
    Some(match op {
        Op::Lt => lhs < rhs,
        Op::Lte => lhs <= rhs,
        Op::Gt => lhs > rhs,
        Op::Gte => lhs >= rhs,
        Op::StrictEq => lhs == rhs,
        Op::StrictNotEq => lhs != rhs,
        _ => return None,
    })
}

#[inline(never)]
pub(super) fn attempt(
    core: &mut InterpreterCore,
    module: &Ir3Module,
    program: &CompactTier1Program,
    ic: &ModuleIcTable,
    quantum: CompactLoopQuantum,
    mut witness: DeterministicEventWitness,
    limits: Limits<'_>,
) -> AttemptOutcome {
    let lo = quantum.scc_lo as usize;
    let Some(ops) = program
        .fast_ops_slice()
        .get(lo..lo + quantum.scc_contiguous_len as usize)
    else {
        return AttemptOutcome::Ineligible;
    };
    // Empty IC entries become available on the first ordinary traversal.
    if ops.iter().enumerate().any(|(i, op)| {
        matches!(
            op.opcode,
            Op::LoadName | Op::PutName | Op::CreateDataProperty
        ) && matches!(ic.slots.get(lo + i), Some(IpIcSlot::Empty))
    }) {
        return limits.defer();
    }
    let Some(mut plan) = Plan::prepare(core, module, program, ic, lo, ops, &limits) else {
        return AttemptOutcome::Ineligible;
    };
    let count = |mask: u32| u64::from(mask.count_ones());
    let callee_ops = plan.producer.as_ref().map_or(0, Producer::opcodes);
    let callee_extra = 2 * plan.producer.as_ref().map_or(0, Producer::observations);
    let ticks = ops.len() as u64
        + 2 * count(plan.names)
        + 6 * count(plan.stores)
        + callee_ops
        + callee_extra;
    let Some(window) = limits.window(core, ticks) else {
        return limits.defer();
    };
    let Some(edit) = plan.edit else {
        return plan.scan(core, &limits, window, witness);
    };
    if ops.iter().any(|op| op.opcode == Op::NewObject) {
        let Some(caches) = ic.slots.get(lo..lo + ops.len()) else {
            return AttemptOutcome::Ineligible;
        };
        return plan
            .append_rows(core, program, caches, &limits, window, witness)
            .unwrap_or(AttemptOutcome::Ineligible);
    }
    let source = core
        .heap
        .value
        .get(edit.array.0 as usize)
        .and_then(|obj| obj.properties.packed_smi_slice())
        .expect("guarded packed receiver");
    // Even an empty module specifier carries the base string charge.
    // Allow every method destination to be live at once, then require
    // exactly the same charged register set at the next loop header.
    let temporary_bytes =
        u64::from((plan.method_destinations & !plan.builtin_registers).count_ones())
            * InterpreterCore::estimate_string_bytes("")
            + plan.producer.as_ref().map_or(0, |p| p.frame_bytes);
    let Some(available) = limits.heap_headroom.checked_sub(temporary_bytes) else {
        return AttemptOutcome::Ineligible;
    };
    let before = source.len() as u32;
    let mut queue = Queue::new(source, available);
    let max_edits = (plan.calls | plan.stores).count_ones().max(1);
    let cap = window
        .cap
        .min(STAGED as u64 / u64::from(max_edits))
        .min(plan.producer.as_ref().map_or(u64::MAX, |p| p.cap));
    let mut observed = None;
    let mut iterations = 0;
    let mut poll = window.first_interval;
    while iterations < cap {
        if iterations == poll {
            if limits
                .checkpoint
                .is_some_and(|guard| guard.is_cancel_pending())
            {
                return AttemptOutcome::CancelPending;
            }
            poll = poll.saturating_add(window.interval);
        }
        match plan.begin_trip() {
            Some(true) => {}
            Some(false) => break,
            None => return AttemptOutcome::Ineligible,
        }
        let Some(trace) = plan.trip(&mut queue) else {
            return AttemptOutcome::Ineligible;
        };
        if *observed.get_or_insert(trace) != trace {
            return AttemptOutcome::Ineligible;
        }
        iterations += 1;
    }
    let Some((path, appends)) = observed else {
        return AttemptOutcome::Ineligible;
    };
    if iterations < MIN_TRIPS || path & (plan.calls | plan.stores) == 0 {
        return AttemptOutcome::Ineligible;
    }
    let written = plan.written(path);
    let mut affected = (plan.builtin_registers | plan.method_destinations) & written;
    while affected != 0 {
        let index = affected.trailing_zeros() as usize;
        affected &= affected - 1;
        if matches!(plan.frame[index], Cell::Push | Cell::Shift | Cell::Pop)
            != (plan.builtin_registers & (1u64 << index) != 0)
        {
            return AttemptOutcome::Ineligible;
        }
    }
    let mut names = written >> plan.regs;
    while names != 0 {
        let i = plan.regs + names.trailing_zeros() as usize;
        names &= names - 1;
        if try_encode_lossless_inline_tagged(&plan.frame[i].value()).is_none() {
            return AttemptOutcome::Ineligible;
        }
    }
    // Every hit in a run has the same path and the same property owners.
    // The length and numeric values can still be different on every trip.
    if limits
        .checkpoint
        .is_some_and(|guard| guard.is_cancel_pending())
    {
        return AttemptOutcome::CancelPending;
    }
    plan.witness(program, limits.witness_mode, path, iterations, &mut witness);
    if limits
        .checkpoint
        .is_some_and(|guard| guard.is_cancel_pending())
    {
        return AttemptOutcome::CancelPending;
    }
    let Some(heap_delta) = core.heap.value.commit_packed_smi_edit(
        edit.array.0 as usize,
        edit.shape,
        before,
        queue.retained,
        &queue.pushed[queue.suffix],
        &queue.overwrites[..queue.count],
    ) else {
        return AttemptOutcome::Ineligible;
    };
    let mut dirty_end = plan.publish(core, written);
    let calls = plan.producer.as_ref().map(|producer| {
        let (global, shape) = plan.global.expect("guarded producer binding");
        dirty_end = dirty_end.max(producer.publish(core, global, shape));
        #[cfg(test)]
        PRODUCER_TRIPS.with(|total| total.set(total.get() + iterations));
        Calls::Direct(producer.function, iterations)
    });
    let extra = callee_extra
        + 2 * count(plan.names & path)
        + 4 * count(plan.stores & path & !appends)
        + (3 + u64::from(edit.proto_steps)) * count(appends);
    let writes = callee_ops
        + count(path & !plan.branches)
        + 2 * count(plan.calls & path)
        + 5 * count(plan.stores & path & !appends)
        + 7 * count(appends);
    let mut written_oids = [edit.array; MAX_PROP_SLOTS];
    if let Some((id, _)) = plan.global {
        written_oids[1] = id;
    }
    #[cfg(test)]
    ARRAY_BATCH_TRIPS.with(|total| total.set(total.get() + iterations));
    AttemptOutcome::Ran(Batch {
        iterations,
        allocations: 0,
        heap_delta,
        register_delta: 0,
        calls,
        #[cfg(test)]
        reduced: 0,
        ticks: (count(path) + callee_ops + extra) * iterations,
        extra_ticks: extra * iterations,
        writes: writes * iterations,
        dirty_end,
        det_witness: witness,
        written_oids,
        written_oid_len: if written >> plan.regs == 0 && plan.producer.is_none() {
            1
        } else {
            2
        },
    })
}

#[cfg(test)]
thread_local! {
    pub(in crate::baseline_interpreter::compact_fast_paths) static PRODUCER_TRIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    pub(in crate::baseline_interpreter::compact_fast_paths) static ARRAY_BATCH_TRIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    pub(in crate::baseline_interpreter::compact_fast_paths) static ARRAY_SCAN_TRIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    pub(in crate::baseline_interpreter::compact_fast_paths) static ARRAY_ROW_TRIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
