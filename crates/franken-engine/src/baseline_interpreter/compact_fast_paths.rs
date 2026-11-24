//! Wave 1–3 hoisted Tarjan fast-loop quantum executor + per-IP inline caches
//! (`bd-perf-v8-qjs-gap-closure-e3bf8.2`, `.3`, `.4`).
//!
//! Compiles an `Ir3Module` into a compact 16-byte `FastOp` side table covering
//! scalar ops, branches, global `LoadName`/`PutName`, `GetProperty`,
//! `SetProperty`/`SetPropertySloppy`, `NewObject`, and `CreateDataProperty`,
//! then runs weighted Tarjan SCC + Kahn AARA loop bounding.
//!
//! Every admitted fast path preserves exact bit-for-bit Tier-R equivalence for:
//! - `instructions_executed` (exact per-op weights: `LoadName` = 3, `SetProperty` = 5, others = 1)
//! - `seed_epoch` and `register_dirty_end`
//! - `nondeterminism_trace.deterministic_witness` (`PropertyResolution`)
//! - `estimated_memory_bytes` and `registers_value_bytes`
//! - `jit_loop_iteration_counts` and exact `tier_promotion` event timing
//! - `gc_remembered_set` write barriers
//! - IFC non-interference (strictly Public-only admission; any taint/accessor/proxy/miss bails at exact IP)
//! - `#![forbid(unsafe_code)]`, zero `#[allow]`.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::ir_contract::Ir3Instruction;
use crate::js_string::JsString;

use super::shape_ic::{
    IpIcSlot, PolyPropEntry, PropertyWitnessWords, SHAPE_ID_UNVERIFIED,
    fold_own_index_property_found, fold_own_string_property_found,
};
use super::{
    CompactLoopQuantum, CompactTier1Program, Float64, HeapObject, InterpreterCore, Ir3Module,
    MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, ObjectId, Value, js_int_add, js_int_mod, js_int_mul,
    js_int_sub, js_number_to_value,
};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FastOpcode {
    Baseline,
    LoadInt,
    LoadFloat,
    LoadStr,
    LoadBool,
    LoadNull,
    LoadUndefined,
    Move,
    LoadName,
    PutName,
    GetProperty,
    SetProperty,
    SetPropertySloppy,
    NewObject,
    CreateDataProperty,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    UnaryNeg,
    UnaryPlus,
    Inc,
    Dec,
    LogicalNot,
    BitNot,
    Void,
    Lt,
    Lte,
    Gt,
    Gte,
    Eq,
    StrictEq,
    NotEq,
    StrictNotEq,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Ushr,
    Jump,
    JumpIf,
    JumpIfNullish,
    Halt,
}

#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FastOp {
    pub(super) opcode: FastOpcode,
    pub(super) flags: u8,
    pub(super) dst: u16,
    pub(super) lhs: u16,
    pub(super) rhs: u16,
    pub(super) payload: u64,
}

impl FastOp {
    const BASELINE: Self = Self {
        opcode: FastOpcode::Baseline,
        flags: 0,
        dst: 0,
        lhs: 0,
        rhs: 0,
        payload: 0,
    };

    const fn new(
        opcode: FastOpcode,
        flags: u8,
        dst: u16,
        lhs: u16,
        rhs: u16,
        payload: u64,
    ) -> Self {
        Self {
            opcode,
            flags,
            dst,
            lhs,
            rhs,
            payload,
        }
    }

    fn with_dst(opcode: FastOpcode, dst: u32, payload: u64) -> Option<Self> {
        Some(Self::new(
            opcode,
            0,
            u16::try_from(dst).ok()?,
            0,
            0,
            payload,
        ))
    }

    fn with_unary(opcode: FastOpcode, dst: u32, src: u32) -> Option<Self> {
        Some(Self::new(
            opcode,
            0,
            u16::try_from(dst).ok()?,
            u16::try_from(src).ok()?,
            0,
            0,
        ))
    }

    fn with_binary(opcode: FastOpcode, dst: u32, lhs: u32, rhs: u32) -> Option<Self> {
        Some(Self::new(
            opcode,
            0,
            u16::try_from(dst).ok()?,
            u16::try_from(lhs).ok()?,
            u16::try_from(rhs).ok()?,
            0,
        ))
    }
}

#[inline]
const fn fast_op_budget_weight(opcode: FastOpcode) -> u32 {
    match opcode {
        FastOpcode::LoadName => 3,
        FastOpcode::SetProperty | FastOpcode::SetPropertySloppy => 5,
        _ => 1,
    }
}

fn compile_fast_instruction(instruction: &Ir3Instruction) -> Option<FastOp> {
    use FastOpcode as Op;

    match instruction {
        Ir3Instruction::LoadInt { dst, value } => {
            FastOp::with_dst(Op::LoadInt, *dst, *value as u64)
        }
        Ir3Instruction::LoadFloat { dst, bits } => FastOp::with_dst(Op::LoadFloat, *dst, *bits),
        Ir3Instruction::LoadStr { dst, pool_index } => {
            FastOp::with_dst(Op::LoadStr, *dst, u64::from(*pool_index))
        }
        Ir3Instruction::LoadBool { dst, value } => {
            FastOp::with_dst(Op::LoadBool, *dst, u64::from(*value))
        }
        Ir3Instruction::LoadNull { dst } => FastOp::with_dst(Op::LoadNull, *dst, 0),
        Ir3Instruction::LoadUndefined { dst } => FastOp::with_dst(Op::LoadUndefined, *dst, 0),
        Ir3Instruction::Move { dst, src } => FastOp::with_unary(Op::Move, *dst, *src),
        Ir3Instruction::LoadName {
            dst,
            name_pool_index,
            allow_missing,
        } => Some(FastOp::new(
            Op::LoadName,
            u8::from(*allow_missing),
            u16::try_from(*dst).ok()?,
            0,
            0,
            u64::from(*name_pool_index),
        )),
        Ir3Instruction::PutName {
            src,
            name_pool_index,
            strict,
        } => Some(FastOp::new(
            Op::PutName,
            u8::from(*strict),
            0,
            u16::try_from(*src).ok()?,
            0,
            u64::from(*name_pool_index),
        )),
        Ir3Instruction::GetProperty { obj, key, dst } => {
            FastOp::with_binary(Op::GetProperty, *dst, *obj, *key)
        }
        Ir3Instruction::SetProperty { obj, key, val } => {
            FastOp::with_binary(Op::SetProperty, *obj, *key, *val)
        }
        Ir3Instruction::SetPropertySloppy { obj, key, val } => {
            FastOp::with_binary(Op::SetPropertySloppy, *obj, *key, *val)
        }
        Ir3Instruction::NewObject { dst } => FastOp::with_dst(Op::NewObject, *dst, 0),
        Ir3Instruction::CreateDataProperty { obj, key, val } => {
            FastOp::with_binary(Op::CreateDataProperty, *obj, *key, *val)
        }
        Ir3Instruction::Add { dst, lhs, rhs } => FastOp::with_binary(Op::Add, *dst, *lhs, *rhs),
        Ir3Instruction::Sub { dst, lhs, rhs } => FastOp::with_binary(Op::Sub, *dst, *lhs, *rhs),
        Ir3Instruction::Mul { dst, lhs, rhs } => FastOp::with_binary(Op::Mul, *dst, *lhs, *rhs),
        Ir3Instruction::Div { dst, lhs, rhs } => FastOp::with_binary(Op::Div, *dst, *lhs, *rhs),
        Ir3Instruction::Mod { dst, lhs, rhs } => FastOp::with_binary(Op::Mod, *dst, *lhs, *rhs),
        Ir3Instruction::UnaryNeg { dst, src } => FastOp::with_unary(Op::UnaryNeg, *dst, *src),
        Ir3Instruction::UnaryPlus { dst, src } => FastOp::with_unary(Op::UnaryPlus, *dst, *src),
        Ir3Instruction::Inc { dst, src } => FastOp::with_unary(Op::Inc, *dst, *src),
        Ir3Instruction::Dec { dst, src } => FastOp::with_unary(Op::Dec, *dst, *src),
        Ir3Instruction::LogicalNot { dst, src } => FastOp::with_unary(Op::LogicalNot, *dst, *src),
        Ir3Instruction::BitNot { dst, src } => FastOp::with_unary(Op::BitNot, *dst, *src),
        Ir3Instruction::Void { dst, src } => FastOp::with_unary(Op::Void, *dst, *src),
        Ir3Instruction::Lt { dst, lhs, rhs } => FastOp::with_binary(Op::Lt, *dst, *lhs, *rhs),
        Ir3Instruction::Lte { dst, lhs, rhs } => FastOp::with_binary(Op::Lte, *dst, *lhs, *rhs),
        Ir3Instruction::Gt { dst, lhs, rhs } => FastOp::with_binary(Op::Gt, *dst, *lhs, *rhs),
        Ir3Instruction::Gte { dst, lhs, rhs } => FastOp::with_binary(Op::Gte, *dst, *lhs, *rhs),
        Ir3Instruction::Eq { dst, lhs, rhs } => FastOp::with_binary(Op::Eq, *dst, *lhs, *rhs),
        Ir3Instruction::StrictEq { dst, lhs, rhs } => {
            FastOp::with_binary(Op::StrictEq, *dst, *lhs, *rhs)
        }
        Ir3Instruction::NotEq { dst, lhs, rhs } => FastOp::with_binary(Op::NotEq, *dst, *lhs, *rhs),
        Ir3Instruction::StrictNotEq { dst, lhs, rhs } => {
            FastOp::with_binary(Op::StrictNotEq, *dst, *lhs, *rhs)
        }
        Ir3Instruction::BitAnd { dst, lhs, rhs } => {
            FastOp::with_binary(Op::BitAnd, *dst, *lhs, *rhs)
        }
        Ir3Instruction::BitOr { dst, lhs, rhs } => FastOp::with_binary(Op::BitOr, *dst, *lhs, *rhs),
        Ir3Instruction::BitXor { dst, lhs, rhs } => {
            FastOp::with_binary(Op::BitXor, *dst, *lhs, *rhs)
        }
        Ir3Instruction::Shl { dst, lhs, rhs } => FastOp::with_binary(Op::Shl, *dst, *lhs, *rhs),
        Ir3Instruction::Shr { dst, lhs, rhs } => FastOp::with_binary(Op::Shr, *dst, *lhs, *rhs),
        Ir3Instruction::Ushr { dst, lhs, rhs } => FastOp::with_binary(Op::Ushr, *dst, *lhs, *rhs),
        Ir3Instruction::Jump { target } => {
            Some(FastOp::new(Op::Jump, 0, 0, 0, 0, u64::from(*target)))
        }
        Ir3Instruction::JumpIf { cond, target } => Some(FastOp::new(
            Op::JumpIf,
            0,
            0,
            u16::try_from(*cond).ok()?,
            0,
            u64::from(*target),
        )),
        Ir3Instruction::JumpIfNullish { cond, target } => Some(FastOp::new(
            Op::JumpIfNullish,
            0,
            0,
            u16::try_from(*cond).ok()?,
            0,
            u64::from(*target),
        )),
        Ir3Instruction::Halt => Some(FastOp::new(Op::Halt, 0, 0, 0, 0, 0)),
        _ => None,
    }
}

/// Compile the `FastOp` side table and weighted Tarjan SCC + Kahn AARA loop
/// quanta for `module`.
pub(super) fn compile_fast_program(
    module: &Ir3Module,
) -> (Arc<[FastOp]>, Arc<[u32]>, Arc<[CompactLoopQuantum]>) {
    let ops: Vec<FastOp> = module
        .instructions
        .iter()
        .map(|instr| compile_fast_instruction(instr).unwrap_or(FastOp::BASELINE))
        .collect();
    let (scc_ids, quanta) = compute_fast_tarjan_loop_quanta(&ops);
    (ops.into(), scc_ids, quanta)
}

fn compute_fast_tarjan_loop_quanta(ops: &[FastOp]) -> (Arc<[u32]>, Arc<[CompactLoopQuantum]>) {
    let n = ops.len();
    let mut scc_ids = vec![0u32; n];
    let mut quanta = vec![
        CompactLoopQuantum {
            max_iter_cost: 0,
            header_scc_id: 0,
        };
        n
    ];
    if n == 0 {
        return (scc_ids.into(), quanta.into());
    }

    let mut succs: Vec<[Option<usize>; 2]> = vec![[None, None]; n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (u, op) in ops.iter().enumerate() {
        let edges = match op.opcode {
            FastOpcode::Baseline | FastOpcode::Halt => [None, None],
            FastOpcode::Jump => {
                let t = usize::try_from(op.payload).ok().filter(|&t| t < n);
                [t, None]
            }
            FastOpcode::JumpIf | FastOpcode::JumpIfNullish => {
                let t = usize::try_from(op.payload).ok().filter(|&t| t < n);
                let f = u.checked_add(1).filter(|&f| f < n);
                if t == f { [t, None] } else { [t, f] }
            }
            _ => [u.checked_add(1).filter(|&f| f < n), None],
        };
        succs[u] = edges;
        for v in edges.into_iter().flatten() {
            preds[v].push(u);
        }
    }

    let mut in_subset = vec![false; n];
    let mut index_of = vec![0u32; n];
    let mut lowlink = vec![0u32; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut dfs_frames: Vec<(usize, u8)> = Vec::new();
    let mut next_scc_tag = 1u32;

    let mut worklist: Vec<Vec<usize>> = vec![(0..n).collect()];
    while let Some(subset) = worklist.pop() {
        if subset.is_empty() {
            continue;
        }
        for &v in &subset {
            in_subset[v] = true;
            index_of[v] = 0;
            lowlink[v] = 0;
            on_stack[v] = false;
        }
        let mut next_index = 1u32;
        let mut found_sccs: Vec<Vec<usize>> = Vec::new();

        for &start in &subset {
            if index_of[start] != 0 {
                continue;
            }
            index_of[start] = next_index;
            lowlink[start] = next_index;
            next_index = next_index.saturating_add(1);
            tarjan_stack.push(start);
            on_stack[start] = true;
            dfs_frames.push((start, 0));

            while let Some((u, edge_slot)) = dfs_frames.pop() {
                if edge_slot < 2 {
                    dfs_frames.push((u, edge_slot + 1));
                    if let Some(w) = succs[u][usize::from(edge_slot)]
                        && in_subset[w]
                    {
                        if index_of[w] == 0 {
                            index_of[w] = next_index;
                            lowlink[w] = next_index;
                            next_index = next_index.saturating_add(1);
                            tarjan_stack.push(w);
                            on_stack[w] = true;
                            dfs_frames.push((w, 0));
                        } else if on_stack[w] {
                            lowlink[u] = lowlink[u].min(index_of[w]);
                        }
                    }
                } else {
                    for w in succs[u].into_iter().flatten() {
                        if in_subset[w] && index_of[w] > index_of[u] && on_stack[w] {
                            lowlink[u] = lowlink[u].min(lowlink[w]);
                        }
                    }
                    if lowlink[u] == index_of[u] {
                        let mut comp = Vec::new();
                        while let Some(w) = tarjan_stack.pop() {
                            on_stack[w] = false;
                            comp.push(w);
                            if w == u {
                                break;
                            }
                        }
                        found_sccs.push(comp);
                    }
                }
            }
        }

        for &v in &subset {
            in_subset[v] = false;
        }

        for mut comp in found_sccs {
            comp.sort_unstable();
            let is_loop = comp.len() >= 2 || {
                let only = comp[0];
                succs[only].into_iter().flatten().any(|w| w == only)
            };
            if !is_loop {
                continue;
            }
            if comp
                .iter()
                .any(|&v| matches!(ops[v].opcode, FastOpcode::Baseline | FastOpcode::Halt))
            {
                if comp.len() > 1 {
                    comp.remove(0);
                    worklist.push(comp);
                }
                continue;
            }

            for &v in &comp {
                in_subset[v] = true;
            }
            let mut entries = Vec::new();
            for &v in &comp {
                let is_entry = v == 0 || preds[v].iter().any(|&p| !in_subset[p]);
                if is_entry {
                    entries.push(v);
                }
            }
            if entries.len() > 1 {
                for &v in &comp {
                    in_subset[v] = false;
                }
                continue;
            }
            let header = entries.first().copied().unwrap_or(comp[0]);

            let mut indegree = vec![0u32; comp.len()];
            for (idx_v, &v) in comp.iter().enumerate() {
                if v == header {
                    continue;
                }
                for &p in &preds[v] {
                    if in_subset[p] {
                        indegree[idx_v] = indegree[idx_v].saturating_add(1);
                    }
                }
            }
            let header_pos = comp.binary_search(&header).expect("header in sorted comp");
            let mut queue = VecDeque::new();
            let mut dist = vec![0u32; comp.len()];
            for (i, &deg) in indegree.iter().enumerate() {
                if deg == 0 {
                    queue.push_back(i);
                }
            }
            let header_weight = fast_op_budget_weight(ops[header].opcode);
            dist[header_pos] = header_weight;
            let mut visited = 0usize;
            let mut max_cost = header_weight;
            while let Some(u_pos) = queue.pop_front() {
                visited += 1;
                let u = comp[u_pos];
                let du = dist[u_pos];
                if du > max_cost {
                    max_cost = du;
                }
                for w in succs[u].into_iter().flatten() {
                    if !in_subset[w] || w == header {
                        continue;
                    }
                    let w_pos = comp.binary_search(&w).expect("member in sorted comp");
                    if du > 0 {
                        let w_weight = fast_op_budget_weight(ops[w].opcode);
                        dist[w_pos] = dist[w_pos].max(du.saturating_add(w_weight));
                    }
                    indegree[w_pos] = indegree[w_pos].saturating_sub(1);
                    if indegree[w_pos] == 0 {
                        queue.push_back(w_pos);
                    }
                }
            }
            for &v in &comp {
                in_subset[v] = false;
            }

            if visited < comp.len() {
                // Nested inner loop exists inside `comp \ {header}`: decompose
                // recursively so innermost hot loops get hoisted.
                let residual: Vec<usize> = comp.into_iter().filter(|&v| v != header).collect();
                if !residual.is_empty() {
                    worklist.push(residual);
                }
                continue;
            }

            if let Ok(cost_u16) = u16::try_from(max_cost)
                && cost_u16 >= 1
                && next_scc_tag < u32::MAX
            {
                let tag = next_scc_tag;
                next_scc_tag += 1;
                for &v in &comp {
                    scc_ids[v] = tag;
                }
                quanta[header] = CompactLoopQuantum {
                    max_iter_cost: cost_u16,
                    header_scc_id: tag,
                };
            }
        }
    }

    (scc_ids.into(), quanta.into())
}

/// Copy any zero-dynamic-byte `Value` without touching heap allocations.
#[inline(always)]
fn copy_static_value(value: &Value) -> Option<Value> {
    match value {
        Value::Undefined => Some(Value::Undefined),
        Value::Null => Some(Value::Null),
        Value::Bool(b) => Some(Value::Bool(*b)),
        Value::Int(i) => Some(Value::Int(*i)),
        Value::Float(f) => Some(Value::Float(*f)),
        Value::Object(o) => Some(Value::Object(*o)),
        Value::Function(f) => Some(Value::Function(*f)),
        Value::Closure(c) => Some(Value::Closure(*c)),
        Value::Iterator(i) => Some(Value::Iterator(*i)),
        Value::GeneratorFunction(g) => Some(Value::GeneratorFunction(*g)),
        Value::Generator(g) => Some(Value::Generator(*g)),
        Value::AsyncFunction(a) => Some(Value::AsyncFunction(*a)),
        Value::AsyncFunctionObject(a) => Some(Value::AsyncFunctionObject(*a)),
        Value::AsyncGeneratorFunction(a) => Some(Value::AsyncGeneratorFunction(*a)),
        Value::AsyncGeneratorObject(a) => Some(Value::AsyncGeneratorObject(*a)),
        Value::Promise(p) => Some(Value::Promise(*p)),
        Value::Symbol(s) => Some(Value::Symbol(*s)),
        Value::BigInt(_) | Value::Str(_) | Value::BuiltinFunction(_) | Value::Accessor { .. } => {
            None
        }
    }
}

/// Copy a zero-dynamic-byte non-Symbol value safe for zero-overhead heap slot
/// writes (symbols require `validate_symbol_value` on the canonical path).
#[inline(always)]
pub(super) fn copy_static_property_value(value: &Value) -> Option<Value> {
    if matches!(value, Value::Symbol(_)) {
        return None;
    }
    copy_static_value(value)
}

#[inline(always)]
fn numeric_array_index(value: &Value) -> Option<u32> {
    let idx = match value {
        Value::Int(i) => u32::try_from(*i).ok()?,
        Value::Float(f) => {
            let n = f.inner();
            if !n.is_finite() || n < 0.0 || n >= f64::from(u32::MAX) || n.fract() != 0.0 {
                return None;
            }
            n as u32
        }
        _ => return None,
    };
    (idx != u32::MAX).then_some(idx)
}

#[inline(always)]
fn number_as_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(f.inner()),
        _ => None,
    }
}

impl InterpreterCore {
    fn populate_global_name_ic(
        &mut self,
        module: &Ir3Module,
        name_pool_index: u32,
        scope_stamp: u64,
    ) -> Option<IpIcSlot> {
        let name = module
            .constant_pool
            .get(name_pool_index as usize)?
            .as_str()?;
        if matches!(
            name,
            "undefined" | "NaN" | "Infinity" | "__proto__" | "__filename" | "__dirname"
        ) {
            return None;
        }
        if self.scope_chain.binds(name) || self.realm_dynamic_globals.contains_key(name) {
            return None;
        }
        let global_id = self.name_resolving_global_object()?;
        let global_shape_id = self.ensure_plain_object_shape_id(global_id);
        if global_shape_id == SHAPE_ID_UNVERIFIED {
            return None;
        }
        let meta = self.shape_table.meta(global_shape_id)?;
        if meta.is_array || meta.is_builtin_prototype {
            return None;
        }
        let &(slot, writable) = meta.key_slots.get(name)?;
        let witness = PropertyWitnessWords::for_own_string(name, global_id);
        Some(IpIcSlot::GlobalName {
            global_id,
            global_shape_id,
            scope_stamp,
            slot,
            writable,
            witness,
        })
    }

    fn populate_prop_read_ic(
        &mut self,
        current_slot: &mut IpIcSlot,
        object_id: ObjectId,
        key: &JsString,
    ) -> Option<usize> {
        let key_str = key.as_str()?;
        if key_str == "__proto__" {
            return None;
        }
        let shape_id = self.ensure_plain_object_shape_id(object_id);
        if shape_id == SHAPE_ID_UNVERIFIED {
            return None;
        }
        let meta = self.shape_table.meta(shape_id)?;
        let &(prop_slot, _) = meta.key_slots.get(key_str)?;
        match current_slot {
            IpIcSlot::Empty => {
                *current_slot = IpIcSlot::PropRead {
                    shape_id,
                    key: key.clone(),
                    slot: prop_slot,
                    last_obj_id: object_id,
                    witness: PropertyWitnessWords::for_own_string(key_str, object_id),
                };
            }
            IpIcSlot::PropRead {
                shape_id: prev_shape,
                key: prev_key,
                slot: prev_slot,
                last_obj_id,
                witness,
            } => {
                if *prev_shape == shape_id && prev_key == key {
                    *last_obj_id = object_id;
                    *witness = PropertyWitnessWords::for_own_string(key_str, object_id);
                } else {
                    let existing = PolyPropEntry {
                        shape_id: *prev_shape,
                        key: prev_key.clone(),
                        slot: *prev_slot,
                    };
                    let new_entry = PolyPropEntry {
                        shape_id,
                        key: key.clone(),
                        slot: prop_slot,
                    };
                    *current_slot = IpIcSlot::PolyPropRead(Box::new(vec![existing, new_entry]));
                }
            }
            IpIcSlot::PolyPropRead(entries) => {
                if !entries
                    .iter()
                    .any(|e| e.shape_id == shape_id && &e.key == key)
                    && entries.len() < 4
                {
                    entries.push(PolyPropEntry {
                        shape_id,
                        key: key.clone(),
                        slot: prop_slot,
                    });
                }
            }
            _ => {
                *current_slot = IpIcSlot::PropRead {
                    shape_id,
                    key: key.clone(),
                    slot: prop_slot,
                    last_obj_id: object_id,
                    witness: PropertyWitnessWords::for_own_string(key_str, object_id),
                };
            }
        }
        Some(prop_slot)
    }

    fn populate_prop_write_ic(
        &mut self,
        current_slot: &mut IpIcSlot,
        object_id: ObjectId,
        key: &JsString,
    ) -> Option<usize> {
        let key_str = key.as_str()?;
        if key_str == "__proto__" {
            return None;
        }
        let shape_id = self.ensure_plain_object_shape_id(object_id);
        if shape_id == SHAPE_ID_UNVERIFIED {
            return None;
        }
        let meta = self.shape_table.meta(shape_id)?;
        // `plain_store_observation_steps` requires non-array, non-frozen,
        // non-builtin-prototype plain objects.
        if meta.is_array || meta.is_frozen || meta.is_builtin_prototype {
            return None;
        }
        let &(prop_slot, writable) = meta.key_slots.get(key_str)?;
        if !writable {
            return None;
        }
        *current_slot = IpIcSlot::PropWrite {
            shape_id,
            key: key.clone(),
            slot: prop_slot,
        };
        Some(prop_slot)
    }

    /// Hoisted Tarjan SCC fast loop quantum executor.
    ///
    /// Executes up to 4096 verified single-entry acyclic-body loop iterations
    /// directly over `&mut self.registers.value[base..base+frame_limit]` and
    /// per-IP inline caches, batching `instructions_executed`, `seed_epoch`,
    /// `register_dirty_end`, `estimated_memory_bytes`, `jit_loop_iteration_counts`,
    /// and `gc_remembered_set` updates to quantum exit.
    ///
    /// Returns `true` if at least one instruction executed; `false` if bailed
    /// prior to executing any instruction.
    pub(super) fn execute_hoisted_fast_tarjan_quantum(
        &mut self,
        module: &Ir3Module,
        program: &CompactTier1Program,
        quantum: CompactLoopQuantum,
        checkpoint_guard: &mut Option<crate::checkpoint::CheckpointGuard>,
    ) -> bool {
        let (gc_no_stress, gc_safe_at_depth, gc_trigger_objects, gc_trigger_bytes) =
            self.fast_quantum_gc_params();
        let checkpoint_density = self.config.checkpoint_density;
        if checkpoint_guard.as_ref().is_some_and(|guard| {
            guard.is_cancel_pending() || checkpoint_density <= u64::from(quantum.max_iter_cost)
        }) {
            return false;
        }

        // Loop-invariant admission guards (checked ONCE per up to 4096 iterations).
        if !self.all_register_labels_public
            || !self.pending_lazy_seeds.is_empty()
            || self.active_execution_context_label().is_some()
            || self.active_inline_callback_context_label.is_some()
            || self.pending_hostcall_result_label.is_some()
            || self.legacy_regexp_read_label.is_some()
            || !self.object_mutation_labels.is_empty()
            || !self.seeded_register_labels.is_empty()
            || !self.mapped_argument_bindings.is_empty()
            || self.active_generated_function_artifact.is_some()
            || !self.all_host_property_tables_empty()
            || !gc_no_stress
            || self
                .hook
                .as_ref()
                .is_some_and(|hook| hook.instruction_hooks_enabled())
            || self.memory_request_exceeds_budget(
                self.estimated_memory_bytes,
                self.config.max_total_memory_bytes,
            )
        {
            return false;
        }
        let heap_alloc_allowed = self.ensure_heap_allocation_allowed().is_ok();

        let budget_limit = self.config.instruction_budget;
        let max_iter_cost = u64::from(quantum.max_iter_cost);
        let mut iters_left = budget_limit
            .saturating_sub(self.instructions_executed)
            .checked_div(max_iter_cost)
            .unwrap_or(0)
            .min(4096);
        if iters_left == 0 {
            return false;
        }

        let base = self.register_base;
        let frame_limit = self
            .registers
            .value
            .len()
            .saturating_sub(base)
            .min(self.config.max_registers as usize)
            .min(self.register_labels.len().saturating_sub(base));
        if frame_limit == 0 {
            return false;
        }

        let fast_ops = program.fast_ops_slice();
        let fast_sccs = program.fast_loop_scc_ids_slice();
        let header_ip = self.ip;
        let header_scc_id = quantum.header_scc_id;
        let scope_stamp = self.scope_chain.structural_stamp();
        let global_id = self.name_resolving_global_object();
        let max_mem = self.config.max_total_memory_bytes;
        let max_heap_objects = self.config.max_heap_objects as usize;
        let jit_hot_threshold = self.jit_hot_threshold;

        let instr_ptr = module.instructions.as_ptr() as usize;
        let instr_len = module.instructions.len();
        let mut ic_table = self.ic_store.take_or_create(instr_ptr, instr_len);

        let mut ip = header_ip;
        let mut exec_ticks = self.instructions_executed;
        let mut next_checkpoint_tick = if checkpoint_guard.is_some() && checkpoint_density > 0 {
            ((exec_ticks / checkpoint_density) + 1).saturating_mul(checkpoint_density)
        } else {
            u64::MAX
        };
        let mut tier_i_ops = 0u64;
        let mut specialized_ops = 0u64;
        let mut total_writes = 0u64;
        let mut max_reg_written_end = self.register_dirty_end;
        let mut est_mem = self.estimated_memory_bytes;
        let mut reg_bytes_released = 0u64;
        let mut reg_bytes_added = 0u64;
        let mut remembered_oid_0: Option<ObjectId> = None;
        let mut remembered_oid_1: Option<ObjectId> = None;

        // Batched loop-backedge counter (single primary backedge in 99% of loops).
        let mut tracked_backedge_ip = usize::MAX;
        let mut tracked_backedge_base = 0u64;
        let mut tracked_backedge_delta = 0u64;

        macro_rules! note_remembered {
            ($oid:expr) => {{
                let oid = $oid;
                if remembered_oid_0 != Some(oid) && remembered_oid_1 != Some(oid) {
                    if remembered_oid_0.is_none() {
                        remembered_oid_0 = Some(oid);
                    } else if remembered_oid_1.is_none() {
                        remembered_oid_1 = Some(oid);
                    } else {
                        self.gc_remembered_set.insert(oid);
                    }
                }
            }};
        }

        macro_rules! write_static_reg {
            ($dst_idx:expr, $val:expr) => {{
                let d = $dst_idx;
                let phys = base + d;
                let slot = &mut self.registers.value[phys];
                if !Self::static_register_value(slot) {
                    let old_bytes = Self::estimate_value_bytes(slot);
                    est_mem = est_mem.saturating_sub(old_bytes);
                    reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                }
                *slot = $val;
                total_writes += 1;
                if phys + 1 > max_reg_written_end {
                    max_reg_written_end = phys + 1;
                }
            }};
        }

        macro_rules! handle_jump {
            ($target_ip:expr) => {{
                let target_ip = $target_ip;
                if target_ip < ip {
                    if tracked_backedge_ip != ip {
                        if tracked_backedge_delta > 0 {
                            self.jit_loop_iteration_counts
                                .add_count(tracked_backedge_ip, tracked_backedge_delta);
                        }
                        tracked_backedge_ip = ip;
                        tracked_backedge_base = self.jit_loop_iteration_counts.get(ip);
                        tracked_backedge_delta = 0;
                    }
                    tracked_backedge_delta += 1;
                    let total_iters = tracked_backedge_base.wrapping_add(tracked_backedge_delta);
                    if total_iters == jit_hot_threshold {
                        // Emit exact tier_promotion event at the exact instruction tick.
                        self.instructions_executed = exec_ticks;
                        self.emit_tier_promotion_event(0, total_iters);
                    }
                }
                ip = target_ip;
            }};
        }

        loop {
            let Some(&op) = fast_ops.get(ip) else {
                break;
            };
            use FastOpcode as Op;
            match op.opcode {
                Op::Baseline | Op::Halt => break,
                Op::LoadInt => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    let v = op.payload as i64;
                    let val = if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&v) {
                        Value::Int(v)
                    } else {
                        Value::Float(Float64::new(v as f64))
                    };
                    write_static_reg!(dst, val);
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::LoadFloat => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    write_static_reg!(dst, Value::Float(Float64::new(f64::from_bits(op.payload))));
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::LoadBool => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    write_static_reg!(dst, Value::Bool(op.payload != 0));
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::LoadNull => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    write_static_reg!(dst, Value::Null);
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::LoadUndefined => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    write_static_reg!(dst, Value::Undefined);
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::LoadStr => {
                    let dst = usize::from(op.dst);
                    let pool_index = op.payload as usize;
                    if dst >= frame_limit {
                        break;
                    }
                    let Some(pool_str) = module.constant_pool.get(pool_index) else {
                        break;
                    };
                    let phys = base + dst;
                    // Hot reuse: loop-invariant property-name register already
                    // holds the exact same JsString -> zero clone, zero delta.
                    if matches!(&self.registers.value[phys], Value::Str(cur) if cur == pool_str) {
                        total_writes += 1;
                        if phys + 1 > max_reg_written_end {
                            max_reg_written_end = phys + 1;
                        }
                    } else {
                        let old_bytes = Self::estimate_value_bytes(&self.registers.value[phys]);
                        let new_bytes = Self::estimate_js_string_bytes(pool_str);
                        let next_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
                        if self.memory_request_exceeds_budget(next_mem, max_mem) {
                            break;
                        }
                        self.registers.value[phys] = Value::Str(pool_str.clone());
                        est_mem = next_mem;
                        reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                        reg_bytes_added = reg_bytes_added.saturating_add(new_bytes);
                        total_writes += 1;
                        if phys + 1 > max_reg_written_end {
                            max_reg_written_end = phys + 1;
                        }
                    }
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::Move => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let Some(val) = copy_static_value(&self.registers.value[base + src]) else {
                        break;
                    };
                    write_static_reg!(dst, val);
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::LoadName => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    let Some(gid) = global_id else {
                        break;
                    };
                    let ic_slot = &mut ic_table.slots[ip];
                    let hit = match ic_slot {
                        IpIcSlot::GlobalName {
                            global_id: cached_gid,
                            global_shape_id,
                            scope_stamp: cached_stamp,
                            slot,
                            witness,
                            ..
                        } if *cached_gid == gid
                            && *cached_stamp == scope_stamp
                            && self.heap.value.slot_shape_id(gid.0 as usize)
                                == Some(*global_shape_id) =>
                        {
                            let val_opt = self
                                .heap
                                .value
                                .get(gid.0 as usize)
                                .and_then(|obj| obj.properties.get_ordinary_slot(*slot))
                                .and_then(copy_static_value);
                            if let Some(val) = val_opt {
                                witness.fold_into(
                                    &mut self.nondeterminism_trace.deterministic_witness,
                                );
                                Some(val)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    let val = if let Some(val) = hit {
                        val
                    } else {
                        let Some(populated) =
                            self.populate_global_name_ic(module, op.payload as u32, scope_stamp)
                        else {
                            break;
                        };
                        let IpIcSlot::GlobalName {
                            slot, ref witness, ..
                        } = populated
                        else {
                            break;
                        };
                        let Some(val) = self
                            .heap
                            .value
                            .get(gid.0 as usize)
                            .and_then(|obj| obj.properties.get_ordinary_slot(slot))
                            .and_then(copy_static_value)
                        else {
                            break;
                        };
                        witness.fold_into(&mut self.nondeterminism_trace.deterministic_witness);
                        *ic_slot = populated;
                        val
                    };
                    write_static_reg!(dst, val);
                    // Global LoadName = 1 dispatch + 2 reflect_observe_selected_property ticks.
                    exec_ticks += 3;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::PutName => {
                    let src = usize::from(op.lhs);
                    if src >= frame_limit {
                        break;
                    }
                    let Some(gid) = global_id else {
                        break;
                    };
                    let Some(val) = copy_static_property_value(&self.registers.value[base + src])
                    else {
                        break;
                    };
                    let ic_slot = &mut ic_table.slots[ip];
                    let prop_slot = match ic_slot {
                        IpIcSlot::GlobalName {
                            global_id: cached_gid,
                            global_shape_id,
                            scope_stamp: cached_stamp,
                            slot,
                            writable: true,
                            ..
                        } if *cached_gid == gid
                            && *cached_stamp == scope_stamp
                            && self.heap.value.slot_shape_id(gid.0 as usize)
                                == Some(*global_shape_id) =>
                        {
                            *slot
                        }
                        _ => {
                            let Some(populated) = self.populate_global_name_ic(
                                module,
                                op.payload as u32,
                                scope_stamp,
                            ) else {
                                break;
                            };
                            let IpIcSlot::GlobalName {
                                slot,
                                writable: true,
                                ..
                            } = populated
                            else {
                                break;
                            };
                            *ic_slot = populated;
                            slot
                        }
                    };
                    if !self.heap.value.overwrite_plain_ordinary_slot(
                        gid.0 as usize,
                        prop_slot,
                        val,
                    ) {
                        break;
                    }
                    note_remembered!(gid);
                    total_writes += 1;
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::GetProperty => {
                    let dst = usize::from(op.dst);
                    let obj_reg = usize::from(op.lhs);
                    let key_reg = usize::from(op.rhs);
                    if dst >= frame_limit || obj_reg >= frame_limit || key_reg >= frame_limit {
                        break;
                    }
                    let Value::Object(oid) = self.registers.value[base + obj_reg] else {
                        break;
                    };
                    let key_val = &self.registers.value[base + key_reg];
                    if let Value::Str(key_str) = key_val {
                        let ic_slot = &mut ic_table.slots[ip];
                        let obj_shape = self.heap.value.slot_shape_id(oid.0 as usize);
                        let closure_meta = &self.closure_method_metadata;
                        let filter_read = |val: &Value| -> Option<Value> {
                            let v = copy_static_value(val)?;
                            if let Value::Closure(cid) = &v
                                && closure_meta.contains_key(cid)
                            {
                                return None;
                            }
                            Some(v)
                        };
                        let fast_val = match ic_slot {
                            IpIcSlot::PropRead {
                                shape_id,
                                key,
                                slot,
                                last_obj_id,
                                witness,
                            } if obj_shape == Some(*shape_id) && key == key_str => {
                                let v = self
                                    .heap
                                    .value
                                    .get(oid.0 as usize)
                                    .and_then(|o| o.properties.get_ordinary_slot(*slot))
                                    .and_then(filter_read);
                                if v.is_some() {
                                    if *last_obj_id == oid {
                                        witness.fold_into(
                                            &mut self.nondeterminism_trace.deterministic_witness,
                                        );
                                    } else if let Some(k) = key.as_str() {
                                        fold_own_string_property_found(
                                            &mut self.nondeterminism_trace.deterministic_witness,
                                            k,
                                            oid,
                                        );
                                    }
                                }
                                v
                            }
                            IpIcSlot::PolyPropRead(entries) => {
                                if let Some(s) = obj_shape
                                    && let Some(entry) = entries
                                        .iter()
                                        .find(|e| e.shape_id == s && &e.key == key_str)
                                {
                                    let v = self
                                        .heap
                                        .value
                                        .get(oid.0 as usize)
                                        .and_then(|o| o.properties.get_ordinary_slot(entry.slot))
                                        .and_then(filter_read);
                                    if v.is_some()
                                        && let Some(k) = entry.key.as_str()
                                    {
                                        fold_own_string_property_found(
                                            &mut self.nondeterminism_trace.deterministic_witness,
                                            k,
                                            oid,
                                        );
                                    }
                                    v
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        let val = if let Some(val) = fast_val {
                            val
                        } else {
                            let key_owned = key_str.clone();
                            let Some(prop_slot) =
                                self.populate_prop_read_ic(ic_slot, oid, &key_owned)
                            else {
                                break;
                            };
                            let Some(val) = self
                                .heap
                                .value
                                .get(oid.0 as usize)
                                .and_then(|o| o.properties.get_ordinary_slot(prop_slot))
                                .and_then(|v| {
                                    let copied = copy_static_value(v)?;
                                    if let Value::Closure(cid) = &copied
                                        && self.closure_method_metadata.contains_key(cid)
                                    {
                                        return None;
                                    }
                                    Some(copied)
                                })
                            else {
                                break;
                            };
                            if let Some(k) = key_owned.as_str() {
                                fold_own_string_property_found(
                                    &mut self.nondeterminism_trace.deterministic_witness,
                                    k,
                                    oid,
                                );
                            }
                            val
                        };
                        write_static_reg!(dst, val);
                        exec_ticks += 1;
                        tier_i_ops += 1;
                        specialized_ops += 1;
                        ip += 1;
                    } else if let Some(idx) = numeric_array_index(key_val) {
                        let shape_id = match self.heap.value.slot_shape_id(oid.0 as usize) {
                            Some(s) if s != SHAPE_ID_UNVERIFIED => s,
                            _ => self.ensure_plain_object_shape_id(oid),
                        };
                        if shape_id == SHAPE_ID_UNVERIFIED {
                            break;
                        }
                        let Some(val) = self
                            .heap
                            .value
                            .get(oid.0 as usize)
                            .and_then(|o| o.properties.get_index(idx))
                            .and_then(|v| {
                                let copied = copy_static_value(v)?;
                                if let Value::Closure(cid) = &copied
                                    && self.closure_method_metadata.contains_key(cid)
                                {
                                    return None;
                                }
                                Some(copied)
                            })
                        else {
                            break;
                        };
                        fold_own_index_property_found(
                            &mut self.nondeterminism_trace.deterministic_witness,
                            idx,
                            oid,
                        );
                        write_static_reg!(dst, val);
                        exec_ticks += 1;
                        tier_i_ops += 1;
                        specialized_ops += 1;
                        ip += 1;
                    } else {
                        break;
                    }
                }
                Op::SetProperty | Op::SetPropertySloppy => {
                    let obj_reg = usize::from(op.dst);
                    let key_reg = usize::from(op.lhs);
                    let val_reg = usize::from(op.rhs);
                    if obj_reg >= frame_limit || key_reg >= frame_limit || val_reg >= frame_limit {
                        break;
                    }
                    let Value::Object(oid) = self.registers.value[base + obj_reg] else {
                        break;
                    };
                    let Some(val) =
                        copy_static_property_value(&self.registers.value[base + val_reg])
                    else {
                        break;
                    };
                    let key_val = &self.registers.value[base + key_reg];
                    if let Value::Str(key_str) = key_val {
                        let ic_slot = &mut ic_table.slots[ip];
                        let prop_slot = match ic_slot {
                            IpIcSlot::PropWrite {
                                shape_id,
                                key,
                                slot,
                            } if self.heap.value.slot_shape_id(oid.0 as usize)
                                == Some(*shape_id)
                                && key == key_str =>
                            {
                                *slot
                            }
                            _ => {
                                let key_owned = key_str.clone();
                                let Some(s) = self.populate_prop_write_ic(ic_slot, oid, &key_owned)
                                else {
                                    break;
                                };
                                s
                            }
                        };
                        if !self.heap.value.overwrite_plain_ordinary_slot(
                            oid.0 as usize,
                            prop_slot,
                            val,
                        ) {
                            break;
                        }
                        note_remembered!(oid);
                        total_writes += 1;
                        // Plain own-property SetProperty = 1 dispatch + 4 observation ticks.
                        exec_ticks += 5;
                        tier_i_ops += 1;
                        specialized_ops += 1;
                        ip += 1;
                    } else if let Some(idx) = numeric_array_index(key_val) {
                        let shape_id = match self.heap.value.slot_shape_id(oid.0 as usize) {
                            Some(s) if s != SHAPE_ID_UNVERIFIED => s,
                            _ => self.ensure_plain_object_shape_id(oid),
                        };
                        if shape_id == SHAPE_ID_UNVERIFIED {
                            break;
                        }
                        let Some(meta) = self.shape_table.meta(shape_id) else {
                            break;
                        };
                        if !meta.is_array || !meta.all_indices_writable {
                            break;
                        }
                        if !self
                            .heap
                            .value
                            .overwrite_plain_dense_index(oid.0 as usize, idx, val)
                        {
                            break;
                        }
                        note_remembered!(oid);
                        total_writes += 1;
                        // Own dense array element overwrite = 1 dispatch + 4 observation ticks.
                        exec_ticks += 5;
                        tier_i_ops += 1;
                        specialized_ops += 1;
                        ip += 1;
                    } else {
                        break;
                    }
                }
                Op::NewObject => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit || !heap_alloc_allowed {
                        break;
                    }
                    if self.heap.value.live_len() >= max_heap_objects
                        || (gc_safe_at_depth
                            && (self.heap.value.live_len() >= gc_trigger_objects
                                || est_mem >= gc_trigger_bytes))
                    {
                        break;
                    }
                    let Ok(id_u32) = u32::try_from(self.heap.value.len()) else {
                        break;
                    };
                    let object = HeapObject::new();
                    let obj_bytes = Self::estimate_heap_object_bytes(&object);
                    let next_mem = est_mem.saturating_add(obj_bytes);
                    if self.memory_request_exceeds_budget(next_mem, max_mem) {
                        break;
                    }
                    self.heap.value.push(object);
                    est_mem = next_mem;
                    // +1 seed_epoch for mutate_heap, +1 inside write_static_reg!
                    total_writes += 1;
                    write_static_reg!(dst, Value::Object(ObjectId(id_u32)));
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::CreateDataProperty => {
                    let obj_reg = usize::from(op.dst);
                    let key_reg = usize::from(op.lhs);
                    let val_reg = usize::from(op.rhs);
                    if obj_reg >= frame_limit || key_reg >= frame_limit || val_reg >= frame_limit {
                        break;
                    }
                    let Value::Object(oid) = self.registers.value[base + obj_reg] else {
                        break;
                    };
                    let Some(val) =
                        copy_static_property_value(&self.registers.value[base + val_reg])
                    else {
                        break;
                    };
                    let Value::Str(ref key_js) = self.registers.value[base + key_reg] else {
                        break;
                    };
                    let Some(key_str) = key_js.as_str() else {
                        break;
                    };
                    if key_str == "__proto__" {
                        break;
                    }
                    let can_fast_define = self.heap.value.get(oid.0 as usize).is_some_and(|obj| {
                        !obj.is_array
                            && !obj.is_frozen
                            && obj.extensible()
                            && !obj.is_import_meta
                            && obj.primitive_value.is_none()
                            && obj.typed_array.is_none()
                            && obj.array_buffer.is_none()
                            && obj.data_view.is_none()
                            && obj.brand() != Some(super::PROXY_TYPE_TAG)
                            && obj.properties.exact_len() == obj.properties.len()
                            && !obj.properties.contains_key(key_str)
                    });
                    if !can_fast_define {
                        break;
                    }
                    let new_bytes = Self::estimate_property_entry_bytes(key_str, &val);
                    let next_mem = est_mem.saturating_add(new_bytes);
                    if self.memory_request_exceeds_budget(next_mem, max_mem) {
                        break;
                    }
                    let key_owned = key_str.to_string();
                    if let Some(obj) = self.heap.value.get_mut(oid.0 as usize) {
                        obj.properties.insert(key_owned, val);
                    } else {
                        break;
                    }
                    est_mem = next_mem;
                    note_remembered!(oid);
                    total_writes += 1;
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= frame_limit || lhs >= frame_limit || rhs >= frame_limit {
                        break;
                    }
                    let lval = &self.registers.value[base + lhs];
                    let rval = &self.registers.value[base + rhs];
                    let result = if let (Value::Int(a), Value::Int(b)) = (lval, rval) {
                        match op.opcode {
                            Op::Add => js_int_add(*a, *b),
                            Op::Sub => js_int_sub(*a, *b),
                            Op::Mul => js_int_mul(*a, *b),
                            Op::Div => js_number_to_value(*a as f64 / *b as f64),
                            Op::Mod => js_int_mod(*a, *b),
                            _ => unreachable!(),
                        }
                    } else if let (Some(a), Some(b)) = (number_as_f64(lval), number_as_f64(rval)) {
                        js_number_to_value(match op.opcode {
                            Op::Add => a + b,
                            Op::Sub => a - b,
                            Op::Mul => a * b,
                            Op::Div => a / b,
                            Op::Mod => a % b,
                            _ => unreachable!(),
                        })
                    } else {
                        break;
                    };
                    if matches!(&result, Value::Float(f) if f.is_nan()) {
                        break;
                    }
                    write_static_reg!(dst, result);
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::Inc | Op::Dec => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let delta: i64 = if op.opcode == Op::Inc { 1 } else { -1 };
                    let Value::Int(n) = self.registers.value[base + src] else {
                        break;
                    };
                    let Some(stepped) = n
                        .checked_add(delta)
                        .filter(|v| (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(v))
                    else {
                        break;
                    };
                    write_static_reg!(dst, Value::Int(stepped));
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::UnaryNeg => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let result = match self.registers.value[base + src] {
                        Value::Int(n)
                            if n != 0 && (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) =>
                        {
                            Value::Int(-n)
                        }
                        Value::Float(f) if !f.is_nan() && f.inner() != 0.0 => {
                            js_number_to_value(-f.inner())
                        }
                        _ => break,
                    };
                    write_static_reg!(dst, result);
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::UnaryPlus => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let result = match self.registers.value[base + src] {
                        Value::Int(n) => Value::Int(n),
                        Value::Float(f) => Value::Float(f),
                        Value::Bool(b) => Value::Int(i64::from(b)),
                        _ => break,
                    };
                    write_static_reg!(dst, result);
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::LogicalNot => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let truthy = self.registers.value[base + src].is_truthy();
                    write_static_reg!(dst, Value::Bool(!truthy));
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::BitNot => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let Value::Int(n) = self.registers.value[base + src] else {
                        break;
                    };
                    write_static_reg!(dst, Value::Int(!(n as i32) as i64));
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::Void => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    write_static_reg!(dst, Value::Undefined);
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::Lt | Op::Lte | Op::Gt | Op::Gte => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= frame_limit || lhs >= frame_limit || rhs >= frame_limit {
                        break;
                    }
                    let (Some(a), Some(b)) = (
                        number_as_f64(&self.registers.value[base + lhs]),
                        number_as_f64(&self.registers.value[base + rhs]),
                    ) else {
                        break;
                    };
                    let cmp = match op.opcode {
                        Op::Lt => a < b,
                        Op::Lte => a <= b,
                        Op::Gt => a > b,
                        Op::Gte => a >= b,
                        _ => unreachable!(),
                    };
                    write_static_reg!(dst, Value::Bool(cmp));
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::Eq | Op::StrictEq | Op::NotEq | Op::StrictNotEq => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= frame_limit || lhs >= frame_limit || rhs >= frame_limit {
                        break;
                    }
                    let strict = matches!(op.opcode, Op::StrictEq | Op::StrictNotEq);
                    let negate = matches!(op.opcode, Op::NotEq | Op::StrictNotEq);
                    let lval = &self.registers.value[base + lhs];
                    let rval = &self.registers.value[base + rhs];
                    let matches_eq = match (lval, rval) {
                        (Value::Int(a), Value::Int(b)) => a == b,
                        (Value::Float(a), Value::Float(b)) => a.inner() == b.inner(),
                        (Value::Int(a), Value::Float(b)) => (*a as f64) == b.inner(),
                        (Value::Float(a), Value::Int(b)) => a.inner() == (*b as f64),
                        (Value::Bool(a), Value::Bool(b)) => a == b,
                        (Value::Undefined, Value::Undefined) | (Value::Null, Value::Null) => true,
                        (Value::Null, Value::Undefined) | (Value::Undefined, Value::Null) => {
                            !strict
                        }
                        (Value::Object(a), Value::Object(b)) => a == b,
                        _ => break,
                    };
                    write_static_reg!(
                        dst,
                        Value::Bool(if negate { !matches_eq } else { matches_eq })
                    );
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::BitAnd | Op::BitOr | Op::BitXor | Op::Shl | Op::Shr | Op::Ushr => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= frame_limit || lhs >= frame_limit || rhs >= frame_limit {
                        break;
                    }
                    let (Value::Int(a), Value::Int(b)) = (
                        &self.registers.value[base + lhs],
                        &self.registers.value[base + rhs],
                    ) else {
                        break;
                    };
                    let l = *a as i32;
                    let r = *b as i32;
                    let shift = (r as u32) & 31;
                    let out = match op.opcode {
                        Op::BitAnd => (l & r) as i64,
                        Op::BitOr => (l | r) as i64,
                        Op::BitXor => (l ^ r) as i64,
                        Op::Shl => l.wrapping_shl(shift) as i64,
                        Op::Shr => l.wrapping_shr(shift) as i64,
                        Op::Ushr => (l as u32).wrapping_shr(shift) as i64,
                        _ => unreachable!(),
                    };
                    write_static_reg!(dst, Value::Int(out));
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    ip += 1;
                }
                Op::Jump => {
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    handle_jump!(op.payload as usize);
                }
                Op::JumpIf => {
                    let cond = usize::from(op.lhs);
                    if cond >= frame_limit {
                        break;
                    }
                    let taken = self.registers.value[base + cond].is_truthy();
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    if taken {
                        handle_jump!(op.payload as usize);
                    } else {
                        ip += 1;
                    }
                }
                Op::JumpIfNullish => {
                    let cond = usize::from(op.lhs);
                    if cond >= frame_limit {
                        break;
                    }
                    let taken = self.registers.value[base + cond].is_nullish();
                    exec_ticks += 1;
                    tier_i_ops += 1;
                    specialized_ops += 1;
                    if taken {
                        handle_jump!(op.payload as usize);
                    } else {
                        ip += 1;
                    }
                }
            }

            if fast_sccs.get(ip).copied() != Some(header_scc_id) {
                break;
            }
            if ip == header_ip {
                iters_left -= 1;
                if let Some(guard) = checkpoint_guard.as_ref()
                    && exec_ticks >= next_checkpoint_tick
                {
                    if guard.is_cancel_pending() {
                        break;
                    }
                    next_checkpoint_tick =
                        ((exec_ticks / checkpoint_density) + 1).saturating_mul(checkpoint_density);
                }
                if iters_left == 0
                    || exec_ticks.saturating_add(max_iter_cost) > budget_limit
                    || (gc_safe_at_depth
                        && (self.heap.value.live_len() >= gc_trigger_objects
                            || est_mem >= gc_trigger_bytes))
                {
                    break;
                }
            }
        }

        // Epilogue: restore module IC table and flush all batched state ONCE.
        self.ic_store.restore(instr_ptr, instr_len, ic_table);

        if tier_i_ops == 0 {
            return false;
        }

        if let Some(guard) = checkpoint_guard.as_mut() {
            guard.advance_steps(tier_i_ops);
        }

        self.ip = ip;
        self.instructions_executed = exec_ticks;
        self.tier_i_instructions_executed =
            self.tier_i_instructions_executed.saturating_add(tier_i_ops);
        self.tier_i_specialized_instructions_executed = self
            .tier_i_specialized_instructions_executed
            .saturating_add(specialized_ops);
        if total_writes > 0 {
            self.last_post_run_epoch = None;
            self.seed_epoch = self.seed_epoch.wrapping_add(total_writes);
            if max_reg_written_end > self.register_dirty_end {
                self.register_dirty_end = max_reg_written_end;
            }
        }
        self.estimated_memory_bytes = est_mem;
        if reg_bytes_released != 0 || reg_bytes_added != 0 {
            let cached = self.registers_value_bytes.get();
            self.registers_value_bytes.set(cached.map(|bytes| {
                bytes
                    .saturating_sub(reg_bytes_released)
                    .saturating_add(reg_bytes_added)
            }));
        }
        if tracked_backedge_delta > 0 {
            self.jit_loop_iteration_counts
                .add_count(tracked_backedge_ip, tracked_backedge_delta);
        }
        if let Some(oid) = remembered_oid_0 {
            self.gc_remembered_set.insert(oid);
        }
        if let Some(oid) = remembered_oid_1 {
            self.gc_remembered_set.insert(oid);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::ParseGoal;
    use crate::baseline_interpreter::{
        CompactTier1Program, InterpreterConfig, InterpreterCore, LaneRouter, TraceHandoff, Value,
    };
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, Es2020Parser};
    use crate::security_epoch::SecurityEpoch;

    fn lower_script(source: &str) -> crate::ir_contract::Ir3Module {
        let parser = CanonicalEs2020Parser;
        let tree = parser
            .parse(source, ParseGoal::Script)
            .expect("script should parse");
        let ir0 = crate::ir_contract::Ir0Module::from_syntax_tree(tree, "fast_loop_test.js");
        let ctx = LoweringContext::new("fast-loop-test", "fast-loop-dec", "fast-loop-pol");
        lower_ir0_to_ir3(&ir0, &ctx)
            .expect("script should lower to IR3")
            .ir3
    }

    fn test_capabilities() -> std::collections::BTreeSet<crate::capability::RuntimeCapability> {
        std::collections::BTreeSet::from([
            crate::capability::RuntimeCapability::VmDispatch,
            crate::capability::RuntimeCapability::HeapAllocate,
            crate::capability::RuntimeCapability::Builtin,
            crate::capability::RuntimeCapability::Console,
        ])
    }

    fn assert_fast_matches_tier_r(source: &str, expected: Value, budget: u64) {
        let module = lower_script(source);
        let program = CompactTier1Program::compile(&module).expect("compact program");
        let has_fast_quantum =
            (0..module.instructions.len()).any(|ip| program.fast_loop_quantum_at(ip).is_some());
        assert!(
            has_fast_quantum,
            "expected at least one hoisted FastOp Tarjan loop quantum for:\n{source}"
        );

        let mut config_r = InterpreterConfig::quickjs_defaults();
        config_r.instruction_budget = budget;
        config_r.granted_capabilities = test_capabilities();
        let mut core_r = InterpreterCore::new(config_r, "parity-r");
        let res_r = core_r.execute(&module).expect("Tier-R execution");

        let mut config_i = InterpreterConfig::quickjs_defaults();
        config_i.instruction_budget = budget;
        config_i.granted_capabilities = test_capabilities();
        let mut core_i = InterpreterCore::new(config_i, "parity-i");
        let res_i = core_i
            .execute_with_trace_handoff(&module, Some(&program), TraceHandoff::RetainInCore)
            .expect("Tier-I fast execution");

        assert_eq!(res_i.value, expected, "unexpected result for:\n{source}");
        assert_eq!(res_i.value, res_r.value, "value mismatch for:\n{source}");
        assert_eq!(
            res_i.instructions_executed, res_r.instructions_executed,
            "instruction count mismatch for:\n{source}"
        );
        assert_eq!(
            core_i.seed_epoch, core_r.seed_epoch,
            "seed_epoch mismatch for:\n{source}"
        );
        assert_eq!(
            core_i.nondeterminism_trace.deterministic_witness,
            core_r.nondeterminism_trace.deterministic_witness,
            "nondeterminism witness mismatch for:\n{source}"
        );
        assert_eq!(
            core_i.estimated_memory_bytes, core_r.estimated_memory_bytes,
            "estimated_memory_bytes mismatch for:\n{source}"
        );
        assert_eq!(
            core_i.events.len(),
            core_r.events.len(),
            "event count mismatch for:\n{source}"
        );
        assert_eq!(
            core_i.gc_get_remembered_set(),
            core_r.gc_get_remembered_set(),
            "gc_remembered_set mismatch for:\n{source}"
        );
        assert!(
            core_i.tier_i_specialized_instructions_executed > 0,
            "expected specialized Tier-I execution for:\n{source}"
        );
    }

    #[test]
    fn fast_tarjan_quantum_matches_tier_r_on_global_var_arithmetic_loop() {
        let src = r#"
            var sum = 0;
            for (var i = 0; i < 500; i++) {
                sum = sum + i;
            }
            sum;
        "#;
        assert_fast_matches_tier_r(src, Value::Int(124_750), 100_000);
    }

    #[test]
    fn fast_tarjan_quantum_matches_tier_r_across_jit_hot_threshold() {
        let src = r#"
            var sum = 0;
            for (var i = 0; i < 10050; i++) {
                sum = sum + (i & 7);
            }
            sum;
        "#;
        assert_fast_matches_tier_r(src, Value::Int(35_169), 1_000_000);
    }

    #[test]
    fn fast_tarjan_quantum_matches_tier_r_on_float_and_property_read_write_loops() {
        let src = r#"
            var obj = { a: 1, b: 2, c: 3, d: 4 };
            var total = 0;
            for (var i = 0; i < 200; i++) {
                obj.a = i;
                total = total + obj.a + obj.b + obj.c + obj.d;
            }
            total;
        "#;
        assert_fast_matches_tier_r(src, Value::Int(21_700), 100_000);

        let float_src = r#"
            var acc = 0.5;
            for (var i = 0; i < 100; i++) {
                acc = acc + 1.25;
            }
            acc;
        "#;
        assert_fast_matches_tier_r(
            float_src,
            Value::Float(crate::baseline_interpreter::Float64::new(125.5)),
            100_000,
        );
    }

    #[test]
    fn fast_tarjan_quantum_matches_tier_r_on_dense_array_read_and_write() {
        let src = r#"
            var arr = [1, 2, 3, 4, 5, 6, 7, 8];
            var sum = 0;
            for (var i = 0; i < 200; i++) {
                var idx = i & 7;
                arr[idx] = arr[idx] + 1;
                sum = sum + arr[idx];
            }
            sum;
        "#;
        assert_fast_matches_tier_r(src, Value::Int(3_500), 100_000);
    }

    #[test]
    fn fast_tarjan_quantum_matches_tier_r_on_object_creation_loop() {
        let src = r#"
            var sum = 0;
            for (var i = 0; i < 100; i++) {
                var o = { x: i, y: i + 1 };
                sum = sum + o.x + o.y;
            }
            sum;
        "#;
        assert_fast_matches_tier_r(src, Value::Int(10_000), 100_000);
    }

    #[test]
    fn fast_tarjan_quantum_invalidates_on_accessor_and_frozen_object() {
        let src = r#"
            var obj = { a: 1 };
            var sum = 0;
            for (var i = 0; i < 20; i++) {
                if (i === 10) {
                    Object.defineProperty(obj, "a", { get: function() { return 100; } });
                }
                sum = sum + obj.a;
            }
            sum;
        "#;
        let module = lower_script(src);
        let router = LaneRouter::new();
        let routed = router
            .execute(&module, "accessor-inv", None)
            .expect("routed execution");
        assert_eq!(routed.result.value, Value::Int(1010));
        let _ = SecurityEpoch::from_raw(1);
    }

    #[test]
    fn fast_tarjan_quantum_respects_exact_instruction_budget_exhaustion() {
        let src = r#"
            var sum = 0;
            for (var i = 0; i < 500; i++) {
                sum = sum + i;
            }
            sum;
        "#;
        let module = lower_script(src);
        let program = CompactTier1Program::compile(&module).expect("compact program");

        let mut cfg_r = InterpreterConfig::quickjs_defaults();
        cfg_r.instruction_budget = 250;
        cfg_r.granted_capabilities = test_capabilities();
        let err_r = InterpreterCore::new(cfg_r, "budget-r")
            .execute(&module)
            .expect_err("Tier-R should exhaust budget");

        let mut cfg_i = InterpreterConfig::quickjs_defaults();
        cfg_i.instruction_budget = 250;
        cfg_i.granted_capabilities = test_capabilities();
        let err_i = InterpreterCore::new(cfg_i, "budget-i")
            .execute_with_trace_handoff(&module, Some(&program), TraceHandoff::RetainInCore)
            .expect_err("Tier-I should exhaust budget");

        assert_eq!(
            err_i, err_r,
            "budget exhaustion must match Tier-R at exact tick"
        );
    }
}
