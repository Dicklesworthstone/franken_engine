//! Wave 1–3 hoisted Tarjan fast-loop quantum executor + per-IP inline caches
//! (`bd-perf-v8-qjs-gap-closure-e3bf8.2`, `.3`, `.4`).
//!
//! Compiles an `Ir3Module` into a compact 16-byte `FastOp` side table covering
//! scalar ops, branches, global `LoadName`/`PutName`, `GetProperty`,
//! `SetProperty`/`SetPropertySloppy`, `NewObject`, and `CreateDataProperty`,
//! then runs weighted Tarjan SCC + Kahn AARA loop bounding.
//!
//! Every admitted fast path preserves exact bit-for-bit Tier-R equivalence for:
//! - `instructions_executed` (including both observations on a global property read)
//! - `seed_epoch` and `register_dirty_end`
//! - `nondeterminism_trace.deterministic_witness` (`PropertyResolution`)
//! - `estimated_memory_bytes` and `registers_value_bytes`
//! - `jit_loop_iteration_counts` and exact `tier_promotion` event timing
//! - `gc_remembered_set` write barriers
//! - IFC non-interference (strictly Public-only admission; any taint/accessor/proxy/miss bails at exact IP)
//! - `#![forbid(unsafe_code)]`, zero `#[allow]`.

mod branch_loop;
mod leaf_loop;
mod recursive_call;
mod shape_loop;

use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use crate::deterministic_replay::{DeterministicEventWitness, WitnessMode};
use crate::ir_contract::Ir3Instruction;
use crate::js_string::JsString;

use super::shape_ic::{
    ConstructSiteIc, IpIcSlot, ModuleIcKey, PolyPropEntry, PropertyWitnessWords, ProtoMethodIc,
    SHAPE_ID_UNVERIFIED, StringProtoMethodIc, fold_own_index_property_found_mode,
    fold_own_string_property_found_mode, fold_string_property_found_at_depth_mode,
};
use super::{
    BuiltinFunctionKind, CallFrame, CatchFrame, ClosureMethodMetadata, ClosureSideTable,
    CompactLoopQuantum, CompactTier1Program, DenseIndexOverwrite, Float64, HeapObject,
    InterpreterCore, InterpreterError, Ir3Module, Label, MAX_SAFE_INTEGER,
    MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES, MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES,
    MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES, MIN_SAFE_INTEGER, ObjectId, RuntimePropertyKey,
    TaggedVal, Value, format_i64_bytes, js_int_add, js_int_mod, js_int_mul, js_int_sub,
    register_file_slot_limit,
};

/// Verified metadata for a function eligible to run on the flat register-window
/// fast call stack inside `execute_hoisted_fast_tarjan_quantum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct FastCallFnMeta {
    pub(super) eligible: bool,
    pub(super) uses_scoped_ops: bool,
    pub(super) scope_inert_leaf: bool,
    pub(super) starts_with_sloppy_this: bool,
    has_method_call: bool,
    repeated_calls: bool,
    pub(super) arity: u16,
    pub(super) frame_size: u16,
    pub(super) entry: u32,
}

#[derive(Clone, Copy)]
struct FastGlobalNameKey {
    gid: ObjectId,
    pool_idx: u32,
    scope_stamp: u64,
    active_closure_id: Option<u32>,
}

/// An original realm value is read like a binding in Tier R. Recheck
/// the slot on every read because an overwrite can preserve the shape.
/// The proof lives for one quantum, never across guest reentry.
struct RealmValueSlot {
    name_index: u32,
    shape: u32,
    slot: usize,
    original: Value,
}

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
    LoadScoped,
    StoreScoped,
    GetProperty,
    GetPropertyStatic,
    SetProperty,
    SetPropertyStatic,
    SetPropertySloppy,
    SetPropertySloppyStatic,
    NewObject,
    NewArray,
    CreateDataProperty,
    Call,
    CallMethod,
    Construct,
    LoadThis,
    SloppyThisPrologue,
    LoadNewTarget,
    Return,
    ReturnUndefined,
    BeginTry,
    EndTry,
    EnterCatch,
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
    JumpIfNot,
    JumpIfNullish,
    Halt,
    ToPropertyKey,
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
        // A short string key costs one dispatch, one conversion work
        // tick and at most one 64-byte chunk.
        FastOpcode::LoadName | FastOpcode::ToPropertyKey => 3,
        // Plain own-property store = 5; dense array append walks <= 3 prototypes + 3 admits + 1 = 7.
        FastOpcode::SetProperty
        | FastOpcode::SetPropertySloppy
        | FastOpcode::SetPropertyStatic
        | FastOpcode::SetPropertySloppyStatic => 8,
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
        Ir3Instruction::LoadScoped {
            dst,
            name_pool_index,
        } => FastOp::with_dst(Op::LoadScoped, *dst, u64::from(*name_pool_index)),
        Ir3Instruction::StoreScoped {
            src,
            name_pool_index,
        } => Some(FastOp::new(
            Op::StoreScoped,
            0,
            0,
            u16::try_from(*src).ok()?,
            0,
            u64::from(*name_pool_index),
        )),
        Ir3Instruction::GetProperty { obj, key, dst } => {
            FastOp::with_binary(Op::GetProperty, *dst, *obj, *key)
        }
        Ir3Instruction::GetPropertyStatic {
            obj,
            key_pool_index,
            dst,
        } => Some(FastOp::new(
            Op::GetPropertyStatic,
            0,
            u16::try_from(*dst).ok()?,
            u16::try_from(*obj).ok()?,
            0,
            u64::from(*key_pool_index),
        )),
        Ir3Instruction::SetProperty { obj, key, val } => {
            FastOp::with_binary(Op::SetProperty, *obj, *key, *val)
        }
        Ir3Instruction::SetPropertyStatic {
            obj,
            key_pool_index,
            val,
        } => Some(FastOp::new(
            Op::SetPropertyStatic,
            0,
            u16::try_from(*obj).ok()?,
            0,
            u16::try_from(*val).ok()?,
            u64::from(*key_pool_index),
        )),
        Ir3Instruction::SetPropertySloppy { obj, key, val } => {
            FastOp::with_binary(Op::SetPropertySloppy, *obj, *key, *val)
        }
        Ir3Instruction::SetPropertySloppyStatic {
            obj,
            key_pool_index,
            val,
        } => Some(FastOp::new(
            Op::SetPropertySloppyStatic,
            0,
            u16::try_from(*obj).ok()?,
            0,
            u16::try_from(*val).ok()?,
            u64::from(*key_pool_index),
        )),
        Ir3Instruction::NewObject { dst } => FastOp::with_dst(Op::NewObject, *dst, 0),
        Ir3Instruction::NewArray { dst } => FastOp::with_dst(Op::NewArray, *dst, 0),
        Ir3Instruction::CreateDataProperty { obj, key, val } => {
            FastOp::with_binary(Op::CreateDataProperty, *obj, *key, *val)
        }
        Ir3Instruction::Call { callee, args, dst } => Some(FastOp::new(
            Op::Call,
            0,
            u16::try_from(*dst).ok()?,
            u16::try_from(*callee).ok()?,
            u16::try_from(args.start).ok()?,
            u64::from(args.count),
        )),
        Ir3Instruction::CallMethod {
            receiver,
            callee,
            args,
            dst,
        } => Some(FastOp::new(
            Op::CallMethod,
            0,
            u16::try_from(*dst).ok()?,
            u16::try_from(*receiver).ok()?,
            u16::try_from(*callee).ok()?,
            u64::from(args.start) | (u64::from(args.count) << 32),
        )),
        Ir3Instruction::Construct { callee, args, dst } => Some(FastOp::new(
            Op::Construct,
            0,
            u16::try_from(*dst).ok()?,
            u16::try_from(*callee).ok()?,
            u16::try_from(args.start).ok()?,
            u64::from(args.count),
        )),
        Ir3Instruction::LoadThis { dst } => FastOp::with_dst(Op::LoadThis, *dst, 0),
        Ir3Instruction::HostCall {
            capability,
            args,
            dst,
        } if capability.0 == crate::lowering_pipeline::SLOPPY_THIS_CAPABILITY
            && args.count == 0 =>
        {
            FastOp::with_dst(Op::SloppyThisPrologue, *dst, 0)
        }
        Ir3Instruction::HostCall {
            capability,
            args,
            dst,
        } if capability.0 == "builtin:ToPropertyKey"
            && args.count == 1
            && crate::capability::is_language_operation_tag(&capability.0)
            && matches!(
                crate::capability::hostcall_registry_row(&capability.0),
                Some(crate::capability::HostcallRegistryRow {
                    authority: None,
                    dispatch: crate::capability::HostcallDispatchBinding::Builtin,
                    result_contract: crate::capability::HostcallResultContract::JoinInputs,
                    ..
                })
            ) =>
        {
            FastOp::with_unary(Op::ToPropertyKey, *dst, args.start)
        }
        Ir3Instruction::LoadNewTarget { dst } => FastOp::with_dst(Op::LoadNewTarget, *dst, 0),
        Ir3Instruction::Return { value } => Some(FastOp::new(
            Op::Return,
            0,
            0,
            u16::try_from(*value).ok()?,
            0,
            0,
        )),
        Ir3Instruction::ReturnUndefined => Some(FastOp::new(Op::ReturnUndefined, 0, 0, 0, 0, 0)),
        Ir3Instruction::BeginTry {
            catch_target,
            finally_target,
        } => Some(FastOp::new(
            Op::BeginTry,
            u8::from(finally_target.is_some()),
            0,
            0,
            0,
            u64::from(*catch_target) | (u64::from(finally_target.unwrap_or(0)) << 32),
        )),
        Ir3Instruction::EndTry => Some(FastOp::new(Op::EndTry, 0, 0, 0, 0, 0)),
        Ir3Instruction::EnterCatch { dst } => FastOp::with_dst(Op::EnterCatch, *dst, 0),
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
        Ir3Instruction::JumpIfNot { cond, target } => Some(FastOp::new(
            Op::JumpIfNot,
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

const LITERAL_INLINE_LIMIT: usize = 8;

/// Compiled Tier-I fast-path artifacts for an `Ir3Module`.
pub(super) struct CompiledFastProgram {
    pub(super) ops: Arc<[FastOp]>,
    pub(super) scc_ids: Arc<[u32]>,
    pub(super) quanta: Arc<[CompactLoopQuantum]>,
    pub(super) fast_call_fns: Arc<[FastCallFnMeta]>,
}

/// Compile the `FastOp` side table, weighted Tarjan SCC + Kahn AARA loop
/// quanta, and verified fast-call function metadata for `module`.
pub(super) fn compile_fast_program(
    module: &Ir3Module,
    frame_widths_verified: bool,
    scope_inert_leaves: &[bool],
) -> CompiledFastProgram {
    let mut ops: Vec<FastOp> = module
        .instructions
        .iter()
        .map(|instr| compile_fast_instruction(instr).unwrap_or(FastOp::BASELINE))
        .collect();
    // Bound the lookahead for a fresh literal. The executor verifies each
    // consecutive write against the live key and its learned shape transition.
    for i in 0..ops.len() {
        let FastOp {
            opcode: FastOpcode::NewObject,
            dst,
            ..
        } = ops[i]
        else {
            continue;
        };
        let count = ops[i + 1..]
            .iter()
            .take(LITERAL_INLINE_LIMIT)
            .take_while(|op| op.opcode == FastOpcode::CreateDataProperty && op.dst == dst)
            .count();
        ops[i].payload = count as u64;
    }
    let (scc_ids, quanta) = compute_fast_tarjan_loop_quanta(module, &ops);
    let fast_call_fns =
        compute_fast_call_fn_meta(module, &ops, frame_widths_verified, scope_inert_leaves);
    CompiledFastProgram {
        ops: ops.into(),
        scc_ids,
        quanta,
        fast_call_fns: fast_call_fns.into(),
    }
}

fn compute_fast_call_fn_meta(
    module: &Ir3Module,
    ops: &[FastOp],
    frame_widths_verified: bool,
    scope_inert_leaves: &[bool],
) -> Vec<FastCallFnMeta> {
    let instr_len = module.instructions.len();
    module
        .function_table
        .iter()
        .enumerate()
        .map(|(fn_idx, func)| {
            if !frame_widths_verified
                || fn_idx == 0
                || func.is_generator
                || func.rest_param_index.is_some()
                || func.frame_size == 0
            {
                return FastCallFnMeta::default();
            }
            let (Ok(arity), Ok(frame_size)) =
                (u16::try_from(func.arity), u16::try_from(func.frame_size))
            else {
                return FastCallFnMeta::default();
            };
            if arity > frame_size {
                return FastCallFnMeta::default();
            }
            let start = func.entry as usize;
            let end = module
                .function_table
                .get(fn_idx + 1)
                .map_or(instr_len, |next| next.entry as usize);
            let Some(window) = ops.get(start..end) else {
                return FastCallFnMeta::default();
            };
            let Some(raw_window) = module.instructions.get(start..end) else {
                return FastCallFnMeta::default();
            };
            if window.is_empty() {
                return FastCallFnMeta::default();
            }
            let starts_with_sloppy_this = matches!(
                window.first().map(|op| op.opcode),
                Some(FastOpcode::SloppyThisPrologue)
            );
            // Functions whose entry instruction is an unspecialized `HostCall` or
            // `Throw` (e.g. lazy `arguments` staging or generator prologues) would
            // bail immediately on every call; keep them on Tier-R to avoid
            // `FastFrame` materialization overhead. Functions starting with
            // `FastOpcode::SloppyThisPrologue` (`builtin:SloppyThis`, 0 args) run
            // directly in Tier-I under `Op::Construct` and `Op::CallMethod` (where
            // `this` is already an object) and bail before pushing a `FastFrame`
            // under bare `Op::Call`.
            if !starts_with_sloppy_this
                && matches!(
                    raw_window.first(),
                    Some(Ir3Instruction::HostCall { .. } | Ir3Instruction::Throw { .. })
                )
            {
                return FastCallFnMeta::default();
            }
            let mut uses_scoped_ops = false;
            let mut has_method_call = false;
            for (op, raw_instr) in window.iter().zip(raw_window.iter()) {
                match op.opcode {
                    FastOpcode::Halt | FastOpcode::EnterCatch => {
                        return FastCallFnMeta::default();
                    }
                    FastOpcode::Baseline => {
                        // Allow cold error/hostcall branches (such as ES6 class
                        // constructors' `if (!new.target) throw TypeError(...)`)
                        // because hitting `Op::Baseline` cleanly materializes
                        // active `FastFrame`s and resumes Tier-R at exact IP.
                        let allowed_cold = match raw_instr {
                            Ir3Instruction::Throw { .. } => true,
                            Ir3Instruction::HostCall { capability, .. } => {
                                capability.0
                                    != crate::lowering_pipeline::ARGUMENTS_OBJECT_CAPABILITY
                                    && capability.0
                                        != crate::capability::GENERATOR_PROLOGUE_CAPABILITY
                            }
                            _ => false,
                        };
                        if !allowed_cold {
                            return FastCallFnMeta::default();
                        }
                    }
                    FastOpcode::LoadScoped | FastOpcode::StoreScoped => uses_scoped_ops = true,
                    FastOpcode::CallMethod => has_method_call = true,
                    _ => {}
                }
            }
            FastCallFnMeta {
                eligible: true,
                uses_scoped_ops,
                scope_inert_leaf: scope_inert_leaves.get(fn_idx).copied().unwrap_or(false),
                starts_with_sloppy_this,
                has_method_call,
                repeated_calls: arity == 1 && recursive_call::candidate(window),
                arity,
                frame_size,
                entry: func.entry,
            }
        })
        .collect()
}

fn compute_reachable_instructions(module: &Ir3Module) -> Vec<bool> {
    let n = module.instructions.len();
    let mut reachable = vec![false; n];
    if n == 0 {
        return reachable;
    }
    let mut queue = VecDeque::new();
    reachable[0] = true;
    queue.push_back(0usize);
    for func in &module.function_table {
        let entry = func.entry as usize;
        if entry < n && !reachable[entry] {
            reachable[entry] = true;
            queue.push_back(entry);
        }
    }
    while let Some(u) = queue.pop_front() {
        let mut push_edge = |target: usize| {
            if target < n && !reachable[target] {
                reachable[target] = true;
                queue.push_back(target);
            }
        };
        match &module.instructions[u] {
            Ir3Instruction::Jump { target } => push_edge(*target as usize),
            Ir3Instruction::JumpIf { target, .. }
            | Ir3Instruction::JumpIfNot { target, .. }
            | Ir3Instruction::JumpIfNullish { target, .. } => {
                push_edge(*target as usize);
                if let Some(next) = u.checked_add(1) {
                    push_edge(next);
                }
            }
            Ir3Instruction::ForInNext { done_target, .. }
            | Ir3Instruction::ForOfNext { done_target, .. } => {
                push_edge(*done_target as usize);
                if let Some(next) = u.checked_add(1) {
                    push_edge(next);
                }
            }
            Ir3Instruction::BeginTry {
                catch_target,
                finally_target,
            } => {
                push_edge(*catch_target as usize);
                if let Some(ft) = finally_target {
                    push_edge(*ft as usize);
                }
                if let Some(next) = u.checked_add(1) {
                    push_edge(next);
                }
            }
            Ir3Instruction::Halt
            | Ir3Instruction::Return { .. }
            | Ir3Instruction::ReturnUndefined
            | Ir3Instruction::Throw { .. }
            | Ir3Instruction::AsyncReturn { .. }
            | Ir3Instruction::AsyncThrow { .. } => {}
            _ => {
                if let Some(next) = u.checked_add(1) {
                    push_edge(next);
                }
            }
        }
    }
    reachable
}

fn compute_fast_tarjan_loop_quanta(
    module: &Ir3Module,
    ops: &[FastOp],
) -> (Arc<[u32]>, Arc<[CompactLoopQuantum]>) {
    let n = ops.len();
    let mut scc_ids = vec![0u32; n];
    let mut quanta = vec![
        CompactLoopQuantum {
            max_iter_cost: 0,
            header_scc_id: 0,
            scc_lo: 0,
            scc_contiguous_len: 0,
        };
        n
    ];
    if n == 0 {
        return (scc_ids.into(), quanta.into());
    }

    // Filter out provably unreachable dead blocks (such as unused try/catch
    // break/continue forwarders emitted in `for` loops) so dead edges cannot
    // synthesize spurious multi-entry loop headers.
    let reachable = compute_reachable_instructions(module);

    // These scalar operations have a normal fallthrough edge. Cutting
    // the edge here makes a cold descriptor change look like a second
    // entry at the join and loses the entire surrounding loop. Tarjan
    // needs that edge, while the executor must still stop at the exact
    // scalar IP before charging it.
    let scalar_fallthrough = |ip: usize| {
        matches!(
            module.instructions.get(ip),
            Some(
                Ir3Instruction::CreateClosure { .. }
                    | Ir3Instruction::DefineMethod { .. }
                    | Ir3Instruction::DeleteProperty { .. }
            )
        )
    };
    let mut succs: Vec<[Option<usize>; 2]> = vec![[None, None]; n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (u, op) in ops.iter().enumerate() {
        if !reachable[u] {
            continue;
        }
        let edges = match op.opcode {
            FastOpcode::Baseline if scalar_fallthrough(u) => {
                [u.checked_add(1).filter(|&f| f < n), None]
            }
            FastOpcode::Baseline
            | FastOpcode::Halt
            | FastOpcode::Return
            | FastOpcode::ReturnUndefined => [None, None],
            FastOpcode::Jump => {
                let t = usize::try_from(op.payload).ok().filter(|&t| t < n);
                [t, None]
            }
            FastOpcode::JumpIf | FastOpcode::JumpIfNot | FastOpcode::JumpIfNullish => {
                let t = usize::try_from(op.payload).ok().filter(|&t| t < n);
                let f = u.checked_add(1).filter(|&f| f < n);
                if t == f { [t, None] } else { [t, f] }
            }
            FastOpcode::BeginTry if op.flags == 0 => {
                let f = u.checked_add(1).filter(|&f| f < n);
                let catch_t = usize::try_from(op.payload & 0xFFFF_FFFF)
                    .ok()
                    .filter(|&t| t < n && ops[t].opcode == FastOpcode::EnterCatch);
                if catch_t == f {
                    [f, None]
                } else {
                    [f, catch_t]
                }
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

    let mut worklist: Vec<Vec<usize>> = vec![(0..n).filter(|&v| reachable[v]).collect()];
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
            if comp.iter().any(|&v| {
                (ops[v].opcode == FastOpcode::Baseline && !scalar_fallthrough(v))
                    || matches!(
                        ops[v].opcode,
                        FastOpcode::Halt | FastOpcode::Return | FastOpcode::ReturnUndefined
                    )
            }) {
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
            let mut fast_backedge = false;
            while let Some(u_pos) = queue.pop_front() {
                visited += 1;
                let u = comp[u_pos];
                // A scalar exit cannot reach another charged instruction
                // within this quantum. Process its edges for the topological
                // sort only, and require a complete fast path to the header.
                let du = if ops[u].opcode == FastOpcode::Baseline {
                    0
                } else {
                    dist[u_pos]
                };
                if du > max_cost {
                    max_cost = du;
                }
                for w in succs[u].into_iter().flatten() {
                    if w == header && du > 0 {
                        fast_backedge = true;
                    }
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

            if fast_backedge
                && let Ok(cost_u16) = u16::try_from(max_cost)
                && cost_u16 >= 1
                && next_scc_tag < u32::MAX
            {
                let tag = next_scc_tag;
                next_scc_tag += 1;
                let mut min_v = usize::MAX;
                let mut max_v = 0usize;
                for &v in &comp {
                    scc_ids[v] = tag;
                    if v < min_v {
                        min_v = v;
                    }
                    if v > max_v {
                        max_v = v;
                    }
                }
                let (scc_lo, scc_contiguous_len) = if max_v - min_v + 1 == comp.len()
                    && let (Ok(lo), Ok(len)) = (u32::try_from(min_v), u32::try_from(comp.len()))
                {
                    (lo, len)
                } else {
                    (0, 0)
                };
                quanta[header] = CompactLoopQuantum {
                    max_iter_cost: cost_u16,
                    header_scc_id: tag,
                    scc_lo,
                    scc_contiguous_len,
                };
            }
        }
    }

    plan_global_runs(ops, &mut quanta);
    (scc_ids.into(), quanta.into())
}

/// A call, getter, or other side exit can leave a long sequence of arithmetic
/// and global accesses before the next loop header. Give the dispatcher a
/// second entry into the existing IC runner. The range is strictly linear:
/// every admitted op either advances one IP or hands that same IP to Tier R.
/// A backedge is only a profitability hint. No reachability or dominance
/// assumption about the surrounding loop is required.
fn plan_global_runs(ops: &[FastOp], quanta: &mut [CompactLoopQuantum]) {
    use FastOpcode as Op;
    let mut floor = ops.len();
    let mut end = ops.len();
    while end != 0 {
        let last = ops[end - 1];
        if matches!(
            last.opcode,
            Op::Jump | Op::JumpIf | Op::JumpIfNot | Op::JumpIfNullish
        ) && let Ok(target) = usize::try_from(last.payload)
            && target < end - 1
        {
            floor = floor.min(target);
        }
        let mut start = end;
        let mut cost = 0u32;
        let mut names = 0;
        // Bound both admission cost and distance to a checkpoint. Do not
        // replace a Tarjan header or cross one when the outer loop bails.
        while start > floor && end - start < 64 && quanta[start - 1].max_iter_cost == 0 {
            let opcode = ops[start - 1].opcode;
            match opcode {
                Op::LoadName | Op::PutName => names += 1,
                Op::LoadInt
                | Op::LoadFloat
                | Op::LoadBool
                | Op::LoadNull
                | Op::LoadUndefined
                | Op::Move
                | Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Div
                | Op::Mod
                | Op::UnaryNeg
                | Op::UnaryPlus
                | Op::Inc
                | Op::Dec
                | Op::LogicalNot
                | Op::BitNot
                | Op::Void
                | Op::Lt
                | Op::Lte
                | Op::Gt
                | Op::Gte
                | Op::StrictEq
                | Op::StrictNotEq
                | Op::BitAnd
                | Op::BitOr
                | Op::BitXor
                | Op::Shl
                | Op::Shr
                | Op::Ushr => {}
                _ => break,
            }
            cost += fast_op_budget_weight(opcode);
            start -= 1;
        }
        // Short runs cannot amortize IC table and register publication.
        if names >= 4
            && end - start >= 12
            && let (Ok(lo), Ok(len), Ok(cost)) = (
                u32::try_from(start),
                u32::try_from(end - start),
                u16::try_from(cost),
            )
        {
            quanta[start] = CompactLoopQuantum {
                max_iter_cost: cost,
                header_scc_id: 0,
                scc_lo: lo,
                scc_contiguous_len: len,
            };
        }
        end = start.min(end - 1);
    }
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

/// Copy any static value or `Value::Str` (shallow `Arc` clone).
#[inline(always)]
fn copy_fast_value(value: &Value) -> Option<Value> {
    if let Value::Str(s) = value {
        return Some(Value::Str(s.clone()));
    }
    copy_static_value(value)
}

/// LoadName and LoadScoped can publish a native function through the
/// budgeted register writer. This does not admit it to uncharged moves,
/// return windows or heap stores.
#[inline]
fn fast_name_value(value: &Value) -> bool {
    matches!(value, Value::Str(_) | Value::BuiltinFunction(_)) || copy_static_value(value).is_some()
}

#[cold]
#[inline(never)]
fn is_public_closure_prop(
    closure_meta: &ClosureSideTable<ClosureMethodMetadata>,
    cid: u32,
) -> bool {
    !closure_meta
        .get(&cid)
        .is_some_and(|meta| !matches!(meta.definition_label, Label::Public))
}

/// Fast-path public property value copy for `Op::GetProperty` hits.
/// Kept `#[inline(always)]` with the cold closure-label lookup outlined so
/// monomorphic scalar property reads execute zero function calls.
#[inline(always)]
fn copy_public_prop_value(
    value: &Value,
    closure_meta: &ClosureSideTable<ClosureMethodMetadata>,
) -> Option<Value> {
    match value {
        Value::Int(i) => Some(Value::Int(*i)),
        Value::Float(f) => Some(Value::Float(*f)),
        Value::Bool(b) => Some(Value::Bool(*b)),
        Value::Object(o) => Some(Value::Object(*o)),
        Value::Undefined => Some(Value::Undefined),
        Value::Null => Some(Value::Null),
        Value::Str(s) => Some(Value::Str(s.clone())),
        Value::Closure(cid) => {
            is_public_closure_prop(closure_meta, *cid).then_some(Value::Closure(*cid))
        }
        Value::BuiltinFunction(b) if is_numeric_math_builtin(b) => Some(value.clone()),
        other => copy_static_value(other),
    }
}

#[inline]
fn is_numeric_math_builtin(builtin: &super::BuiltinFunction) -> bool {
    use BuiltinFunctionKind as K;
    matches!(
        builtin.kind,
        K::MathAbs
            | K::MathCeil
            | K::MathFloor
            | K::MathRound
            | K::MathTrunc
            | K::MathMin
            | K::MathMax
            | K::MathSqrt
            | K::MathPow
            | K::MathImul
            | K::MathAtan2
            | K::MathHypot
            | K::MathFround
    ) && builtin.bound_object.is_none()
        && builtin.iterator_handle.is_none()
        && builtin.module_specifier.is_empty()
}

/// Copy a fast value safe for plain property writes (excludes `Value::Symbol`
/// and `Value::Accessor`).
#[inline(always)]
fn copy_fast_property_value(value: &Value) -> Option<Value> {
    if let Value::Str(s) = value {
        return Some(Value::Str(s.clone()));
    }
    copy_static_property_value(value)
}

/// Stack-aligned byte buffer so `std::str::from_utf8` skips its unaligned head
/// loop on short string concatenations.
#[repr(align(16))]
struct AlignedBytes<const N: usize>([u8; N]);

struct AsciiJoin<'a> {
    text: JsString,
    count: usize,
    temporary: Option<(u16, i64)>,
    reads: [Option<&'a PropertyWitnessWords>; 3],
}

#[cfg(test)]
thread_local! {
    static JOINED_NAME_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Each addition after the first consumes and replaces the same temporary.
/// A short ASCII prefix only grows, so the final flat string bounds both
/// the string length and the register charge of every intermediate value.
/// Leave a failing suffix (including an observable coercion) at its own IP.
#[inline(never)]
fn compact_ascii_add_chain<'a>(
    registers: &[Value],
    ops: &[FastOp],
    max_string_size: usize,
    mut load: impl FnMut(usize) -> Option<(i64, &'a PropertyWitnessWords)>,
) -> Option<AsciiJoin<'a>> {
    fn append(space: &mut [u8], value: &Value) -> Option<usize> {
        let mut decimal = [0; 24];
        let bytes = match value {
            Value::Str(s) if s.len() <= space.len() && s.is_ascii() => s.as_str()?.as_bytes(),
            Value::Int(n) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(n) => {
                format_i64_bytes(*n, &mut decimal)
            }
            _ => return None,
        };
        space.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(bytes.len())
    }

    let ops = &ops[..ops.len().min(8)];
    let first = ops.first()?;
    let continues = |op: &FastOp| {
        op.opcode == FastOpcode::Add
            && op.dst == first.dst
            && op.lhs == first.dst
            && op.rhs != first.dst
    };
    if first.opcode != FastOpcode::Add
        || !(continues(ops.get(1)?) || ops[1].opcode == FastOpcode::LoadName)
    {
        return None;
    }
    let lhs = registers.get(usize::from(first.lhs))?;
    let rhs = registers.get(usize::from(first.rhs))?;
    if !matches!(lhs, Value::Str(_)) && !matches!(rhs, Value::Str(_)) {
        return None;
    }
    let mut buffer = AlignedBytes([0; 64]);
    let bytes = &mut buffer.0[..64.min(max_string_size)];
    let mut len = append(bytes, lhs)?;
    len += append(&mut bytes[len..], rhs)?;
    let mut count = 1;
    let mut temporary = None;
    let mut reads = [None; 3];
    let mut loaded = 0;
    while let Some(op) = ops.get(count) {
        if continues(op) {
            let added = match temporary {
                Some((slot, n)) if op.rhs == slot => append(&mut bytes[len..], &Value::Int(n)),
                _ => registers
                    .get(usize::from(op.rhs))
                    .and_then(|value| append(&mut bytes[len..], value)),
            };
            let Some(n) = added else {
                break;
            };
            len += n;
            count += 1;
            continue;
        }
        // A public, warmed global integer can feed an append through one
        // temporary. Keep the final register value and all reads, but never
        // consume a load whose append would have to run in the interpreter.
        let slot = op.dst;
        if op.opcode != FastOpcode::LoadName
            || slot == first.dst
            || temporary.is_some_and(|(previous, _)| previous != slot)
            || usize::from(slot) >= registers.len()
        {
            break;
        }
        let mut end = count + 1;
        let Some(next) = ops.get(end) else { break };
        let direct = continues(next) && next.rhs == slot;
        if !direct {
            end += 1;
            if next.lhs != slot
                || next.dst != slot
                || next.rhs == first.dst
                || !matches!(
                    next.opcode,
                    FastOpcode::Add
                        | FastOpcode::Sub
                        | FastOpcode::Mul
                        | FastOpcode::Mod
                        | FastOpcode::BitAnd
                        | FastOpcode::BitOr
                        | FastOpcode::BitXor
                        | FastOpcode::Shl
                        | FastOpcode::Shr
                        | FastOpcode::Ushr
                )
                || !ops
                    .get(end)
                    .is_some_and(|add| continues(add) && add.rhs == slot)
            {
                break;
            }
        }
        let Some((mut number, witness)) = load(count) else {
            break;
        };
        if !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&number) {
            break;
        }
        if !direct {
            let rhs = if next.rhs == slot {
                number
            } else if let Some(Value::Int(n)) = registers.get(usize::from(next.rhs))
                && (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(n)
            {
                *n
            } else {
                break;
            };
            let Some(value) = next.integer_result(number, rhs) else {
                break;
            };
            number = value;
        }
        let Some(n) = append(&mut bytes[len..], &Value::Int(number)) else {
            break;
        };
        len += n;
        // At most three load/append pairs fit after the initial Add.
        reads[loaded] = Some(witness);
        loaded += 1;
        temporary = Some((slot, number));
        count = end + 1;
    }
    if count == 1 {
        return None;
    }
    let joined = std::str::from_utf8(&bytes[..len]).ok()?;
    Some(AsciiJoin {
        text: JsString::from_well_formed_ascii(joined),
        count,
        temporary,
        reads,
    })
}

const SPECIAL_CLOSURE_GENERATED: u8 = 1 << 0;
const SPECIAL_CLOSURE_METHOD: u8 = 1 << 1;
const SPECIAL_CLOSURE_LEXICAL_SUPER: u8 = 1 << 2;
const SPECIAL_CLOSURE_ARROW_THIS: u8 = 1 << 3;
const SPECIAL_CLOSURE_ARROW_DERIVED: u8 = 1 << 4;
const SPECIAL_CLOSURE_FOREIGN_ORIGIN: u8 = 1 << 5;

struct FastMemState<'a> {
    est_mem: &'a mut u64,
    max_base_mem: u64,
}

#[inline(always)]
fn fast_is_truthy(value: &Value) -> bool {
    match value {
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::Undefined | Value::Null => false,
        other => other.is_truthy(),
    }
}

#[inline(always)]
fn all_static_registers(regs: &[Value]) -> bool {
    for value in regs {
        if !InterpreterCore::static_register_value(value) {
            return false;
        }
    }
    true
}

#[cfg(test)]
fn format_i64_stack(n: i64, buf: &mut [u8; 24]) -> &str {
    std::str::from_utf8(format_i64_bytes(n, buf)).expect("decimal ASCII digits are valid UTF-8")
}

/// A method's receiver and its home for super lookup are independent.
/// In particular an arrow stored as a property keeps its lexical receiver.
struct FastMethodBinding {
    this_object: Option<ObjectId>,
    super_home_object: Option<ObjectId>,
}

/// Compact frame stored on the local fast call stack while executing verified
/// fast-callable functions inside `execute_hoisted_fast_tarjan_quantum`.
#[derive(Debug, Clone, Copy)]
struct FastFrame {
    return_ip: usize,
    return_reg: u16,
    caller_base: usize,
    caller_width: usize,
    caller_frame_limit: usize,
    caller_closure_id: Option<u32>,
    caller_scope_depth: usize,
    func_idx: u32,
    closure_id: Option<u32>,
    scope_inert_leaf: bool,
    this_object: Option<ObjectId>,
    new_target: Option<(Option<u32>, u32)>,
    construct_this: Option<ObjectId>,
    super_home_object: Option<ObjectId>,
}

#[inline(always)]
fn numeric_array_index(value: &Value) -> Option<u32> {
    let idx = match value {
        Value::Int(i) => u32::try_from(*i).ok()?,
        Value::Float(f) => {
            let n = f.inner();
            if !(0.0..f64::from(u32::MAX)).contains(&n) {
                return None;
            }
            let idx = n as u32;
            if f64::from(idx) != n {
                return None;
            }
            idx
        }
        _ => return None,
    };
    (idx != u32::MAX).then_some(idx)
}

/// 16-byte register-resident subset of `Value` for zero-stack-spill, zero-STLF
/// scalar transfers inside the hoisted compact loop.
///
/// Both `FastScalar` and `Option<FastScalar>` are 16 bytes (`(%rax, %rdx)` in
/// x86-64 SysV), eliminating 32-byte `Value` sret temporaries and 28-byte
/// overlapping `Option<Value>` `movups` copies that cause Zen-4 STLF stalls.
#[derive(Clone, Copy)]
enum FastScalar {
    Undefined,
    Null,
    Bool(bool),
    Int(i64),
    Float(Float64),
    Object(ObjectId),
    Function(u32),
    Closure(u32),
}

mod parked_yield {
    //! Resume a bounded scalar fragment directly in a parked generator.
    //!
    //! The ordinary path installs both activation records because a continuation
    //! can run arbitrary guest code. From one suspension to the next, bounded
    //! scalar branches with public inputs need only a register prefix, a program
    //! counter and one backedge. Stage every effect until the next yield, with
    //! the original caller and activation still intact on any failed proof.

    use super::{FastOpcode as Op, FastScalar as Scalar};
    use crate::baseline_interpreter::{
        CompactTier1Program, GeneratorExecutionSnapshot, InterpreterCore, InterpreterError,
        Ir3Module, Label, MAX_NATIVE_RUN_LOOP_DEPTH, MAX_SAFE_INTEGER,
        MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES, MIN_SAFE_INTEGER, TaggedVal, Value, dense_elems,
    };
    use crate::ir_contract::Ir3Instruction;

    const SLOTS: usize = 32;
    const MAX_STEPS: u64 = 24;

    struct Fragment {
        slots: [Scalar; SLOTS],
        writes: u32,
        epochs: u64,
        backedge: Option<usize>,
        steps: u64,
        specialized: u64,
        next_ip: usize,
        resume_dst: u32,
        value: Scalar,
    }

    fn primitive(value: &Value) -> Option<Scalar> {
        match Scalar::from_value(value)? {
            Scalar::Int(n) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) => {
                Some(Scalar::Int(n))
            }
            Scalar::Float(f) if !f.is_nan() => Some(Scalar::Float(f)),
            s @ (Scalar::Undefined | Scalar::Bool(_) | Scalar::Null) => Some(s),
            _ => None,
        }
    }

    impl Fragment {
        fn write(&mut self, slot: usize, value: Scalar) -> Option<()> {
            *self.slots.get_mut(slot)? = value;
            self.writes |= 1 << slot;
            self.epochs += 1;
            Some(())
        }

        fn trace(
            frame: &GeneratorExecutionSnapshot,
            resume: u32,
            argument: Scalar,
            program: &CompactTier1Program,
            module: &Ir3Module,
            max_registers: u32,
        ) -> Option<Self> {
            let [call] = frame.call_stack.as_slice() else {
                return None;
            };
            let limit = SLOTS
                .min(max_registers as usize)
                .min(frame.register_len)
                .min(frame.register_label_len);
            let len = frame.registers.len();
            if frame.register_base != 0
                || len > limit
                || frame.register_labels.len() != len
                || call.super_home_object.is_some()
                || call.saved_scope_chain.is_some()
                || frame.active_inline_callback_context_label.is_some()
                || !frame.pc_label_stack.is_empty()
                || frame.active_generated_function_artifact.is_some()
                || frame.contained_codegen_grant.is_some()
                || frame.delegation.is_some()
                || !frame.finally_frames.is_empty()
                || frame.pending_exception.is_some()
                || frame.pending_return.is_some()
                || !frame.suspended_abrupt_completions.is_empty()
                || frame.pending_finally_entry.is_some()
                || frame.pending_hostcall_result_label.is_some()
                || frame
                    .register_labels
                    .iter()
                    .any(|label| *label != Label::Public)
            {
                return None;
            }
            let mut plan = Self {
                slots: [Scalar::Undefined; SLOTS],
                writes: 0,
                epochs: 0,
                backedge: None,
                steps: 0,
                specialized: 0,
                next_ip: frame.ip,
                resume_dst: resume,
                value: Scalar::Undefined,
            };
            for (slot, value) in plan.slots.iter_mut().zip(&frame.registers) {
                *slot = primitive(value)?;
            }
            plan.write(resume as usize, argument)?;
            let ops = program.fast_ops_slice();
            for step in 1..=MAX_STEPS {
                let ip = plan.next_ip;
                plan.next_ip = ip.checked_add(1)?;
                let op = ops.get(ip)?;
                if op.opcode == Op::Baseline {
                    let Ir3Instruction::Yield {
                        value,
                        resume_dst,
                        delegate: false,
                    } = *module.instructions.get(ip)?
                    else {
                        return None;
                    };
                    if value as usize >= limit || plan.backedge.is_none() {
                        return None;
                    }
                    plan.value = plan.slots[value as usize];
                    plan.resume_dst = resume_dst;
                    plan.write(resume_dst as usize, Scalar::Undefined)?;
                    // The two register vectors keep exactly their physical and
                    // logical charge. Writes in the cleared tail are allowed when
                    // they remain cleared, including a discarded resume argument.
                    if len == 0
                        || matches!(plan.slots[len - 1], Scalar::Undefined)
                        || plan.slots[len..]
                            .iter()
                            .any(|s| !matches!(s, Scalar::Undefined))
                        || (SLOTS - plan.writes.leading_zeros() as usize) > limit
                    {
                        return None;
                    }
                    plan.steps = step;
                    return Some(plan);
                }
                // Only account cells admitted by the same module's compact plan.
                // An unsupported compact opcode always retains normal dispatch.
                program.instruction_at(ip)?;
                let lhs = usize::from(op.lhs);
                let rhs = usize::from(op.rhs);
                if lhs >= limit || rhs >= limit {
                    return None;
                }
                let result = match op.opcode {
                    Op::Jump | Op::JumpIf | Op::JumpIfNot | Op::JumpIfNullish => {
                        let taken = if op.opcode == Op::Jump {
                            true
                        } else {
                            // All input labels are Public and the staged ops
                            // cannot raise them. No branch pushes a PC label.
                            let condition = plan.slots.get(lhs)?.into_value();
                            plan.specialized += 1;
                            if op.opcode == Op::JumpIfNullish {
                                condition.is_nullish()
                            } else {
                                condition.is_truthy() == (op.opcode == Op::JumpIf)
                            }
                        };
                        if taken {
                            let target = usize::try_from(op.payload).ok()?;
                            if target < ip && plan.backedge.replace(ip).is_some() {
                                return None;
                            }
                            plan.next_ip = target;
                        }
                        continue;
                    }
                    Op::Move => *plan.slots.get(lhs)?,
                    Op::LoadInt => primitive(&Value::Int(op.payload as i64))?,
                    Op::LoadFloat => primitive(&Value::Float(f64::from_bits(op.payload).into()))?,
                    Op::LoadBool => Scalar::Bool(op.payload != 0),
                    Op::LoadUndefined => Scalar::Undefined,
                    Op::LoadNull => Scalar::Null,
                    Op::UnaryNeg => match *plan.slots.get(lhs)? {
                        Scalar::Int(n) => super::fast_js_number_to_non_nan_scalar(-(n as f64))?,
                        Scalar::Float(f) => super::fast_js_number_to_non_nan_scalar(-f.inner())?,
                        _ => return None,
                    },
                    Op::Inc | Op::Dec => {
                        let Scalar::Int(n) = *plan.slots.get(lhs)? else {
                            return None;
                        };
                        let delta = if op.opcode == Op::Inc { 1 } else { -1 };
                        plan.specialized += 1;
                        primitive(&Value::Int(n.checked_add(delta)?))?
                    }
                    Op::BitAnd | Op::BitOr | Op::BitXor | Op::Shl | Op::Shr | Op::Ushr => {
                        let operand = |index: usize| {
                            super::bitwise_operand(&plan.slots.get(index)?.into_value())
                                .map(i64::from)
                        };
                        let result = op.integer_result(operand(lhs)?, operand(rhs)?)?;
                        plan.specialized += 1;
                        Scalar::Int(result)
                    }
                    Op::StrictEq | Op::StrictNotEq => {
                        let x = *plan.slots.get(lhs)?;
                        let y = *plan.slots.get(rhs)?;
                        // Compact dispatch counts only numeric equality as
                        // specialized. Other primitive pairs retain its path.
                        let number = |v| matches!(v, Scalar::Int(_) | Scalar::Float(_));
                        if !number(x) || !number(y) {
                            return None;
                        }
                        plan.specialized += 1;
                        x.callback_binary(op.opcode, y)?
                    }
                    Op::Add
                    | Op::Sub
                    | Op::Mul
                    | Op::Div
                    | Op::Mod
                    | Op::Lt
                    | Op::Lte
                    | Op::Gt
                    | Op::Gte => {
                        plan.specialized += 1;
                        plan.slots
                            .get(lhs)?
                            .callback_binary(op.opcode, *plan.slots.get(rhs)?)?
                    }
                    _ => return None,
                };
                plan.write(usize::from(op.dst), result)?;
            }
            None
        }
    }

    impl InterpreterCore {
        // When the caller is parked, its owned values and labels are charged in
        // either representation. The additional costs are the live register
        // prefix, per-alias keys, and caller metadata with separate snapshot
        // charges. Reserve an upper bound even where the full transfer would
        // release other bytes. The guest's own vector slots are already charged
        // and its single call frame has no saved scope or codegen grant.
        fn scalar_resume_ceiling(&self) -> Option<u64> {
            use std::mem::size_of;
            if self.call_stack.len() > 8
                || self.scope_chain.frames.len() > 32
                || self
                    .call_stack
                    .iter()
                    .any(|frame| frame.saved_scope_chain.is_some())
                || self.active_generated_function_artifact.is_some()
            {
                return None;
            }
            let register_slots = (self.register_dirty_end as u64)
                .saturating_mul((size_of::<Value>() + size_of::<Label>()) as u64);
            let handlers = (self.catch_frames.len() as u64)
                .saturating_mul(size_of::<super::CatchFrame>() as u64);
            let captures =
                (self.pending_captures.len() as u64).saturating_mul(size_of::<u32>() as u64);
            let module = self
                .current_module_specifier
                .as_deref()
                .map_or(0, Self::estimate_string_bytes);
            let parked = register_slots
                .saturating_add(handlers)
                .saturating_add(captures)
                .saturating_add(module)
                .saturating_add(Self::scope_chain_key_bytes(&self.scope_chain.frames));
            let peak = self.estimated_memory_bytes.saturating_add(parked);
            let with_result = peak
                .saturating_add(MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES)
                .saturating_add(size_of::<[TaggedVal; 2]>() as u64);
            if self.memory_request_exceeds_budget(with_result, self.config.max_total_memory_bytes) {
                return None;
            }
            Some(peak)
        }

        /// The caller has already checked generator state and JS call depth.
        /// No pause or observable operation may occur in the staged prefix.
        #[inline(never)]
        pub(in crate::baseline_interpreter) fn try_parked_generator_yield(
            &mut self,
            generator_index: usize,
            argument: &Value,
        ) -> Option<Result<(Value, Label), InterpreterError>> {
            if self.profiling_data.is_some()
                || self.state_capture_tick.is_some()
                || self
                    .hook
                    .as_ref()
                    .is_some_and(|hook| hook.instruction_hooks_enabled())
                || !self.pending_lazy_seeds.is_empty()
                || !self.seeded_register_labels.is_empty()
                || !self.mapped_argument_bindings.is_empty()
                || self.generator_prologue_pending.is_some()
                || self.suspend_at_generator_prologue
                || self.native_run_loop_depth
                    > self.config.max_call_depth.min(MAX_NATIVE_RUN_LOOP_DEPTH)
                || self.heap_object_count_u32() >= self.config.max_heap_objects
                || u32::try_from(self.heap.len()).is_err()
            {
                return None;
            }
            let (no_stress, _, trigger_objects, trigger_bytes) = self.fast_quantum_gc_params();
            if !no_stress
                || self.heap.live_len() >= trigger_objects
                || self.scalar_resume_ceiling()? >= trigger_bytes
            {
                return None;
            }
            let generator = self.generators.get(generator_index)?;
            let frame = generator.execution.as_ref()?;
            let (identity, program) = self.top_level_compact_tier1.as_ref()?;
            if !identity.matches(&generator.owner_module) {
                return None;
            }
            let plan = Fragment::trace(
                frame,
                generator.resume_dst?,
                primitive(argument)?,
                program,
                &generator.owner_module,
                self.config.max_registers,
            )?;
            let executed = self.instructions_executed.checked_add(plan.steps)?;
            if executed > self.config.instruction_budget {
                return None;
            }
            if let Some(token) = self.config.cancellation_token.as_ref() {
                let density = self.config.checkpoint_density;
                if density == 0
                    || density - self.instructions_executed % density <= plan.steps
                    || token.is_cancelled()
                {
                    return None;
                }
            }
            let edge = plan.backedge?;
            if self.jit_get_loop_iteration_count(edge).saturating_add(1) == self.jit_hot_threshold {
                return None;
            }
            let value = plan.value.into_value();
            dense_elems::try_encode_lossless_inline_tagged(&value)?;
            self.ensure_heap_allocation_allowed().ok()?;
            // Only ordinary Yield may populate the shape table. Even a failed
            // second transition could leave a new "value" prefix behind.
            if !self.shape_table.has_iterator_result_descriptor() {
                return None;
            }

            // Commit using the same allocator, shape storage and barrier as Yield.
            // No changes to scopes or captured cells, even when the generator and
            // caller share a frame map. Preserve the four take/install epochs.
            self.instructions_executed = executed;
            self.tier_i_instructions_executed = self
                .tier_i_instructions_executed
                .saturating_add(plan.steps - 1);
            self.tier_i_specialized_instructions_executed = self
                .tier_i_specialized_instructions_executed
                .saturating_add(plan.specialized);
            let promoted = self.jit_record_loop_iteration(edge);
            debug_assert!(!promoted);
            self.before_seed_surface_write();
            self.seed_epoch = self.seed_epoch.wrapping_add(plan.epochs + 3);
            let result = match self.create_iterator_result_object(value, &Label::Public, false) {
                Ok(id) => id,
                Err(error) => return Some(Err(error)),
            };
            let generator = &mut self.generators[generator_index];
            let frame = generator
                .execution
                .as_mut()
                .expect("non-reentrant allocation keeps the activation");
            let mut writes = plan.writes;
            while writes != 0 {
                let index = writes.trailing_zeros() as usize;
                writes &= writes - 1;
                if let Some(slot) = frame.registers.get_mut(index) {
                    plan.slots[index].write_into_static(slot);
                }
            }
            frame.ip = plan.next_ip;
            frame.register_dirty_end = frame
                .register_dirty_end
                .max(SLOTS - plan.writes.leading_zeros() as usize);
            generator.resume_dst = Some(plan.resume_dst);
            Some(Ok((Value::Object(result), Label::Public)))
        }
    }
}

const CALLBACK_REGISTERS: usize = 8;

/// A nested trampoline leaves both physical frames behind. An isolated
/// trampoline moves the caller's files out and restores them on return.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CallbackPlacement {
    Nested,
    Isolated,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallbackUse {
    General,
    ReadOnlyComparison,
}

/// Private to this module so no guest operation can invalidate the proof
/// between admission and the staged evaluation.
#[derive(Clone, Copy)]
struct CallbackWindow {
    placement: CallbackPlacement,
    meta: FastCallFnMeta,
    body_limit: usize,
    wrapper_base: usize,
    frame_base: usize,
    end: usize,
    frame_bytes: u64,
}

// Between two comparisons the merge touches only its private permutation.
// For a binary operation on the arguments or their ordinary numeric fields,
// neither the next invocation nor the merge can read the previous callback's
// physical frames. A merge repeatedly compares the head that stayed put.
// Reuse its last public field value, folding both witnesses at every pair.
// Flush the last frames before any observable operation and on all exits,
// including a refusal by the native comparison meter.
struct SortCallbacks<'a> {
    core: &'a mut InterpreterCore,
    comparator: &'a Value,
    pending: Option<BinaryComparisons>,
}

struct BinaryComparisons {
    window: CallbackWindow,
    op: FastOp,
    fields: Option<ComparisonFields>,
    difference_operands: Option<std::cmp::Ordering>,
    ticks: u64,
    remaining: u64,
    completed: u64,
    counted: bool,
    last: ComparisonResult,
}

enum ComparisonResult {
    IntegerDifference(i64, i64),
    Scalar([FastScalar; 2], FastScalar),
}

struct ComparisonFields {
    reads: [FastOp; 2],
    last: [FastScalar; 2],
}

impl ComparisonFields {
    // Both the registers and the fields come from the last *completed*
    // comparison in this run. A sampled call, an accessor, a coercion or any
    // other trip through guest code flushes the entire run first. Matching
    // the object alone would be unsound for e.g. (a, b) => a.x - b.y.
    #[inline]
    fn previous_value(
        &self,
        previous: &ComparisonResult,
        position: usize,
        id: ObjectId,
    ) -> Option<FastScalar> {
        let ComparisonResult::Scalar(args, _) = previous else {
            return None;
        };
        let same_record = |load: FastOp| matches!(args[usize::from(load.lhs)], FastScalar::Object(old) if old == id);
        let load = self.reads[position];
        if same_record(load) {
            return Some(self.last[position]);
        }
        // Adjacent comparisons can move a record to the opposite side.
        let other = self.reads[1 - position];
        (load.payload == other.payload && same_record(other)).then_some(self.last[1 - position])
    }
}

impl BinaryComparisons {
    // CallMethod, the binary operation, Return and Halt.
    const STEPS: u64 = 4;

    fn admit(core: &InterpreterCore, window: CallbackWindow) -> Option<Self> {
        let CallbackWindow {
            meta, body_limit, ..
        } = window;
        if meta.arity != 2 || meta.frame_size < 2 {
            return None;
        }
        let (_, program) = core.top_level_compact_tier1.as_ref()?;
        let body = program
            .fast_ops_slice()
            .get(meta.entry as usize..body_limit)?;
        let field = |read: &FastOp| {
            read.opcode == FastOpcode::GetPropertyStatic
                && read.lhs < 2
                && (2..meta.frame_size).contains(&read.dst)
        };
        let (op, ret, fields) = match body {
            [op, ret] if meta.scope_inert_leaf && op.lhs < 2 && op.rhs < 2 => (op, ret, None),
            [x, y, op, ret]
                if field(x) && field(y) && x.dst != y.dst && op.lhs == x.dst && op.rhs == y.dst =>
            {
                (
                    op,
                    ret,
                    Some(ComparisonFields {
                        reads: [*x, *y],
                        last: [FastScalar::Undefined; 2],
                    }),
                )
            }
            _ => return None,
        };
        if op.dst >= meta.frame_size || ret.opcode != FastOpcode::Return || ret.lhs != op.dst {
            return None;
        }
        let start = core.instructions_executed;
        let mut ticks = core.config.instruction_budget.checked_sub(start)?;
        if core.config.cancellation_token.is_some() {
            let density = core.config.checkpoint_density;
            // A callback straddling a checkpoint enters the trampoline.
            let elapsed = start.checked_rem(density)?;
            ticks = ticks.min(density - 1 - elapsed);
        }
        // The extra provenance charge consumes fuel but isn't a guest opcode.
        let ticks_per_call = if fields.is_some() {
            Self::STEPS + 2 + 2 * u64::from(core.active_inline_callback_context_label.is_some())
        } else {
            Self::STEPS
        };
        let mut remaining = ticks / ticks_per_call;
        let mut counted = false;
        if let Some(hook) = &core.hook {
            if hook.instruction_hooks_enabled() {
                return None;
            }
            if hook.call_hooks_enabled() {
                counted = true;
                remaining = remaining.min(hook.neutral_calls_before_sample());
            }
        }
        let difference_operands =
            (fields.is_none() && op.opcode == FastOpcode::Sub).then(|| op.lhs.cmp(&op.rhs));
        (remaining > 0).then_some(Self {
            window,
            op: *op,
            fields,
            difference_operands,
            ticks: ticks_per_call,
            remaining,
            completed: 0,
            counted,
            last: ComparisonResult::Scalar([FastScalar::Undefined; 2], FastScalar::Undefined),
        })
    }
}

impl SortCallbacks<'_> {
    #[inline(always)]
    fn compare_binary(
        &mut self,
        module: Option<&Ir3Module>,
        a: &Value,
        b: &Value,
    ) -> Option<std::cmp::Ordering> {
        let pending = self.pending.as_mut()?;
        if pending.remaining == 0
            || self
                .core
                .config
                .cancellation_token
                .as_ref()
                .is_some_and(|token| token.is_cancelled())
        {
            return None;
        }
        // A private merge observes only the sign. Subtraction is exact for
        // a safe-integer result and even the promoted difference cannot
        // change its sign. Publish the exact JS Number at the next flush.
        // Admission proved both operands are argument 0 or 1. Select the
        // order without spilling an array to index it twice on every pair.
        if let Some(operands) = pending.difference_operands
            && let (Value::Int(x), Value::Int(y)) = (a, b)
        {
            let order = match operands {
                std::cmp::Ordering::Less => x.cmp(y),
                std::cmp::Ordering::Greater => y.cmp(x),
                std::cmp::Ordering::Equal => std::cmp::Ordering::Equal,
            };
            pending.last = ComparisonResult::IntegerDifference(*x, *y);
            pending.remaining -= 1;
            pending.completed += 1;
            self.core.instructions_executed += pending.ticks;
            return Some(order);
        }
        self.compare_scalars(module, a, b)
    }

    #[inline(never)]
    fn compare_scalars(
        &mut self,
        module: Option<&Ir3Module>,
        a: &Value,
        b: &Value,
    ) -> Option<std::cmp::Ordering> {
        let pending = self.pending.as_mut()?;
        let op = pending.op;
        let args = [FastScalar::from_value(a)?, FastScalar::from_value(b)?];
        let numeric = |v| matches!(v, FastScalar::Int(_) | FastScalar::Float(_));
        let mut witness = self.core.nondeterminism_trace.deterministic_witness;
        let (left, right) = if let Some(fields) = &pending.fields {
            // Even a comparator that ignores one argument must never be
            // called for an undefined element.
            if !matches!(args, [FastScalar::Object(_), FastScalar::Object(_)]) {
                return None;
            }
            let pool = &module?.constant_pool;
            let mut read = |position: usize| {
                let load = fields.reads[position];
                let key = pool.get(load.payload as usize)?;
                let object = args[usize::from(load.lhs)];
                if let FastScalar::Object(id) = object
                    && let Some(value) = fields.previous_value(&pending.last, position, id)
                {
                    fold_own_string_property_found_mode(
                        self.core.config.witness_mode,
                        &mut witness,
                        key.as_str()?,
                        id,
                    );
                    return Some(value);
                }
                self.core.callback_own_field(object, key, &mut witness)
            };
            let x = read(0)?;
            let y = read(1)?;
            if !numeric(x) || !numeric(y) {
                return None;
            }
            (x, y)
        } else {
            if !args.into_iter().all(numeric) {
                return None;
            }
            (args[usize::from(op.lhs)], args[usize::from(op.rhs)])
        };
        // Use the ordinary scalar path for signed zero, numeric promotion
        // and NaN fallback. The destination may alias either operand.
        let value = left.callback_binary(op.opcode, right)?;
        let order = match value {
            FastScalar::Int(n) => n.cmp(&0),
            FastScalar::Float(f) => f.inner().partial_cmp(&0.0)?,
            FastScalar::Bool(b) => b.cmp(&false),
            _ => return None,
        };
        if let Some(fields) = &mut pending.fields {
            fields.last = [left, right];
            self.core.nondeterminism_trace.deterministic_witness = witness;
        }
        pending.last = ComparisonResult::Scalar(args, value);
        pending.remaining -= 1;
        pending.completed += 1;
        // The hole meter observes the exact guest count at the next pair.
        self.core.instructions_executed += pending.ticks;
        Some(order)
    }

    fn flush(&mut self) {
        let Some(run) = self.pending.take() else {
            return;
        };
        if run.completed == 0 {
            return;
        }
        if run.counted
            && let Some(hook) = &self.core.hook
        {
            hook.record_unsampled_neutral_calls(run.completed);
        }
        let mut locals = [FastScalar::Undefined; CALLBACK_REGISTERS];
        let (args, value) = match run.last {
            ComparisonResult::IntegerDifference(x, y) => {
                let pair = [x, y];
                let value =
                    fast_js_int_sub(pair[usize::from(run.op.lhs)], pair[usize::from(run.op.rhs)]);
                (pair.map(FastScalar::Int), value)
            }
            ComparisonResult::Scalar(args, value) => (args, value),
        };
        locals[..2].copy_from_slice(&args);
        let mut steps = BinaryComparisons::STEPS;
        if let Some(fields) = run.fields {
            for (load, value) in fields.reads.into_iter().zip(fields.last) {
                locals[usize::from(load.dst)] = value;
            }
            steps += 2;
        }
        locals[usize::from(run.op.dst)] = value;
        let args = args.map(FastScalar::into_value);
        self.core
            .publish_callback_frames(run.window, self.comparator, &args, value, &locals);
        self.core
            .advance_public_callbacks(run.window, steps, steps - 2, run.completed);
    }
}

impl Drop for SortCallbacks<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// One array iteration. Only a public leaf and a proven ordinary output
/// append can hand the same admission to the next visit.
struct ArrayVisits<'a> {
    id: ObjectId,
    callback: &'a Value,
    this_arg: &'a Value,
    admitted: Option<(CallbackWindow, u64)>,
}

const _: () = {
    assert!(std::mem::size_of::<FastScalar>() == 16);
    assert!(std::mem::size_of::<Option<FastScalar>>() == 16);
};

impl FastScalar {
    /// Evaluate only operations with no coercion hooks or heap effects.
    /// Returning None must leave the entire invocation available to Tier-R,
    /// including the choice of NaN payload in the canonical number operator.
    #[inline]
    fn callback_binary(self, opcode: FastOpcode, rhs: Self) -> Option<Self> {
        use FastOpcode as Op;
        if matches!(opcode, Op::StrictEq | Op::StrictNotEq) {
            let equal = InterpreterCore::strict_eq_values(&self.into_value(), &rhs.into_value());
            return Some(Self::Bool(equal != (opcode == Op::StrictNotEq)));
        }
        let number = |value| match value {
            Self::Int(n) => Some(n as f64),
            Self::Float(f) => Some(f.inner()),
            _ => None,
        };
        let (a, b) = (number(self)?, number(rhs)?);
        match opcode {
            Op::Lt => Some(Self::Bool(a < b)),
            Op::Lte => Some(Self::Bool(a <= b)),
            Op::Gt => Some(Self::Bool(a > b)),
            Op::Gte => Some(Self::Bool(a >= b)),
            Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod => {
                let value = match (self, opcode, rhs) {
                    (Self::Int(x), Op::Add, Self::Int(y)) => fast_js_int_add(x, y),
                    (Self::Int(x), Op::Sub, Self::Int(y)) => fast_js_int_sub(x, y),
                    (Self::Int(x), Op::Mul, Self::Int(y)) => fast_js_int_mul(x, y),
                    (Self::Int(x), Op::Mod, Self::Int(y)) => fast_js_int_mod(x, y),
                    (_, Op::Add, _) => fast_js_number_to_scalar(a + b),
                    (_, Op::Sub, _) => fast_js_number_to_scalar(a - b),
                    (_, Op::Mul, _) => fast_js_number_to_scalar(a * b),
                    (_, Op::Div, _) => fast_js_number_to_scalar(a / b),
                    _ => fast_js_number_to_scalar(a % b),
                };
                (!matches!(value, Self::Float(f) if f.is_nan())).then_some(value)
            }
            _ => None,
        }
    }

    #[inline(always)]
    fn from_value(value: &Value) -> Option<Self> {
        match *value {
            Value::Int(v) => Some(Self::Int(v)),
            Value::Float(v) => Some(Self::Float(v)),
            Value::Bool(v) => Some(Self::Bool(v)),
            Value::Object(v) => Some(Self::Object(v)),
            Value::Undefined => Some(Self::Undefined),
            Value::Null => Some(Self::Null),
            Value::Function(v) => Some(Self::Function(v)),
            Value::Closure(v) => Some(Self::Closure(v)),
            _ => None,
        }
    }

    #[inline(always)]
    fn from_public_prop(
        value: &Value,
        closure_meta: &ClosureSideTable<ClosureMethodMetadata>,
    ) -> Option<Self> {
        match *value {
            Value::Int(v) => Some(Self::Int(v)),
            Value::Float(v) => Some(Self::Float(v)),
            Value::Bool(v) => Some(Self::Bool(v)),
            Value::Object(v) => Some(Self::Object(v)),
            Value::Undefined => Some(Self::Undefined),
            Value::Null => Some(Self::Null),
            Value::Function(v) => Some(Self::Function(v)),
            Value::Closure(cid) => {
                is_public_closure_prop(closure_meta, cid).then_some(Self::Closure(cid))
            }
            _ => None,
        }
    }

    #[inline(always)]
    fn is_object_like(self) -> bool {
        matches!(self, Self::Object(_) | Self::Function(_) | Self::Closure(_))
    }

    #[inline(always)]
    fn into_value(self) -> Value {
        match self {
            Self::Undefined => Value::Undefined,
            Self::Null => Value::Null,
            Self::Bool(v) => Value::Bool(v),
            Self::Int(v) => Value::Int(v),
            Self::Float(v) => Value::Float(v),
            Self::Object(v) => Value::Object(v),
            Self::Function(v) => Value::Function(v),
            Self::Closure(v) => Value::Closure(v),
        }
    }

    /// Overwrite `slot` (which the caller has already verified holds a zero-drop
    /// `static_register_value`) with `self` by constructing the concrete variant
    /// directly inside `std::mem::replace`, emitting direct tag+payload stores
    /// with zero 32-byte stack temporaries and zero `drop_glue::<Value>`.
    #[inline(always)]
    fn write_into_static(self, slot: &mut Value) {
        match self {
            Self::Int(v) => std::mem::forget(std::mem::replace(slot, Value::Int(v))),
            Self::Float(v) => std::mem::forget(std::mem::replace(slot, Value::Float(v))),
            Self::Object(v) => std::mem::forget(std::mem::replace(slot, Value::Object(v))),
            Self::Bool(v) => std::mem::forget(std::mem::replace(slot, Value::Bool(v))),
            Self::Undefined => std::mem::forget(std::mem::replace(slot, Value::Undefined)),
            Self::Null => std::mem::forget(std::mem::replace(slot, Value::Null)),
            Self::Function(v) => std::mem::forget(std::mem::replace(slot, Value::Function(v))),
            Self::Closure(v) => std::mem::forget(std::mem::replace(slot, Value::Closure(v))),
        }
    }
}

#[inline(never)]
fn copy_other_scalar_into_static(src: &Value, dst: &mut Value) -> bool {
    match *src {
        Value::Bool(v) => std::mem::forget(std::mem::replace(dst, Value::Bool(v))),
        Value::Undefined => std::mem::forget(std::mem::replace(dst, Value::Undefined)),
        Value::Null => std::mem::forget(std::mem::replace(dst, Value::Null)),
        Value::Function(v) => std::mem::forget(std::mem::replace(dst, Value::Function(v))),
        Value::Closure(v) => std::mem::forget(std::mem::replace(dst, Value::Closure(v))),
        _ => return false,
    }
    true
}

/// Copy a hot scalar `&Value` directly into a proven-static destination
/// register slot without bouncing through `FastScalar` + indirect jump tables.
///
/// Keeping only the 3 hottest scalar arms (`Int`, `Float`, `Object`) inline
/// prevents LLVM from synthesizing an indirect jump table (`jmp *%rax`) that
/// mispredicts when a loop alternates global/property types.
#[inline(always)]
fn copy_scalar_into_static(src: &Value, dst: &mut Value) -> bool {
    if let Value::Int(v) = *src {
        std::mem::forget(std::mem::replace(dst, Value::Int(v)));
        return true;
    }
    if let Value::Float(v) = *src {
        std::mem::forget(std::mem::replace(dst, Value::Float(v)));
        return true;
    }
    if let Value::Object(v) = *src {
        std::mem::forget(std::mem::replace(dst, Value::Object(v)));
        return true;
    }
    copy_other_scalar_into_static(src, dst)
}

#[inline(never)]
fn copy_other_prop_add_value(value: &Value) -> Option<(Value, u64)> {
    match value {
        Value::Bool(v) => Some((Value::Bool(*v), 0)),
        Value::Undefined => Some((Value::Undefined, 0)),
        Value::Null => Some((Value::Null, 0)),
        Value::Function(v) => Some((Value::Function(*v), 0)),
        Value::Closure(v) => Some((Value::Closure(*v), 0)),
        Value::Str(s) => {
            let cloned = s.clone();
            let bytes = InterpreterCore::estimate_js_string_bytes(&cloned);
            Some((Value::Str(cloned), bytes))
        }
        _ => {
            let val = copy_fast_property_value(value)?;
            let bytes = InterpreterCore::estimate_value_bytes(&val);
            Some((val, bytes))
        }
    }
}

/// Extract a property-addition `(Value, dynamic_bytes)` pair while keeping
/// only the 3 hottest scalar arms (`Int`, `Float`, `Object`) inline, avoiding
/// `FastScalar`'s indirect jump table and redundant stack copies on
/// `Op::CreateDataProperty` and `Op::SetProperty` `PropAdd` transitions.
#[inline(always)]
fn copy_prop_add_value(value: &Value) -> Option<(Value, u64)> {
    match *value {
        Value::Int(v) => Some((Value::Int(v), 0)),
        Value::Float(v) => Some((Value::Float(v), 0)),
        Value::Object(v) => Some((Value::Object(v), 0)),
        _ => copy_other_prop_add_value(value),
    }
}

#[inline(never)]
fn copy_other_public_prop_scalar_into_static(
    src: &Value,
    closure_meta: &ClosureSideTable<ClosureMethodMetadata>,
    dst: &mut Value,
) -> bool {
    match *src {
        Value::Bool(v) => std::mem::forget(std::mem::replace(dst, Value::Bool(v))),
        Value::Undefined => std::mem::forget(std::mem::replace(dst, Value::Undefined)),
        Value::Null => std::mem::forget(std::mem::replace(dst, Value::Null)),
        Value::Function(v) => std::mem::forget(std::mem::replace(dst, Value::Function(v))),
        Value::Closure(cid) => {
            if !is_public_closure_prop(closure_meta, cid) {
                return false;
            }
            std::mem::forget(std::mem::replace(dst, Value::Closure(cid)));
        }
        _ => return false,
    }
    true
}

/// Copy a public property scalar `&Value` directly into a proven-static
/// destination register slot, enforcing `is_public_closure_prop` on closures.
#[inline(always)]
fn copy_public_prop_scalar_into_static(
    src: &Value,
    closure_meta: &ClosureSideTable<ClosureMethodMetadata>,
    dst: &mut Value,
) -> bool {
    if let Value::Int(v) = *src {
        std::mem::forget(std::mem::replace(dst, Value::Int(v)));
        return true;
    }
    if let Value::Float(v) = *src {
        std::mem::forget(std::mem::replace(dst, Value::Float(v)));
        return true;
    }
    if let Value::Object(v) = *src {
        std::mem::forget(std::mem::replace(dst, Value::Object(v)));
        return true;
    }
    copy_other_public_prop_scalar_into_static(src, closure_meta, dst)
}

/// Pure-bit IEEE-754 number normalization matching `js_number_to_value`
/// bit-for-bit across all 2^64 `f64` bit patterns without `cvttsd2si`,
/// `cvtsi2sd`, saturating-cast NaN guards, or `libm::trunc`.
///
/// Returns `None` iff `value` is `NaN`, letting arithmetic opcodes skip a
/// second `f.is_nan()` check on the hot finite path.
#[inline(always)]
fn fast_js_number_to_non_nan_scalar(value: f64) -> Option<FastScalar> {
    let bits = value.to_bits();
    let abs_bits = bits & 0x7FFF_FFFF_FFFF_FFFF;
    if abs_bits < 0x3FF0_0000_0000_0000 {
        return Some(if bits == 0 {
            FastScalar::Int(0)
        } else {
            FastScalar::Float(Float64::new(value))
        });
    }
    // 1.0 <= |value| < 2^53 (IEEE-754 unbiased exponent 0..=52) covers every
    // non-zero safe integer in `[-MAX_SAFE_INTEGER, +MAX_SAFE_INTEGER]`.
    if abs_bits < 0x4340_0000_0000_0000 {
        let shift = (1023 + 52) - (abs_bits >> 52);
        let frac_mask = (1u64 << shift) - 1;
        if (abs_bits & frac_mask) != 0 {
            return Some(FastScalar::Float(Float64::new(value)));
        }
        let mantissa = (abs_bits & 0x000F_FFFF_FFFF_FFFF) | 0x0010_0000_0000_0000;
        let mag = (mantissa >> shift) as i64;
        let int = if (bits as i64) < 0 { -mag } else { mag };
        return Some(FastScalar::Int(int));
    }
    if abs_bits > 0x7FF0_0000_0000_0000 {
        None
    } else {
        Some(FastScalar::Float(Float64::new(value)))
    }
}

impl FastOp {
    /// Both register-only integer plans validate their windows before forming
    /// a bit mask. No branch or call can reuse a previous non-integer value.
    pub(super) fn integer_inputs(self) -> Option<u64> {
        use FastOpcode as Op;
        Some(match self.opcode {
            Op::LoadInt
                if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&(self.payload as i64)) =>
            {
                0
            }
            Op::Move | Op::Inc | Op::Dec => 1 << self.lhs,
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::Mod
            | Op::BitXor
            | Op::BitOr
            | Op::BitAnd
            | Op::Shl
            | Op::Shr
            | Op::Ushr => (1 << self.lhs) | (1 << self.rhs),
            _ => return None,
        })
    }

    /// Exit a speculative plan at the first operation that would change the
    /// number representation, including negative zero, overflow or NaN.
    #[inline(always)]
    fn integer_result(self, x: i64, y: i64) -> Option<i64> {
        use FastOpcode as Op;
        let value = match self.opcode {
            Op::LoadInt => return Some(self.payload as i64),
            Op::Move => return Some(x),
            Op::Inc => fast_js_int_add(x, 1),
            Op::Dec => fast_js_int_sub(x, 1),
            Op::Add => fast_js_int_add(x, y),
            Op::Sub => fast_js_int_sub(x, y),
            Op::Mul => fast_js_int_mul(x, y),
            Op::Mod => fast_js_int_mod(x, y),
            Op::BitXor => return Some(i64::from((x ^ y) as i32)),
            Op::BitAnd => return Some(i64::from((x & y) as i32)),
            Op::BitOr => return Some(i64::from((x | y) as i32)),
            Op::Shl => return Some(i64::from((x as i32).wrapping_shl(y as u32))),
            Op::Shr => return Some(i64::from((x as i32).wrapping_shr(y as u32))),
            Op::Ushr => return Some(i64::from((x as u32).wrapping_shr(y as u32))),
            _ => return None,
        };
        match value {
            FastScalar::Int(n) => Some(n),
            _ => None,
        }
    }
}

/// Fast-path IEEE-754 number normalization matching `js_number_to_value` bit-for-bit
/// without calling `libm::trunc` (`f64::fract`) on x86-64 targets lacking SSE4.1,
/// returning a 16-byte register-resident `FastScalar`.
#[inline(always)]
fn fast_js_number_to_scalar(value: f64) -> FastScalar {
    fast_js_number_to_non_nan_scalar(value).unwrap_or(FastScalar::Float(Float64::new(value)))
}

#[inline(always)]
pub(super) fn bitwise_float(value: f64) -> i32 {
    // Inside this interval truncation to i64 cannot saturate. Narrowing
    // then takes exactly the low 32 bits, including for negative values.
    // ±2^63, larger magnitudes, infinities and NaNs use ToInt32 directly.
    if value.abs() < (1u64 << 63) as f64 {
        value as i64 as i32
    } else {
        InterpreterCore::js_to_int32(value)
    }
}

#[inline(always)]
fn bitwise_operand(value: &Value) -> Option<i32> {
    match value {
        Value::Int(n) => Some(*n as i32),
        Value::Float(f) => Some(bitwise_float(f.inner())),
        _ => None,
    }
}

#[inline(always)]
fn tagged_bitwise_operand(value: TaggedVal) -> Option<i32> {
    value.as_smi().or_else(|| value.as_f64().map(bitwise_float))
}

#[inline(always)]
fn fast_js_int_add(x: i64, y: i64) -> FastScalar {
    match x.checked_add(y) {
        Some(sum) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&sum) => FastScalar::Int(sum),
        _ => fast_js_number_to_scalar(x as f64 + y as f64),
    }
}

#[inline(always)]
fn fast_js_int_sub(x: i64, y: i64) -> FastScalar {
    match x.checked_sub(y) {
        Some(diff) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&diff) => {
            FastScalar::Int(diff)
        }
        _ => fast_js_number_to_scalar(x as f64 - y as f64),
    }
}

#[inline(always)]
fn fast_js_int_mul(x: i64, y: i64) -> FastScalar {
    if (x == 0 && y < 0) || (y == 0 && x < 0) {
        return FastScalar::Float(Float64::new(-0.0));
    }
    match x.checked_mul(y) {
        Some(prod) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&prod) => {
            FastScalar::Int(prod)
        }
        _ => fast_js_number_to_scalar(x as f64 * y as f64),
    }
}

#[inline(always)]
fn fast_js_int_mod(x: i64, y: i64) -> FastScalar {
    if y == 0 {
        return FastScalar::Float(Float64::new(f64::NAN));
    }
    if let Some(rem) = x.checked_rem(y) {
        if x < 0 && rem == 0 {
            return FastScalar::Float(Float64::new(-0.0));
        }
        return FastScalar::Int(rem);
    }
    fast_js_number_to_scalar(x as f64 % y as f64)
}

/// Fast-path IEEE-754 number normalization matching `js_number_to_value` bit-for-bit
/// without calling `libm::trunc` (`f64::fract`) on x86-64 targets lacking SSE4.1.
#[inline(always)]
fn fast_js_number_to_value(value: f64) -> Value {
    fast_js_number_to_scalar(value).into_value()
}

#[cold]
#[inline(never)]
fn replace_non_static_register_with_scalar_cold(slot: &mut Value, sc: FastScalar) -> u64 {
    let old_bytes = InterpreterCore::estimate_value_bytes(slot);
    *slot = sc.into_value();
    old_bytes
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
    /// Hot-section string register writer for `Op::LoadStr`, `Op::Add` (string
    /// concat), and `StringSubstr`. Kept out of `.text.unlikely` (no `#[cold]`)
    /// so string-heavy loops avoid L1-I misses, and passes the 16-byte `JsString`
    /// in registers rather than a 32-byte `Value`.
    #[inline(never)]
    fn replace_str_register(
        &mut self,
        phys: usize,
        s: JsString,
        est_mem: u64,
        max_base_mem: u64,
    ) -> Option<(u64, u64)> {
        let slot = &mut self.registers.value[phys];
        let old_bytes = match &*slot {
            Value::Str(old_s) => Self::estimate_js_string_bytes(old_s),
            other if Self::static_register_value(other) => 0,
            other => Self::estimate_value_bytes(other),
        };
        let new_bytes = Self::estimate_js_string_bytes(&s);
        let next_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
        if next_mem > max_base_mem {
            None
        } else {
            match slot {
                Value::Str(old_s) => {
                    *old_s = s;
                }
                other if Self::static_register_value(other) => {
                    std::mem::forget(std::mem::replace(other, Value::Str(s)));
                }
                other => {
                    *other = Value::Str(s);
                }
            }
            Some((old_bytes, new_bytes))
        }
    }

    /// Hot-section builtin function register writer for `ProtoMethod` and
    /// `StringProtoMethod` hits. Kept out of `.text.unlikely` (no `#[cold]`) so
    /// method-call loops (`arr.push`/`arr.pop`/`re.test`/`s.substr`) avoid L1-I
    /// thrash when alternating methods in the same destination register.
    #[inline(never)]
    fn replace_builtin_register(
        &mut self,
        phys: usize,
        b: super::BuiltinFunction,
        est_mem: u64,
        max_base_mem: u64,
    ) -> Option<(u64, u64)> {
        let slot = &mut self.registers.value[phys];
        let old_bytes = match &*slot {
            Value::BuiltinFunction(old_b) => Self::estimate_string_bytes(&old_b.module_specifier),
            Value::Str(old_s) => Self::estimate_js_string_bytes(old_s),
            other if Self::static_register_value(other) => 0,
            other => Self::estimate_value_bytes(other),
        };
        let new_bytes = Self::estimate_string_bytes(&b.module_specifier);
        let next_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
        if next_mem > max_base_mem {
            None
        } else {
            if Self::static_register_value(slot) {
                std::mem::forget(std::mem::replace(slot, Value::BuiltinFunction(b)));
            } else {
                *slot = Value::BuiltinFunction(b);
            }
            Some((old_bytes, new_bytes))
        }
    }

    #[cold]
    #[inline(never)]
    fn replace_dynamic_register_cold(
        &mut self,
        phys: usize,
        val: Value,
        est_mem: u64,
        max_base_mem: u64,
    ) -> Option<(u64, u64)> {
        let old_bytes = Self::estimate_value_bytes(&self.registers.value[phys]);
        let new_bytes = Self::estimate_value_bytes(&val);
        let next_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
        if next_mem > max_base_mem {
            None
        } else {
            self.registers.value[phys] = val;
            Some((old_bytes, new_bytes))
        }
    }

    /// Fast opcodes cannot add closure metadata inside either quantum.
    /// A possibly foreign origin always retains the per-ID comparison.
    #[inline]
    fn special_closure_meta_mask(&self, module: &Ir3Module) -> u8 {
        let mut mask = 0;
        if !self.closure_generated_function_artifacts.is_empty() {
            mask |= SPECIAL_CLOSURE_GENERATED;
        }
        if !self.closure_method_metadata.is_empty() {
            mask |= SPECIAL_CLOSURE_METHOD;
        }
        if !self.closure_lexical_super_metadata.is_empty() {
            mask |= SPECIAL_CLOSURE_LEXICAL_SUPER;
        }
        if !self.arrow_lexical_this.is_empty() {
            mask |= SPECIAL_CLOSURE_ARROW_THIS;
        }
        if !self.arrow_derived_this.is_empty() {
            mask |= SPECIAL_CLOSURE_ARROW_DERIVED;
        }
        if self
            .closure_module_origins
            .may_have_foreign_origin(&module.header.source_label)
        {
            mask |= SPECIAL_CLOSURE_FOREIGN_ORIGIN;
        }
        mask
    }

    #[cold]
    #[inline(never)]
    fn closure_has_special_call_meta(&self, module: &Ir3Module, cid: u32, mask: u8) -> bool {
        ((mask & SPECIAL_CLOSURE_GENERATED) != 0
            && self.closure_generated_function_artifacts.contains_key(&cid))
            || ((mask & SPECIAL_CLOSURE_METHOD) != 0
                && self.closure_method_metadata.contains_key(&cid))
            || ((mask & SPECIAL_CLOSURE_LEXICAL_SUPER) != 0
                && self.closure_lexical_super_metadata.contains_key(&cid))
            || ((mask & SPECIAL_CLOSURE_ARROW_THIS) != 0
                && self.arrow_lexical_this.contains_key(&cid))
            || ((mask & SPECIAL_CLOSURE_ARROW_DERIVED) != 0
                && self.arrow_derived_this.contains_key(&cid))
            || ((mask & SPECIAL_CLOSURE_FOREIGN_ORIGIN) != 0
                && self
                    .closure_module_origins
                    .get(&cid)
                    .is_some_and(|origin| origin != &module.header.source_label))
    }

    /// Bare calls bind undefined, except for an arrow's lexical receiver.
    /// A fast frame can restore exactly a public object or undefined, even
    /// if a checkpoint or a cold opcode interrupts the callee. Derived this,
    /// super, foreign code and constructors retain the ordinary checks.
    #[inline]
    fn fast_bare_closure_this(
        &self,
        module: &Ir3Module,
        id: u32,
        mask: u8,
    ) -> Option<Option<ObjectId>> {
        let other = mask & !SPECIAL_CLOSURE_ARROW_THIS;
        if other != 0 && self.closure_has_special_call_meta(module, id, other) {
            return None;
        }
        if mask & SPECIAL_CLOSURE_ARROW_THIS == 0 {
            return Some(None);
        }
        match self.arrow_lexical_this.get(&id) {
            None | Some((Value::Undefined, Label::Public)) => Some(None),
            Some((Value::Object(receiver), Label::Public))
                if self.heap.value.get(receiver.0 as usize).is_some()
                    && self.binary_storage_label_ref(*receiver).is_none()
                    && self.stream_state_label_ref(*receiver).is_none()
                    && self.url_state_label_ref(*receiver).is_none()
                    && self.cluster_state_label_ref(*receiver).is_none() =>
            {
                Some(Some(*receiver))
            }
            _ => None,
        }
    }

    /// Resolve both bindings before consuming a call or touching a register.
    #[cold]
    #[inline(never)]
    fn resolve_closure_method_cold(
        &self,
        module: &Ir3Module,
        cid: u32,
        mask: u8,
        receiver: ObjectId,
    ) -> Option<FastMethodBinding> {
        if mask & SPECIAL_CLOSURE_ARROW_THIS != 0 && self.arrow_lexical_this.contains_key(&cid) {
            return Some(FastMethodBinding {
                this_object: self.fast_bare_closure_this(module, cid, mask)?,
                super_home_object: None,
            });
        }
        let other = mask & !(SPECIAL_CLOSURE_METHOD | SPECIAL_CLOSURE_ARROW_THIS);
        if other != 0 && self.closure_has_special_call_meta(module, cid, other) {
            return None;
        }
        let super_home_object = if (mask & SPECIAL_CLOSURE_METHOD) != 0
            && let Some(meta) = self.closure_method_metadata.get(&cid)
        {
            if !matches!(meta.definition_label, Label::Public)
                || self.heap.value.get(meta.home_object.0 as usize).is_none()
                || self.binary_storage_label_ref(meta.home_object).is_some()
            {
                return None;
            }
            Some(meta.home_object)
        } else {
            None
        };
        Some(FastMethodBinding {
            this_object: Some(receiver),
            super_home_object,
        })
    }

    #[inline(never)]
    fn concat_str_or_int_fast(&self, lval: &Value, rval: &Value) -> Option<JsString> {
        match (lval, rval) {
            (Value::Str(a), Value::Str(b)) => {
                if self
                    .check_string_limit(a.len().saturating_add(b.len()))
                    .is_err()
                {
                    return None;
                }
                Some(a.concat(b))
            }
            (Value::Str(a), Value::Int(n)) => {
                let mut buf = [0u8; 24];
                let dec = format_i64_bytes(*n, &mut buf);
                if self
                    .check_string_limit(a.len().saturating_add(dec.len()))
                    .is_err()
                {
                    return None;
                }
                if let Some(a_str) = a.as_str()
                    && let Some(total) = a_str.len().checked_add(dec.len())
                    && total <= 64
                {
                    let mut out = AlignedBytes([0u8; 64]);
                    out.0[..a_str.len()].copy_from_slice(a_str.as_bytes());
                    out.0[a_str.len()..total].copy_from_slice(dec);
                    if let Ok(combined) = std::str::from_utf8(&out.0[..total]) {
                        return if a.is_ascii() {
                            Some(JsString::from_well_formed_ascii(combined))
                        } else {
                            Some(JsString::from(combined))
                        };
                    }
                }
                let dec_str =
                    std::str::from_utf8(dec).expect("decimal ASCII digits are valid UTF-8");
                Some(a.concat(&JsString::from_well_formed_ascii(dec_str)))
            }
            (Value::Int(n), Value::Str(b)) => {
                let mut buf = [0u8; 24];
                let dec = format_i64_bytes(*n, &mut buf);
                if self
                    .check_string_limit(dec.len().saturating_add(b.len()))
                    .is_err()
                {
                    return None;
                }
                if let Some(b_str) = b.as_str()
                    && let Some(total) = dec.len().checked_add(b_str.len())
                    && total <= 64
                {
                    let mut out = AlignedBytes([0u8; 64]);
                    out.0[..dec.len()].copy_from_slice(dec);
                    out.0[dec.len()..total].copy_from_slice(b_str.as_bytes());
                    if let Ok(combined) = std::str::from_utf8(&out.0[..total]) {
                        return if b.is_ascii() {
                            Some(JsString::from_well_formed_ascii(combined))
                        } else {
                            Some(JsString::from(combined))
                        };
                    }
                }
                let dec_str =
                    std::str::from_utf8(dec).expect("decimal ASCII digits are valid UTF-8");
                Some(JsString::from_well_formed_ascii(dec_str).concat(b))
            }
            _ => None,
        }
    }

    #[cold]
    #[inline(never)]
    fn populate_global_name_ic(
        &mut self,
        module: &Ir3Module,
        name_pool_index: u32,
        scope_stamp: u64,
        active_closure_id: Option<u32>,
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
        if let Some(cid) = active_closure_id {
            let closure = self.closures.get(cid as usize)?;
            if closure
                .captured_env
                .iter()
                .any(|frame| frame.get(name).is_some())
            {
                return None;
            }
        } else if self.scope_chain.binds(name) {
            return None;
        }
        // A seeded public value can cost a single LoadName. The ordinary
        // global-property IC always folds a witness and two observation ticks.
        if self.global_seeds.original(name).is_some()
            || self.realm_dynamic_globals.contains_key(name)
            || self.script_realm_lexicals.contains_key(name)
        {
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
        let (slot, writable) = meta.data_slot(name)?;
        let witness =
            PropertyWitnessWords::for_own_string_mode(self.config.witness_mode, name, global_id);
        Some(IpIcSlot::GlobalName {
            global_id,
            global_shape_id,
            scope_stamp,
            closure_id: active_closure_id,
            slot,
            writable,
            witness,
        })
    }

    #[cold]
    #[inline(never)]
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
        let (prop_slot, _) = meta.data_slot(key_str)?;
        let Ok(prop_slot_u32) = u32::try_from(prop_slot) else {
            return None;
        };
        match current_slot {
            IpIcSlot::Empty => {
                *current_slot = IpIcSlot::PropRead {
                    shape_id,
                    key: key.clone(),
                    slot: prop_slot_u32,
                    last_obj_id: object_id,
                    witness: PropertyWitnessWords::for_own_string_mode(
                        self.config.witness_mode,
                        key_str,
                        object_id,
                    ),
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
                    *witness = PropertyWitnessWords::for_own_string_mode(
                        self.config.witness_mode,
                        key_str,
                        object_id,
                    );
                } else {
                    let existing = PolyPropEntry {
                        shape_id: *prev_shape,
                        key: prev_key.clone(),
                        slot: *prev_slot as usize,
                    };
                    let new_entry = PolyPropEntry {
                        shape_id,
                        key: key.clone(),
                        slot: prop_slot,
                    };
                    *current_slot = IpIcSlot::PolyPropRead(vec![existing, new_entry]);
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
                    slot: prop_slot_u32,
                    last_obj_id: object_id,
                    witness: PropertyWitnessWords::for_own_string_mode(
                        self.config.witness_mode,
                        key_str,
                        object_id,
                    ),
                };
            }
        }
        Some(prop_slot)
    }

    #[cold]
    #[inline(never)]
    fn populate_proto_method_ic(
        &mut self,
        current_slot: &mut IpIcSlot,
        object_id: ObjectId,
        key: &JsString,
    ) -> Option<Value> {
        let key_str = key.as_str()?;
        if key_str == "__proto__" {
            return None;
        }
        let receiver_shape_id = self.ensure_plain_object_shape_id(object_id);
        if receiver_shape_id == SHAPE_ID_UNVERIFIED {
            return None;
        }
        let receiver_meta = self.shape_table.meta(receiver_shape_id)?;
        if receiver_meta.contains_own_key(key_str) {
            return None;
        }
        let (is_array, receiver_proto, is_null_proto, has_brand, has_own) = {
            let obj = self.heap.get(object_id.0 as usize)?;
            (
                obj.is_array,
                obj.prototype,
                obj.is_null_prototype,
                obj.brand().is_some(),
                obj.properties.get(key_str).is_some(),
            )
        };
        if is_null_proto || has_own || (receiver_proto.is_none() && has_brand) {
            return None;
        }
        let prop_key = RuntimePropertyKey::String(key.clone());
        let resolved_proto = if let Some(pid) = receiver_proto {
            Some(pid)
        } else if is_array {
            self.builtin_prototypes.get("Array").copied()
        } else {
            self.builtin_prototypes.get("Object").copied()
        };

        if let Some(proto_id) = resolved_proto {
            let proto_shape_id = self.ensure_plain_object_shape_id(proto_id);
            if proto_shape_id == SHAPE_ID_UNVERIFIED {
                return None;
            }
            if self.prototype_getter_at(proto_id, &prop_key).is_some()
                || super::legacy_regexp::is_legacy_regexp_static(key_str)
            {
                return None;
            }
            let raw_own = self
                .heap
                .get(proto_id.0 as usize)
                .and_then(|o| o.properties.get(key_str))
                .cloned();
            let (val, proto_slot) = if let Some(v) = raw_own {
                if matches!(v, Value::Accessor { .. }) {
                    return None;
                }
                let (slot, _) = self.shape_table.meta(proto_shape_id)?.data_slot(key_str)?;
                (v, Some(slot))
            } else {
                let skip_buffer = self.builtin_prototypes.get("Buffer") == Some(&proto_id)
                    && key_str != "constructor"
                    && Self::buffer_prototype_method(key_str).is_none();
                if skip_buffer {
                    return None;
                }
                (
                    self.canonical_prototype_virtual_property(proto_id, &prop_key)?,
                    None,
                )
            };
            let cacheable = match &val {
                Value::BuiltinFunction(b) => b.bound_object.is_none(),
                Value::Closure(cid) => self
                    .closure_method_metadata
                    .get(cid)
                    .is_none_or(|meta| meta.definition_label == Label::Public),
                other => copy_fast_value(other).is_some(),
            };
            if !cacheable {
                return None;
            }
            let witness = PropertyWitnessWords::for_string_at_depth_mode(
                self.config.witness_mode,
                key_str,
                proto_id,
                1,
            );
            *current_slot = IpIcSlot::ProtoMethod(Box::new(ProtoMethodIc {
                receiver_shape_id,
                receiver_proto,
                proto_id: Some(proto_id),
                proto_shape_id,
                proto_slot,
                last_obj_id: object_id,
                key: key.clone(),
                value: val.clone(),
                witness: Some(witness),
            }));
            return Some(val);
        }

        // Implicit unmaterialized Array.prototype fallback: witness folds
        // `(key, receiver_id, depth=1)`, so cache it keyed by `last_obj_id`.
        if is_array && !self.canonical_virtual_property_deleted("Array", &prop_key) {
            let val = if key_str == "constructor" {
                Value::BuiltinFunction(super::BuiltinFunction::standard_constructor("Array"))
            } else {
                Self::array_prototype_method(key_str).map(Value::BuiltinFunction)?
            };
            let witness = PropertyWitnessWords::for_string_at_depth_mode(
                self.config.witness_mode,
                key_str,
                object_id,
                1,
            );
            *current_slot = IpIcSlot::ProtoMethod(Box::new(ProtoMethodIc {
                receiver_shape_id,
                receiver_proto: None,
                proto_id: None,
                proto_shape_id: 0,
                proto_slot: None,
                last_obj_id: object_id,
                key: key.clone(),
                value: val.clone(),
                witness: Some(witness),
            }));
            return Some(val);
        }
        None
    }

    // The intrinsic String.prototype wraps "". It cannot use the plain
    // object shape IC. Recheck its own descriptor and actual method once
    // per batch, or on every scalar hit. Never cache an inherited method.
    fn materialized_string_method(&self, id: ObjectId, key: &JsString) -> Option<Value> {
        let obj = self.heap.get(id.0 as usize)?;
        if !matches!(obj.primitive_value(), Some(Value::Str(s)) if s.utf16_len() == 0)
            || !obj.property_labels_exact_empty()
            || !self.object_is_free_of_host_tables(id)
            || self.is_module_namespace(id)
        {
            return None;
        }
        let prop = RuntimePropertyKey::String(key.clone());
        if self.prototype_getter_at(id, &prop).is_some() {
            return None;
        }
        let value = obj
            .own_runtime_property_value(&prop)
            .or_else(|| self.canonical_prototype_virtual_property(id, &prop))?;
        let Value::BuiltinFunction(builtin) = &value else {
            return None;
        };
        (builtin.bound_object.is_none()
            && builtin.iterator_handle.is_none()
            && builtin.module_specifier.is_empty()
            && matches!(
                builtin.kind,
                BuiltinFunctionKind::StringCharCodeAt | BuiltinFunctionKind::StringCodePointAt
            ))
        .then_some(value)
    }

    #[cold]
    #[inline(never)]
    fn populate_string_proto_method_ic(
        &mut self,
        current_slot: &mut IpIcSlot,
        key: &JsString,
    ) -> Option<Value> {
        let key_str = key.as_str()?;
        if key_str == "__proto__"
            || key_str == "length"
            || key_str.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            return None;
        }
        if let Some(&proto_id) = self.builtin_prototypes.get("String") {
            let val = self.materialized_string_method(proto_id, key)?;
            let witness = PropertyWitnessWords::for_string_at_depth_mode(
                self.config.witness_mode,
                key_str,
                proto_id,
                0,
            );
            *current_slot = IpIcSlot::StringProtoMethod(Box::new(StringProtoMethodIc {
                key: key.clone(),
                proto_id: Some(proto_id),
                value: val.clone(),
                witness: Some(witness),
            }));
            return Some(val);
        }

        let val = Self::canonical_prototype_method("String", key_str)?;
        *current_slot = IpIcSlot::StringProtoMethod(Box::new(StringProtoMethodIc {
            key: key.clone(),
            proto_id: None,
            value: val.clone(),
            witness: None,
        }));
        Some(val)
    }

    #[cold]
    #[inline(never)]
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
        let (prop_slot, writable) = meta.data_slot(key_str)?;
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

    /// Populate a monomorphic `PropAdd` IC slot for adding a new own string data
    /// property on a plain extensible object (e.g. `this.value = v` in constructors).
    /// Returns the verified prototype-walk `steps` after checking canonical
    /// `plain_store_observation_steps` and committing the first property write.
    #[cold]
    #[inline(never)]
    fn try_populate_and_apply_prop_add_ic(
        &mut self,
        current_slot: &mut IpIcSlot,
        object_id: ObjectId,
        key: &JsString,
        val: Value,
        est_mem: &mut u64,
        exec_ticks: u64,
    ) -> Option<u32> {
        let key_str = key.as_str()?;
        if key_str == "__proto__" || Self::canonical_array_index_key(key_str).is_some() {
            return None;
        }
        let from_shape_id = self.ensure_plain_object_shape_id(object_id);
        if from_shape_id == SHAPE_ID_UNVERIFIED {
            return None;
        }
        let meta = self.shape_table.meta(from_shape_id)?;
        if meta.is_array
            || meta.is_frozen
            || meta.is_builtin_prototype
            || !meta.all_indices_writable
            || meta.contains_own_key(key_str)
        {
            return None;
        }
        let receiver_proto = {
            let obj = self.heap.get(object_id.0 as usize)?;
            if !obj.extensible()
                || obj.is_null_prototype
                || obj.brand().is_some()
                || obj.properties.has_exact_only_keys()
                || obj.properties.contains_key(key_str)
            {
                return None;
            }
            obj.prototype
        };
        let proto_shape_id = if let Some(pid) = receiver_proto {
            let ps = self.ensure_plain_object_shape_id(pid);
            if ps == SHAPE_ID_UNVERIFIED {
                return None;
            }
            let proto_ok = self.heap.get(pid.0 as usize).is_some_and(|p| {
                !p.is_null_prototype && p.prototype.is_none() && p.brand().is_none()
            });
            if !proto_ok {
                return None;
            }
            ps
        } else {
            0
        };
        let object_proto_id = self.builtin_prototypes.get("Object").copied();
        let object_proto_shape_id = if let Some(opid) = object_proto_id {
            let ops = self.ensure_plain_object_shape_id(opid);
            if ops == SHAPE_ID_UNVERIFIED {
                return None;
            }
            let op_ok = self
                .heap
                .get(opid.0 as usize)
                .is_some_and(|p| p.prototype.is_none() && p.brand().is_none());
            if !op_ok {
                return None;
            }
            ops
        } else {
            0
        };
        let prop_key = RuntimePropertyKey::String(key.clone());
        let steps = self.plain_store_observation_steps(object_id, &prop_key)?;
        if steps > 3 {
            return None;
        }
        let add_ticks = 1 + u64::from(steps) + 3;
        if exec_ticks.saturating_add(add_ticks) > self.config.instruction_budget {
            return None;
        }
        let key_arc = Arc::new(key_str.to_string());
        let is_shape_eligible = self.heap.get(object_id.0 as usize).is_some_and(|obj| {
            (obj.properties.is_plain_empty() || obj.properties.is_shaped())
                && obj.property_attributes_is_empty()
                && obj.property_labels_exact_empty()
        });
        if is_shape_eligible
            && let Some((to_shape_id, to_desc, to_slot)) = self.shape_table.transition_add_property(
                from_shape_id,
                key_str,
                super::dense_elems::SHAPE_FLAG_DEFAULT_DATA,
            )
        {
            let predicted_bytes = super::dense_elems::shaped_entry_bytes(&val);
            let check_mem = est_mem.saturating_add(predicted_bytes);
            if self.memory_request_exceeds_budget(check_mem, self.config.max_total_memory_bytes) {
                return None;
            }
            if let Ok(added) = self.heap.value.insert_plain_property_shaped_with_delta(
                object_id.0 as usize,
                to_desc,
                val,
                to_slot,
                to_shape_id,
            ) {
                *est_mem = est_mem.saturating_add(added);
                *current_slot = IpIcSlot::PropAdd {
                    from_shape_id,
                    receiver_proto,
                    proto_shape_id,
                    object_proto_id,
                    object_proto_shape_id,
                    key: key_arc,
                    entry_base_bytes: 8,
                    steps,
                    to_shape_id,
                    to_slot,
                };
                return Some(steps);
            }
            return None;
        }
        // A shape-to-map conversion must first charge the old entries
        // at their new widths. Leave that transition to the general path.
        if self.heap.get(object_id.0 as usize)?.properties.is_shaped() {
            return None;
        }
        let new_bytes = Self::estimate_property_entry_bytes(key_str, &val);
        let next_mem = est_mem.saturating_add(new_bytes);
        if self.memory_request_exceeds_budget(next_mem, self.config.max_total_memory_bytes) {
            return None;
        }
        let to_slot = {
            let obj = self.heap.value.get_mut(object_id.0 as usize)?;
            obj.properties
                .insert_new_ordinary_shared_unchecked(Arc::clone(&key_arc), val);
            obj.properties.ordinary_slot_of(key_str)
        };
        let (to_shape_id, to_slot) = match to_slot {
            Some(slot) => (self.ensure_plain_object_shape_id(object_id), slot),
            None => (SHAPE_ID_UNVERIFIED, usize::MAX),
        };
        *est_mem = next_mem;
        let entry_base_bytes = super::MEMORY_ESTIMATE_MAP_ENTRY_BYTES
            .saturating_add(Self::estimate_string_bytes(&key_arc).saturating_mul(2));
        *current_slot = IpIcSlot::PropAdd {
            from_shape_id,
            receiver_proto,
            proto_shape_id,
            object_proto_id,
            object_proto_shape_id,
            key: key_arc,
            entry_base_bytes,
            steps,
            to_shape_id,
            to_slot,
        };
        Some(steps)
    }

    /// Populate a monomorphic `ConstructSite` IC slot for a plain base user
    /// constructor (`Value::Function` or `Value::Closure`) whose default
    /// prototype is already materialized, non-derived, free of class instance
    /// fields and builtin subclass ancestors, and not overridden on the
    /// constructor's own-property backing.
    #[cold]
    #[inline(never)]
    fn populate_construct_ic(
        &mut self,
        module: &Ir3Module,
        callee_val: &Value,
        callee_closure_id: Option<u32>,
        func_idx: u32,
    ) -> Option<IpIcSlot> {
        if self.function_uses_lexical_super(module, func_idx).ok()? {
            return None;
        }
        let owner_ids = self.prototype_owner_ids(module);
        let (proto_key, own_prop_key) = match callee_closure_id {
            Some(cid) => ((owner_ids.closure, cid), (owner_ids.own_property[1], cid)),
            None => (
                (owner_ids.function, func_idx),
                (owner_ids.own_property[0], func_idx),
            ),
        };
        let prototype = self.function_prototypes.get(&proto_key).copied()?;
        let backing_id = self.function_prototypes.get(&own_prop_key).copied();
        let (backing_shape_id, backing_proto_slot) = if let Some(bid) = backing_id {
            let bs = self.ensure_plain_object_shape_id(bid);
            if bs == SHAPE_ID_UNVERIFIED {
                return None;
            }
            let proto_slot = match self.heap.get(bid.0 as usize)?.properties.get("prototype") {
                // ES6 classes (`ClassMembersNonEnumerable`) and `Object.defineProperty`
                // materialize the default `prototype` slot on the constructor backing.
                // Admit it when it still points directly at `prototype` and verify the
                // slot on every IC hit so `C.prototype = other` invalidates immediately.
                Some(Value::Object(override_id)) if *override_id == prototype => {
                    let (slot, _) = self.shape_table.meta(bs)?.data_slot("prototype")?;
                    Some(slot)
                }
                Some(_) => return None,
                None => None,
            };
            (bs, proto_slot)
        } else {
            if self
                .constructor_prototype_override(module, callee_val)
                .ok()?
                .is_some()
            {
                return None;
            }
            (0, None)
        };
        let proto_shape_id = self.ensure_plain_object_shape_id(prototype);
        if proto_shape_id == SHAPE_ID_UNVERIFIED {
            return None;
        }
        let proto_ok = self.heap.get(prototype.0 as usize).is_some_and(|p| {
            !p.is_derived_constructor
                && !p.is_default_derived_constructor
                && p.class_fields().is_none()
                && p.prototype.is_none()
                && !p.is_null_prototype
                && p.brand().is_none()
        });
        if !proto_ok
            || self
                .builtin_subclass_ancestor_name(prototype)
                .ok()?
                .is_some()
        {
            return None;
        }
        let empty_template = HeapObject::new();
        let instance_shape_id = self.shape_table.intern_plain_object(&empty_template, false);
        Some(IpIcSlot::ConstructSite(Box::new(ConstructSiteIc {
            closure_id: callee_closure_id,
            func_idx,
            prototype,
            proto_shape_id,
            instance_shape_id,
            own_prop_key,
            backing_id,
            backing_shape_id,
            backing_proto_slot,
        })))
    }

    /// Count prototype-chain steps (`<= 3`) for a plain dense array append
    /// `arr[len] = val`, returning `None` if any object on the chain is a Proxy,
    /// module namespace, has non-Public mutation labels, has indexed properties,
    /// or has non-writable `length`.
    pub(super) fn array_append_proto_steps(&self, array_id: ObjectId) -> Option<u32> {
        let mut current = array_id;
        let mut steps = 0u32;
        let has_mutation_labels = !self.object_mutation_labels.is_empty();
        loop {
            steps += 1;
            if steps > 3 {
                return None;
            }
            if (has_mutation_labels && self.object_mutation_labels.contains_key(&current))
                || self.binary_storage_label_ref(current).is_some()
                || self.is_module_namespace(current)
            {
                return None;
            }
            let obj = self.heap.get(current.0 as usize)?;
            if obj.is_import_meta
                || obj.primitive_value().is_some()
                || obj.array_buffer.is_some()
                || obj.typed_array.is_some()
                || obj.data_view.is_some()
                || obj.brand() == Some(super::PROXY_TYPE_TAG)
            {
                return None;
            }
            if current == array_id {
                if !obj.is_array
                    || obj.is_frozen
                    || !obj.extensible()
                    || obj.properties.has_exact_only_keys()
                    || !obj.property_labels_exact_empty()
                {
                    return None;
                }
                if !obj.all_property_attributes_writable() {
                    return None;
                }
            } else if obj.properties.has_index_keys() || obj.properties.has_exact_only_keys() {
                return None;
            }
            match self.observable_prototype_link(obj, current) {
                Some(next) => current = next,
                None => return Some(steps),
            }
        }
    }

    /// Even an empty pop or shift performs Set(O, "length", 0, true).
    /// Nonempty removals check these attributes in the heap primitive.
    fn plain_empty_array_removal(&self, id: ObjectId) -> bool {
        let Some(obj) = self.heap.value.get(id.0 as usize) else {
            return false;
        };
        obj.all_property_attributes_writable()
            && obj.property_labels_exact_empty()
            && match obj.properties.get("length") {
                Some(Value::Int(0)) => true,
                None => self.chain_data_property(id, "length").is_none(),
                _ => false,
            }
    }

    /// Fast `Array.prototype` -> `Object.prototype` verification for `ArrayPush`
    /// and dense index append inside the hoisted quantum, caching verified
    /// `(array_proto_shape_opt, object_proto_shape_opt, total_steps)` across calls
    /// (covering both materialized and lazily unmaterialized `Array.prototype`).
    #[inline]
    fn array_append_proto_steps_cached(
        &mut self,
        array_id: ObjectId,
        proto_ids: (Option<ObjectId>, Option<ObjectId>),
        array_shapes: (u32, u32),
        cached_tail: &mut Option<(Option<u32>, Option<u32>, u32)>,
    ) -> Option<u32> {
        let (array_proto_id, object_proto_id) = proto_ids;
        let (empty_arr_shape, dense_arr_shape) = array_shapes;
        if let Some((arr_ps_opt, obj_ps_opt, total_steps)) = *cached_tail
            && Some(array_id) != array_proto_id
            && Some(array_id) != object_proto_id
            && (self.object_mutation_labels.is_empty()
                || (!self.object_mutation_labels.contains_key(&array_id)
                    && array_proto_id
                        .is_none_or(|apid| !self.object_mutation_labels.contains_key(&apid))
                    && object_proto_id
                        .is_none_or(|opid| !self.object_mutation_labels.contains_key(&opid))))
            && match (array_proto_id, arr_ps_opt) {
                (Some(apid), Some(arr_ps)) => {
                    self.heap.value.slot_shape_id(apid.0 as usize) == Some(arr_ps)
                        && self.heap.value.get(apid.0 as usize).is_some_and(|ap| {
                            !ap.properties.has_index_keys() && !ap.properties.has_exact_only_keys()
                        })
                }
                (None, None) => true,
                _ => false,
            }
            && match (object_proto_id, obj_ps_opt) {
                (Some(opid), Some(obj_ps)) => {
                    self.heap.value.slot_shape_id(opid.0 as usize) == Some(obj_ps)
                        && self.heap.value.get(opid.0 as usize).is_some_and(|op| {
                            !op.properties.has_index_keys() && !op.properties.has_exact_only_keys()
                        })
                }
                (None, None) => true,
                _ => false,
            }
            && let Some(obj) = self.heap.value.get(array_id.0 as usize)
        {
            let receiver_shape = self.heap.value.slot_shape_id(array_id.0 as usize);
            let shape_verified = receiver_shape.is_some_and(|s| {
                s != SHAPE_ID_UNVERIFIED && (s == dense_arr_shape || s == empty_arr_shape)
            });
            let receiver_ok = if shape_verified {
                !obj.is_null_prototype
                    && obj.prototype.is_none()
                    && obj.extensible()
                    && obj.all_property_attributes_writable()
                    && self.binary_storage_label_ref(array_id).is_none()
            } else {
                obj.is_array
                    && !obj.is_frozen
                    && !obj.is_null_prototype
                    && obj.prototype.is_none()
                    && obj.extensible()
                    && !obj.is_import_meta
                    && obj.primitive_value().is_none()
                    && obj.array_buffer.is_none()
                    && obj.typed_array.is_none()
                    && obj.data_view.is_none()
                    && obj.brand() != Some(super::PROXY_TYPE_TAG)
                    && !obj.properties.has_exact_only_keys()
                    && obj.property_labels_exact_empty()
                    && obj.all_property_attributes_writable()
                    && self.binary_storage_label_ref(array_id).is_none()
                    && !self.is_module_namespace(array_id)
            };
            if receiver_ok {
                return Some(total_steps);
            }
        }
        let steps = self.array_append_proto_steps(array_id)?;
        let receiver_uses_default_chain = self
            .heap
            .value
            .get(array_id.0 as usize)
            .is_some_and(|obj| !obj.is_null_prototype && obj.prototype.is_none());
        if receiver_uses_default_chain
            && Some(array_id) != array_proto_id
            && Some(array_id) != object_proto_id
        {
            let arr_ps_opt = match array_proto_id {
                Some(apid) => {
                    let s = self.ensure_plain_object_shape_id(apid);
                    if s == SHAPE_ID_UNVERIFIED {
                        return Some(steps);
                    }
                    Some(s)
                }
                None => None,
            };
            let obj_ps_opt = match object_proto_id {
                Some(opid) => {
                    let s = self.ensure_plain_object_shape_id(opid);
                    if s == SHAPE_ID_UNVERIFIED {
                        return Some(steps);
                    }
                    Some(s)
                }
                None => None,
            };
            let arr_proto_ok = array_proto_id.is_none_or(|apid| {
                self.heap.value.get(apid.0 as usize).is_some_and(|p| {
                    !p.is_null_prototype
                        && p.prototype.is_none()
                        && !p.properties.has_index_keys()
                        && !p.properties.has_exact_only_keys()
                })
            });
            let obj_proto_ok = object_proto_id.is_none_or(|opid| {
                self.heap.value.get(opid.0 as usize).is_some_and(|p| {
                    p.prototype.is_none()
                        && !p.properties.has_index_keys()
                        && !p.properties.has_exact_only_keys()
                })
            });
            if arr_proto_ok && obj_proto_ok {
                *cached_tail = Some((arr_ps_opt, obj_ps_opt, steps));
            }
        }
        Some(steps)
    }

    #[cold]
    #[inline(never)]
    fn populate_scoped_cell_ic(
        &self,
        module: &Ir3Module,
        name_pool_index: u32,
        active_closure_id: Option<u32>,
        scope_stamp: u64,
    ) -> Option<IpIcSlot> {
        let name = module
            .constant_pool
            .get(name_pool_index as usize)?
            .as_str()?;
        let binding = if let Some(cid) = active_closure_id {
            let closure = self.closures.get(cid as usize)?;
            closure
                .captured_env
                .iter()
                .rev()
                .find_map(|frame| frame.get(name))?
        } else {
            self.scope_chain.resolve(name).map(|(_, b)| b)?
        };
        Some(IpIcSlot::ScopedCell {
            closure_id: active_closure_id,
            scope_stamp,
            cell: Rc::downgrade(&binding.state),
            immutable: binding.kind.is_immutable(),
        })
    }

    /// Materialize active `FastFrame`s onto `self.call_stack` and `self.scope_chain`
    /// when bailing mid-call so Tier-R resumes with bit-for-bit identical call
    /// depth, scope chain, register window, and memory accounting.
    #[cold]
    #[inline(never)]
    fn materialize_fast_frames(
        &mut self,
        frames: &[FastFrame],
        current_base: usize,
        current_width: usize,
    ) {
        for frame in frames {
            let captured_env = frame.closure_id.and_then(|cid| {
                self.closures
                    .get(cid as usize)
                    .map(|c| c.captured_env.clone())
            });
            let has_captured_env = captured_env.is_some();
            let scope_inert_activation = frame.scope_inert_leaf;
            let scope_depth = self.scope_chain.depth();
            let previous_scope_bytes =
                (!scope_inert_activation).then(|| self.scope_chain_structural_bytes());
            let previous_closure_bytes =
                (!scope_inert_activation).then(|| self.closures_memory_bytes());
            let previous_call_stack_bytes = self.call_stack_memory_bytes();

            let saved_chain = if has_captured_env {
                if scope_inert_activation {
                    captured_env
                } else {
                    Some(self.scope_chain.frames.clone())
                }
            } else {
                None
            };

            let this_value = frame
                .this_object
                .map(Value::Object)
                .unwrap_or(Value::Undefined);
            let new_target_value = match frame.new_target {
                Some((Some(cid), _)) => Value::Closure(cid),
                Some((None, fidx)) => Value::Function(fidx),
                None => Value::Undefined,
            };
            let super_value = match frame.super_home_object {
                Some(home) => self
                    .heap
                    .get(home.0 as usize)
                    .and_then(|o| o.prototype)
                    .map(Value::Object)
                    .unwrap_or(Value::Null),
                None => Value::Undefined,
            };

            let pushed_frame = CallFrame {
                return_ip: frame.return_ip,
                return_reg: u32::from(frame.return_reg),
                register_base: frame.caller_base,
                register_width: frame.caller_width,
                function_index: Some(frame.func_idx),
                this_value,
                this_label: Label::Public,
                new_target_value,
                new_target_label: Label::Public,
                super_value,
                super_label: Label::Public,
                super_home_object: frame.super_home_object,
                construct_this: frame.construct_this.map(Value::Object),
                derived_constructor: false,
                this_initialized: true,
                initialize_derived_this_on_return: false,
                class_instance_fields: None,
                saved_pending_exception: self.pending_exception.take(),
                saved_pending_exception_label: std::mem::replace(
                    &mut self.pending_exception_label,
                    Label::Public,
                ),
                saved_pending_return: self.pending_return.take(),
                saved_suspended_abrupt_depth: self.suspended_abrupt_completions.len(),
                saved_finally_mode_depth: self.finally_frames.len(),
                saved_scope_depth: scope_depth,
                saved_scope_chain: saved_chain,
                scope_inert_virtual_scope_bytes: if scope_inert_activation {
                    MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES
                } else {
                    0
                },
                async_function_id: None,
                native_boundary: false,
            };
            self.call_stack
                .push(pushed_frame, &mut self.closures.cold_cells);

            if scope_inert_activation {
                let next_call_stack_bytes = self.call_stack_memory_bytes();
                self.estimated_memory_bytes = self
                    .estimated_memory_bytes
                    .saturating_sub(previous_call_stack_bytes)
                    .saturating_add(next_call_stack_bytes);
            } else {
                if let Some(cid) = frame.closure_id
                    && let Some(closure) = self.closures.get(cid as usize)
                {
                    self.scope_chain.frames = closure.captured_env.clone();
                }
                let _ = self.scope_chain.push(self.config.max_scope_depth);
                let prev_scope = previous_scope_bytes.unwrap_or(0);
                let prev_closure = previous_closure_bytes.unwrap_or(0);
                let next_scope = self.scope_chain_structural_bytes();
                let next_closure = self.closures_memory_bytes();
                let next_call_stack = self.call_stack_memory_bytes();
                self.estimated_memory_bytes = self
                    .estimated_memory_bytes
                    .saturating_sub(prev_scope)
                    .saturating_add(next_scope)
                    .saturating_sub(prev_closure)
                    .saturating_add(next_closure)
                    .saturating_sub(previous_call_stack_bytes)
                    .saturating_add(next_call_stack);
            }
        }
        self.register_base = current_base;
        self.register_width = current_width;
    }

    /// Only the outer activation has its actual lexical scope installed.
    /// Check the same binding and own-value conditions as LoadName before
    /// caching the location. A replacement needs the ordinary property
    /// observations, including when a getter returns the original object.
    #[inline]
    fn quantum_realm_value(
        &mut self,
        module: &Ir3Module,
        name_index: u32,
        global: ObjectId,
        cached: &mut Option<RealmValueSlot>,
    ) -> Option<Value> {
        if let Some(entry) = cached.as_ref()
            && entry.name_index == name_index
        {
            let (shape, object) = self.heap.value.get_with_shape(global.0 as usize)?;
            if shape != entry.shape
                || !object.property_labels_is_empty()
                || object.properties.has_exact_only_keys()
            {
                return None;
            }
            let current = object.properties.get_ordinary_slot_value(entry.slot)?;
            return (current == entry.original).then_some(current);
        }
        let name = module.constant_pool.get(name_index as usize)?.as_str()?;
        if self.resolve_runtime_name_binding(name).is_some() {
            return None;
        }
        // After excluding declarative bindings, only the public intrinsic
        // and seed checks in lookup_runtime_binding can return these kinds.
        // An ordinary global variable still needs the three-tick property IC.
        let (original @ (Value::Object(_) | Value::BuiltinFunction(_)), Label::Public) =
            self.lookup_runtime_binding(name).ok()??
        else {
            return None;
        };
        let shape = self.ensure_plain_object_shape_id(global);
        if let Some(meta) = self.shape_table.meta(shape)
            && let Some((slot, _)) = meta.data_slot(name)
        {
            *cached = Some(RealmValueSlot {
                name_index,
                shape,
                slot,
                original: original.clone(),
            });
        }
        Some(original)
    }

    /// The property load already witnessed the method. Check the actual
    /// callee left in the register, including when evaluating the index
    /// changed the prototype. Objects can reenter JS during ToNumber and
    /// Symbol/BigInt can throw, so leave those calls entirely to dispatch.
    fn quantum_string_position(
        &self,
        callee: usize,
        receiver: usize,
        args: std::ops::Range<usize>,
    ) -> Option<(BuiltinFunctionKind, &JsString, i64)> {
        let Value::BuiltinFunction(builtin) = &self.registers.value[callee] else {
            return None;
        };
        if builtin.bound_object.is_some()
            || builtin.iterator_handle.is_some()
            || !builtin.module_specifier.is_empty()
            || Self::native_value_host_effect_tag(builtin).is_some()
        {
            return None;
        }
        let Value::Str(string) = &self.registers.value[receiver] else {
            return None;
        };
        let index = match self.registers.value.get(args)? {
            [] => 0,
            [
                arg @ (Value::Int(_)
                | Value::Float(_)
                | Value::Bool(_)
                | Value::Null
                | Value::Undefined),
            ] => Self::value_as_integer(arg),
            _ => return None,
        };
        Some((builtin.kind, string, index))
    }

    fn quantum_string_code(
        &self,
        callee: usize,
        receiver: usize,
        args: std::ops::Range<usize>,
    ) -> Option<FastScalar> {
        let (kind, string, index) = self.quantum_string_position(callee, receiver, args)?;
        // A trailing surrogate always addresses its own unit, even if it
        // also forms a pair with the preceding high surrogate.
        let index = usize::try_from(index).ok();
        match kind {
            BuiltinFunctionKind::StringCharCodeAt => {
                Some(index.and_then(|i| string.code_unit_at(i)).map_or_else(
                    || FastScalar::Float(Float64::new(f64::NAN)),
                    |u| FastScalar::Int(i64::from(u)),
                ))
            }
            BuiltinFunctionKind::StringCodePointAt => Some(
                index
                    .and_then(|i| string.code_point_at(i))
                    .map_or(FastScalar::Undefined, |p| FastScalar::Int(i64::from(p))),
            ),
            _ => None,
        }
    }

    /// A numeric Math call has no guest effects. The normal dispatcher
    /// handles every retained event, including its argument digest. Once
    /// full, record the identical refusal at the call's completion tick.
    /// No fallible work may follow that counter update.
    fn quantum_numeric_call(
        &mut self,
        callee: usize,
        receiver: Option<usize>,
        args: std::ops::Range<usize>,
        tick: u64,
    ) -> Option<FastScalar> {
        if self.telemetry_recorder.remaining_capacity() != 0
            || !self.inline_callback_start_probes.is_empty()
        {
            return None;
        }
        let Value::BuiltinFunction(builtin) = &self.registers.value[callee] else {
            return None;
        };
        if !is_numeric_math_builtin(builtin)
            || Self::native_value_host_effect_tag(builtin).is_some()
        {
            return None;
        }
        // A public register can still point at an object with private
        // backing storage. Match finish_builtin_dispatch's receiver join.
        if let Some(index) = receiver
            && let Value::Object(id) = self.registers.value[index]
            && (self.binary_storage_label_ref(id).is_some()
                || self.stream_state_label_ref(id).is_some()
                || self.url_state_label_ref(id).is_some()
                || self.cluster_state_label_ref(id).is_some())
        {
            return None;
        }
        let value = Self::numeric_math_result(builtin.kind, self.registers.value.get(args)?)?;
        let result = FastScalar::from_value(&value)?;
        if !self.telemetry_recorder.refuse_while_full(tick) {
            return None;
        }
        self.builtin_dispatch_hit_unknown_member = false;
        Some(result)
    }

    #[cold]
    #[inline(never)]
    fn fast_load_name_ic_miss(
        &mut self,
        module: &Ir3Module,
        ic_slot: &mut IpIcSlot,
        key: FastGlobalNameKey,
        read_witness: &mut DeterministicEventWitness,
    ) -> Option<Value> {
        let populated = self.populate_global_name_ic(
            module,
            key.pool_idx,
            key.scope_stamp,
            key.active_closure_id,
        )?;
        let IpIcSlot::GlobalName {
            slot, ref witness, ..
        } = populated
        else {
            return None;
        };
        let val = self
            .heap
            .value
            .get(key.gid.0 as usize)
            .and_then(|obj| obj.properties.get_ordinary_slot_value(slot))
            .filter(fast_name_value)?;
        witness.fold_into_mode(self.config.witness_mode, read_witness);
        *ic_slot = populated;
        Some(val)
    }

    #[inline(never)]
    fn fast_put_name_slow(
        &mut self,
        module: &Ir3Module,
        ic_slot: &mut IpIcSlot,
        key: FastGlobalNameKey,
        src_phys: usize,
        prop_slot_opt: Option<usize>,
        mem: FastMemState<'_>,
    ) -> bool {
        let prop_slot = if let Some(slot) = prop_slot_opt {
            slot
        } else {
            let Some(populated) = self.populate_global_name_ic(
                module,
                key.pool_idx,
                key.scope_stamp,
                key.active_closure_id,
            ) else {
                return false;
            };
            let IpIcSlot::GlobalName {
                slot,
                writable: true,
                ..
            } = populated
            else {
                return false;
            };
            *ic_slot = populated;
            if self.heap.value.overwrite_plain_ordinary_slot(
                key.gid.0 as usize,
                slot,
                &self.registers.value[src_phys],
            ) {
                return true;
            }
            slot
        };
        self.fast_set_prop_dynamic_write(
            key.gid,
            prop_slot,
            src_phys,
            mem.est_mem,
            mem.max_base_mem,
        )
    }

    // A user function with an initialized backing can use the same own-slot
    // cache as an object. Resolve the current owner on every read. A miss
    // must use the original callable as the receiver for inherited getters.
    fn fast_function_read_owner(
        &self,
        module: &Ir3Module,
        function: &Value,
        key: &JsString,
    ) -> Option<ObjectId> {
        let name = key.as_str()?;
        if matches!(name, "prototype" | "__proto__")
            || matches!(function, Value::Closure(id)
                if !is_public_closure_prop(&self.closure_method_metadata, *id))
        {
            return None;
        }
        let owner = self.function_own_property_object(module, function).ok()??;
        let object = self.heap.get(owner.0 as usize)?;
        // Tier R initializes the identity and prototype on demand. Leave
        // that work to it, and only admit a present, public own key. The
        // shape guard below excludes accessor slots on both hits and misses.
        (&object.callable_identity()?.value == function
            && (object.prototype.is_some() || object.is_null_prototype)
            && object.property_labels_exact_empty()
            && object.properties.contains_key(name))
        .then_some(owner)
    }

    #[cold]
    #[inline(never)]
    fn fast_get_prop_ic_miss(
        &mut self,
        ic_slot: &mut IpIcSlot,
        oid: ObjectId,
        key_owned: JsString,
        read_witness: &mut DeterministicEventWitness,
    ) -> Option<Value> {
        if let Some(prop_slot) = self.populate_prop_read_ic(ic_slot, oid, &key_owned) {
            let val = self
                .heap
                .value
                .get(oid.0 as usize)
                .and_then(|o| o.properties.get_ordinary_slot_value(prop_slot))
                .and_then(|v| copy_public_prop_value(&v, &self.closure_method_metadata))?;
            if let Some(k) = key_owned.as_str() {
                fold_own_string_property_found_mode(self.config.witness_mode, read_witness, k, oid);
            }
            Some(val)
        } else if let Some(val) = self.populate_proto_method_ic(ic_slot, oid, &key_owned) {
            if let IpIcSlot::ProtoMethod(ref pm) = *ic_slot
                && let Some(ref w) = pm.witness
            {
                w.fold_into_mode(self.config.witness_mode, read_witness);
            } else if let Some(k) = key_owned.as_str() {
                fold_string_property_found_at_depth_mode(
                    self.config.witness_mode,
                    read_witness,
                    k,
                    oid,
                    1,
                );
            }
            Some(val)
        } else {
            None
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_get_index_value_cold(&mut self, oid: ObjectId, idx: u32) -> Option<Value> {
        let shape_id = self.ensure_plain_object_shape_id(oid);
        if shape_id == SHAPE_ID_UNVERIFIED {
            return None;
        }
        let val = self
            .heap
            .value
            .get(oid.0 as usize)
            .and_then(|o| o.properties.get_index_value(idx))?;
        copy_public_prop_value(&val, &self.closure_method_metadata)
    }

    #[inline(never)]
    fn fast_set_prop_dynamic_write(
        &mut self,
        oid: ObjectId,
        prop_slot: usize,
        val_phys: usize,
        est_mem: &mut u64,
        max_base_mem: u64,
    ) -> bool {
        let Some(val) = copy_fast_property_value(&self.registers.value[val_phys]) else {
            return false;
        };
        let Some((old_val_bytes, new_val_bytes)) = self
            .heap
            .value
            .get(oid.0 as usize)
            .and_then(|obj| obj.properties.ordinary_overwrite_delta(prop_slot, &val))
        else {
            return false;
        };
        let next_mem = est_mem
            .saturating_sub(old_val_bytes)
            .saturating_add(new_val_bytes);
        if next_mem > max_base_mem {
            return false;
        }
        let Ok((old_bytes, new_bytes)) = self.heap.value.overwrite_plain_ordinary_slot_with_delta(
            oid.0 as usize,
            prop_slot,
            val,
        ) else {
            return false;
        };
        *est_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
        true
    }

    #[cold]
    #[inline(never)]
    fn fast_set_prop_ic_miss(
        &mut self,
        ic_slot: &mut IpIcSlot,
        oid: ObjectId,
        key_owned: JsString,
        val_phys: usize,
        est_mem: &mut u64,
        exec_ticks: u64,
    ) -> Option<u64> {
        if let Some(prop_slot) = self.populate_prop_write_ic(ic_slot, oid, &key_owned) {
            if !self.heap.value.overwrite_plain_ordinary_slot(
                oid.0 as usize,
                prop_slot,
                &self.registers.value[val_phys],
            ) {
                let max_base_mem =
                    self.fast_quantum_max_base_mem(self.config.max_total_memory_bytes)?;
                if !self.fast_set_prop_dynamic_write(
                    oid,
                    prop_slot,
                    val_phys,
                    est_mem,
                    max_base_mem,
                ) {
                    return None;
                }
            }
            Some(5)
        } else {
            let val = copy_fast_property_value(&self.registers.value[val_phys])?;
            let steps = self.try_populate_and_apply_prop_add_ic(
                ic_slot, oid, &key_owned, val, est_mem, exec_ticks,
            )?;
            Some(1 + u64::from(steps) + 3)
        }
    }

    /// A public [[HomeObject]] contributes the identity to every label join.
    /// The frame stays live, so a dynamic super lookup can still resume in
    /// the interpreter. Inline callbacks meter property observations even at
    /// Public, and branch labels must reconverge at dispatch boundaries.
    #[inline]
    fn public_quantum_context(&self) -> bool {
        self.active_inline_callback_context_label.is_none()
            && self.pc_label_stack.is_empty()
            && self
                .call_stack
                .super_label_winner()
                .is_none_or(|label| matches!(label, Label::Public))
    }

    /// A callback invoked by apply can carry an explicit Public context.
    /// Property observations in that context have an extra charge. Admit only
    /// a complete, contiguous register loop with no calls, property or scope
    /// operations, allocations, or observable coercions. Its scalar values
    /// stay closed under the admitted operations until a normal side exit.
    fn public_callback_register_loop(
        &self,
        program: &CompactTier1Program,
        quantum: CompactLoopQuantum,
    ) -> bool {
        use FastOpcode as Op;
        if !matches!(
            self.active_inline_callback_context_label,
            Some(Label::Public)
        ) || !self.pc_label_stack.is_empty()
            || !matches!(self.active_execution_context_label(), Some(Label::Public))
            || quantum.header_scc_id == 0
            || !(3..=32).contains(&quantum.scc_contiguous_len)
        {
            return false;
        }
        let start = quantum.scc_lo as usize;
        let end = start.saturating_add(quantum.scc_contiguous_len as usize);
        let Some((jump, body)) = program
            .fast_ops_slice()
            .get(start..end)
            .and_then(|ops| ops.split_last())
        else {
            return false;
        };
        let scalar = |reg: u16| {
            matches!(
                self.registers
                    .value
                    .get(self.register_base.saturating_add(usize::from(reg))),
                Some(Value::Int(_) | Value::Float(_) | Value::Bool(_) | Value::Undefined)
            )
        };
        matches!(jump.opcode, Op::JumpIf | Op::JumpIfNot)
            && scalar(jump.lhs)
            && body.iter().all(|op| match op.opcode {
                Op::LoadInt | Op::LoadFloat | Op::LoadBool => scalar(op.dst),
                Op::Inc | Op::Dec | Op::Move | Op::UnaryNeg | Op::UnaryPlus | Op::BitNot => {
                    scalar(op.dst) && scalar(op.lhs)
                }
                Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Div
                | Op::Mod
                | Op::Lt
                | Op::Lte
                | Op::Gt
                | Op::Gte
                | Op::BitAnd
                | Op::BitOr
                | Op::BitXor
                | Op::Shl
                | Op::Shr
                | Op::Ushr => scalar(op.dst) && scalar(op.lhs) && scalar(op.rhs),
                _ => false,
            })
    }

    /// Receiver of the already-running activation at a loop header. Only an
    /// initialized, public object is stable here. A derived binding may be
    /// shared with an arrow or still be awaiting super(), so dispatch must
    /// resolve it through current_this_binding and check initialization.
    #[inline]
    fn quantum_outer_receiver(&self) -> Option<ObjectId> {
        let frame = self.call_stack.last()?;
        if frame.derived_constructor
            || !frame.this_initialized
            || !matches!(frame.this_label, Label::Public)
            || self.call_stack.top_derived_this_binding().is_some()
        {
            return None;
        }
        match frame.this_value {
            Value::Object(receiver) => Some(receiver),
            _ => None,
        }
    }

    // The execution cell normally supplies a token, even in a healthy
    // run. Probe each native work tick before publishing the operation.
    // A pending cancellation leaves the whole opcode to ordinary dispatch.
    #[inline]
    fn native_work_cancelled(&self, work_ticks: u64) -> bool {
        self.config
            .cancellation_token
            .as_ref()
            .is_some_and(|token| (0..work_ticks).any(|_| token.is_cancelled()))
    }

    // Both Array.push (after its prototype walk) and literal creation
    // arrive here with a public register. Keep its borrow through a
    // packed append. Only the general insertion needs an owned Value.
    #[inline]
    fn append_fast_array_element(
        &mut self,
        id: ObjectId,
        index: u32,
        register: usize,
        available: u64,
        shapes: (u32, u32),
    ) -> Option<u64> {
        let value = &self.registers.value[register];
        if let Some(delta) = self.heap.value.append_packed_array_element(
            id.0 as usize,
            index,
            value,
            available,
            shapes.1,
        ) {
            return Some(delta);
        }
        let value = copy_fast_property_value(value)?;
        let descriptor = if index == 0 {
            self.shape_table.descriptor(shapes.1).cloned()
        } else {
            None
        };
        self.heap
            .value
            .append_plain_dense_index_or_init(
                id.0 as usize,
                index,
                value,
                available,
                descriptor,
                shapes,
            )
            .ok()
    }

    /// A warm CreateProp chain describes the exact insertion order and
    /// attributes of a fresh plain literal. A miss at *any* slot leaves
    /// even the allocation to ordinary dispatch.
    #[inline]
    fn push_cached_literal(
        &mut self,
        receiver: ObjectId,
        mut from: u32,
        dst: u16,
        frame: std::ops::Range<usize>,
        ops: &[FastOp],
        caches: &[IpIcSlot],
    ) -> Option<u64> {
        if !(2..=LITERAL_INLINE_LIMIT).contains(&ops.len())
            || caches.len() != ops.len()
            || from == SHAPE_ID_UNVERIFIED
            || receiver.0 as usize != self.heap.value.len()
        {
            return None;
        }
        let IpIcSlot::CreateProp { to_shape_id, .. } = caches.last()? else {
            return None;
        };
        let shape = self.shape_table.descriptor(*to_shape_id)?;
        if shape.len() != ops.len()
            || shape.is_array
            || shape.is_frozen
            || shape.is_builtin_prototype
        {
            return None;
        }
        let values = self.registers.value.get(frame)?;
        let mut tags = [TaggedVal::UNDEFINED; LITERAL_INLINE_LIMIT];
        for (index, (op, cache)) in ops.iter().zip(caches).enumerate() {
            let IpIcSlot::CreateProp {
                from_shape_id,
                key,
                entry_base_bytes: 8,
                to_shape_id,
                to_slot,
            } = cache
            else {
                return None;
            };
            if op.opcode != FastOpcode::CreateDataProperty
                || op.dst != dst
                // NewObject overwrites this register before any field read.
                || op.lhs == dst
                || op.rhs == dst
                || *from_shape_id != from
                || *to_slot != index
                || shape.key_at(index) != Some(key.as_str())
                || shape.flags.get(index) != Some(&super::dense_elems::SHAPE_FLAG_DEFAULT_DATA)
            {
                return None;
            }
            let Value::Str(name) = values.get(usize::from(op.lhs))? else {
                return None;
            };
            if name.as_str()? != key.as_str() {
                return None;
            }
            tags[index] = super::dense_elems::try_encode_lossless_inline_tagged(
                values.get(usize::from(op.rhs))?,
            )?;
            from = *to_shape_id;
        }
        self.heap
            .value
            .push_plain_literal(None, Arc::clone(shape), &tags[..ops.len()]);
        Some(std::mem::size_of_val(&tags[..ops.len()]) as u64)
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
        let linear = quantum.header_scc_id == 0;
        if checkpoint_guard.as_ref().is_some_and(|guard| {
            let cost = u64::from(quantum.max_iter_cost);
            guard.is_cancel_pending()
                || checkpoint_density <= cost
                || (linear
                    && checkpoint_density - self.instructions_executed % checkpoint_density <= cost)
        }) {
            return false;
        }

        // Loop-invariant admission guards (checked ONCE per up to 4096 iterations).
        if !self.all_register_labels_public
            || !self.pending_lazy_seeds.is_empty()
            || !(self.public_quantum_context()
                || self.public_callback_register_loop(program, quantum))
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
        {
            return false;
        }
        // Consume only hook-approved runs of neutral guest calls and
        // allocations. Stop before a sample and publish both counts before
        // Tier R observes the next operation.
        let call_hooks_enabled = self
            .hook
            .as_ref()
            .is_some_and(|hook| hook.call_hooks_enabled());
        let mut unsampled_calls_remaining = if call_hooks_enabled {
            self.hook
                .as_ref()
                .map_or(0, |hook| hook.neutral_calls_before_sample())
        } else {
            u64::MAX
        };
        let mut unsampled_calls_consumed = 0u64;
        let allocation_hooks_enabled = self
            .hook
            .as_ref()
            .is_some_and(|hook| hook.allocation_hooks_enabled());
        let mut unsampled_allocs_remaining = if allocation_hooks_enabled {
            self.hook
                .as_ref()
                .map_or(0, |hook| hook.neutral_allocations_before_sample())
        } else {
            u64::MAX
        };
        let mut unsampled_allocs_consumed = 0u64;
        let Some(max_base_mem) = self.fast_quantum_max_base_mem(self.config.max_total_memory_bytes)
        else {
            return false;
        };
        // A straight-line run has no heap allocation op and no backedge at
        // which to check GC pressure. Leave a growing string or binding that
        // reaches the byte threshold to ordinary dispatch.
        let max_base_mem = if linear && gc_safe_at_depth {
            max_base_mem.min(gc_trigger_bytes.saturating_sub(1))
        } else {
            max_base_mem
        };
        if self.estimated_memory_bytes > max_base_mem {
            return false;
        }
        let heap_alloc_allowed = self.ensure_heap_allocation_allowed().is_ok();

        let budget_limit = self.config.instruction_budget;
        let max_iter_cost = u64::from(quantum.max_iter_cost);
        let initial_iters_left = budget_limit
            .saturating_sub(self.instructions_executed)
            .checked_div(max_iter_cost)
            .unwrap_or(0)
            .min(4096);
        if initial_iters_left == 0 {
            return false;
        }
        let mut iters_left = initial_iters_left;

        let max_registers = self.config.max_registers as usize;
        let reg_slot_limit = register_file_slot_limit(self.config.max_call_depth, max_registers);
        let max_call_depth = self.config.max_call_depth;
        let max_scope_depth = self.config.max_scope_depth as usize;
        let base_call_depth = self.effective_call_depth();
        let base_scope_depth = self.scope_chain.depth();

        let mut base = self.register_base;
        let mut cur_width = self.register_width;
        let mut frame_limit = self
            .registers
            .value
            .len()
            .saturating_sub(base)
            .min(max_registers)
            .min(self.register_labels.len().saturating_sub(base));
        if frame_limit == 0 {
            return false;
        }

        let fast_ops = program.fast_ops_slice();
        let fast_sccs = program.fast_loop_scc_ids_slice();
        let header_ip = self.ip;
        let header_scc_id = quantum.header_scc_id;
        let scc_lo = quantum.scc_lo as usize;
        let scc_contiguous_len = quantum.scc_contiguous_len as usize;
        let scope_stamp = self.scope_chain.structural_stamp();
        let global_id = self.name_resolving_global_object();
        // Loop-invariant builtin prototype IDs (no FastOpcode mutates `builtin_prototypes`).
        let object_proto_id = self.builtin_prototypes.get("Object").copied();
        let array_proto_id = self.builtin_prototypes.get("Array").copied();
        let string_proto_id = self.builtin_prototypes.get("String").copied();
        let regexp_proto_id = self.builtin_prototypes.get("RegExp").copied();
        let empty_array_shape_id = self.shape_table.empty_array_shape_id();
        let dense_array_shape_id = self.shape_table.dense_array_with_length_shape_id();
        let mut regexp_fast_cache = super::core_dispatch_and_arrays::RegExpTestFastCache::default();
        let mut cached_array_proto_tail: Option<(Option<u32>, Option<u32>, u32)> = None;
        let max_heap_objects = self.config.max_heap_objects as usize;
        let jit_hot_threshold = self.jit_hot_threshold;

        let ic_key = ModuleIcKey::for_module(module, self.config.witness_mode);
        let static_ic_trusted = module.header.source_hash.is_some();
        let mut ic_table = self.ic_store.take_or_create(ic_key);
        if ic_table.should_skip_header(header_ip) {
            self.ic_store.restore(ic_key, ic_table);
            return false;
        }

        let mut ip = header_ip;
        let initial_exec_ticks = self.instructions_executed;
        let mut exec_ticks = initial_exec_ticks;
        // Track only the `(delta - 1)` excess ticks of multi-tick opcodes
        // (`Op::LoadName`, `Op::SetProperty`, dense array writes) so single-tick
        // opcodes increment ONE scalar `exec_ticks` without triggering LLVM
        // `<2 x i64>` XMM SLP-vectorization (`movq %xmm0, %r15` stall).
        let mut extra_exec_ticks = 0u64;
        let mut next_checkpoint_tick = if checkpoint_guard.is_some() && checkpoint_density > 0 {
            ((exec_ticks / checkpoint_density) + 1).saturating_mul(checkpoint_density)
        } else {
            u64::MAX
        };
        let header_stop_tick = if budget_limit == u64::MAX {
            u64::MAX
        } else {
            budget_limit.saturating_sub(max_iter_cost.saturating_sub(1))
        };
        let callee_stop_tick = if budget_limit == u64::MAX {
            u64::MAX
        } else {
            budget_limit.saturating_sub(7)
        };
        let mut callee_effective_stop = callee_stop_tick.min(next_checkpoint_tick);
        let mut total_writes = 0u64;
        let mut max_reg_written_end = self.register_dirty_end;
        let mut reg_dirty_lowered = false;
        let mut est_mem = self.estimated_memory_bytes;
        let witness_mode = self.config.witness_mode;
        let mut det_witness = self.nondeterminism_trace.deterministic_witness;
        let mut reg_bytes_released = 0u64;
        let mut reg_bytes_added = 0u64;
        let mut remembered_oid_0: Option<ObjectId> = None;
        let mut remembered_oid_1: Option<ObjectId> = None;

        // Flat register-window fast call stack for verified fast-callable callees.
        let mut fast_frames: Vec<FastFrame> = Vec::new();
        let mut realm_value_slot = None;
        let outer_receiver = self.quantum_outer_receiver();
        let mut active_closure_id: Option<u32> = None;
        let mut cur_scope_depth = base_scope_depth;
        // Hoisted per-table invariant bitmask: no FastOpcode inserts into any
        // special closure metadata table, so single-module scripts with no
        // special closures have `special_closure_meta_mask == 0` and skip all
        // six map lookups + origin string comparisons on every closure call.
        let special_closure_meta_mask = self.special_closure_meta_mask(module);

        // Batched loop-backedge counter (single primary backedge in 99% of loops).
        let mut tracked_backedge_ip = usize::MAX;
        let mut tracked_backedge_base = 0u64;
        let mut tracked_backedge_delta = 0u64;

        // A straight-line, register-only SCC can advance without dispatching
        // every opcode. Keep the final trip at a promotion threshold in the
        // regular loop so the event observes its exact instruction tick.
        if !linear
            && (3..=11).contains(&scc_contiguous_len)
            && scc_contiguous_len as u64 <= max_iter_cost
            && iters_left >= 8
            && (!gc_safe_at_depth
                || (self.heap.value.live_len() < gc_trigger_objects && est_mem < gc_trigger_bytes))
            && let Some(ops) = fast_ops.get(scc_lo..scc_lo + scc_contiguous_len)
            && matches!(
                ops[scc_contiguous_len - 1].opcode,
                FastOpcode::JumpIf | FastOpcode::JumpIfNot
            )
        {
            let backedge = scc_lo + scc_contiguous_len - 1;
            let previous = self.jit_loop_iteration_counts.get(backedge);
            let before_promotion = jit_hot_threshold.wrapping_sub(previous).wrapping_sub(1);
            if let Some(batch) = super::integer_loop::attempt(
                &mut self.registers.value[base..base + frame_limit],
                ops,
                super::integer_loop::Entry {
                    body: scc_lo,
                    header: header_ip,
                },
                iters_left.min(before_promotion),
                next_checkpoint_tick.saturating_sub(exec_ticks),
                checkpoint_density,
                || {
                    checkpoint_guard
                        .as_ref()
                        .is_some_and(|guard| guard.is_cancel_pending())
                },
            ) {
                let width = scc_contiguous_len as u64;
                exec_ticks += batch.iterations * width;
                total_writes = batch.iterations * (width - 1);
                max_reg_written_end = max_reg_written_end.max(base + batch.dirty_end);
                tracked_backedge_ip = backedge;
                tracked_backedge_base = previous;
                tracked_backedge_delta = batch.iterations - u64::from(batch.exited);
                if batch.exited {
                    ip = backedge + 1;
                } else {
                    // The loop below accounts for the last return to the
                    // header and polls before any next trip or final test.
                    iters_left -= batch.iterations - 1;
                }
            }
        }

        // Acyclic integer branches return to the comparison with just one
        // backedge per trip. Different paths have different write and tick
        // counts. Do not feed a partially executed quantum to this plan.
        if !linear
            && exec_ticks == initial_exec_ticks
            && (5..=branch_loop::MAX_BODY + 2).contains(&scc_contiguous_len)
            && header_ip + 2 == scc_lo + scc_contiguous_len
            && iters_left >= 8
            && (!gc_safe_at_depth
                || (self.heap.value.live_len() < gc_trigger_objects && est_mem < gc_trigger_bytes))
            && let Some(ops) = fast_ops.get(scc_lo..header_ip + 2)
        {
            let backedge = header_ip + 1;
            let previous = self.jit_loop_iteration_counts.get(backedge);
            let before_promotion = jit_hot_threshold.wrapping_sub(previous).wrapping_sub(1);
            if let Some(batch) = branch_loop::attempt(
                &mut self.registers.value[base..base + frame_limit],
                ops,
                scc_lo,
                iters_left.min(before_promotion),
                next_checkpoint_tick.saturating_sub(exec_ticks),
                checkpoint_density,
                || {
                    checkpoint_guard
                        .as_ref()
                        .is_some_and(|guard| guard.is_cancel_pending())
                },
            ) {
                exec_ticks += batch.ticks;
                total_writes = batch.writes;
                max_reg_written_end = max_reg_written_end.max(base + batch.dirty_end);
                tracked_backedge_ip = backedge;
                tracked_backedge_base = previous;
                tracked_backedge_delta = batch.iterations;
                // Ordinary dispatch accounts for the last arrival at the
                // header, checking the budget and polling before another trip.
                iters_left -= batch.iterations - 1;
            }
        }

        // Batched function-call counter (single primary callee in 99% of call loops).
        let mut tracked_call_fn_idx = u32::MAX;
        let mut tracked_call_base = 0u64;
        let mut tracked_call_delta = 0u64;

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

        macro_rules! write_static_variant {
            ($dst_idx:expr, $val_ctor:expr, $cold_sc:expr) => {{
                let phys = base + $dst_idx;
                let slot = &mut self.registers.value[phys];
                if Self::static_register_value(slot) {
                    // `static_register_value` holds iff the previous Value is a
                    // zero-drop scalar variant, and constructing the concrete single-variant
                    // Value directly inside `replace` writes only its tag+payload
                    // fields (no 32B stack temp, no `movupd`, no Zen-4 STLF stall).
                    std::mem::forget(std::mem::replace(slot, $val_ctor));
                } else {
                    let old_bytes = replace_non_static_register_with_scalar_cold(slot, $cold_sc);
                    est_mem = est_mem.saturating_sub(old_bytes);
                    reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                }
                total_writes += 1;
                if phys + 1 > max_reg_written_end {
                    max_reg_written_end = phys + 1;
                }
            }};
        }

        macro_rules! write_int_reg {
            ($dst_idx:expr, $v:expr) => {{
                let v: i64 = $v;
                write_static_variant!($dst_idx, Value::Int(v), FastScalar::Int(v));
            }};
        }

        macro_rules! write_float_reg {
            ($dst_idx:expr, $v:expr) => {{
                let v: Float64 = $v;
                write_static_variant!($dst_idx, Value::Float(v), FastScalar::Float(v));
            }};
        }

        macro_rules! write_bool_reg {
            ($dst_idx:expr, $v:expr) => {{
                let v: bool = $v;
                write_static_variant!($dst_idx, Value::Bool(v), FastScalar::Bool(v));
            }};
        }

        macro_rules! write_object_reg {
            ($dst_idx:expr, $v:expr) => {{
                let v: ObjectId = $v;
                write_static_variant!($dst_idx, Value::Object(v), FastScalar::Object(v));
            }};
        }

        macro_rules! write_fast_scalar {
            ($dst_idx:expr, $sc:expr) => {{
                let phys = base + $dst_idx;
                let sc: FastScalar = $sc;
                let slot = &mut self.registers.value[phys];
                if Self::static_register_value(slot) {
                    sc.write_into_static(slot);
                } else {
                    let old_bytes = replace_non_static_register_with_scalar_cold(slot, sc);
                    est_mem = est_mem.saturating_sub(old_bytes);
                    reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                }
                total_writes += 1;
                if phys + 1 > max_reg_written_end {
                    max_reg_written_end = phys + 1;
                }
            }};
        }

        macro_rules! write_scalar_from_ref {
            ($dst_idx:expr, $v_ref:expr) => {{
                let phys = base + $dst_idx;
                let v_ref: &Value = $v_ref;
                let slot = &mut self.registers.value[phys];
                let ok = if Self::static_register_value(slot) {
                    copy_scalar_into_static(v_ref, slot)
                } else if let Some(sc) = FastScalar::from_value(v_ref) {
                    let old_bytes = replace_non_static_register_with_scalar_cold(slot, sc);
                    est_mem = est_mem.saturating_sub(old_bytes);
                    reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                    true
                } else {
                    false
                };
                if ok {
                    total_writes += 1;
                    if phys + 1 > max_reg_written_end {
                        max_reg_written_end = phys + 1;
                    }
                }
                ok
            }};
        }

        macro_rules! write_public_prop_scalar_from_ref {
            ($dst_idx:expr, $v_ref:expr, $closure_meta:expr) => {{
                let phys = base + $dst_idx;
                let v_ref: &Value = $v_ref;
                let slot = &mut self.registers.value[phys];
                let ok = if Self::static_register_value(slot) {
                    copy_public_prop_scalar_into_static(v_ref, $closure_meta, slot)
                } else if let Some(sc) = FastScalar::from_public_prop(v_ref, $closure_meta) {
                    let old_bytes = replace_non_static_register_with_scalar_cold(slot, sc);
                    est_mem = est_mem.saturating_sub(old_bytes);
                    reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                    true
                } else {
                    false
                };
                if ok {
                    total_writes += 1;
                    if phys + 1 > max_reg_written_end {
                        max_reg_written_end = phys + 1;
                    }
                }
                ok
            }};
        }

        macro_rules! write_str_reg {
            ($dst_idx:expr, $s:expr) => {{
                let phys = base + $dst_idx;
                if let Some((old_bytes, new_bytes)) =
                    self.replace_str_register(phys, $s, est_mem, max_base_mem)
                {
                    est_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
                    reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                    reg_bytes_added = reg_bytes_added.saturating_add(new_bytes);
                    total_writes += 1;
                    if phys + 1 > max_reg_written_end {
                        max_reg_written_end = phys + 1;
                    }
                    true
                } else {
                    false
                }
            }};
        }

        macro_rules! write_builtin_reg_ref {
            ($dst_idx:expr, $b:expr) => {{
                let phys = base + $dst_idx;
                let b_ref: &super::BuiltinFunction = $b;
                let same_builtin = matches!(
                    &self.registers.value[phys],
                    Value::BuiltinFunction(cur)
                        if cur.kind == b_ref.kind
                            && cur.bound_object == b_ref.bound_object
                            && cur.iterator_handle == b_ref.iterator_handle
                            && ((cur.module_specifier.is_empty()
                                && b_ref.module_specifier.is_empty())
                                || cur.module_specifier == b_ref.module_specifier)
                );
                if same_builtin {
                    total_writes += 1;
                    if phys + 1 > max_reg_written_end {
                        max_reg_written_end = phys + 1;
                    }
                    true
                } else if let Some((old_bytes, new_bytes)) =
                    self.replace_builtin_register(phys, b_ref.clone(), est_mem, max_base_mem)
                {
                    est_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
                    reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                    reg_bytes_added = reg_bytes_added.saturating_add(new_bytes);
                    total_writes += 1;
                    if phys + 1 > max_reg_written_end {
                        max_reg_written_end = phys + 1;
                    }
                    true
                } else {
                    false
                }
            }};
        }

        macro_rules! write_any_reg {
            ($dst_idx:expr, $val:expr) => {{
                let phys = base + $dst_idx;
                let val = $val;
                let ok = if let Some(sc) = FastScalar::from_value(&val) {
                    let slot = &mut self.registers.value[phys];
                    if Self::static_register_value(slot) {
                        sc.write_into_static(slot);
                    } else {
                        let old_bytes = replace_non_static_register_with_scalar_cold(slot, sc);
                        est_mem = est_mem.saturating_sub(old_bytes);
                        reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                    }
                    std::mem::forget(val);
                    true
                } else if let Value::Str(s) = val {
                    if let Some((old_bytes, new_bytes)) =
                        self.replace_str_register(phys, s, est_mem, max_base_mem)
                    {
                        est_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
                        reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                        reg_bytes_added = reg_bytes_added.saturating_add(new_bytes);
                        true
                    } else {
                        false
                    }
                } else if let Value::BuiltinFunction(b) = val {
                    let same_builtin = matches!(
                        &self.registers.value[phys],
                        Value::BuiltinFunction(cur)
                            if cur.kind == b.kind
                                && cur.bound_object == b.bound_object
                                && cur.iterator_handle == b.iterator_handle
                                && ((cur.module_specifier.is_empty()
                                    && b.module_specifier.is_empty())
                                    || cur.module_specifier == b.module_specifier)
                    );
                    if same_builtin {
                        true
                    } else if let Some((old_bytes, new_bytes)) =
                        self.replace_builtin_register(phys, b, est_mem, max_base_mem)
                    {
                        est_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
                        reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                        reg_bytes_added = reg_bytes_added.saturating_add(new_bytes);
                        true
                    } else {
                        false
                    }
                } else if let Some((old_bytes, new_bytes)) =
                    self.replace_dynamic_register_cold(phys, val, est_mem, max_base_mem)
                {
                    est_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
                    reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                    reg_bytes_added = reg_bytes_added.saturating_add(new_bytes);
                    true
                } else {
                    false
                };
                if ok {
                    total_writes += 1;
                    if phys + 1 > max_reg_written_end {
                        max_reg_written_end = phys + 1;
                    }
                }
                ok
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
                        // Emit exact tier_promotion event at the exact instruction tick
                        // and keep batched `est_mem` synchronized with `push_event`'s
                        // `estimated_memory_bytes` delta.
                        self.instructions_executed = exec_ticks;
                        self.estimated_memory_bytes = est_mem;
                        self.emit_tier_promotion_event(0, total_iters);
                        est_mem = self.estimated_memory_bytes;
                    }
                }
                ip = target_ip;
            }};
        }

        // A batched leaf always enters at the very first header and exits
        // the quantum. Ordinary register and global callers share the same
        // hook, memory, checkpoint and instruction limits.
        let leaf_limits = leaf_loop::Limits {
            iterations: initial_iters_left,
            calls: unsampled_calls_remaining,
            checkpoint: checkpoint_guard.as_ref(),
            ticks: budget_limit
                .saturating_sub(initial_exec_ticks)
                .saturating_sub(max_iter_cost.max(8)),
            bytes: if gc_safe_at_depth {
                max_base_mem.min(gc_trigger_bytes.saturating_sub(1))
            } else {
                max_base_mem
            },
            special_closures: special_closure_meta_mask,
        };
        let mut shape_loop_ineligible = false;
        loop {
            if !fast_frames.is_empty() {
                if exec_ticks >= callee_effective_stop {
                    if exec_ticks >= callee_stop_tick {
                        break;
                    }
                    if let Some(guard) = checkpoint_guard.as_ref() {
                        if guard.is_cancel_pending() {
                            break;
                        }
                        next_checkpoint_tick = ((exec_ticks / checkpoint_density) + 1)
                            .saturating_mul(checkpoint_density);
                        callee_effective_stop = callee_stop_tick.min(next_checkpoint_tick);
                    }
                }
            } else {
                let in_scc = if scc_contiguous_len != 0 {
                    ip.wrapping_sub(scc_lo) < scc_contiguous_len
                } else {
                    fast_sccs.get(ip).copied() == Some(header_scc_id)
                };
                if !in_scc {
                    break;
                }
                if ip == header_ip && exec_ticks != initial_exec_ticks {
                    iters_left -= 1;
                    if exec_ticks >= next_checkpoint_tick
                        && let Some(guard) = checkpoint_guard.as_ref()
                    {
                        if guard.is_cancel_pending() {
                            break;
                        }
                        next_checkpoint_tick = ((exec_ticks / checkpoint_density) + 1)
                            .saturating_mul(checkpoint_density);
                        callee_effective_stop = callee_stop_tick.min(next_checkpoint_tick);
                    }
                    if iters_left == 0
                        || exec_ticks >= header_stop_tick
                        || (gc_safe_at_depth
                            && (self.heap.value.live_len() >= gc_trigger_objects
                                || est_mem >= gc_trigger_bytes))
                    {
                        break;
                    }
                } else if !linear
                    && ip == header_ip
                    && (!gc_safe_at_depth || self.heap.value.live_len() < gc_trigger_objects)
                    && let Some(batch) =
                        leaf_loop::attempt(self, module, program, quantum, leaf_limits)
                {
                    // Enter only at the first header. The next instruction
                    // remains that header. Share the ordinary accounting
                    // epilogue for the complete, non-observable iterations.
                    iters_left -= batch.iterations;
                    tracked_backedge_ip = header_ip + 1;
                    tracked_backedge_delta = batch.iterations;
                    tracked_call_fn_idx = batch.function;
                    tracked_call_delta = batch.calls;
                    if call_hooks_enabled {
                        unsampled_calls_consumed = batch.calls;
                    }
                    total_writes = batch.writes;
                    max_reg_written_end = batch.dirty_end;
                    exec_ticks += batch.ticks;
                    break;
                } else if ip == header_ip
                    && checkpoint_guard
                        .as_ref()
                        .is_some_and(|guard| guard.is_cancel_pending())
                {
                    // A speculative batch saw cancellation. Return without
                    // executing an opcode or publishing any scratch writes.
                    break;
                }
                if !linear
                    && ip == header_ip
                    && !shape_loop_ineligible
                    && (scc_contiguous_len >= 3
                        || (scc_contiguous_len == 0
                            && fast_ops
                                .get(header_ip)
                                .is_some_and(|op| op.opcode == Op::LoadName)
                            && fast_ops.len().saturating_sub(header_ip) >= 3))
                    && (!gc_safe_at_depth
                        || (self.heap.value.live_len() < gc_trigger_objects
                            && est_mem < gc_trigger_bytes))
                {
                    // A noncontiguous projection verifies the full
                    // LoadName/compare/branch header before committing.
                    let backedge_ip = if scc_contiguous_len == 0 {
                        header_ip + 2
                    } else {
                        scc_lo + scc_contiguous_len - 1
                    };
                    let current_backedges = if tracked_backedge_ip == backedge_ip {
                        tracked_backedge_base.wrapping_add(tracked_backedge_delta)
                    } else {
                        self.jit_loop_iteration_counts.get(backedge_ip)
                    };
                    match shape_loop::attempt(
                        self,
                        module,
                        program,
                        &ic_table,
                        quantum,
                        det_witness,
                        shape_loop::Limits {
                            iterations: iters_left,
                            array_headroom: if gc_safe_at_depth {
                                max_base_mem.min(gc_trigger_bytes.saturating_sub(1))
                            } else {
                                max_base_mem
                            }
                            .saturating_sub(est_mem),
                            leaf: (exec_ticks == initial_exec_ticks).then_some(leaf_limits),
                            checkpoint: checkpoint_guard.as_ref(),
                            ticks: budget_limit.saturating_sub(exec_ticks),
                            max_iter_cost,
                            ticks_until_checkpoint: next_checkpoint_tick.saturating_sub(exec_ticks),
                            current_backedges,
                            witness_mode,
                        },
                    ) {
                        shape_loop::AttemptOutcome::Ran(batch) => {
                            if tracked_backedge_ip != backedge_ip {
                                if tracked_backedge_delta > 0 {
                                    self.jit_loop_iteration_counts
                                        .add_count(tracked_backedge_ip, tracked_backedge_delta);
                                }
                                tracked_backedge_ip = backedge_ip;
                                tracked_backedge_base =
                                    self.jit_loop_iteration_counts.get(backedge_ip);
                                tracked_backedge_delta = 0;
                            }
                            iters_left -= batch.iterations;
                            tracked_backedge_delta += batch.iterations;
                            exec_ticks += batch.ticks;
                            extra_exec_ticks += batch.extra_ticks;
                            total_writes += batch.writes;
                            est_mem = est_mem.saturating_add_signed(batch.heap_delta);
                            max_reg_written_end = max_reg_written_end.max(batch.dirty_end);
                            det_witness = batch.det_witness;
                            for &oid in batch.written_oids() {
                                note_remembered!(oid);
                            }
                            if let Some((function, calls)) = batch.calls {
                                tracked_call_fn_idx = function;
                                tracked_call_delta = calls;
                                if call_hooks_enabled {
                                    unsampled_calls_consumed = calls;
                                }
                                break;
                            }
                            if checkpoint_guard.is_some()
                                && checkpoint_density > 0
                                && exec_ticks >= next_checkpoint_tick
                            {
                                next_checkpoint_tick = ((exec_ticks / checkpoint_density) + 1)
                                    .saturating_mul(checkpoint_density);
                                callee_effective_stop = callee_stop_tick.min(next_checkpoint_tick);
                            }
                            if iters_left == 0 || exec_ticks >= header_stop_tick {
                                break;
                            }
                        }
                        shape_loop::AttemptOutcome::CancelPending => {
                            break;
                        }
                        shape_loop::AttemptOutcome::Defer => {}
                        shape_loop::AttemptOutcome::Ineligible => {
                            shape_loop_ineligible = true;
                        }
                    }
                }
            }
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
                    if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&v) {
                        write_int_reg!(dst, v);
                    } else {
                        write_float_reg!(dst, Float64::new(v as f64));
                    }
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadFloat => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    write_float_reg!(dst, Float64::new(f64::from_bits(op.payload)));
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadBool => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    write_bool_reg!(dst, op.payload != 0);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadNull => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    write_static_variant!(dst, Value::Null, FastScalar::Null);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadUndefined => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    write_static_variant!(dst, Value::Undefined, FastScalar::Undefined);
                    exec_ticks += 1;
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
                    } else if !write_str_reg!(dst, pool_str.clone()) {
                        break;
                    }
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Move => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    if let Some(sc) = FastScalar::from_value(&self.registers.value[base + src]) {
                        write_fast_scalar!(dst, sc);
                    } else {
                        let Some(val) = copy_fast_value(&self.registers.value[base + src]) else {
                            break;
                        };
                        if !write_any_reg!(dst, val) {
                            break;
                        }
                    }
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::ToPropertyKey => {
                    // This exact language operation introduces no host
                    // decision. A public string is already its own key and
                    // has no reachable edges or observable conversion hooks.
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let Value::Str(name) = &self.registers.value[base + src] else {
                        break;
                    };
                    let ticks = 2 + u64::from(!name.is_empty());
                    if name.len() > 64
                        || self.check_string_limit(name.len()).is_err()
                        || exec_ticks.saturating_add(ticks) > budget_limit.min(next_checkpoint_tick)
                        || self.native_work_cancelled(ticks - 1)
                    {
                        break;
                    }
                    let key = name.clone();
                    if !write_str_reg!(dst, key) {
                        break;
                    }
                    exec_ticks += ticks;
                    extra_exec_ticks += ticks - 1;
                    ip += 1;
                }
                Op::LoadName => {
                    // Property observations poll for cancellation even
                    // between dispatch checkpoints. Leave the entire read
                    // (including its witness) to Tier R on cancellation.
                    if linear
                        && checkpoint_guard
                            .as_ref()
                            .is_some_and(|guard| guard.is_cancel_pending())
                    {
                        break;
                    }
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    let Some(gid) = global_id else {
                        break;
                    };
                    let ic_slot = &mut ic_table.slots[ip];
                    if fast_frames.is_empty()
                        && matches!(ic_slot, IpIcSlot::Empty)
                        && let Some(value) = self.quantum_realm_value(
                            module,
                            op.payload as u32,
                            gid,
                            &mut realm_value_slot,
                        )
                    {
                        if let Value::Object(id) = value {
                            write_object_reg!(dst, id);
                        } else if !write_any_reg!(dst, value) {
                            break;
                        }
                        exec_ticks += 1;
                        ip += 1;
                        continue;
                    }
                    // Resolution is speculative until the destination write
                    // fits. On refusal Tier R retries this IP and owns its
                    // witness, including the failing instruction's event.
                    let mut read_witness = det_witness;
                    let hit = match ic_slot {
                        IpIcSlot::GlobalName {
                            global_id: cached_gid,
                            global_shape_id,
                            scope_stamp: cached_stamp,
                            closure_id: cached_cid,
                            slot,
                            witness,
                            ..
                        } if *cached_gid == gid
                            && *cached_stamp == scope_stamp
                            && *cached_cid == active_closure_id =>
                        {
                            if let Some((cur_shape, obj)) =
                                self.heap.value.get_with_shape(gid.0 as usize)
                                && cur_shape == *global_shape_id
                                && let Some(v_owned) = obj.properties.get_ordinary_slot_value(*slot)
                            {
                                if write_scalar_from_ref!(dst, &v_owned) {
                                    witness.fold_into_mode(witness_mode, &mut det_witness);
                                    // Global LoadName = 1 dispatch + 2 reflect_observe_selected_property ticks.
                                    exec_ticks += 3;
                                    extra_exec_ticks += 2;
                                    ip += 1;
                                    continue;
                                }
                                if fast_name_value(&v_owned) {
                                    witness.fold_into_mode(witness_mode, &mut read_witness);
                                    Some(v_owned)
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    let val = if let Some(val) = hit {
                        val
                    } else {
                        let Some(val) = self.fast_load_name_ic_miss(
                            module,
                            ic_slot,
                            FastGlobalNameKey {
                                gid,
                                pool_idx: op.payload as u32,
                                scope_stamp,
                                active_closure_id,
                            },
                            &mut read_witness,
                        ) else {
                            break;
                        };
                        val
                    };
                    if !write_any_reg!(dst, val) {
                        break;
                    }
                    det_witness = read_witness;
                    // Global LoadName = 1 dispatch + 2 reflect_observe_selected_property ticks.
                    exec_ticks += 3;
                    extra_exec_ticks += 2;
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
                    let ic_slot = &mut ic_table.slots[ip];
                    let prop_slot = match ic_slot {
                        IpIcSlot::GlobalName {
                            global_id: cached_gid,
                            global_shape_id,
                            scope_stamp: cached_stamp,
                            closure_id: cached_cid,
                            slot,
                            writable: true,
                            ..
                        } if *cached_gid == gid
                            && *cached_stamp == scope_stamp
                            && *cached_cid == active_closure_id =>
                        {
                            match self.heap.value.overwrite_plain_ordinary_slot_with_shape(
                                gid.0 as usize,
                                *global_shape_id,
                                *slot,
                                &self.registers.value[base + src],
                            ) {
                                Some(true) => {
                                    note_remembered!(gid);
                                    total_writes += 1;
                                    exec_ticks += 1;
                                    ip += 1;
                                    continue;
                                }
                                Some(false) => Some(*slot),
                                None => None,
                            }
                        }
                        _ => None,
                    };
                    if !self.fast_put_name_slow(
                        module,
                        ic_slot,
                        FastGlobalNameKey {
                            gid,
                            pool_idx: op.payload as u32,
                            scope_stamp,
                            active_closure_id,
                        },
                        base + src,
                        prop_slot,
                        FastMemState {
                            est_mem: &mut est_mem,
                            max_base_mem,
                        },
                    ) {
                        break;
                    }
                    note_remembered!(gid);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadScoped => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    let ic_slot = &mut ic_table.slots[ip];
                    let rc_opt = match ic_slot {
                        IpIcSlot::ScopedCell {
                            closure_id: cached_cid,
                            scope_stamp: cached_stamp,
                            cell,
                            ..
                        } if *cached_cid == active_closure_id && *cached_stamp == scope_stamp => {
                            cell.upgrade()
                        }
                        _ => None,
                    };
                    let rc = if let Some(rc) = rc_opt {
                        rc
                    } else {
                        let Some(populated) = self.populate_scoped_cell_ic(
                            module,
                            op.payload as u32,
                            active_closure_id,
                            scope_stamp,
                        ) else {
                            break;
                        };
                        let IpIcSlot::ScopedCell { ref cell, .. } = populated else {
                            break;
                        };
                        let Some(rc) = cell.upgrade() else {
                            break;
                        };
                        *ic_slot = populated;
                        rc
                    };
                    let wrote_scalar = {
                        let Ok(state) = rc.try_borrow() else {
                            break;
                        };
                        if !state.initialized || !matches!(state.label, Label::Public) {
                            break;
                        }
                        write_scalar_from_ref!(dst, &state.value)
                    };
                    if !wrote_scalar {
                        let val = {
                            let Ok(state) = rc.try_borrow() else {
                                break;
                            };
                            if !fast_name_value(&state.value) {
                                break;
                            }
                            state.value.clone()
                        };
                        if !write_any_reg!(dst, val) {
                            break;
                        }
                    }
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::StoreScoped => {
                    let src = usize::from(op.lhs);
                    if src >= frame_limit {
                        break;
                    }
                    let fast_sc = FastScalar::from_value(&self.registers.value[base + src]);
                    if fast_sc.is_none()
                        && !Self::static_register_value(&self.registers.value[base + src])
                    {
                        break;
                    }
                    let ic_slot = &mut ic_table.slots[ip];
                    let rc_opt = match ic_slot {
                        IpIcSlot::ScopedCell {
                            closure_id: cached_cid,
                            scope_stamp: cached_stamp,
                            cell,
                            immutable: false,
                        } if *cached_cid == active_closure_id && *cached_stamp == scope_stamp => {
                            cell.upgrade()
                        }
                        _ => None,
                    };
                    let rc = if let Some(rc) = rc_opt {
                        rc
                    } else {
                        let Some(populated) = self.populate_scoped_cell_ic(
                            module,
                            op.payload as u32,
                            active_closure_id,
                            scope_stamp,
                        ) else {
                            break;
                        };
                        let IpIcSlot::ScopedCell {
                            ref cell,
                            immutable: false,
                            ..
                        } = populated
                        else {
                            break;
                        };
                        let Some(rc) = cell.upgrade() else {
                            break;
                        };
                        *ic_slot = populated;
                        rc
                    };
                    let stored = {
                        let Ok(mut state) = rc.try_borrow_mut() else {
                            break;
                        };
                        if !state.initialized
                            || state.live_export.is_some()
                            || !matches!(state.label, Label::Public)
                            || !Self::static_register_value(&state.value)
                        {
                            false
                        } else if let Some(sc) = fast_sc {
                            sc.write_into_static(&mut state.value);
                            true
                        } else if let Some(val) =
                            copy_static_value(&self.registers.value[base + src])
                        {
                            state.value = val;
                            true
                        } else {
                            false
                        }
                    };
                    if !stored {
                        break;
                    }
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Call => {
                    let dst = op.dst;
                    let callee_reg = usize::from(op.lhs);
                    let args_start = usize::from(op.rhs);
                    let args_count = op.payload as usize;
                    if usize::from(dst) >= frame_limit || callee_reg >= frame_limit {
                        break;
                    }
                    if exec_ticks >= budget_limit {
                        break;
                    }
                    let mut call_this = None;
                    let (func_idx, callee_closure_id, callee_base_scope_depth, captured_env_len) =
                        match &self.registers.value[base + callee_reg] {
                            Value::BuiltinFunction(_) => {
                                if args_start.saturating_add(args_count) > frame_limit {
                                    break;
                                }
                                let start = base + args_start;
                                let Some(result) = self.quantum_numeric_call(
                                    base + callee_reg,
                                    None,
                                    start..start + args_count,
                                    exec_ticks + 1,
                                ) else {
                                    break;
                                };
                                write_fast_scalar!(usize::from(dst), result);
                                exec_ticks += 1;
                                ip += 1;
                                continue;
                            }
                            _ if call_hooks_enabled && unsampled_calls_remaining == 0 => break,
                            Value::Function(idx) => (*idx, None, cur_scope_depth, 0),
                            Value::Closure(cid) => {
                                let Some(receiver) = self.fast_bare_closure_this(
                                    module,
                                    *cid,
                                    special_closure_meta_mask,
                                ) else {
                                    break;
                                };
                                call_this = receiver;
                                let Some(closure) = self.closures.get(*cid as usize) else {
                                    break;
                                };
                                let env_len = closure.captured_env.len();
                                (closure.function_index, Some(*cid), env_len, env_len)
                            }
                            _ => break,
                        };
                    let Some(meta) = program.fast_call_fn(func_idx) else {
                        break;
                    };
                    if meta.starts_with_sloppy_this {
                        break;
                    }
                    if base_call_depth.saturating_add(fast_frames.len()) >= max_call_depth {
                        break;
                    }
                    if callee_closure_id.is_none() && active_closure_id.is_some() {
                        break;
                    }
                    if callee_base_scope_depth >= max_scope_depth {
                        break;
                    }
                    let scope_clone_frames = if meta.scope_inert_leaf {
                        1u64
                    } else {
                        1u64.saturating_add(captured_env_len as u64)
                            .saturating_add(cur_scope_depth as u64)
                    };
                    let virtual_frame_bytes = MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES.saturating_add(
                        scope_clone_frames.saturating_mul(MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES),
                    );
                    let virtual_stack_bytes =
                        ((fast_frames.len() + 1) as u64).saturating_mul(virtual_frame_bytes);
                    if est_mem.saturating_add(virtual_stack_bytes) > max_base_mem {
                        break;
                    }
                    let copy_count = args_count.min(usize::from(meta.arity));
                    if copy_count > 8
                        || args_start.saturating_add(copy_count) > cur_width.min(frame_limit)
                    {
                        break;
                    }
                    if !all_static_registers(
                        &self.registers.value[base + args_start..base + args_start + copy_count],
                    ) {
                        break;
                    }

                    let next_base = base.saturating_add(cur_width);
                    let callee_width = usize::from(meta.frame_size).min(max_registers);
                    let physical_frame_end = next_base.saturating_add(max_registers);
                    if physical_frame_end > reg_slot_limit {
                        break;
                    }

                    // A parent establishes the closure and per-frame charge.
                    // If its whole subtree crossed an observation boundary, a
                    // descendant can still fit before the same boundary.
                    if meta.repeated_calls
                        && let Some(closure) = callee_closure_id
                        && active_closure_id == Some(closure)
                        && fast_frames.last().is_some_and(|parent| {
                            parent.construct_this.is_none() && parent.super_home_object.is_none()
                        })
                        && static_ic_trusted
                        && call_this.is_none()
                        && !meta.scope_inert_leaf
                        && cur_scope_depth == captured_env_len + 1
                        && args_count == 1
                        && meta.arity == 1
                        && tracked_call_fn_idx == func_idx
                        && Self::static_register_value(
                            &self.registers.value[base + usize::from(dst)],
                        )
                        && let Value::Int(argument) = self.registers.value[base + args_start]
                    {
                        let depth = max_call_depth
                            .saturating_sub(base_call_depth)
                            .min(((max_base_mem - est_mem) / virtual_frame_bytes) as usize)
                            .saturating_sub(fast_frames.len());
                        let request = recursive_call::Call {
                            closure,
                            argument,
                            base: next_base,
                            destination: recursive_call::Destination::Registers {
                                dirty_end: max_reg_written_end,
                            },
                            ticks: callee_stop_tick.saturating_sub(exec_ticks),
                            calls: unsampled_calls_remaining.min(leaf_loop::before_promotion(
                                tracked_call_base.saturating_add(tracked_call_delta),
                                jit_hot_threshold,
                            )),
                            depth,
                            checkpoint: checkpoint_guard.as_ref(),
                            witness: det_witness,
                        };
                        if let Some(batch) =
                            recursive_call::attempt(self, module, program, &ic_table, request)
                        {
                            if call_hooks_enabled {
                                if unsampled_calls_remaining != u64::MAX {
                                    unsampled_calls_remaining -= batch.calls;
                                }
                                unsampled_calls_consumed += batch.calls;
                            }
                            tracked_call_delta += batch.calls;
                            exec_ticks += batch.ticks;
                            extra_exec_ticks += batch.extra_ticks;
                            det_witness = batch.witness;
                            total_writes += batch.writes - 1; // final return below
                            reg_dirty_lowered |= batch.dirty_end < max_reg_written_end;
                            max_reg_written_end = batch.dirty_end;
                            write_int_reg!(usize::from(dst), batch.result);
                            ip += 1;
                            continue;
                        }
                    }

                    // Record JIT function call count (matching Tier-R double promote event).
                    if tracked_call_fn_idx != func_idx {
                        if tracked_call_delta > 0 {
                            *self
                                .jit_function_call_counts
                                .entry(tracked_call_fn_idx)
                                .or_insert(0) += tracked_call_delta;
                        }
                        tracked_call_fn_idx = func_idx;
                        tracked_call_base = self
                            .jit_function_call_counts
                            .get(&func_idx)
                            .copied()
                            .unwrap_or(0);
                        tracked_call_delta = 0;
                    }
                    tracked_call_delta += 1;
                    let total_calls = tracked_call_base.wrapping_add(tracked_call_delta);
                    if total_calls == jit_hot_threshold {
                        self.instructions_executed = exec_ticks + 1;
                        self.estimated_memory_bytes = est_mem;
                        self.emit_tier_promotion_event(func_idx, total_calls);
                        self.emit_tier_promotion_event(func_idx, total_calls);
                        est_mem = self.estimated_memory_bytes;
                    }

                    if physical_frame_end > self.registers.value.len() {
                        self.registers
                            .value
                            .resize(physical_frame_end, Value::Undefined);
                    }
                    if physical_frame_end > self.register_labels.len() {
                        self.register_labels
                            .resize(physical_frame_end, Label::Public);
                    }

                    // Clear callee window and any previously dirty tail above it.
                    let window_end = next_base.saturating_add(callee_width);
                    let clear_end = window_end
                        .max(max_reg_written_end)
                        .min(self.registers.value.len());
                    for slot in &mut self.registers.value[next_base..clear_end] {
                        if !matches!(slot, Value::Undefined) {
                            if Self::static_register_value(slot) {
                                std::mem::forget(std::mem::replace(slot, Value::Undefined));
                            } else {
                                let old_bytes = Self::estimate_value_bytes(slot);
                                est_mem = est_mem.saturating_sub(old_bytes);
                                reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                                *slot = Value::Undefined;
                            }
                        }
                    }
                    if window_end < max_reg_written_end {
                        reg_dirty_lowered = true;
                    }
                    max_reg_written_end = window_end;
                    // +1 seed_epoch for clear_current_register_frame_width.
                    total_writes += 1;

                    // Copy static arguments directly from caller frame to disjoint callee window.
                    if copy_count > 0 {
                        let (caller_regs, callee_regs) =
                            self.registers.value.split_at_mut(next_base);
                        let src_start = base + args_start;
                        for (dst_slot, src_slot) in callee_regs[..copy_count]
                            .iter_mut()
                            .zip(&caller_regs[src_start..src_start + copy_count])
                        {
                            if let Some(sc) = FastScalar::from_value(src_slot) {
                                sc.write_into_static(dst_slot);
                            } else if let Some(val) = copy_static_value(src_slot) {
                                std::mem::forget(std::mem::replace(dst_slot, val));
                            }
                        }
                    }
                    total_writes += copy_count as u64;
                    if call_hooks_enabled {
                        if unsampled_calls_remaining != u64::MAX {
                            unsampled_calls_remaining -= 1;
                        }
                        unsampled_calls_consumed += 1;
                    }

                    fast_frames.push(FastFrame {
                        return_ip: ip + 1,
                        return_reg: dst,
                        caller_base: base,
                        caller_width: cur_width,
                        caller_frame_limit: frame_limit,
                        caller_closure_id: active_closure_id,
                        caller_scope_depth: cur_scope_depth,
                        func_idx,
                        closure_id: callee_closure_id,
                        scope_inert_leaf: meta.scope_inert_leaf,
                        this_object: call_this,
                        new_target: None,
                        construct_this: None,
                        super_home_object: None,
                    });
                    base = next_base;
                    cur_width = callee_width;
                    frame_limit = callee_width;
                    active_closure_id = callee_closure_id;
                    cur_scope_depth = if meta.scope_inert_leaf {
                        callee_base_scope_depth
                    } else {
                        callee_base_scope_depth.saturating_add(1)
                    };
                    exec_ticks += 1;
                    ip = meta.entry as usize;
                }
                Op::Construct => {
                    if (call_hooks_enabled && unsampled_calls_remaining == 0)
                        || (allocation_hooks_enabled && unsampled_allocs_remaining == 0)
                    {
                        break;
                    }
                    let dst = op.dst;
                    let callee_reg = usize::from(op.lhs);
                    let args_start = usize::from(op.rhs);
                    let args_count = op.payload as usize;
                    if usize::from(dst) >= frame_limit
                        || callee_reg >= frame_limit
                        || !heap_alloc_allowed
                        || self.profiling_data.is_some()
                        || exec_ticks >= budget_limit
                    {
                        break;
                    }
                    if self.heap.value.live_len() >= max_heap_objects
                        || (gc_safe_at_depth
                            && (self.heap.value.live_len() >= gc_trigger_objects
                                || est_mem >= gc_trigger_bytes))
                    {
                        break;
                    }
                    let (
                        func_idx,
                        callee_closure_id,
                        callee_val,
                        callee_base_scope_depth,
                        captured_env_len,
                    ) = match &self.registers.value[base + callee_reg] {
                        Value::Function(idx) => {
                            (*idx, None, Value::Function(*idx), cur_scope_depth, 0)
                        }
                        Value::Closure(cid) => {
                            if special_closure_meta_mask != 0
                                && self.closure_has_special_call_meta(
                                    module,
                                    *cid,
                                    special_closure_meta_mask,
                                )
                            {
                                break;
                            }
                            let Some(closure) = self.closures.get(*cid as usize) else {
                                break;
                            };
                            let env_len = closure.captured_env.len();
                            (
                                closure.function_index,
                                Some(*cid),
                                Value::Closure(*cid),
                                env_len,
                                env_len,
                            )
                        }
                        _ => break,
                    };
                    let Some(meta) = program.fast_call_fn(func_idx) else {
                        break;
                    };
                    if base_call_depth.saturating_add(fast_frames.len()) >= max_call_depth {
                        break;
                    }
                    if callee_closure_id.is_none() && active_closure_id.is_some() {
                        break;
                    }
                    if callee_base_scope_depth >= max_scope_depth {
                        break;
                    }
                    let copy_count = args_count.min(usize::from(meta.arity));
                    if copy_count > 8
                        || args_start.saturating_add(copy_count) > cur_width.min(frame_limit)
                    {
                        break;
                    }
                    if !all_static_registers(
                        &self.registers.value[base + args_start..base + args_start + copy_count],
                    ) {
                        break;
                    }
                    let next_base = base.saturating_add(cur_width);
                    let callee_width = usize::from(meta.frame_size).min(max_registers);
                    let physical_frame_end = next_base.saturating_add(max_registers);
                    if physical_frame_end > reg_slot_limit {
                        break;
                    }
                    let Ok(id_u32) = u32::try_from(self.heap.value.len()) else {
                        break;
                    };

                    // Resolve verified plain base constructor prototype via per-IP IC.
                    let ic_slot = &mut ic_table.slots[ip];
                    let hit_proto =
                        match ic_slot {
                            IpIcSlot::ConstructSite(site)
                                if site.closure_id == callee_closure_id
                                    && site.func_idx == func_idx
                                    && self.heap.value.slot_shape_id(site.prototype.0 as usize)
                                        == Some(site.proto_shape_id) =>
                            {
                                let backing_ok =
                                    match (site.backing_id, site.backing_proto_slot) {
                                        (Some(bid), Some(pslot)) => {
                                            self.heap.value.slot_shape_id(bid.0 as usize)
                                                == Some(site.backing_shape_id)
                                                && self.heap.value.get(bid.0 as usize).and_then(
                                                    |b| b.properties.get_ordinary_slot(pslot),
                                                ) == Some(&Value::Object(site.prototype))
                                        }
                                        (Some(bid), None) => {
                                            self.heap.value.slot_shape_id(bid.0 as usize)
                                                == Some(site.backing_shape_id)
                                        }
                                        (None, _) => !self
                                            .function_prototypes
                                            .contains_key(&site.own_prop_key),
                                    };
                                backing_ok.then_some((site.prototype, site.instance_shape_id))
                            }
                            _ => None,
                        };
                    let (prototype, instance_shape_id) = if let Some(pair) = hit_proto {
                        pair
                    } else {
                        let Some(populated) = self.populate_construct_ic(
                            module,
                            &callee_val,
                            callee_closure_id,
                            func_idx,
                        ) else {
                            break;
                        };
                        let IpIcSlot::ConstructSite(ref site) = populated else {
                            break;
                        };
                        let pair = (site.prototype, site.instance_shape_id);
                        *ic_slot = populated;
                        pair
                    };

                    let obj_bytes = MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES;
                    let scope_clone_frames = if meta.scope_inert_leaf {
                        1u64
                    } else {
                        1u64.saturating_add(captured_env_len as u64)
                            .saturating_add(cur_scope_depth as u64)
                    };
                    let virtual_stack_bytes = ((fast_frames.len() + 1) as u64).saturating_mul(
                        MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES.saturating_add(
                            scope_clone_frames
                                .saturating_mul(MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES),
                        ),
                    );
                    if est_mem
                        .saturating_add(obj_bytes)
                        .saturating_add(virtual_stack_bytes)
                        > max_base_mem
                    {
                        break;
                    }

                    self.heap.value.push_plain_empty(
                        Some(prototype),
                        Some(func_idx),
                        false,
                        instance_shape_id,
                    );
                    est_mem = est_mem.saturating_add(obj_bytes);
                    if call_hooks_enabled {
                        if unsampled_calls_remaining != u64::MAX {
                            unsampled_calls_remaining -= 1;
                        }
                        unsampled_calls_consumed += 1;
                    }
                    if allocation_hooks_enabled {
                        if unsampled_allocs_remaining != u64::MAX {
                            unsampled_allocs_remaining -= 1;
                        }
                        unsampled_allocs_consumed += 1;
                    }
                    let this_id = ObjectId(id_u32);
                    // Tier-R Construct performs 2 mutate_heap calls:
                    // alloc_object_with_prototype (+1) + setting constructor_function (+1).
                    total_writes += 2;

                    if physical_frame_end > self.registers.value.len() {
                        self.registers
                            .value
                            .resize(physical_frame_end, Value::Undefined);
                    }
                    if physical_frame_end > self.register_labels.len() {
                        self.register_labels
                            .resize(physical_frame_end, Label::Public);
                    }

                    let window_end = next_base.saturating_add(callee_width);
                    let clear_end = window_end
                        .max(max_reg_written_end)
                        .min(self.registers.value.len());
                    for slot in &mut self.registers.value[next_base..clear_end] {
                        if !matches!(slot, Value::Undefined) {
                            if Self::static_register_value(slot) {
                                std::mem::forget(std::mem::replace(slot, Value::Undefined));
                            } else {
                                let old_bytes = Self::estimate_value_bytes(slot);
                                est_mem = est_mem.saturating_sub(old_bytes);
                                reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                                *slot = Value::Undefined;
                            }
                        }
                    }
                    if window_end < max_reg_written_end {
                        reg_dirty_lowered = true;
                    }
                    max_reg_written_end = window_end;
                    total_writes += 1;

                    if copy_count > 0 {
                        let (caller_regs, callee_regs) =
                            self.registers.value.split_at_mut(next_base);
                        let src_start = base + args_start;
                        for (dst_slot, src_slot) in callee_regs[..copy_count]
                            .iter_mut()
                            .zip(&caller_regs[src_start..src_start + copy_count])
                        {
                            if let Some(sc) = FastScalar::from_value(src_slot) {
                                sc.write_into_static(dst_slot);
                            } else if let Some(val) = copy_static_value(src_slot) {
                                std::mem::forget(std::mem::replace(dst_slot, val));
                            }
                        }
                    }
                    total_writes += copy_count as u64;

                    fast_frames.push(FastFrame {
                        return_ip: ip + 1,
                        return_reg: dst,
                        caller_base: base,
                        caller_width: cur_width,
                        caller_frame_limit: frame_limit,
                        caller_closure_id: active_closure_id,
                        caller_scope_depth: cur_scope_depth,
                        func_idx,
                        closure_id: callee_closure_id,
                        scope_inert_leaf: meta.scope_inert_leaf,
                        this_object: Some(this_id),
                        new_target: Some((callee_closure_id, func_idx)),
                        construct_this: Some(this_id),
                        super_home_object: None,
                    });
                    base = next_base;
                    cur_width = callee_width;
                    frame_limit = callee_width;
                    active_closure_id = callee_closure_id;
                    cur_scope_depth = if meta.scope_inert_leaf {
                        callee_base_scope_depth
                    } else {
                        callee_base_scope_depth.saturating_add(1)
                    };
                    exec_ticks += 1;
                    ip = meta.entry as usize;
                }
                Op::LoadThis => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    // A nested bare call has its own undefined this. Only
                    // the outer activation can use the loop entry receiver.
                    match fast_frames.last().map(|frame| frame.this_object) {
                        Some(None) => {
                            write_static_variant!(dst, Value::Undefined, FastScalar::Undefined)
                        }
                        Some(Some(oid)) => write_object_reg!(dst, oid),
                        None => {
                            let Some(oid) = outer_receiver else { break };
                            write_object_reg!(dst, oid);
                        }
                    }
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::SloppyThisPrologue => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    // ES2020 9.2.1.2 OrdinaryCallBindThis: when `this` is already
                    // an object (`Op::Construct` or `Op::CallMethod`), `sloppy_this_value`
                    // returns `Value::Object(oid)` unchanged with zero side effects.
                    // When `this` is `None`/`Undefined` (or at top-level), bail to
                    // Tier-R so `globalThis` resolution and frame mutation run canonically.
                    let Some(oid) = fast_frames.last().and_then(|frame| frame.this_object) else {
                        break;
                    };
                    write_object_reg!(dst, oid);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadNewTarget => {
                    let dst = usize::from(op.dst);
                    if dst >= frame_limit {
                        break;
                    }
                    let Some(frame) = fast_frames.last() else {
                        break;
                    };
                    let nt_sc = match frame.new_target {
                        Some((Some(cid), _)) => FastScalar::Closure(cid),
                        Some((None, fidx)) => FastScalar::Function(fidx),
                        None => FastScalar::Undefined,
                    };
                    write_fast_scalar!(dst, nt_sc);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Return | Op::ReturnUndefined => {
                    if fast_frames.is_empty() {
                        break;
                    }
                    let is_undef = op.opcode == Op::ReturnUndefined;
                    let val_reg = usize::from(op.lhs);
                    if !is_undef && val_reg >= frame_limit {
                        break;
                    }
                    let fast_scalar = if is_undef {
                        Some(FastScalar::Undefined)
                    } else {
                        FastScalar::from_value(&self.registers.value[base + val_reg])
                    };
                    if let Some(raw_sc) = fast_scalar {
                        let frame = fast_frames.pop().expect("fast_frames checked non-empty");
                        let ret_sc = match frame.construct_this {
                            Some(this_id) if !raw_sc.is_object_like() => {
                                FastScalar::Object(this_id)
                            }
                            _ => raw_sc,
                        };
                        base = frame.caller_base;
                        cur_width = frame.caller_width;
                        frame_limit = frame.caller_frame_limit;
                        active_closure_id = frame.caller_closure_id;
                        cur_scope_depth = frame.caller_scope_depth;
                        write_fast_scalar!(usize::from(frame.return_reg), ret_sc);
                        exec_ticks += 1;
                        ip = frame.return_ip;
                        if fast_frames.is_empty() {
                            if exec_ticks >= next_checkpoint_tick
                                && let Some(guard) = checkpoint_guard.as_ref()
                            {
                                if guard.is_cancel_pending() {
                                    break;
                                }
                                next_checkpoint_tick = ((exec_ticks / checkpoint_density) + 1)
                                    .saturating_mul(checkpoint_density);
                                callee_effective_stop = callee_stop_tick.min(next_checkpoint_tick);
                            }
                            if exec_ticks >= header_stop_tick {
                                break;
                            }
                        }
                        continue;
                    }
                    let Some(raw_ret_val) = copy_fast_value(&self.registers.value[base + val_reg])
                    else {
                        break;
                    };
                    let frame = *fast_frames.last().expect("fast_frames checked non-empty");
                    let ret_val = match frame.construct_this {
                        Some(this_id) if !raw_ret_val.is_object_like() => Value::Object(this_id),
                        _ => raw_ret_val,
                    };
                    let caller_phys = frame.caller_base + usize::from(frame.return_reg);
                    if !Self::static_register_value(&ret_val) {
                        let old_bytes =
                            Self::estimate_value_bytes(&self.registers.value[caller_phys]);
                        let new_bytes = Self::estimate_value_bytes(&ret_val);
                        let next_mem = est_mem.saturating_sub(old_bytes).saturating_add(new_bytes);
                        if next_mem > max_base_mem {
                            break;
                        }
                    }
                    let frame = fast_frames.pop().expect("fast_frames checked non-empty");
                    base = frame.caller_base;
                    cur_width = frame.caller_width;
                    frame_limit = frame.caller_frame_limit;
                    active_closure_id = frame.caller_closure_id;
                    cur_scope_depth = frame.caller_scope_depth;
                    let wrote = write_any_reg!(usize::from(frame.return_reg), ret_val);
                    debug_assert!(
                        wrote,
                        "return OOM was preflighted before popping fast frame"
                    );
                    exec_ticks += 1;
                    ip = frame.return_ip;
                    if fast_frames.is_empty() {
                        if exec_ticks >= next_checkpoint_tick
                            && let Some(guard) = checkpoint_guard.as_ref()
                        {
                            if guard.is_cancel_pending() {
                                break;
                            }
                            next_checkpoint_tick = ((exec_ticks / checkpoint_density) + 1)
                                .saturating_mul(checkpoint_density);
                            callee_effective_stop = callee_stop_tick.min(next_checkpoint_tick);
                        }
                        if exec_ticks >= header_stop_tick {
                            break;
                        }
                    }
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
                        break;
                    }
                    // Commit the read's evidence only after its register write.
                    // A string result may exceed the memory budget even when
                    // the receiver/key lookup and inline cache were valid.
                    let mut read_witness = det_witness;
                    let receiver = &self.registers.value[base + obj_reg];
                    if !matches!(receiver, Value::Str(_)) {
                        let static_key = if is_static {
                            let Some(s) = module.constant_pool.get(op.payload as usize) else {
                                break;
                            };
                            Some(s)
                        } else {
                            None
                        };
                        let key_str_opt = match static_key {
                            Some(s) => Some(s),
                            None => match &self.registers.value[base + key_reg] {
                                Value::Str(s) => Some(s),
                                _ => None,
                            },
                        };
                        let oid = match receiver {
                            Value::Object(oid) => *oid,
                            Value::Function(_) | Value::Closure(_) => {
                                let Some(owner) = key_str_opt.and_then(|key| {
                                    self.fast_function_read_owner(module, receiver, key)
                                }) else {
                                    break;
                                };
                                owner
                            }
                            _ => break,
                        };
                        if let Some(key_str) = key_str_opt {
                            let ic_slot = &mut ic_table.slots[ip];
                            let obj_and_shape = self.heap.value.get_with_shape(oid.0 as usize);
                            let closure_meta = &self.closure_method_metadata;
                            let fast_val = match ic_slot {
                                IpIcSlot::PropRead {
                                    shape_id,
                                    key,
                                    slot,
                                    last_obj_id,
                                    witness,
                                } if (is_static && static_ic_trusted) || key == key_str => {
                                    if let Some((cur_shape, o)) = obj_and_shape
                                        && cur_shape == *shape_id
                                    {
                                        if let Some(tv) =
                                            o.properties.get_ordinary_slot_tagged(*slot as usize)
                                            && let Some(smi) = tv.as_smi()
                                        {
                                            write_int_reg!(dst, i64::from(smi));
                                            if witness_mode != WitnessMode::BoundaryOnly {
                                                if *last_obj_id == oid {
                                                    witness.fold_into_mode(
                                                        witness_mode,
                                                        &mut det_witness,
                                                    );
                                                } else if let Some(k) = key.as_str() {
                                                    fold_own_string_property_found_mode(
                                                        witness_mode,
                                                        &mut det_witness,
                                                        k,
                                                        oid,
                                                    );
                                                }
                                            }
                                            exec_ticks += 1;
                                            ip += 1;
                                            continue;
                                        }
                                        if let Some(v) =
                                            o.properties.get_ordinary_slot_value(*slot as usize)
                                        {
                                            if write_public_prop_scalar_from_ref!(
                                                dst,
                                                &v,
                                                closure_meta
                                            ) {
                                                if witness_mode != WitnessMode::BoundaryOnly {
                                                    if *last_obj_id == oid {
                                                        witness.fold_into_mode(
                                                            witness_mode,
                                                            &mut det_witness,
                                                        );
                                                    } else if let Some(k) = key.as_str() {
                                                        fold_own_string_property_found_mode(
                                                            witness_mode,
                                                            &mut det_witness,
                                                            k,
                                                            oid,
                                                        );
                                                    }
                                                }
                                                exec_ticks += 1;
                                                ip += 1;
                                                continue;
                                            }
                                            if let Some(val) =
                                                copy_public_prop_value(&v, closure_meta)
                                            {
                                                if witness_mode != WitnessMode::BoundaryOnly {
                                                    if *last_obj_id == oid {
                                                        witness.fold_into_mode(
                                                            witness_mode,
                                                            &mut read_witness,
                                                        );
                                                    } else if let Some(k) = key.as_str() {
                                                        fold_own_string_property_found_mode(
                                                            witness_mode,
                                                            &mut read_witness,
                                                            k,
                                                            oid,
                                                        );
                                                    }
                                                }
                                                Some(val)
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                }
                                IpIcSlot::PolyPropRead(entries) => {
                                    if let Some((s, o)) = obj_and_shape
                                        && let Some(entry) = entries.iter().find(|e| {
                                            e.shape_id == s
                                                && ((is_static && static_ic_trusted)
                                                    || &e.key == key_str)
                                        })
                                    {
                                        if let Some(tv) =
                                            o.properties.get_ordinary_slot_tagged(entry.slot)
                                            && let Some(smi) = tv.as_smi()
                                        {
                                            write_int_reg!(dst, i64::from(smi));
                                            if witness_mode != WitnessMode::BoundaryOnly
                                                && let Some(k) = entry.key.as_str()
                                            {
                                                fold_own_string_property_found_mode(
                                                    witness_mode,
                                                    &mut det_witness,
                                                    k,
                                                    oid,
                                                );
                                            }
                                            exec_ticks += 1;
                                            ip += 1;
                                            continue;
                                        }
                                        if let Some(v) =
                                            o.properties.get_ordinary_slot_value(entry.slot)
                                        {
                                            if write_public_prop_scalar_from_ref!(
                                                dst,
                                                &v,
                                                closure_meta
                                            ) {
                                                if witness_mode != WitnessMode::BoundaryOnly
                                                    && let Some(k) = entry.key.as_str()
                                                {
                                                    fold_own_string_property_found_mode(
                                                        witness_mode,
                                                        &mut det_witness,
                                                        k,
                                                        oid,
                                                    );
                                                }
                                                exec_ticks += 1;
                                                ip += 1;
                                                continue;
                                            }
                                            if let Some(val) =
                                                copy_public_prop_value(&v, closure_meta)
                                            {
                                                if witness_mode != WitnessMode::BoundaryOnly
                                                    && let Some(k) = entry.key.as_str()
                                                {
                                                    fold_own_string_property_found_mode(
                                                        witness_mode,
                                                        &mut read_witness,
                                                        k,
                                                        oid,
                                                    );
                                                }
                                                Some(val)
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                }
                                IpIcSlot::ProtoMethod(pm) if pm.key == *key_str => {
                                    let ProtoMethodIc {
                                        receiver_shape_id,
                                        receiver_proto,
                                        proto_id,
                                        proto_shape_id,
                                        proto_slot,
                                        last_obj_id,
                                        key,
                                        value,
                                        witness,
                                    } = pm.as_ref();
                                    let proto_obj = match obj_and_shape {
                                        Some((cur_shape, obj))
                                            if cur_shape == *receiver_shape_id
                                                && !obj.is_null_prototype
                                                && obj.prototype == *receiver_proto
                                                && (receiver_proto.is_some()
                                                    || obj.brand().is_none()) =>
                                        {
                                            match proto_id {
                                                Some(pid) => {
                                                    if (receiver_proto.is_some()
                                                        || (if obj.is_array {
                                                            array_proto_id
                                                        } else {
                                                            object_proto_id
                                                        }) == Some(*pid))
                                                        && let Some((p_shape, p_obj)) = self
                                                            .heap
                                                            .value
                                                            .get_with_shape(pid.0 as usize)
                                                        && p_shape == *proto_shape_id
                                                    {
                                                        Some(Some(p_obj))
                                                    } else {
                                                        None
                                                    }
                                                }
                                                None => (obj.is_array && array_proto_id.is_none())
                                                    .then_some(None),
                                            }
                                        }
                                        _ => None,
                                    };
                                    if let Some(proto_obj_opt) = proto_obj {
                                        // Zero-clone fast path for BuiltinFunction methods
                                        // (`arr.push`, `arr.pop`, `arr.shift`, `re.test`, ...).
                                        let builtin_hit = if let (Some(p_obj), Some(slot)) =
                                            (proto_obj_opt, *proto_slot)
                                        {
                                            match p_obj.properties.get_ordinary_slot(slot) {
                                                Some(Value::BuiltinFunction(b))
                                                    if b.bound_object.is_none() =>
                                                {
                                                    let same_builtin = matches!(
                                                        &self.registers.value[base + dst],
                                                        Value::BuiltinFunction(cur)
                                                            if cur.kind == b.kind
                                                                && cur.bound_object == b.bound_object
                                                                && cur.iterator_handle == b.iterator_handle
                                                                && ((cur.module_specifier.is_empty()
                                                                    && b.module_specifier.is_empty())
                                                                    || cur.module_specifier
                                                                        == b.module_specifier)
                                                    );
                                                    Some(if same_builtin {
                                                        None
                                                    } else {
                                                        Some(b.clone())
                                                    })
                                                }
                                                _ => None,
                                            }
                                        } else if let Value::BuiltinFunction(b) = value {
                                            let same_builtin = matches!(
                                                &self.registers.value[base + dst],
                                                Value::BuiltinFunction(cur)
                                                    if cur.kind == b.kind
                                                        && cur.bound_object == b.bound_object
                                                        && cur.iterator_handle == b.iterator_handle
                                                        && ((cur.module_specifier.is_empty()
                                                            && b.module_specifier.is_empty())
                                                            || cur.module_specifier
                                                                == b.module_specifier)
                                            );
                                            Some(if same_builtin { None } else { Some(b.clone()) })
                                        } else {
                                            None
                                        };
                                        if let Some(opt_new_b) = builtin_hit {
                                            if witness_mode != WitnessMode::BoundaryOnly {
                                                if let Some(w) = witness
                                                    && (proto_id.is_some() || *last_obj_id == oid)
                                                {
                                                    w.fold_into_mode(
                                                        witness_mode,
                                                        &mut read_witness,
                                                    );
                                                } else if let Some(k) = key.as_str() {
                                                    fold_string_property_found_at_depth_mode(
                                                        witness_mode,
                                                        &mut read_witness,
                                                        k,
                                                        oid,
                                                        1,
                                                    );
                                                }
                                            }
                                            if let Some(new_b) = opt_new_b {
                                                let phys = base + dst;
                                                let Some((old_bytes, new_bytes)) = self
                                                    .replace_builtin_register(
                                                        phys,
                                                        new_b,
                                                        est_mem,
                                                        max_base_mem,
                                                    )
                                                else {
                                                    break;
                                                };
                                                est_mem = est_mem
                                                    .saturating_sub(old_bytes)
                                                    .saturating_add(new_bytes);
                                                reg_bytes_released =
                                                    reg_bytes_released.saturating_add(old_bytes);
                                                reg_bytes_added =
                                                    reg_bytes_added.saturating_add(new_bytes);
                                            }
                                            total_writes += 1;
                                            let phys_end = base + dst + 1;
                                            if phys_end > max_reg_written_end {
                                                max_reg_written_end = phys_end;
                                            }
                                            det_witness = read_witness;
                                            exec_ticks += 1;
                                            ip += 1;
                                            continue;
                                        }
                                        let resolved = if let (Some(p_obj), Some(slot)) =
                                            (proto_obj_opt, *proto_slot)
                                        {
                                            p_obj.properties.get_ordinary_slot(slot).and_then(|v| {
                                                match v {
                                                    Value::BuiltinFunction(b) => {
                                                        b.bound_object.is_none().then(|| v.clone())
                                                    }
                                                    Value::Closure(cid) => closure_meta
                                                        .get(cid)
                                                        .is_none_or(|meta| {
                                                            matches!(
                                                                meta.definition_label,
                                                                Label::Public
                                                            )
                                                        })
                                                        .then(|| v.clone()),
                                                    other => copy_fast_value(other),
                                                }
                                            })
                                        } else {
                                            Some(value.clone())
                                        };
                                        if let Some(resolved_val) = resolved {
                                            if witness_mode != WitnessMode::BoundaryOnly {
                                                if let Some(w) = witness
                                                    && (proto_id.is_some() || *last_obj_id == oid)
                                                {
                                                    w.fold_into_mode(
                                                        witness_mode,
                                                        &mut read_witness,
                                                    );
                                                } else if let Some(k) = key.as_str() {
                                                    fold_string_property_found_at_depth_mode(
                                                        witness_mode,
                                                        &mut read_witness,
                                                        k,
                                                        oid,
                                                        1,
                                                    );
                                                }
                                            }
                                            Some(resolved_val)
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            };
                            let val = if let Some(val) = fast_val {
                                val
                            } else {
                                // The destination can alias the dynamic key register. A cache
                                // hit commits its write and continues above. On a miss the
                                // register is still intact, so borrow it afresh only here.
                                let key_owned = match static_key {
                                    Some(key) => key.clone(),
                                    None => match &self.registers.value[base + key_reg] {
                                        Value::Str(key) => key.clone(),
                                        _ => break,
                                    },
                                };
                                let Some(val) = self.fast_get_prop_ic_miss(
                                    ic_slot,
                                    oid,
                                    key_owned,
                                    &mut read_witness,
                                ) else {
                                    break;
                                };
                                val
                            };
                            if !write_any_reg!(dst, val) {
                                break;
                            }
                            exec_ticks += 1;
                            ip += 1;
                        } else if !is_static
                            && let Some(idx) =
                                numeric_array_index(&self.registers.value[base + key_reg])
                        {
                            if let Some((shape_id, obj)) =
                                self.heap.value.get_with_shape(oid.0 as usize)
                                && shape_id != SHAPE_ID_UNVERIFIED
                                && (if let Some(tv) = obj.properties.get_index_tagged(idx)
                                    && let Some(smi) = tv.as_smi()
                                {
                                    write_int_reg!(dst, i64::from(smi));
                                    true
                                } else if let Some(v_owned) = obj.properties.get_index_value(idx) {
                                    write_public_prop_scalar_from_ref!(
                                        dst,
                                        &v_owned,
                                        &self.closure_method_metadata
                                    )
                                } else {
                                    false
                                })
                            {
                                let ic_slot = &mut ic_table.slots[ip];
                                match ic_slot {
                                    IpIcSlot::IndexRead {
                                        last_obj_id,
                                        last_index,
                                        prev_miss_obj_id,
                                        prev_miss_index,
                                        witness,
                                    } => {
                                        if witness_mode != WitnessMode::BoundaryOnly {
                                            if *last_obj_id == oid && *last_index == idx {
                                                witness
                                                    .fold_into_mode(witness_mode, &mut det_witness);
                                            } else if *prev_miss_obj_id == oid
                                                && *prev_miss_index == idx
                                            {
                                                *last_obj_id = oid;
                                                *last_index = idx;
                                                *witness = PropertyWitnessWords::for_own_index_mode(
                                                    witness_mode,
                                                    idx,
                                                    oid,
                                                );
                                                witness
                                                    .fold_into_mode(witness_mode, &mut det_witness);
                                            } else {
                                                *prev_miss_obj_id = oid;
                                                *prev_miss_index = idx;
                                                fold_own_index_property_found_mode(
                                                    witness_mode,
                                                    &mut det_witness,
                                                    idx,
                                                    oid,
                                                );
                                            }
                                        }
                                    }
                                    IpIcSlot::Empty => {
                                        if witness_mode != WitnessMode::BoundaryOnly {
                                            let witness = PropertyWitnessWords::for_own_index_mode(
                                                witness_mode,
                                                idx,
                                                oid,
                                            );
                                            witness.fold_into_mode(witness_mode, &mut det_witness);
                                            *ic_slot = IpIcSlot::IndexRead {
                                                last_obj_id: oid,
                                                last_index: idx,
                                                prev_miss_obj_id: oid,
                                                prev_miss_index: idx,
                                                witness,
                                            };
                                        }
                                    }
                                    _ => {
                                        fold_own_index_property_found_mode(
                                            witness_mode,
                                            &mut det_witness,
                                            idx,
                                            oid,
                                        );
                                    }
                                }
                                exec_ticks += 1;
                                ip += 1;
                                continue;
                            }
                            let Some(val) = self.fast_get_index_value_cold(oid, idx) else {
                                break;
                            };
                            if !write_any_reg!(dst, val) {
                                break;
                            }
                            fold_own_index_property_found_mode(
                                witness_mode,
                                &mut read_witness,
                                idx,
                                oid,
                            );
                            exec_ticks += 1;
                            ip += 1;
                        } else {
                            break;
                        }
                    } else {
                        // Primitive strings own their in-range UTF-16 indices
                        // and length. Like Tier R, these reads have no heap
                        // owner and add no prototype-resolution witness.
                        let key_js = if is_static {
                            let Some(s) = module.constant_pool.get(op.payload as usize) else {
                                break;
                            };
                            Some(s)
                        } else if let Value::Str(s) = &self.registers.value[base + key_reg] {
                            Some(s)
                        } else {
                            None
                        };
                        let Value::Str(string) = &self.registers.value[base + obj_reg] else {
                            break;
                        };
                        let key_text = key_js.and_then(JsString::as_str);
                        if key_text == Some("length") {
                            let len = string.utf16_len() as i64;
                            write_int_reg!(dst, len);
                            exec_ticks += 1;
                            ip += 1;
                        } else if let Some(index) = match key_js {
                            Some(_) => key_text.and_then(Self::canonical_array_index_key),
                            None => numeric_array_index(&self.registers.value[base + key_reg]),
                        } {
                            // An absent index can invoke an inherited getter.
                            // Materialize the unit before replacing a key or
                            // receiver register aliased by the destination.
                            let Some(unit) = string.code_unit_at(index as usize) else {
                                break;
                            };
                            if !write_str_reg!(dst, JsString::from_code_units(&[unit])) {
                                break;
                            }
                            exec_ticks += 1;
                            ip += 1;
                        } else {
                            let Some(key_js) = key_js else { break };
                            let ic_slot = &mut ic_table.slots[ip];
                            let hit_val = match ic_slot {
                                IpIcSlot::StringProtoMethod(spm)
                                    if spm.key == *key_js && spm.proto_id == string_proto_id =>
                                {
                                    if let Some(id) = spm.proto_id {
                                        let Some(value) =
                                            self.materialized_string_method(id, key_js)
                                        else {
                                            break;
                                        };
                                        if let Some(w) = &spm.witness {
                                            w.fold_into_mode(witness_mode, &mut read_witness);
                                        }
                                        Some(value)
                                    } else if let Value::BuiltinFunction(b) = &spm.value {
                                        if !write_builtin_reg_ref!(dst, b) {
                                            break;
                                        }
                                        det_witness = read_witness;
                                        exec_ticks += 1;
                                        ip += 1;
                                        continue;
                                    } else {
                                        Some(spm.value.clone())
                                    }
                                }
                                _ => None,
                            };
                            let val = if let Some(val) = hit_val {
                                val
                            } else {
                                let key_owned = key_js.clone();
                                let Some(val) =
                                    self.populate_string_proto_method_ic(ic_slot, &key_owned)
                                else {
                                    break;
                                };
                                if let IpIcSlot::StringProtoMethod(ref spm) = *ic_slot
                                    && let Some(ref w) = spm.witness
                                {
                                    w.fold_into_mode(witness_mode, &mut read_witness);
                                }
                                val
                            };
                            if !write_any_reg!(dst, val) {
                                break;
                            }
                            exec_ticks += 1;
                            ip += 1;
                        }
                    }
                    det_witness = read_witness;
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
                    {
                        break;
                    }
                    let Value::Object(oid) = self.registers.value[base + obj_reg] else {
                        break;
                    };
                    let static_key = if is_static {
                        let Some(s) = module.constant_pool.get(op.payload as usize) else {
                            break;
                        };
                        Some(s)
                    } else {
                        None
                    };
                    let key_str_opt = match static_key {
                        Some(s) => Some(s),
                        None => match &self.registers.value[base + key_reg] {
                            Value::Str(s) => Some(s),
                            _ => None,
                        },
                    };
                    if let Some(key_str) = key_str_opt {
                        // NewArray owns length immediately. Its first zero
                        // store materializes one slot. The ordinary receiver
                        // path charges selection, three mutation admissions,
                        // descriptor integrity and a post-conversion admission.
                        // No truncation, conversion hook or ancestor is visible.
                        if is_static
                            && key_str.as_str() == Some("length")
                            && matches!(self.registers.value[base + val_reg], Value::Int(0))
                            && empty_array_shape_id != SHAPE_ID_UNVERIFIED
                            && dense_array_shape_id != SHAPE_ID_UNVERIFIED
                            && Some(oid) != array_proto_id
                            && let Some((id, obj)) = self.heap.value.get_with_shape(oid.0 as usize)
                            && id == empty_array_shape_id
                            && obj.is_array
                            && obj.cached_dense_length == Some(0)
                            && obj.properties.is_plain_empty()
                            && obj.rare.is_none()
                            && obj.extensible()
                            && !obj.is_frozen
                            && obj.prototype.is_none()
                            && !obj.is_null_prototype
                            && obj.constructor_function.is_none()
                        {
                            let bytes = std::mem::size_of::<TaggedVal>() as u64;
                            if self.native_work_cancelled(6)
                                || exec_ticks.saturating_add(7)
                                    > budget_limit.min(next_checkpoint_tick)
                                || est_mem.saturating_add(bytes) > max_base_mem
                            {
                                break;
                            }
                            let Some(added) = self.heap.value.json_finalize_plain_array_len(
                                oid.0 as usize,
                                0,
                                self.shape_table.descriptor(dense_array_shape_id).cloned(),
                                dense_array_shape_id,
                            ) else {
                                break;
                            };
                            debug_assert_eq!(added, bytes);
                            est_mem = est_mem.saturating_add(added);
                            note_remembered!(oid);
                            // Direct mutation label, four admissions, one
                            // physical heap write. Only one guest dispatch.
                            total_writes += 6;
                            exec_ticks += 7;
                            extra_exec_ticks += 6;
                            ip += 1;
                            continue;
                        }
                        let ic_slot = &mut ic_table.slots[ip];
                        enum PropStoreFastHit {
                            Write(usize),
                            Miss,
                        }
                        let hit = match ic_slot {
                            IpIcSlot::PropWrite {
                                shape_id,
                                key,
                                slot,
                            } if (is_static && static_ic_trusted) || key == key_str => {
                                match self.heap.value.overwrite_plain_ordinary_slot_with_shape(
                                    oid.0 as usize,
                                    *shape_id,
                                    *slot,
                                    &self.registers.value[base + val_reg],
                                ) {
                                    Some(true) => {
                                        note_remembered!(oid);
                                        // Tier-R calls `join_object_mutation_label` (+1) and
                                        // `set_object_runtime_property_ref` -> `mutate_heap` (+1).
                                        total_writes += 2;
                                        // Plain own-property SetProperty = 1 dispatch + 4 observation ticks.
                                        exec_ticks += 5;
                                        extra_exec_ticks += 4;
                                        ip += 1;
                                        continue;
                                    }
                                    Some(false) => PropStoreFastHit::Write(*slot),
                                    None => PropStoreFastHit::Miss,
                                }
                            }
                            IpIcSlot::PropAdd {
                                from_shape_id,
                                receiver_proto,
                                proto_shape_id,
                                object_proto_id: cached_obj_proto_id,
                                object_proto_shape_id,
                                key,
                                entry_base_bytes,
                                steps,
                                to_shape_id,
                                to_slot,
                            } if key_str.as_str() == Some(key.as_str()) => {
                                let chain_ok =
                                    self.heap.value.get_with_shape(oid.0 as usize).is_some_and(
                                        |(cur_shape, obj)| {
                                            cur_shape == *from_shape_id
                                                && obj.extensible()
                                                && !obj.is_null_prototype
                                                && obj.prototype == *receiver_proto
                                                && obj.brand().is_none()
                                                && !obj.properties.has_exact_only_keys()
                                        },
                                    ) && receiver_proto.is_none_or(|pid| {
                                        self.heap.value.slot_shape_id(pid.0 as usize)
                                            == Some(*proto_shape_id)
                                    }) && object_proto_id == *cached_obj_proto_id
                                        && cached_obj_proto_id.is_none_or(|opid| {
                                            self.heap.value.slot_shape_id(opid.0 as usize)
                                                == Some(*object_proto_shape_id)
                                        });
                                if chain_ok {
                                    let Some((val, val_bytes)) =
                                        copy_prop_add_value(&self.registers.value[base + val_reg])
                                    else {
                                        break;
                                    };
                                    let add_ticks = 1 + u64::from(*steps) + 3;
                                    if exec_ticks.saturating_add(add_ticks) > budget_limit {
                                        break;
                                    }
                                    let (before_b, after_b) = if let Some(to_desc) =
                                        self.shape_table.descriptor(*to_shape_id).cloned()
                                        && self.heap.value.get(oid.0 as usize).is_some_and(|o| {
                                            o.properties.is_plain_empty()
                                                || o.properties.is_shaped()
                                        }) {
                                        let pred = super::dense_elems::shaped_entry_bytes(&val);
                                        if est_mem.saturating_add(pred) > max_base_mem {
                                            break;
                                        }
                                        match self
                                            .heap
                                            .value
                                            .insert_plain_property_shaped_with_delta(
                                                oid.0 as usize,
                                                to_desc,
                                                val,
                                                *to_slot,
                                                *to_shape_id,
                                            ) {
                                            Ok(added) => (0u64, added),
                                            Err(_) => break,
                                        }
                                    } else {
                                        if *entry_base_bytes == 8
                                            || self
                                                .heap
                                                .value
                                                .get(oid.0 as usize)
                                                .is_none_or(|o| o.properties.is_shaped())
                                        {
                                            break;
                                        }
                                        let new_bytes = entry_base_bytes.saturating_add(val_bytes);
                                        if est_mem.saturating_add(new_bytes) > max_base_mem {
                                            break;
                                        }
                                        let Some(delta) = self
                                            .heap
                                            .value
                                            .insert_plain_property_shared_with_delta(
                                                oid.0 as usize,
                                                Arc::clone(key),
                                                val,
                                                new_bytes,
                                                *to_slot,
                                                *to_shape_id,
                                            )
                                        else {
                                            break;
                                        };
                                        delta
                                    };
                                    est_mem =
                                        est_mem.saturating_sub(before_b).saturating_add(after_b);
                                    note_remembered!(oid);
                                    total_writes += 2;
                                    exec_ticks += add_ticks;
                                    extra_exec_ticks += add_ticks - 1;
                                    ip += 1;
                                    continue;
                                }
                                PropStoreFastHit::Miss
                            }
                            _ => PropStoreFastHit::Miss,
                        };
                        match hit {
                            PropStoreFastHit::Write(prop_slot) => {
                                if !self.fast_set_prop_dynamic_write(
                                    oid,
                                    prop_slot,
                                    base + val_reg,
                                    &mut est_mem,
                                    max_base_mem,
                                ) {
                                    break;
                                }
                                note_remembered!(oid);
                                // Tier-R calls `join_object_mutation_label` (+1) and
                                // `set_object_runtime_property_ref` -> `mutate_heap` (+1).
                                total_writes += 2;
                                // Plain own-property SetProperty = 1 dispatch + 4 observation ticks.
                                exec_ticks += 5;
                                extra_exec_ticks += 4;
                                ip += 1;
                            }
                            PropStoreFastHit::Miss => {
                                let key_owned = key_str.clone();
                                let Some(ticks_to_add) = self.fast_set_prop_ic_miss(
                                    ic_slot,
                                    oid,
                                    key_owned,
                                    base + val_reg,
                                    &mut est_mem,
                                    exec_ticks,
                                ) else {
                                    break;
                                };
                                note_remembered!(oid);
                                total_writes += 2;
                                exec_ticks += ticks_to_add;
                                extra_exec_ticks += ticks_to_add - 1;
                                ip += 1;
                            }
                        }
                    } else if !is_static
                        && let Some(idx) =
                            numeric_array_index(&self.registers.value[base + key_reg])
                    {
                        let overwrite = |core: &mut Self| {
                            core.heap.value.overwrite_plain_dense_index_ref_if_shape(
                                oid.0 as usize,
                                idx,
                                &core.registers.value[base + val_reg],
                                |s| {
                                    core.shape_table.meta(s).is_some_and(|m| {
                                        m.all_indices_writable
                                            && (m.is_array || !m.is_builtin_prototype)
                                    })
                                },
                            )
                        };
                        let outcome = match overwrite(self) {
                            DenseIndexOverwrite::UnverifiedShape
                                if self.ensure_plain_object_shape_id(oid)
                                    != SHAPE_ID_UNVERIFIED =>
                            {
                                overwrite(self)
                            }
                            other => other,
                        };
                        match outcome {
                            DenseIndexOverwrite::Written { is_array } => {
                                note_remembered!(oid);
                                // Plain own stores join the mutation label and
                                // write the property. Arrays also perform three
                                // admissions and maintain the length cache.
                                total_writes += if is_array { 6 } else { 2 };
                                // One dispatch plus four observations in either case.
                                exec_ticks += 5;
                                extra_exec_ticks += 4;
                                ip += 1;
                            }
                            DenseIndexOverwrite::NeedsFallback {
                                cached_dense_length,
                            } => {
                                if cached_dense_length == Some(idx)
                                    && let Some(val_append) = copy_static_property_value(
                                        &self.registers.value[base + val_reg],
                                    )
                                    && let Some(proto_steps) = self.array_append_proto_steps_cached(
                                        oid,
                                        (array_proto_id, object_proto_id),
                                        (empty_array_shape_id, dense_array_shape_id),
                                        &mut cached_array_proto_tail,
                                    )
                                {
                                    let append_ticks = 1 + u64::from(proto_steps) + 3;
                                    if exec_ticks.saturating_add(append_ticks) > budget_limit {
                                        break;
                                    }
                                    let max_delta = max_base_mem.saturating_sub(est_mem);
                                    let Ok(added_bytes) = self.heap.value.append_plain_dense_index(
                                        oid.0 as usize,
                                        idx,
                                        val_append,
                                        max_delta,
                                    ) else {
                                        break;
                                    };
                                    if Some(oid) == array_proto_id {
                                        cached_array_proto_tail = None;
                                    }
                                    est_mem = est_mem.saturating_add(added_bytes);
                                    note_remembered!(oid);
                                    // Tier-R performs 4 label-admission writes
                                    // (`join_object_mutation_label` + 3x `reflect_admit_mutation_label`)
                                    // plus 4 `mutate_heap` calls for dense array append
                                    // (`set_object_runtime_property` + length update + 2 cache updates).
                                    total_writes += 8;
                                    exec_ticks += append_ticks;
                                    extra_exec_ticks += append_ticks - 1;
                                    ip += 1;
                                } else {
                                    break;
                                }
                            }
                            DenseIndexOverwrite::UnverifiedShape
                            | DenseIndexOverwrite::Rejected => {
                                break;
                            }
                        }
                    } else {
                        break;
                    }
                }
                Op::NewObject => {
                    if allocation_hooks_enabled && unsampled_allocs_remaining == 0 {
                        break;
                    }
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
                    let obj_bytes = MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES;
                    let next_mem = est_mem.saturating_add(obj_bytes);
                    if next_mem > max_base_mem {
                        break;
                    }
                    let empty_shape_id = self.shape_table.empty_plain_shape_id();
                    // This is the only point where the receiver is known
                    // fresh. Keep an individual allocation on every miss,
                    // including a checkpoint or a budget inside the fields.
                    let count = op.payload as usize;
                    let start = ip + 1;
                    let end = start.saturating_add(count);
                    let bytes = op
                        .payload
                        .saturating_mul(std::mem::size_of::<TaggedVal>() as u64);
                    if count >= 2
                        && !linear
                        && fast_frames.is_empty()
                        && exec_ticks.saturating_add(1 + op.payload)
                            <= budget_limit.min(next_checkpoint_tick)
                        && next_mem.saturating_add(bytes) <= max_base_mem
                        && (!gc_safe_at_depth
                            || (self.heap.value.live_len() + 1 < gc_trigger_objects
                                && next_mem.saturating_add(bytes) < gc_trigger_bytes))
                        && !(start..end).contains(&header_ip)
                        && fast_sccs
                            .get(start..end)
                            .is_some_and(|ids| ids.iter().all(|&id| id == header_scc_id))
                        && let Some(ops) = fast_ops.get(start..end)
                        && let Some(caches) = ic_table.slots.get(start..end)
                        && let Some(added) = self.push_cached_literal(
                            ObjectId(id_u32),
                            empty_shape_id,
                            op.dst,
                            base..base + frame_limit,
                            ops,
                            caches,
                        )
                    {
                        debug_assert_eq!(added, bytes);
                        est_mem = next_mem.saturating_add(added);
                        note_remembered!(ObjectId(id_u32));
                        // One label join and one heap write per property.
                        total_writes += 2 * op.payload;
                        exec_ticks += op.payload;
                        ip = end;
                    } else {
                        self.heap
                            .value
                            .push_plain_empty(None, None, false, empty_shape_id);
                        est_mem = next_mem;
                        ip = start;
                    }
                    if allocation_hooks_enabled {
                        if unsampled_allocs_remaining != u64::MAX {
                            unsampled_allocs_remaining -= 1;
                        }
                        unsampled_allocs_consumed += 1;
                    }
                    // +1 seed_epoch for mutate_heap, +1 inside write_object_reg!
                    total_writes += 1;
                    write_object_reg!(dst, ObjectId(id_u32));
                    exec_ticks += 1;
                }
                Op::NewArray => {
                    if allocation_hooks_enabled && unsampled_allocs_remaining == 0 {
                        break;
                    }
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
                    let obj_bytes = MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES;
                    let next_mem = est_mem.saturating_add(obj_bytes);
                    if next_mem > max_base_mem {
                        break;
                    }
                    self.heap
                        .value
                        .push_plain_empty(None, None, true, empty_array_shape_id);
                    est_mem = next_mem;
                    if allocation_hooks_enabled {
                        if unsampled_allocs_remaining != u64::MAX {
                            unsampled_allocs_remaining -= 1;
                        }
                        unsampled_allocs_consumed += 1;
                    }
                    // +1 seed_epoch for mutate_heap, +1 inside write_object_reg!
                    total_writes += 1;
                    write_object_reg!(dst, ObjectId(id_u32));
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::BeginTry => {
                    if !fast_frames.is_empty() {
                        break;
                    }
                    let catch_target = (op.payload & 0xFFFF_FFFF) as usize;
                    let finally_target = (op.flags != 0).then_some((op.payload >> 32) as usize);
                    self.catch_frames.push(CatchFrame {
                        catch_target,
                        finally_target,
                        call_depth: self.call_stack.len(),
                        finally_frame_depth: self.finally_frames.len(),
                    });
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::EndTry => {
                    if !fast_frames.is_empty() {
                        break;
                    }
                    let _ = self.pop_current_try_frame();
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::EnterCatch => break,
                Op::CallMethod => {
                    if exec_ticks >= budget_limit || !self.inline_callback_start_probes.is_empty() {
                        break;
                    }
                    let dst = usize::from(op.dst);
                    let recv_reg = usize::from(op.lhs);
                    let callee_reg = usize::from(op.rhs);
                    let args_start = (op.payload & 0xFFFF_FFFF) as usize;
                    let args_count = (op.payload >> 32) as usize;
                    if dst >= frame_limit || recv_reg >= frame_limit || callee_reg >= frame_limit {
                        break;
                    }
                    if args_start.saturating_add(args_count) > frame_limit {
                        break;
                    }
                    let builtin_kind = match &self.registers.value[base + callee_reg] {
                        // Canonical CallMethod returns BuiltinCall *before*
                        // pre_call. The guarded intrinsic cases below neither
                        // enter JS nor allocate guest objects. A miss leaves
                        // the original instruction to handle either effect.
                        Value::BuiltinFunction(builtin) if builtin.bound_object.is_none() => {
                            builtin.kind
                        }
                        Value::Function(_) | Value::Closure(_) => {
                            if call_hooks_enabled && unsampled_calls_remaining == 0 {
                                break;
                            }
                            let Value::Object(recv_oid) = self.registers.value[base + recv_reg]
                            else {
                                break;
                            };
                            let mut this_object = Some(recv_oid);
                            let (
                                func_idx,
                                callee_closure_id,
                                super_home_object,
                                callee_base_scope_depth,
                                captured_env_len,
                            ) = match &self.registers.value[base + callee_reg] {
                                Value::Function(idx) => (*idx, None, None, cur_scope_depth, 0),
                                Value::Closure(cid) => {
                                    let method_home = if special_closure_meta_mask != 0 {
                                        let Some(binding) = self.resolve_closure_method_cold(
                                            module,
                                            *cid,
                                            special_closure_meta_mask,
                                            recv_oid,
                                        ) else {
                                            break;
                                        };
                                        this_object = binding.this_object;
                                        binding.super_home_object
                                    } else {
                                        None
                                    };
                                    let Some(closure) = self.closures.get(*cid as usize) else {
                                        break;
                                    };
                                    let env_len = closure.captured_env.len();
                                    (
                                        closure.function_index,
                                        Some(*cid),
                                        method_home,
                                        env_len,
                                        env_len,
                                    )
                                }
                                _ => unreachable!(),
                            };
                            let Some(meta) = program.fast_call_fn(func_idx) else {
                                break;
                            };
                            if base_call_depth.saturating_add(fast_frames.len()) >= max_call_depth {
                                break;
                            }
                            if callee_closure_id.is_none() && active_closure_id.is_some() {
                                break;
                            }
                            if callee_base_scope_depth >= max_scope_depth {
                                break;
                            }
                            let scope_clone_frames = if meta.scope_inert_leaf {
                                1u64
                            } else {
                                1u64.saturating_add(captured_env_len as u64)
                                    .saturating_add(cur_scope_depth as u64)
                            };
                            let virtual_stack_bytes = ((fast_frames.len() + 1) as u64)
                                .saturating_mul(
                                    MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES
                                        .saturating_add(scope_clone_frames.saturating_mul(
                                            MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES,
                                        )),
                                );
                            if est_mem.saturating_add(virtual_stack_bytes) > max_base_mem {
                                break;
                            }
                            let copy_count = args_count.min(usize::from(meta.arity));
                            if copy_count > 8
                                || args_start.saturating_add(copy_count)
                                    > cur_width.min(frame_limit)
                            {
                                break;
                            }
                            if !all_static_registers(
                                &self.registers.value
                                    [base + args_start..base + args_start + copy_count],
                            ) {
                                break;
                            }
                            let next_base = base.saturating_add(cur_width);
                            let callee_width = usize::from(meta.frame_size).min(max_registers);
                            let physical_frame_end = next_base.saturating_add(max_registers);
                            if physical_frame_end > reg_slot_limit {
                                break;
                            }
                            if physical_frame_end > self.registers.value.len() {
                                self.registers
                                    .value
                                    .resize(physical_frame_end, Value::Undefined);
                            }
                            if physical_frame_end > self.register_labels.len() {
                                self.register_labels
                                    .resize(physical_frame_end, Label::Public);
                            }
                            let window_end = next_base.saturating_add(callee_width);
                            let clear_end = window_end
                                .max(max_reg_written_end)
                                .min(self.registers.value.len());
                            for slot in &mut self.registers.value[next_base..clear_end] {
                                if !matches!(slot, Value::Undefined) {
                                    if Self::static_register_value(slot) {
                                        std::mem::forget(std::mem::replace(slot, Value::Undefined));
                                    } else {
                                        let old_bytes = Self::estimate_value_bytes(slot);
                                        est_mem = est_mem.saturating_sub(old_bytes);
                                        reg_bytes_released =
                                            reg_bytes_released.saturating_add(old_bytes);
                                        *slot = Value::Undefined;
                                    }
                                }
                            }
                            if window_end < max_reg_written_end {
                                reg_dirty_lowered = true;
                            }
                            max_reg_written_end = window_end;
                            total_writes += 1;
                            if copy_count > 0 {
                                let (caller_regs, callee_regs) =
                                    self.registers.value.split_at_mut(next_base);
                                let src_start = base + args_start;
                                for (dst_slot, src_slot) in callee_regs[..copy_count]
                                    .iter_mut()
                                    .zip(&caller_regs[src_start..src_start + copy_count])
                                {
                                    if let Some(sc) = FastScalar::from_value(src_slot) {
                                        sc.write_into_static(dst_slot);
                                    } else if let Some(val) = copy_static_value(src_slot) {
                                        std::mem::forget(std::mem::replace(dst_slot, val));
                                    }
                                }
                            }
                            total_writes += copy_count as u64;
                            // All fallible admission checks have passed. Only
                            // the guest activation consumes a call, even when
                            // it later materializes its frame in Tier R.
                            if call_hooks_enabled {
                                if unsampled_calls_remaining != u64::MAX {
                                    unsampled_calls_remaining -= 1;
                                }
                                unsampled_calls_consumed += 1;
                            }
                            fast_frames.push(FastFrame {
                                return_ip: ip + 1,
                                return_reg: dst as u16,
                                caller_base: base,
                                caller_width: cur_width,
                                caller_frame_limit: frame_limit,
                                caller_closure_id: active_closure_id,
                                caller_scope_depth: cur_scope_depth,
                                func_idx,
                                closure_id: callee_closure_id,
                                scope_inert_leaf: meta.scope_inert_leaf,
                                this_object,
                                new_target: None,
                                construct_this: None,
                                super_home_object,
                            });
                            base = next_base;
                            cur_width = callee_width;
                            frame_limit = callee_width;
                            active_closure_id = callee_closure_id;
                            cur_scope_depth = if meta.scope_inert_leaf {
                                callee_base_scope_depth
                            } else {
                                callee_base_scope_depth.saturating_add(1)
                            };
                            exec_ticks += 1;
                            ip = meta.entry as usize;
                            continue;
                        }
                        _ => break,
                    };
                    // The dispatcher's dense mutation path requires an
                    // absent execution context. A public method still has
                    // a context, so let its ordinary Set/Delete steps run.
                    if matches!(
                        builtin_kind,
                        BuiltinFunctionKind::ArrayPush
                            | BuiltinFunctionKind::ArrayPop
                            | BuiltinFunctionKind::ArrayShift
                    ) && self.call_stack.super_label_winner().is_some()
                    {
                        break;
                    }
                    match builtin_kind {
                        BuiltinFunctionKind::ArrayPush if args_count == 1 => {
                            let Value::Object(arr_id) = self.registers.value[base + recv_reg]
                            else {
                                break;
                            };
                            let Some(len_u32) = (match self.heap.value.get(arr_id.0 as usize) {
                                Some(o) => o.cached_dense_length,
                                None => None,
                            }) else {
                                break;
                            };
                            if len_u32 >= u32::MAX - 1
                                || (len_u32 == 0
                                    && self
                                        .heap
                                        .value
                                        .get(arr_id.0 as usize)
                                        .is_some_and(|o| !o.properties.contains_key("length"))
                                    && self.chain_data_property(arr_id, "length").is_some())
                                || self
                                    .array_append_proto_steps_cached(
                                        arr_id,
                                        (array_proto_id, object_proto_id),
                                        (empty_array_shape_id, dense_array_shape_id),
                                        &mut cached_array_proto_tail,
                                    )
                                    .is_none()
                            {
                                break;
                            }
                            let Some(added_bytes) = self.append_fast_array_element(
                                arr_id,
                                len_u32,
                                base + args_start,
                                max_base_mem.saturating_sub(est_mem),
                                (empty_array_shape_id, dense_array_shape_id),
                            ) else {
                                break;
                            };
                            if Some(arr_id) == array_proto_id {
                                cached_array_proto_tail = None;
                            }
                            est_mem = est_mem.saturating_add(added_bytes);
                            note_remembered!(arr_id);
                            // Tier-R performs `before_seed_surface_write` (+1) for the heap
                            // push plus `propagate_builtin_binary_mutation_label` ->
                            // `join_object_mutation_label` (+1), plus +1 inside `write_int_reg!`.
                            total_writes += 2;
                            write_int_reg!(dst, i64::from(len_u32 + 1));
                            exec_ticks += 1;
                            ip += 1;
                        }
                        BuiltinFunctionKind::ArrayPop if args_count == 0 => {
                            let Value::Object(arr_id) = self.registers.value[base + recv_reg]
                            else {
                                break;
                            };
                            if !self.iterators.is_empty() {
                                break;
                            }
                            let Some(len_u32) = (match self.heap.value.get(arr_id.0 as usize) {
                                Some(obj)
                                    if obj.is_array
                                        && !obj.is_frozen
                                        && obj.brand() != Some(super::PROXY_TYPE_TAG)
                                        && obj.typed_array.is_none() =>
                                {
                                    obj.cached_dense_length
                                }
                                _ => None,
                            }) else {
                                break;
                            };
                            if len_u32 == 0 {
                                if !self.plain_empty_array_removal(arr_id) {
                                    break;
                                }
                                // Tier-R `finish_builtin_dispatch` still runs
                                // `propagate_builtin_binary_mutation_label` (+1) on empty pop,
                                // plus +1 inside `write_static_variant!`.
                                total_writes += 1;
                                write_static_variant!(dst, Value::Undefined, FastScalar::Undefined);
                                exec_ticks += 1;
                                ip += 1;
                            } else {
                                let Some((popped, removed_bytes)) = self
                                    .heap
                                    .value
                                    .pop_plain_dense_index(arr_id.0 as usize, len_u32 - 1)
                                else {
                                    break;
                                };
                                est_mem = est_mem.saturating_sub(removed_bytes);
                                note_remembered!(arr_id);
                                // +1 heap pop + +1 `propagate_builtin_binary_mutation_label`,
                                // plus +1 inside `write_fast_scalar!`/`write_any_reg!`.
                                total_writes += 2;
                                if let Some(sc) = FastScalar::from_value(&popped) {
                                    write_fast_scalar!(dst, sc);
                                    std::mem::forget(popped);
                                } else {
                                    let wrote = write_any_reg!(dst, popped);
                                    debug_assert!(
                                        wrote,
                                        "popped element bytes are <= removed entry bytes"
                                    );
                                }
                                exec_ticks += 1;
                                ip += 1;
                            }
                        }
                        BuiltinFunctionKind::ArrayShift if args_count == 0 => {
                            let Value::Object(arr_id) = self.registers.value[base + recv_reg]
                            else {
                                break;
                            };
                            if !self.iterators.is_empty() {
                                break;
                            }
                            let Some(len_u32) = (match self.heap.value.get(arr_id.0 as usize) {
                                Some(obj)
                                    if obj.is_array
                                        && !obj.is_frozen
                                        && obj.brand() != Some(super::PROXY_TYPE_TAG)
                                        && obj.typed_array.is_none() =>
                                {
                                    obj.cached_dense_length
                                }
                                _ => None,
                            }) else {
                                break;
                            };
                            if len_u32 == 0 {
                                if !self.plain_empty_array_removal(arr_id) {
                                    break;
                                }
                                // Tier-R `finish_builtin_dispatch` still runs
                                // `propagate_builtin_binary_mutation_label` (+1) on empty shift,
                                // plus +1 inside `write_static_variant!`.
                                total_writes += 1;
                                write_static_variant!(dst, Value::Undefined, FastScalar::Undefined);
                                exec_ticks += 1;
                                ip += 1;
                            } else {
                                let Some((shifted, removed_bytes)) = self
                                    .heap
                                    .value
                                    .shift_plain_dense_index(arr_id.0 as usize, len_u32)
                                else {
                                    break;
                                };
                                est_mem = est_mem.saturating_sub(removed_bytes);
                                note_remembered!(arr_id);
                                // +1 heap shift + +1 `propagate_builtin_binary_mutation_label`,
                                // plus +1 inside `write_fast_scalar!`/`write_any_reg!`.
                                total_writes += 2;
                                if let Some(sc) = FastScalar::from_value(&shifted) {
                                    write_fast_scalar!(dst, sc);
                                    std::mem::forget(shifted);
                                } else {
                                    let wrote = write_any_reg!(dst, shifted);
                                    debug_assert!(
                                        wrote,
                                        "shifted element bytes are <= removed entry bytes"
                                    );
                                }
                                exec_ticks += 1;
                                ip += 1;
                            }
                        }
                        BuiltinFunctionKind::RegExpTest if args_count == 1 => {
                            let Value::Object(regexp_id) = self.registers.value[base + recv_reg]
                            else {
                                break;
                            };
                            let subject = match &self.registers.value[base + args_start] {
                                Value::Str(s) => s.clone(),
                                _ => break,
                            };
                            let Ok(Some(matched)) = self.try_fast_regexp_test_public_with_proto(
                                regexp_id,
                                subject,
                                true,
                                regexp_proto_id,
                                &mut regexp_fast_cache,
                            ) else {
                                break;
                            };
                            write_bool_reg!(dst, matched);
                            exec_ticks += 1;
                            ip += 1;
                        }
                        BuiltinFunctionKind::StringCharAt | BuiltinFunctionKind::StringAt => {
                            let start = base + args_start;
                            let Some((kind, text, index)) = self.quantum_string_position(
                                base + callee_reg,
                                base + recv_reg,
                                start..start + args_count,
                            ) else {
                                break;
                            };
                            let result = if kind == BuiltinFunctionKind::StringAt {
                                Self::string_at_position(text, index)
                            } else {
                                Self::string_char_at_position(text, index)
                            };
                            if !write_any_reg!(dst, result) {
                                break;
                            }
                            exec_ticks += 1;
                            ip += 1;
                        }
                        BuiltinFunctionKind::StringCharCodeAt
                        | BuiltinFunctionKind::StringCodePointAt => {
                            let start = base + args_start;
                            let Some(result) = self.quantum_string_code(
                                base + callee_reg,
                                base + recv_reg,
                                start..start + args_count,
                            ) else {
                                break;
                            };
                            write_fast_scalar!(dst, result);
                            exec_ticks += 1;
                            ip += 1;
                        }
                        BuiltinFunctionKind::StringSubstr if args_count == 2 => {
                            let (Value::Str(s), Value::Int(int_start), Value::Int(int_length)) = (
                                &self.registers.value[base + recv_reg],
                                &self.registers.value[base + args_start],
                                &self.registers.value[base + args_start + 1],
                            ) else {
                                break;
                            };
                            let size = s.utf16_len() as i64;
                            let start = if *int_start < 0 {
                                size.saturating_add(*int_start).max(0)
                            } else {
                                (*int_start).min(size)
                            };
                            let result_length = (*int_length).min(size - start).max(0);
                            let out = if result_length == 0 {
                                JsString::empty()
                            } else {
                                s.utf16_slice(start as usize, (start + result_length) as usize)
                            };
                            if !write_str_reg!(dst, out) {
                                break;
                            }
                            exec_ticks += 1;
                            ip += 1;
                        }
                        _ => {
                            let start = base + args_start;
                            let Some(result) = self.quantum_numeric_call(
                                base + callee_reg,
                                Some(base + recv_reg),
                                start..start + args_count,
                                exec_ticks + 1,
                            ) else {
                                break;
                            };
                            write_fast_scalar!(dst, result);
                            exec_ticks += 1;
                            ip += 1;
                        }
                    }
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
                    let Value::Str(ref key_js) = self.registers.value[base + key_reg] else {
                        break;
                    };
                    let Some(key_str) = key_js.as_str() else {
                        break;
                    };
                    let Some((from_shape_id, obj)) = self.heap.value.get_with_shape(oid.0 as usize)
                    else {
                        break;
                    };
                    let obj_extensible = obj.extensible();
                    let ic_slot = &mut ic_table.slots[ip];
                    if let IpIcSlot::CreateProp {
                        from_shape_id: cached_from,
                        key,
                        entry_base_bytes,
                        to_shape_id,
                        to_slot,
                    } = ic_slot
                        && from_shape_id != SHAPE_ID_UNVERIFIED
                        && from_shape_id == *cached_from
                        && key.as_str() == key_str
                    {
                        // `from_shape_id == cached_from` proves the receiver is a plain
                        // non-array, non-frozen, non-exotic object with `exact_len == len`
                        // and `!contains_key(key_str)` (learned only for non-index keys != "__proto__").
                        // Only `extensible()` is outside the shape metadata.
                        if !obj_extensible {
                            break;
                        }
                        let Some((val, val_bytes)) =
                            copy_prop_add_value(&self.registers.value[base + val_reg])
                        else {
                            break;
                        };
                        let (before_b, after_b) = if let Some(to_desc) =
                            self.shape_table.descriptor(*to_shape_id).cloned()
                            && self.heap.value.get(oid.0 as usize).is_some_and(|o| {
                                o.properties.is_plain_empty() || o.properties.is_shaped()
                            }) {
                            let pred = super::dense_elems::shaped_entry_bytes(&val);
                            if est_mem.saturating_add(pred) > max_base_mem {
                                break;
                            }
                            match self.heap.value.insert_plain_property_shaped_with_delta(
                                oid.0 as usize,
                                to_desc,
                                val,
                                *to_slot,
                                *to_shape_id,
                            ) {
                                Ok(added) => (0u64, added),
                                Err(_) => break,
                            }
                        } else {
                            if *entry_base_bytes == 8
                                || self
                                    .heap
                                    .value
                                    .get(oid.0 as usize)
                                    .is_none_or(|o| o.properties.is_shaped())
                            {
                                break;
                            }
                            let new_bytes = entry_base_bytes.saturating_add(val_bytes);
                            if est_mem.saturating_add(new_bytes) > max_base_mem {
                                break;
                            }
                            let Some(delta) =
                                self.heap.value.insert_plain_property_shared_with_delta(
                                    oid.0 as usize,
                                    Arc::clone(key),
                                    val,
                                    new_bytes,
                                    *to_slot,
                                    *to_shape_id,
                                )
                            else {
                                break;
                            };
                            delta
                        };
                        est_mem = est_mem.saturating_sub(before_b).saturating_add(after_b);
                        note_remembered!(oid);
                        // Tier-R calls `join_object_mutation_label` (+1) and
                        // `define_own_property_value` -> `mutate_heap` (+1).
                        total_writes += 2;
                        exec_ticks += 1;
                        ip += 1;
                        continue;
                    }
                    if key_str == "__proto__" {
                        break;
                    }
                    let Some(obj) = self.heap.value.get(oid.0 as usize) else {
                        break;
                    };
                    if obj.is_array {
                        // Literal elements use CreateDataProperty. They
                        // neither invoke inherited setters nor perform the
                        // observation walk of an indexed assignment.
                        let Some(index) = Self::canonical_array_index_key(key_str) else {
                            break;
                        };
                        let initial = from_shape_id == empty_array_shape_id;
                        if from_shape_id == SHAPE_ID_UNVERIFIED
                            || (!initial && from_shape_id != dense_array_shape_id)
                            || obj.cached_dense_length != Some(index)
                            || obj.properties.dense_elems_len() != index
                            || obj.properties.is_dense_sparse()
                            || obj.rare.is_some()
                            || obj.prototype.is_some()
                            || obj.is_null_prototype
                            || obj.constructor_function.is_some()
                            || Some(oid) == array_proto_id
                        {
                            break;
                        }
                        // If both writes do not fit, Tier R can still
                        // publish exactly the prefix admitted by the budget.
                        let Some(added) = self.append_fast_array_element(
                            oid,
                            index,
                            base + val_reg,
                            max_base_mem.saturating_sub(est_mem),
                            (empty_array_shape_id, dense_array_shape_id),
                        ) else {
                            break;
                        };
                        est_mem = est_mem.saturating_add(added);
                        note_remembered!(oid);
                        // One label join, one element, the grown length,
                        // restoring the dense cursor and advancing it.
                        total_writes += 5;
                        exec_ticks += 1;
                        ip += 1;
                        continue;
                    }
                    if obj.is_frozen
                        || !obj.extensible()
                        || obj.is_import_meta
                        || obj.primitive_value().is_some()
                        || obj.typed_array.is_some()
                        || obj.array_buffer.is_some()
                        || obj.data_view.is_some()
                        || obj.brand() == Some(super::PROXY_TYPE_TAG)
                        || obj.properties.has_exact_only_keys()
                    {
                        break;
                    }
                    if let Some(index) = Self::canonical_array_index_key(key_str) {
                        // Dense elements on an ordinary object do not own an
                        // Array length. A gap may turn *both* the names and
                        // indices into a dictionary. Use the same projection
                        // as store_named_property and invalidate the shape
                        // through the normal mutable heap borrow.
                        if obj.rare.is_some()
                            || obj.prototype.is_some()
                            || obj.is_null_prototype
                            || obj.constructor_function.is_some()
                            || obj.properties.is_dense_sparse()
                            || Some(oid) == object_proto_id
                            || Some(oid) == array_proto_id
                            || self.is_module_namespace(oid)
                        {
                            break;
                        }
                        let Some(value) =
                            copy_fast_property_value(&self.registers.value[base + val_reg])
                        else {
                            break;
                        };
                        let (released, acquired) = obj.properties.insert_delta(key_str, &value);
                        let next_mem = est_mem.saturating_sub(released).saturating_add(acquired);
                        if next_mem > max_base_mem {
                            break;
                        }
                        let Some(target) = self.heap.value.get_mut(oid.0 as usize) else {
                            break;
                        };
                        target.properties.insert_index(index, value);
                        est_mem = next_mem;
                        note_remembered!(oid);
                        total_writes += 2;
                        exec_ticks += 1;
                        ip += 1;
                        continue;
                    }
                    // A second definition of an own default data property
                    // preserves the original key position. No [[Get]] or
                    // inherited setter is involved. Keep all descriptor,
                    // label, exotic and overflow changes on the general path.
                    if obj.properties.contains_key(key_str) {
                        let Some(shape) = obj.properties.shape_descriptor() else {
                            break;
                        };
                        let Some(slot) = shape.slot_of(key_str) else {
                            break;
                        };
                        if from_shape_id == SHAPE_ID_UNVERIFIED
                            || shape.id != from_shape_id
                            || shape.is_builtin_prototype
                            || obj.rare.is_some()
                            || shape.flags.get(slot)
                                != Some(&super::dense_elems::SHAPE_FLAG_DEFAULT_DATA)
                            || self.heap.value.overwrite_plain_ordinary_slot_with_shape(
                                oid.0 as usize,
                                from_shape_id,
                                slot,
                                &self.registers.value[base + val_reg],
                            ) != Some(true)
                        {
                            break;
                        }
                        note_remembered!(oid);
                        // CreateDataProperty performs one label join and one
                        // heap mutation. It has no SetProperty observation ticks.
                        total_writes += 2;
                        exec_ticks += 1;
                        ip += 1;
                        continue;
                    }
                    let Some(val) = copy_fast_property_value(&self.registers.value[base + val_reg])
                    else {
                        break;
                    };
                    let obj_shape_eligible = (obj.properties.is_plain_empty()
                        || obj.properties.is_shaped())
                        && obj.property_attributes_is_empty()
                        && obj.property_labels_exact_empty();
                    let key_arc = Arc::new(key_str.to_string());
                    let learn_transition = from_shape_id != SHAPE_ID_UNVERIFIED
                        && Self::canonical_array_index_key(&key_arc).is_none()
                        && self.shape_table.meta(from_shape_id).is_some_and(|meta| {
                            !meta.is_array
                                && !meta.is_frozen
                                && !meta.is_builtin_prototype
                                && meta.all_indices_writable
                                && !meta.contains_own_key(&key_arc)
                        })
                        && self.heap.value.get(oid.0 as usize).is_some_and(|obj| {
                            obj.property_attributes_is_empty() && obj.property_labels_exact_empty()
                        });
                    let (before_b, after_b) = if learn_transition
                        && obj_shape_eligible
                        && let Some((to_shape_id, to_desc, to_slot)) =
                            self.shape_table.transition_add_property(
                                from_shape_id,
                                &key_arc,
                                super::dense_elems::SHAPE_FLAG_DEFAULT_DATA,
                            ) {
                        let pred = super::dense_elems::shaped_entry_bytes(&val);
                        if est_mem.saturating_add(pred) > max_base_mem {
                            break;
                        }
                        let Ok(added) = self.heap.value.insert_plain_property_shaped_with_delta(
                            oid.0 as usize,
                            to_desc,
                            val,
                            to_slot,
                            to_shape_id,
                        ) else {
                            break;
                        };
                        *ic_slot = IpIcSlot::CreateProp {
                            from_shape_id,
                            key: key_arc,
                            entry_base_bytes: 8,
                            to_shape_id,
                            to_slot,
                        };
                        (0u64, added)
                    } else {
                        if self
                            .heap
                            .value
                            .get(oid.0 as usize)
                            .is_none_or(|o| o.properties.is_shaped())
                            || Self::canonical_array_index_key(key_str).is_some()
                        {
                            break;
                        }
                        let new_bytes = Self::estimate_property_entry_bytes(key_str, &val);
                        if est_mem.saturating_add(new_bytes) > max_base_mem {
                            break;
                        }
                        let Some(delta) = self.heap.value.insert_plain_property_with_delta(
                            oid.0 as usize,
                            &key_arc,
                            val,
                            new_bytes,
                            usize::MAX,
                            SHAPE_ID_UNVERIFIED,
                        ) else {
                            break;
                        };
                        if learn_transition {
                            let to_shape_id = self.ensure_plain_object_shape_id(oid);
                            if to_shape_id != SHAPE_ID_UNVERIFIED
                                && let Some(to_slot) = self
                                    .heap
                                    .value
                                    .get(oid.0 as usize)
                                    .and_then(|o| o.properties.ordinary_slot_of(&key_arc))
                            {
                                let entry_base_bytes = super::MEMORY_ESTIMATE_MAP_ENTRY_BYTES
                                    .saturating_add(
                                        Self::estimate_string_bytes(&key_arc).saturating_mul(2),
                                    );
                                *ic_slot = IpIcSlot::CreateProp {
                                    from_shape_id,
                                    key: key_arc,
                                    entry_base_bytes,
                                    to_shape_id,
                                    to_slot,
                                };
                            }
                        }
                        delta
                    };
                    est_mem = est_mem.saturating_sub(before_b).saturating_add(after_b);
                    note_remembered!(oid);
                    // Tier-R calls `join_object_mutation_label` (+1) and
                    // `define_own_property_value` -> `mutate_heap` (+1).
                    total_writes += 2;
                    exec_ticks += 1;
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
                            Op::Add => fast_js_int_add(*a, *b),
                            Op::Sub => fast_js_int_sub(*a, *b),
                            Op::Mul => fast_js_int_mul(*a, *b),
                            Op::Div => {
                                let Some(sc) =
                                    fast_js_number_to_non_nan_scalar(*a as f64 / *b as f64)
                                else {
                                    break;
                                };
                                sc
                            }
                            Op::Mod => {
                                if *b == 0 {
                                    break;
                                }
                                fast_js_int_mod(*a, *b)
                            }
                            _ => unreachable!(),
                        }
                    } else if let (Some(a), Some(b)) = (number_as_f64(lval), number_as_f64(rval)) {
                        let Some(sc) = fast_js_number_to_non_nan_scalar(match op.opcode {
                            Op::Add => a + b,
                            Op::Sub => a - b,
                            Op::Mul => a * b,
                            Op::Div => a / b,
                            Op::Mod => a % b,
                            _ => unreachable!(),
                        }) else {
                            break;
                        };
                        sc
                    } else if op.opcode == Op::Add {
                        // Stay inside the admitted contiguous region. A header
                        // or a callee would require its own checkpoint check.
                        if fast_frames.is_empty()
                            && scc_contiguous_len != 0
                            && fast_ops.get(ip + 1).is_some_and(|next| {
                                next.opcode == Op::Add || (!linear && next.opcode == Op::LoadName)
                            })
                        {
                            let end = if ip < header_ip {
                                header_ip
                            } else {
                                scc_lo + scc_contiguous_len
                            };
                            let slots = &ic_table.slots;
                            if let Some(region) = fast_ops.get(ip..end)
                                && let Some(join) = compact_ascii_add_chain(
                                    &self.registers.value[base..base + frame_limit],
                                    region,
                                    self.config.max_string_size,
                                    |offset| {
                                        if linear {
                                            return None;
                                        }
                                        let IpIcSlot::GlobalName {
                                            global_id: gid,
                                            global_shape_id,
                                            scope_stamp: stamp,
                                            closure_id,
                                            slot,
                                            witness,
                                            ..
                                        } = slots.get(ip + offset)?
                                        else {
                                            return None;
                                        };
                                        if Some(*gid) != global_id
                                            || *stamp != scope_stamp
                                            || *closure_id != active_closure_id
                                            || *global_shape_id == SHAPE_ID_UNVERIFIED
                                        {
                                            return None;
                                        }
                                        let (shape, object) =
                                            self.heap.value.get_with_shape(gid.0 as usize)?;
                                        if shape != *global_shape_id {
                                            return None;
                                        }
                                        Some((
                                            object.properties.get_ordinary_slot_int(*slot)?,
                                            witness,
                                        ))
                                    },
                                )
                            {
                                let extra = 2 * join.reads.iter().flatten().count() as u64;
                                let ticks = join.count as u64 + extra;
                                if ticks > budget_limit.saturating_sub(exec_ticks)
                                    || !write_str_reg!(dst, join.text)
                                {
                                    // No state changed. Let ordinary execution
                                    // locate the exact failing instruction.
                                    break;
                                }
                                // The final string fit before releasing the old
                                // temporary. Replacing it with an integer can
                                // only decrease the register charge.
                                if let Some((slot, value)) = join.temporary {
                                    write_int_reg!(usize::from(slot), value);
                                }
                                for read in join.reads.into_iter().flatten() {
                                    read.fold_into_mode(witness_mode, &mut det_witness);
                                }
                                #[cfg(test)]
                                JOINED_NAME_READS.set(JOINED_NAME_READS.get() + extra / 2);
                                // All instructions in the chain write a register.
                                total_writes +=
                                    join.count as u64 - 1 - u64::from(join.temporary.is_some());
                                extra_exec_ticks += extra;
                                exec_ticks += ticks;
                                ip += join.count;
                                continue;
                            }
                        }
                        let Some(joined) = self.concat_str_or_int_fast(lval, rval) else {
                            break;
                        };
                        if !write_str_reg!(dst, joined) {
                            break;
                        }
                        exec_ticks += 1;
                        ip += 1;
                        continue;
                    } else {
                        break;
                    };
                    match result {
                        FastScalar::Int(v) => write_int_reg!(dst, v),
                        FastScalar::Float(f) => write_float_reg!(dst, f),
                        _ => unreachable!(),
                    }
                    exec_ticks += 1;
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
                    write_int_reg!(dst, stepped);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::UnaryNeg => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let result = match self.registers.value[base + src] {
                        Value::Int(0) => FastScalar::Float(Float64::new(-0.0)),
                        Value::Int(n) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) => {
                            FastScalar::Int(-n)
                        }
                        Value::Float(f) if !f.is_nan() => fast_js_number_to_scalar(-f.inner()),
                        _ => break,
                    };
                    write_fast_scalar!(dst, result);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::UnaryPlus => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let result = match self.registers.value[base + src] {
                        Value::Int(n) => FastScalar::Int(n),
                        Value::Float(f) => FastScalar::Float(f),
                        Value::Bool(b) => FastScalar::Int(i64::from(b)),
                        _ => break,
                    };
                    write_fast_scalar!(dst, result);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LogicalNot => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let truthy = fast_is_truthy(&self.registers.value[base + src]);
                    write_bool_reg!(dst, !truthy);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::BitNot => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    let Some(n) = bitwise_operand(&self.registers.value[base + src]) else {
                        break;
                    };
                    write_int_reg!(dst, i64::from(!n));
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Void => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= frame_limit || src >= frame_limit {
                        break;
                    }
                    write_static_variant!(dst, Value::Undefined, FastScalar::Undefined);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Lt | Op::Lte | Op::Gt | Op::Gte => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= frame_limit || lhs >= frame_limit || rhs >= frame_limit {
                        break;
                    }
                    let lval = &self.registers.value[base + lhs];
                    let rval = &self.registers.value[base + rhs];
                    let cmp = if let (Value::Int(a), Value::Int(b)) = (lval, rval)
                        && (a.unsigned_abs() | b.unsigned_abs()) <= 0x001F_FFFF_FFFF_FFFF
                    {
                        match op.opcode {
                            Op::Lt => *a < *b,
                            Op::Lte => *a <= *b,
                            Op::Gt => *a > *b,
                            Op::Gte => *a >= *b,
                            _ => unreachable!(),
                        }
                    } else {
                        let (Some(a), Some(b)) = (number_as_f64(lval), number_as_f64(rval)) else {
                            break;
                        };
                        match op.opcode {
                            Op::Lt => a < b,
                            Op::Lte => a <= b,
                            Op::Gt => a > b,
                            Op::Gte => a >= b,
                            _ => unreachable!(),
                        }
                    };
                    write_bool_reg!(dst, cmp);
                    exec_ticks += 1;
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
                        (Value::BuiltinFunction(a), Value::BuiltinFunction(b)) => a == b,
                        (Value::Str(a), Value::Str(b)) => a == b,
                        _ => break,
                    };
                    write_bool_reg!(dst, if negate { !matches_eq } else { matches_eq });
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::BitAnd | Op::BitOr | Op::BitXor | Op::Shl | Op::Shr | Op::Ushr => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= frame_limit || lhs >= frame_limit || rhs >= frame_limit {
                        break;
                    }
                    let (Some(l), Some(r)) = (
                        bitwise_operand(&self.registers.value[base + lhs]),
                        bitwise_operand(&self.registers.value[base + rhs]),
                    ) else {
                        break;
                    };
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
                    write_int_reg!(dst, out);
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Jump => {
                    exec_ticks += 1;
                    handle_jump!(op.payload as usize);
                }
                Op::JumpIf => {
                    let cond = usize::from(op.lhs);
                    if cond >= frame_limit {
                        break;
                    }
                    let taken = fast_is_truthy(&self.registers.value[base + cond]);
                    exec_ticks += 1;
                    if taken {
                        handle_jump!(op.payload as usize);
                    } else {
                        ip += 1;
                    }
                }
                Op::JumpIfNot => {
                    let cond = usize::from(op.lhs);
                    if cond >= frame_limit {
                        break;
                    }
                    let taken = !fast_is_truthy(&self.registers.value[base + cond]);
                    exec_ticks += 1;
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
                    if taken {
                        handle_jump!(op.payload as usize);
                    } else {
                        ip += 1;
                    }
                }
            }
        }

        // Record header progress vs bail cooldown to prevent bail-thrashing
        // (including when a loop bails inside a callee before completing iter 0).
        let exited_scc = fast_frames.is_empty()
            && if scc_contiguous_len != 0 {
                ip.wrapping_sub(scc_lo) >= scc_contiguous_len
            } else {
                fast_sccs.get(ip).copied() != Some(header_scc_id)
            };
        if iters_left < initial_iters_left || exited_scc {
            ic_table.note_header_progress(header_ip);
        } else {
            ic_table.note_header_bail(header_ip);
        }

        // Epilogue: restore module IC table and flush all batched state ONCE.
        self.ic_store.restore(ic_key, ic_table);

        let tier_i_ops = exec_ticks - initial_exec_ticks - extra_exec_ticks;
        if tier_i_ops == 0 {
            return false;
        }

        if let Some(guard) = checkpoint_guard.as_mut() {
            guard.advance_steps(tier_i_ops);
        }
        if unsampled_calls_consumed > 0
            && let Some(hook) = self.hook.as_ref()
        {
            hook.record_unsampled_neutral_calls(unsampled_calls_consumed);
        }
        if unsampled_allocs_consumed > 0
            && let Some(hook) = self.hook.as_ref()
        {
            hook.record_unsampled_neutral_allocations(unsampled_allocs_consumed);
        }

        self.ip = ip;
        self.instructions_executed = exec_ticks;
        self.tier_i_instructions_executed =
            self.tier_i_instructions_executed.saturating_add(tier_i_ops);
        self.tier_i_specialized_instructions_executed = self
            .tier_i_specialized_instructions_executed
            .saturating_add(tier_i_ops);
        if total_writes > 0 {
            self.last_post_run_epoch = None;
            self.seed_epoch = self.seed_epoch.wrapping_add(total_writes);
            if reg_dirty_lowered || max_reg_written_end > self.register_dirty_end {
                self.register_dirty_end = max_reg_written_end;
            }
        }
        self.estimated_memory_bytes = est_mem;
        self.nondeterminism_trace.deterministic_witness = det_witness;
        if reg_bytes_released != 0 || reg_bytes_added != 0 {
            let cached = self.registers_value_bytes.get();
            self.registers_value_bytes.set(cached.map(|bytes| {
                // `reg_bytes_released` and `reg_bytes_added` are cumulative
                // totals across the entire Tier-I burst, so a register written
                // and later overwritten in the same burst can make
                // `reg_bytes_released > bytes`. Apply the signed net delta
                // rather than `bytes.saturating_sub(released).saturating_add(added)`,
                // which would clamp at zero and permanently inflate the cache.
                if reg_bytes_added >= reg_bytes_released {
                    bytes.saturating_add(reg_bytes_added - reg_bytes_released)
                } else {
                    bytes.saturating_sub(reg_bytes_released - reg_bytes_added)
                }
            }));
        }
        if tracked_backedge_delta > 0 {
            self.jit_loop_iteration_counts
                .add_count(tracked_backedge_ip, tracked_backedge_delta);
        }
        if tracked_call_delta > 0 {
            *self
                .jit_function_call_counts
                .entry(tracked_call_fn_idx)
                .or_insert(0) += tracked_call_delta;
        }
        if let Some(oid) = remembered_oid_0 {
            self.gc_remembered_set.insert(oid);
        }
        if let Some(oid) = remembered_oid_1 {
            self.gc_remembered_set.insert(oid);
        }
        if !fast_frames.is_empty() {
            self.materialize_fast_frames(&fast_frames, base, cur_width);
        }
        true
    }

    /// Recursive methods can have no loop header at all. Enter the existing
    /// property-cache runner for one caller instruction and its verified
    /// callee frames. The caller resumes at the very next IP. A side exit
    /// inside a method uses normal FastFrame materialization, including the
    /// receiver and [[HomeObject]]. Leave builtins and leaf methods on their
    /// usual paths so that a single cheap call does not pay for IC setup.
    pub(super) fn execute_fast_method_chain(
        &mut self,
        module: &Ir3Module,
        program: &CompactTier1Program,
        op: FastOp,
        checkpoint_guard: &mut Option<crate::checkpoint::CheckpointGuard>,
    ) -> bool {
        debug_assert_eq!(op.opcode, FastOpcode::CallMethod);
        let Some(Value::Closure(id)) = self
            .registers
            .value
            .get(self.register_base.saturating_add(usize::from(op.rhs)))
        else {
            return false;
        };
        let Some(closure) = self.closures.get(*id as usize) else {
            return false;
        };
        if !program
            .fast_call_fn(closure.function_index)
            .is_some_and(|meta| meta.has_method_call)
            || self.pending_exception.is_some()
            || self.pending_return.is_some()
            || self.call_stack.top_derived_this_binding().is_some()
            || self
                .config
                .instruction_budget
                .saturating_sub(self.instructions_executed)
                <= 8
        {
            return false;
        }
        let Ok(start) = u32::try_from(self.ip) else {
            return false;
        };
        self.execute_hoisted_fast_tarjan_quantum(
            module,
            program,
            CompactLoopQuantum {
                header_scc_id: 0,
                scc_lo: start,
                scc_contiguous_len: 1,
                max_iter_cost: 1,
            },
            checkpoint_guard,
        )
    }

    /// Hoisted fast-call quantum executor over a pre-allocated contiguous
    /// 8-byte `Vec<TaggedVal>` value stack (`RC-1210-4A`,
    /// `bd-rc-2026-12-10-epic-jjbob.7`).
    ///
    /// Triggered directly at `FastOpcode::Call` (including non-loop recursive
    /// entry points like `fib(28)` and deep closure call chains), executing
    /// verified `fast_call_fn` frames on `self.tagged_stack` with zero per-call
    /// heap allocation, zero `Value` drop glue, and bit-exact Tier-R parity on
    /// `instructions_executed`, `seed_epoch`, `deterministic_witness`,
    /// `jit_function_call_counts`, `tripwire_calls`, `estimated_memory_bytes`,
    /// and mid-recursion bailout materialization.
    pub(super) fn execute_hoisted_fast_call_quantum(
        &mut self,
        module: &Ir3Module,
        program: &CompactTier1Program,
        checkpoint_guard: &mut Option<crate::checkpoint::CheckpointGuard>,
    ) -> bool {
        let (gc_no_stress, _gc_safe_at_depth, _gc_trigger_objects, _gc_trigger_bytes) =
            self.fast_quantum_gc_params();
        let checkpoint_density = self.config.checkpoint_density;
        if checkpoint_guard
            .as_ref()
            .is_some_and(|guard| guard.is_cancel_pending() || checkpoint_density <= 3)
        {
            return false;
        }
        if !self.all_register_labels_public
            || !self.pending_lazy_seeds.is_empty()
            || self.pending_exception.is_some()
            || self.pending_return.is_some()
            || !self.public_quantum_context()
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
        {
            return false;
        }
        let call_hooks_enabled = self
            .hook
            .as_ref()
            .is_some_and(|hook| hook.call_hooks_enabled());
        let mut unsampled_calls_remaining = if call_hooks_enabled {
            self.hook
                .as_ref()
                .map_or(0, |hook| hook.neutral_calls_before_sample())
        } else {
            u64::MAX
        };
        if call_hooks_enabled && unsampled_calls_remaining == 0 {
            return false;
        }
        let Some(max_base_mem) = self.fast_quantum_max_base_mem(self.config.max_total_memory_bytes)
        else {
            return false;
        };
        if self.estimated_memory_bytes > max_base_mem {
            return false;
        }

        let budget_limit = self.config.instruction_budget;
        let initial_exec_ticks = self.instructions_executed;
        if initial_exec_ticks.saturating_add(4) > budget_limit {
            return false;
        }

        let fast_ops = program.fast_ops_slice();
        let entry_ip = self.ip;
        let Some(&entry_op) = fast_ops.get(entry_ip) else {
            return false;
        };
        if entry_op.opcode != FastOpcode::Call {
            return false;
        }

        let max_registers = self.config.max_registers as usize;
        let reg_slot_limit = register_file_slot_limit(self.config.max_call_depth, max_registers);
        let max_call_depth = self.config.max_call_depth;
        let max_scope_depth = self.config.max_scope_depth as usize;
        let base_call_depth = self.effective_call_depth();
        let base_scope_depth = self.scope_chain.depth();
        let root_base = self.register_base;
        let root_width = self.register_width;
        let root_frame_limit = self
            .registers
            .value
            .len()
            .saturating_sub(root_base)
            .min(max_registers)
            .min(self.register_labels.len().saturating_sub(root_base));

        let entry_dst = entry_op.dst;
        let entry_callee_reg = usize::from(entry_op.lhs);
        let entry_args_start = usize::from(entry_op.rhs);
        let entry_args_count = entry_op.payload as usize;
        if usize::from(entry_dst) >= root_frame_limit || entry_callee_reg >= root_frame_limit {
            return false;
        }

        let special_closure_meta_mask = self.special_closure_meta_mask(module);

        let mut entry_this = None;
        let (entry_func_idx, entry_closure_id, entry_base_scope_depth, entry_captured_env_len) =
            match &self.registers.value[root_base + entry_callee_reg] {
                Value::Function(idx) => {
                    if !self.call_stack.iter().all(|f| {
                        f.saved_scope_chain.is_none() && f.scope_inert_virtual_scope_bytes == 0
                    }) {
                        return false;
                    }
                    (*idx, None, base_scope_depth, 0)
                }
                Value::Closure(cid) => {
                    let Some(receiver) =
                        self.fast_bare_closure_this(module, *cid, special_closure_meta_mask)
                    else {
                        return false;
                    };
                    entry_this = receiver;
                    let Some(closure) = self.closures.get(*cid as usize) else {
                        return false;
                    };
                    let env_len = closure.captured_env.len();
                    (closure.function_index, Some(*cid), env_len, env_len)
                }
                _ => return false,
            };
        let Some(entry_meta) = program.fast_call_fn(entry_func_idx) else {
            return false;
        };
        if entry_meta.starts_with_sloppy_this
            || base_call_depth >= max_call_depth
            || entry_base_scope_depth >= max_scope_depth
        {
            return false;
        }
        let entry_scope_clone_frames = if entry_meta.scope_inert_leaf {
            1u64
        } else {
            1u64.saturating_add(entry_captured_env_len as u64)
                .saturating_add(base_scope_depth as u64)
        };
        let entry_virtual_stack_bytes = MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES.saturating_add(
            entry_scope_clone_frames.saturating_mul(MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES),
        );
        let mut est_mem = self.estimated_memory_bytes;
        if est_mem.saturating_add(entry_virtual_stack_bytes) > max_base_mem {
            return false;
        }

        let entry_copy_count = entry_args_count.min(usize::from(entry_meta.arity));
        if entry_copy_count > 8
            || entry_args_start.saturating_add(entry_args_count) > root_width.min(root_frame_limit)
        {
            return false;
        }
        let mut entry_args_buf = [TaggedVal::UNDEFINED; 8];
        for (i, slot) in entry_args_buf[..entry_copy_count].iter_mut().enumerate() {
            let Some(tv) = TaggedVal::try_from_scalar_value(
                &self.registers.value[root_base + entry_args_start + i],
            ) else {
                return false;
            };
            *slot = tv;
        }

        let first_phys_base = root_base.saturating_add(root_width);
        let first_width = usize::from(entry_meta.frame_size).min(max_registers);
        let first_physical_end = first_phys_base.saturating_add(max_registers);
        if first_physical_end > reg_slot_limit || first_width == 0 {
            return false;
        }

        // Admission succeeded — take pre-allocated contiguous TaggedVal stack
        // and module IC table for the duration of this fast-call burst.
        let mut stack = std::mem::take(&mut self.tagged_stack);
        stack.clear();
        stack.resize(first_width, TaggedVal::UNDEFINED);
        stack[..entry_copy_count].copy_from_slice(&entry_args_buf[..entry_copy_count]);

        let witness_mode = self.config.witness_mode;
        let ic_key = ModuleIcKey::for_module(module, witness_mode);
        let mut ic_table = self.ic_store.take_or_create(ic_key);
        let scope_stamp = self.scope_chain.structural_stamp();
        let global_id = self.name_resolving_global_object();
        let mut det_witness = self.nondeterminism_trace.deterministic_witness;
        let jit_hot_threshold = self.jit_hot_threshold;

        let mut exec_ticks = initial_exec_ticks + 1;
        let mut extra_exec_ticks = 0u64;
        let mut total_writes = 1u64 + entry_copy_count as u64;
        let mut peak_physical_frame_end = first_physical_end;
        let mut unsampled_calls_consumed = 0u64;
        if call_hooks_enabled {
            if unsampled_calls_remaining != u64::MAX {
                unsampled_calls_remaining -= 1;
            }
            unsampled_calls_consumed = 1;
        }

        let mut tracked_call_fn_idx = entry_func_idx;
        let mut tracked_call_base = self
            .jit_function_call_counts
            .get(&entry_func_idx)
            .copied()
            .unwrap_or(0);
        let mut tracked_call_delta = 1u64;
        if tracked_call_base.wrapping_add(1) == jit_hot_threshold {
            self.instructions_executed = exec_ticks;
            self.estimated_memory_bytes = est_mem;
            self.emit_tier_promotion_event(entry_func_idx, jit_hot_threshold);
            self.emit_tier_promotion_event(entry_func_idx, jit_hot_threshold);
            est_mem = self.estimated_memory_bytes;
        }

        let mut tracked_backedge_ip = usize::MAX;
        let mut tracked_backedge_base = 0u64;
        let mut tracked_backedge_delta = 0u64;

        let mut next_checkpoint_tick = if checkpoint_guard.is_some() && checkpoint_density > 0 {
            ((initial_exec_ticks / checkpoint_density) + 1).saturating_mul(checkpoint_density)
        } else {
            u64::MAX
        };
        let budget_stop_tick = if budget_limit == u64::MAX {
            u64::MAX
        } else {
            budget_limit.saturating_sub(3)
        };
        let mut effective_stop_tick = budget_stop_tick.min(next_checkpoint_tick);

        let mut frames = Vec::with_capacity(64);
        frames.push(FastFrame {
            return_ip: entry_ip + 1,
            return_reg: entry_dst,
            caller_base: root_base,
            caller_width: root_width,
            caller_frame_limit: root_frame_limit,
            caller_closure_id: None,
            caller_scope_depth: base_scope_depth,
            func_idx: entry_func_idx,
            closure_id: entry_closure_id,
            scope_inert_leaf: entry_meta.scope_inert_leaf,
            this_object: entry_this,
            new_target: None,
            construct_this: None,
            super_home_object: None,
        });

        let mut sp = 0usize;
        let mut phys_base = first_phys_base;
        let mut cur_width = first_width;
        let mut active_closure_id = entry_closure_id;
        let mut cur_scope_depth = if entry_meta.scope_inert_leaf {
            entry_base_scope_depth
        } else {
            entry_base_scope_depth.saturating_add(1)
        };
        let mut ip = entry_meta.entry as usize;
        let mut root_return: Option<(u16, TaggedVal)> = None;

        use FastOpcode as Op;
        loop {
            if exec_ticks >= effective_stop_tick {
                if exec_ticks >= next_checkpoint_tick
                    && let Some(guard) = checkpoint_guard.as_ref()
                {
                    if guard.is_cancel_pending() {
                        break;
                    }
                    next_checkpoint_tick =
                        ((exec_ticks / checkpoint_density) + 1).saturating_mul(checkpoint_density);
                    effective_stop_tick = budget_stop_tick.min(next_checkpoint_tick);
                    if exec_ticks >= effective_stop_tick {
                        break;
                    }
                } else {
                    break;
                }
            }
            // A tagged call normally runs to return. For a sustained loop,
            // materialize its active frames once so the dispatcher can use
            // the counted-loop executor. A test-first backedge lands in the
            // body, so wait for the real header before yielding. This is the
            // ordinary pre-op exit, with no synthetic jump or extra charge.
            if tracked_backedge_delta == 32
                && let Some(q) = program.fast_dispatch_quantum_at(ip)
                && q.header_scc_id != 0
                && (3..=32).contains(&q.scc_contiguous_len)
                && q.scc_lo as usize + q.scc_contiguous_len as usize == tracked_backedge_ip + 1
            {
                break;
            }
            let Some(&op) = fast_ops.get(ip) else {
                break;
            };
            match op.opcode {
                Op::LoadInt => {
                    let dst = usize::from(op.dst);
                    if dst >= cur_width {
                        break;
                    }
                    let value = op.payload as i64;
                    let tv = if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value) {
                        TaggedVal::from_js_int(value)
                    } else {
                        TaggedVal::from_f64(value as f64)
                    };
                    stack[sp + dst] = tv;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadFloat => {
                    let dst = usize::from(op.dst);
                    if dst >= cur_width {
                        break;
                    }
                    let f = f64::from_bits(op.payload);
                    if f.is_nan() && op.payload != super::CANONICAL_NAN_BITS {
                        break;
                    }
                    stack[sp + dst] = TaggedVal::from_f64(f);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadBool => {
                    let dst = usize::from(op.dst);
                    if dst >= cur_width {
                        break;
                    }
                    stack[sp + dst] = TaggedVal::from_bool(op.payload != 0);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadNull => {
                    let dst = usize::from(op.dst);
                    if dst >= cur_width {
                        break;
                    }
                    stack[sp + dst] = TaggedVal::NULL;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadThis => {
                    let dst = usize::from(op.dst);
                    if dst >= cur_width {
                        break;
                    }
                    let Some(frame) = frames.last() else { break };
                    stack[sp + dst] = frame
                        .this_object
                        .map_or(TaggedVal::UNDEFINED, TaggedVal::from_object_id);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LoadUndefined => {
                    let dst = usize::from(op.dst);
                    if dst >= cur_width {
                        break;
                    }
                    stack[sp + dst] = TaggedVal::UNDEFINED;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Move => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= cur_width || src >= cur_width {
                        break;
                    }
                    stack[sp + dst] = stack[sp + src];
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Add => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let Some(res) = stack[sp + lhs].fast_num_add(stack[sp + rhs]) else {
                        break;
                    };
                    stack[sp + dst] = res;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Sub => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let Some(res) = stack[sp + lhs].fast_num_sub(stack[sp + rhs]) else {
                        break;
                    };
                    stack[sp + dst] = res;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Mul => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let Some(res) = stack[sp + lhs].fast_num_mul(stack[sp + rhs]) else {
                        break;
                    };
                    stack[sp + dst] = res;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Div => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let (Some(a), Some(b)) = (
                        stack[sp + lhs].to_number_f64(),
                        stack[sp + rhs].to_number_f64(),
                    ) else {
                        break;
                    };
                    let res = a / b;
                    if res.is_nan() {
                        break;
                    }
                    stack[sp + dst] = TaggedVal::from_js_number(res);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Mod => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let res = if let (Some(a), Some(b)) =
                        (stack[sp + lhs].as_smi(), stack[sp + rhs].as_smi())
                    {
                        if b == 0 {
                            break;
                        }
                        if let Some(rem) = a.checked_rem(b) {
                            if a < 0 && rem == 0 {
                                TaggedVal::from_f64(-0.0)
                            } else {
                                TaggedVal::from_smi(rem)
                            }
                        } else {
                            // i32::MIN % -1 == -0.0
                            TaggedVal::from_f64(-0.0)
                        }
                    } else {
                        let (Some(a), Some(b)) = (
                            stack[sp + lhs].to_number_f64(),
                            stack[sp + rhs].to_number_f64(),
                        ) else {
                            break;
                        };
                        let r = a % b;
                        if r.is_nan() {
                            break;
                        }
                        TaggedVal::from_js_number(r)
                    };
                    stack[sp + dst] = res;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Inc | Op::Dec => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= cur_width || src >= cur_width {
                        break;
                    }
                    let delta = if op.opcode == Op::Inc { 1i32 } else { -1i32 };
                    let Some(res) = stack[sp + src].fast_num_add(TaggedVal::from_smi(delta)) else {
                        break;
                    };
                    stack[sp + dst] = res;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::UnaryNeg => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= cur_width || src >= cur_width {
                        break;
                    }
                    let Some(a) = stack[sp + src].to_number_f64() else {
                        break;
                    };
                    let neg = -a;
                    if neg.is_nan() {
                        break;
                    }
                    stack[sp + dst] = TaggedVal::from_js_number(neg);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::UnaryPlus => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= cur_width || src >= cur_width {
                        break;
                    }
                    let tv = stack[sp + src];
                    if tv.as_smi().is_none() && !tv.is_f64() {
                        break;
                    }
                    stack[sp + dst] = tv;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::LogicalNot => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= cur_width || src >= cur_width {
                        break;
                    }
                    let Some(truthy) = stack[sp + src].is_truthy_scalar() else {
                        break;
                    };
                    stack[sp + dst] = TaggedVal::from_bool(!truthy);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::BitNot => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= cur_width || src >= cur_width {
                        break;
                    }
                    let Some(a) = tagged_bitwise_operand(stack[sp + src]) else {
                        break;
                    };
                    stack[sp + dst] = TaggedVal::from_smi(!a);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Void => {
                    let dst = usize::from(op.dst);
                    let src = usize::from(op.lhs);
                    if dst >= cur_width || src >= cur_width {
                        break;
                    }
                    stack[sp + dst] = TaggedVal::UNDEFINED;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Lt | Op::Lte | Op::Gt | Op::Gte => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let a_tv = stack[sp + lhs];
                    let b_tv = stack[sp + rhs];
                    let cmp = if let (Some(a), Some(b)) = (a_tv.as_smi(), b_tv.as_smi()) {
                        match op.opcode {
                            Op::Lt => a < b,
                            Op::Lte => a <= b,
                            Op::Gt => a > b,
                            Op::Gte => a >= b,
                            _ => unreachable!(),
                        }
                    } else {
                        let (Some(a), Some(b)) = (a_tv.to_number_f64(), b_tv.to_number_f64())
                        else {
                            break;
                        };
                        match op.opcode {
                            Op::Lt => a < b,
                            Op::Lte => a <= b,
                            Op::Gt => a > b,
                            Op::Gte => a >= b,
                            _ => unreachable!(),
                        }
                    };
                    stack[sp + dst] = TaggedVal::from_bool(cmp);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::StrictEq | Op::StrictNotEq => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let a_tv = stack[sp + lhs];
                    let b_tv = stack[sp + rhs];
                    let eq = if let (Some(a), Some(b)) = (a_tv.as_smi(), b_tv.as_smi()) {
                        a == b
                    } else if let (Some(a), Some(b)) = (a_tv.to_number_f64(), b_tv.to_number_f64())
                    {
                        a == b
                    } else if a_tv.to_number_f64().is_some() || b_tv.to_number_f64().is_some() {
                        false
                    } else if a_tv.is_inline_str()
                        || b_tv.is_inline_str()
                        || a_tv.as_string_id().is_some()
                        || b_tv.as_string_id().is_some()
                        || a_tv.as_bigint_id().is_some()
                        || b_tv.as_bigint_id().is_some()
                        || a_tv.as_side_table().is_some()
                        || b_tv.as_side_table().is_some()
                    {
                        break;
                    } else {
                        a_tv.to_bits() == b_tv.to_bits()
                    };
                    let res = if op.opcode == Op::StrictNotEq {
                        !eq
                    } else {
                        eq
                    };
                    stack[sp + dst] = TaggedVal::from_bool(res);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Eq | Op::NotEq => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let a_tv = stack[sp + lhs];
                    let b_tv = stack[sp + rhs];
                    let eq = if let (Some(a), Some(b)) = (a_tv.as_smi(), b_tv.as_smi()) {
                        a == b
                    } else if let (Some(a), Some(b)) = (a_tv.to_number_f64(), b_tv.to_number_f64())
                    {
                        a == b
                    } else if a_tv.is_nullish() && b_tv.is_nullish() {
                        true
                    } else if let (Some(a), Some(b)) = (a_tv.as_bool(), b_tv.as_bool()) {
                        a == b
                    } else {
                        break;
                    };
                    let res = if op.opcode == Op::NotEq { !eq } else { eq };
                    stack[sp + dst] = TaggedVal::from_bool(res);
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::BitAnd | Op::BitOr | Op::BitXor | Op::Shl | Op::Shr | Op::Ushr => {
                    let dst = usize::from(op.dst);
                    let lhs = usize::from(op.lhs);
                    let rhs = usize::from(op.rhs);
                    if dst >= cur_width || lhs >= cur_width || rhs >= cur_width {
                        break;
                    }
                    let (Some(a), Some(b)) = (
                        tagged_bitwise_operand(stack[sp + lhs]),
                        tagged_bitwise_operand(stack[sp + rhs]),
                    ) else {
                        break;
                    };
                    let res = match op.opcode {
                        Op::BitAnd => TaggedVal::from_smi(a & b),
                        Op::BitOr => TaggedVal::from_smi(a | b),
                        Op::BitXor => TaggedVal::from_smi(a ^ b),
                        Op::Shl => TaggedVal::from_smi(a.wrapping_shl((b as u32) & 0x1F)),
                        Op::Shr => TaggedVal::from_smi(a.wrapping_shr((b as u32) & 0x1F)),
                        Op::Ushr => TaggedVal::from_js_int(i64::from(
                            (a as u32).wrapping_shr((b as u32) & 0x1F),
                        )),
                        _ => unreachable!(),
                    };
                    stack[sp + dst] = res;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Jump => {
                    let target = op.payload as usize;
                    exec_ticks += 1;
                    if target < ip {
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
                        if tracked_backedge_base.wrapping_add(tracked_backedge_delta)
                            == jit_hot_threshold
                        {
                            self.instructions_executed = exec_ticks;
                            self.estimated_memory_bytes = est_mem;
                            self.emit_tier_promotion_event(0, jit_hot_threshold);
                            est_mem = self.estimated_memory_bytes;
                        }
                    }
                    ip = target;
                }
                Op::JumpIf | Op::JumpIfNot => {
                    let cond = usize::from(op.lhs);
                    if cond >= cur_width {
                        break;
                    }
                    let Some(truthy) = stack[sp + cond].is_truthy_scalar() else {
                        break;
                    };
                    let taken = if op.opcode == Op::JumpIf {
                        truthy
                    } else {
                        !truthy
                    };
                    exec_ticks += 1;
                    if taken {
                        let target = op.payload as usize;
                        if target < ip {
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
                            if tracked_backedge_base.wrapping_add(tracked_backedge_delta)
                                == jit_hot_threshold
                            {
                                self.instructions_executed = exec_ticks;
                                self.estimated_memory_bytes = est_mem;
                                self.emit_tier_promotion_event(0, jit_hot_threshold);
                                est_mem = self.estimated_memory_bytes;
                            }
                        }
                        ip = target;
                    } else {
                        ip += 1;
                    }
                }
                Op::JumpIfNullish => {
                    let cond = usize::from(op.lhs);
                    if cond >= cur_width {
                        break;
                    }
                    let taken = stack[sp + cond].is_nullish();
                    exec_ticks += 1;
                    if taken {
                        let target = op.payload as usize;
                        if target < ip {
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
                            if tracked_backedge_base.wrapping_add(tracked_backedge_delta)
                                == jit_hot_threshold
                            {
                                self.instructions_executed = exec_ticks;
                                self.estimated_memory_bytes = est_mem;
                                self.emit_tier_promotion_event(0, jit_hot_threshold);
                                est_mem = self.estimated_memory_bytes;
                            }
                        }
                        ip = target;
                    } else {
                        ip += 1;
                    }
                }
                Op::LoadName => {
                    let dst = usize::from(op.dst);
                    if dst >= cur_width {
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
                            closure_id: cached_cid,
                            slot,
                            witness,
                            ..
                        } if *cached_gid == gid
                            && *cached_stamp == scope_stamp
                            && *cached_cid == active_closure_id =>
                        {
                            if let Some((cur_shape, obj)) =
                                self.heap.value.get_with_shape(gid.0 as usize)
                                && cur_shape == *global_shape_id
                                && let Some(tv) =
                                    obj.properties.get_ordinary_slot_tagged(*slot).or_else(|| {
                                        obj.properties
                                            .get_ordinary_slot_value(*slot)
                                            .and_then(|v| TaggedVal::try_from_scalar_value(&v))
                                    })
                            {
                                witness.fold_into_mode(witness_mode, &mut det_witness);
                                Some(tv)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    let tv = if let Some(tv) = hit {
                        tv
                    } else {
                        let mut read_witness = det_witness;
                        let Some(val) = self.fast_load_name_ic_miss(
                            module,
                            ic_slot,
                            FastGlobalNameKey {
                                gid,
                                pool_idx: op.payload as u32,
                                scope_stamp,
                                active_closure_id,
                            },
                            &mut read_witness,
                        ) else {
                            break;
                        };
                        let Some(tv) = TaggedVal::try_from_scalar_value(&val) else {
                            break;
                        };
                        det_witness = read_witness;
                        tv
                    };
                    stack[sp + dst] = tv;
                    total_writes += 1;
                    exec_ticks += 3;
                    extra_exec_ticks += 2;
                    ip += 1;
                }
                Op::LoadScoped => {
                    let dst = usize::from(op.dst);
                    if dst >= cur_width {
                        break;
                    }
                    let ic_slot = &mut ic_table.slots[ip];
                    let rc_opt = match ic_slot {
                        IpIcSlot::ScopedCell {
                            closure_id: cached_cid,
                            scope_stamp: cached_stamp,
                            cell,
                            ..
                        } if *cached_cid == active_closure_id && *cached_stamp == scope_stamp => {
                            cell.upgrade()
                        }
                        _ => None,
                    };
                    let rc = if let Some(rc) = rc_opt {
                        rc
                    } else {
                        let Some(populated) = self.populate_scoped_cell_ic(
                            module,
                            op.payload as u32,
                            active_closure_id,
                            scope_stamp,
                        ) else {
                            break;
                        };
                        let IpIcSlot::ScopedCell { ref cell, .. } = populated else {
                            break;
                        };
                        let Some(rc) = cell.upgrade() else {
                            break;
                        };
                        *ic_slot = populated;
                        rc
                    };
                    let tv = {
                        let Ok(state) = rc.try_borrow() else {
                            break;
                        };
                        if !state.initialized || !matches!(state.label, Label::Public) {
                            break;
                        }
                        let Some(tv) = TaggedVal::try_from_scalar_value(&state.value) else {
                            break;
                        };
                        tv
                    };
                    stack[sp + dst] = tv;
                    total_writes += 1;
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::StoreScoped => {
                    let src = usize::from(op.lhs);
                    if src >= cur_width {
                        break;
                    }
                    let Some(val) = stack[sp + src].try_to_scalar_value() else {
                        break;
                    };
                    let ic_slot = &mut ic_table.slots[ip];
                    let rc_opt = match ic_slot {
                        IpIcSlot::ScopedCell {
                            closure_id: cached_cid,
                            scope_stamp: cached_stamp,
                            cell,
                            immutable: false,
                        } if *cached_cid == active_closure_id && *cached_stamp == scope_stamp => {
                            cell.upgrade()
                        }
                        _ => None,
                    };
                    let rc = if let Some(rc) = rc_opt {
                        rc
                    } else {
                        let Some(populated) = self.populate_scoped_cell_ic(
                            module,
                            op.payload as u32,
                            active_closure_id,
                            scope_stamp,
                        ) else {
                            break;
                        };
                        let IpIcSlot::ScopedCell {
                            ref cell,
                            immutable: false,
                            ..
                        } = populated
                        else {
                            break;
                        };
                        let Some(rc) = cell.upgrade() else {
                            break;
                        };
                        *ic_slot = populated;
                        rc
                    };
                    let stored = {
                        let Ok(mut state) = rc.try_borrow_mut() else {
                            break;
                        };
                        if !state.initialized
                            || state.live_export.is_some()
                            || !matches!(state.label, Label::Public)
                            || !Self::static_register_value(&state.value)
                        {
                            false
                        } else {
                            state.value = val;
                            true
                        }
                    };
                    if !stored {
                        break;
                    }
                    exec_ticks += 1;
                    ip += 1;
                }
                Op::Call => {
                    if call_hooks_enabled && unsampled_calls_remaining == 0 {
                        break;
                    }
                    let dst = op.dst;
                    let callee_reg = usize::from(op.lhs);
                    let args_start = usize::from(op.rhs);
                    let args_count = op.payload as usize;
                    if usize::from(dst) >= cur_width || callee_reg >= cur_width {
                        break;
                    }
                    let callee_tv = stack[sp + callee_reg];
                    let mut call_this = None;
                    let (func_idx, callee_closure_id, callee_base_scope_depth, captured_env_len) =
                        if let Some(cid) = callee_tv.as_closure() {
                            let Some(receiver) =
                                self.fast_bare_closure_this(module, cid, special_closure_meta_mask)
                            else {
                                break;
                            };
                            call_this = receiver;
                            let Some(closure) = self.closures.get(cid as usize) else {
                                break;
                            };
                            let env_len = closure.captured_env.len();
                            (closure.function_index, Some(cid), env_len, env_len)
                        } else if let Some(idx) = callee_tv.as_function() {
                            if active_closure_id.is_some() {
                                break;
                            }
                            (idx, None, cur_scope_depth, 0)
                        } else {
                            break;
                        };
                    let Some(meta) = program.fast_call_fn(func_idx) else {
                        break;
                    };
                    if meta.starts_with_sloppy_this
                        || base_call_depth.saturating_add(frames.len()) >= max_call_depth
                        || callee_base_scope_depth >= max_scope_depth
                    {
                        break;
                    }
                    let scope_clone_frames = if meta.scope_inert_leaf {
                        1u64
                    } else {
                        1u64.saturating_add(captured_env_len as u64)
                            .saturating_add(cur_scope_depth as u64)
                    };
                    let virtual_frame_bytes = MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES.saturating_add(
                        scope_clone_frames.saturating_mul(MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES),
                    );
                    let virtual_stack_bytes =
                        ((frames.len() + 1) as u64).saturating_mul(virtual_frame_bytes);
                    if est_mem.saturating_add(virtual_stack_bytes) > max_base_mem {
                        break;
                    }
                    let copy_count = args_count.min(usize::from(meta.arity));
                    if copy_count > 8 || args_start.saturating_add(args_count) > cur_width {
                        break;
                    }
                    let next_phys_base = phys_base.saturating_add(cur_width);
                    let callee_width = usize::from(meta.frame_size).min(max_registers);
                    let physical_frame_end = next_phys_base.saturating_add(max_registers);
                    if physical_frame_end > reg_slot_limit || callee_width == 0 {
                        break;
                    }

                    // The private tagged stack outlives each child return.
                    // Reconstruct its last child windows and remember the
                    // deepest physical extent for the ordinary epilogue.
                    if meta.repeated_calls
                        && let Some(closure) = callee_closure_id
                        && active_closure_id == Some(closure)
                        && module.header.source_hash.is_some()
                        && call_this.is_none()
                        && !meta.scope_inert_leaf
                        && cur_scope_depth == captured_env_len + 1
                        && args_count == 1
                        && tracked_call_fn_idx == func_idx
                        && let Some(argument) = stack[sp + args_start].as_smi()
                    {
                        let depth = max_call_depth
                            .saturating_sub(base_call_depth)
                            .min(((max_base_mem - est_mem) / virtual_frame_bytes) as usize)
                            .saturating_sub(frames.len());
                        let request = recursive_call::Call {
                            closure,
                            argument: i64::from(argument),
                            base: next_phys_base,
                            destination: recursive_call::Destination::Tagged {
                                stack: &mut stack,
                                first_base: first_phys_base,
                            },
                            ticks: budget_stop_tick.saturating_sub(exec_ticks),
                            calls: unsampled_calls_remaining.min(leaf_loop::before_promotion(
                                tracked_call_base.saturating_add(tracked_call_delta),
                                jit_hot_threshold,
                            )),
                            depth,
                            checkpoint: checkpoint_guard.as_ref(),
                            witness: det_witness,
                        };
                        if let Some(batch) =
                            recursive_call::attempt(self, module, program, &ic_table, request)
                        {
                            if call_hooks_enabled {
                                if unsampled_calls_remaining != u64::MAX {
                                    unsampled_calls_remaining -= batch.calls;
                                }
                                unsampled_calls_consumed += batch.calls;
                            }
                            tracked_call_delta += batch.calls;
                            exec_ticks += batch.ticks;
                            extra_exec_ticks += batch.extra_ticks;
                            det_witness = batch.witness;
                            total_writes += batch.writes;
                            peak_physical_frame_end =
                                peak_physical_frame_end.max(batch.peak_physical_end);
                            stack[sp + usize::from(dst)] = TaggedVal::from_js_int(batch.result);
                            ip += 1;
                            continue;
                        }
                    }

                    // Record JIT function call count (matching Tier-R double promote event).
                    if tracked_call_fn_idx != func_idx {
                        if tracked_call_delta > 0 {
                            *self
                                .jit_function_call_counts
                                .entry(tracked_call_fn_idx)
                                .or_insert(0) += tracked_call_delta;
                        }
                        tracked_call_fn_idx = func_idx;
                        tracked_call_base = self
                            .jit_function_call_counts
                            .get(&func_idx)
                            .copied()
                            .unwrap_or(0);
                        tracked_call_delta = 0;
                    }
                    tracked_call_delta += 1;
                    let total_calls = tracked_call_base.wrapping_add(tracked_call_delta);
                    if total_calls == jit_hot_threshold {
                        self.instructions_executed = exec_ticks + 1;
                        self.estimated_memory_bytes = est_mem;
                        self.emit_tier_promotion_event(func_idx, total_calls);
                        self.emit_tier_promotion_event(func_idx, total_calls);
                        est_mem = self.estimated_memory_bytes;
                    }

                    if physical_frame_end > peak_physical_frame_end {
                        peak_physical_frame_end = physical_frame_end;
                    }
                    let next_sp = sp + cur_width;
                    let next_end = next_sp + callee_width;
                    // A call clears the entire dirty tail, including registers
                    // left by a wider or deeper sibling. A return only moves
                    // the cursor. Keep stack.len() at the last clear boundary.
                    stack.truncate(next_sp);
                    stack.resize(next_end, TaggedVal::UNDEFINED);
                    for i in 0..copy_count {
                        stack[next_sp + i] = stack[sp + args_start + i];
                    }
                    total_writes += 1 + copy_count as u64;
                    if call_hooks_enabled {
                        if unsampled_calls_remaining != u64::MAX {
                            unsampled_calls_remaining -= 1;
                        }
                        unsampled_calls_consumed += 1;
                    }

                    frames.push(FastFrame {
                        return_ip: ip + 1,
                        return_reg: dst,
                        caller_base: phys_base,
                        caller_width: cur_width,
                        caller_frame_limit: cur_width,
                        caller_closure_id: active_closure_id,
                        caller_scope_depth: cur_scope_depth,
                        func_idx,
                        closure_id: callee_closure_id,
                        scope_inert_leaf: meta.scope_inert_leaf,
                        this_object: call_this,
                        new_target: None,
                        construct_this: None,
                        super_home_object: None,
                    });
                    sp = next_sp;
                    phys_base = next_phys_base;
                    cur_width = callee_width;
                    active_closure_id = callee_closure_id;
                    cur_scope_depth = if meta.scope_inert_leaf {
                        callee_base_scope_depth
                    } else {
                        callee_base_scope_depth.saturating_add(1)
                    };
                    exec_ticks += 1;
                    ip = meta.entry as usize;
                }
                Op::Return | Op::ReturnUndefined => {
                    let is_undef = op.opcode == Op::ReturnUndefined;
                    let val_reg = usize::from(op.lhs);
                    if !is_undef && val_reg >= cur_width {
                        break;
                    }
                    let ret_tv = if is_undef {
                        TaggedVal::UNDEFINED
                    } else {
                        stack[sp + val_reg]
                    };
                    let Some(tframe) = frames.pop() else {
                        break;
                    };
                    exec_ticks += 1;
                    total_writes += 1;
                    ip = tframe.return_ip;
                    if frames.is_empty() {
                        root_return = Some((tframe.return_reg, ret_tv));
                        break;
                    }
                    phys_base = tframe.caller_base;
                    sp = phys_base - first_phys_base;
                    cur_width = tframe.caller_width;
                    active_closure_id = tframe.caller_closure_id;
                    cur_scope_depth = tframe.caller_scope_depth;
                    stack[sp + usize::from(tframe.return_reg)] = ret_tv;
                }
                _ => break,
            }
        }

        // Epilogue: restore module IC table and commit all batched VM state ONCE.
        self.ic_store.restore(ic_key, ic_table);
        let tier_i_ops = exec_ticks - initial_exec_ticks - extra_exec_ticks;
        if let Some(guard) = checkpoint_guard.as_mut() {
            guard.advance_steps(tier_i_ops);
        }
        if unsampled_calls_consumed > 0
            && let Some(hook) = self.hook.as_ref()
        {
            hook.record_unsampled_neutral_calls(unsampled_calls_consumed);
        }

        self.ip = ip;
        self.instructions_executed = exec_ticks;
        self.tier_i_instructions_executed =
            self.tier_i_instructions_executed.saturating_add(tier_i_ops);
        self.tier_i_specialized_instructions_executed = self
            .tier_i_specialized_instructions_executed
            .saturating_add(tier_i_ops);
        self.last_post_run_epoch = None;
        self.seed_epoch = self.seed_epoch.wrapping_add(total_writes);
        self.estimated_memory_bytes = est_mem;
        self.nondeterminism_trace.deterministic_witness = det_witness;
        if tracked_backedge_delta > 0 {
            self.jit_loop_iteration_counts
                .add_count(tracked_backedge_ip, tracked_backedge_delta);
        }
        if tracked_call_delta > 0 {
            *self
                .jit_function_call_counts
                .entry(tracked_call_fn_idx)
                .or_insert(0) += tracked_call_delta;
        }

        // Preserve legacy fixed-stride physical register/label extent for exact
        // snapshot memory-budget parity.
        if peak_physical_frame_end > self.registers.value.len() {
            self.registers
                .value
                .resize(peak_physical_frame_end, Value::Undefined);
        }
        if peak_physical_frame_end > self.register_labels.len() {
            self.register_labels.resize_public(peak_physical_frame_end);
        }

        // The register file outlives the control stack. Even after a clean
        // return, a budget stop can expose the most recent callee's registers.
        // Publish the contiguous image through the last call's window and
        // clear only the part of the previous dirty tail beyond that window.
        let mut reg_bytes_released = 0u64;
        let mut publish = |slot: &mut Value, tv: TaggedVal| {
            let value = tv
                .try_to_scalar_value()
                .expect("fast-call stack holds only scalar TaggedVals");
            if Self::static_register_value(slot) {
                std::mem::forget(std::mem::replace(slot, value));
            } else {
                let old_bytes = Self::estimate_value_bytes(slot);
                reg_bytes_released = reg_bytes_released.saturating_add(old_bytes);
                *slot = value;
            }
        };
        let end = first_phys_base + stack.len();
        let image = &mut self.registers.value[first_phys_base..end];
        for (slot, &tv) in image.iter_mut().zip(&stack) {
            publish(slot, tv);
        }
        let old_dirty = self.register_dirty_end.min(self.registers.value.len());
        if old_dirty > end {
            for slot in &mut self.registers.value[end..old_dirty] {
                if !matches!(slot, Value::Undefined) {
                    publish(slot, TaggedVal::UNDEFINED);
                }
            }
        }
        self.register_dirty_end = end;
        if let Some((ret_reg, ret_tv)) = root_return {
            let dst_phys = root_base + usize::from(ret_reg);
            publish(&mut self.registers.value[dst_phys], ret_tv);
        } else {
            // Only active frames resume at the saved instruction pointer.
            self.materialize_fast_frames(&frames, phys_base, cur_width);
        }

        if reg_bytes_released != 0 {
            self.estimated_memory_bytes = self
                .estimated_memory_bytes
                .saturating_sub(reg_bytes_released);
            let cached = self.registers_value_bytes.get();
            self.registers_value_bytes
                .set(cached.map(|bytes| bytes.saturating_sub(reg_bytes_released)));
        }

        stack.clear();
        self.tagged_stack = stack;
        true
    }

    /// A callback may only peek at an ordinary own data field. Consult the
    /// same native-object exclusions as GetPropertyStatic, and stage the
    /// witness on the caller's private copy until the whole callback succeeds.
    fn callback_own_field(
        &self,
        object: FastScalar,
        key: &JsString,
        witness: &mut DeterministicEventWitness,
    ) -> Option<FastScalar> {
        let FastScalar::Object(id) = object else {
            return None;
        };
        let name = key.as_str()?;
        if name.starts_with("~pk~")
            || name == "prototype"
            || self.legacy_regexp_read_label.is_some()
            || self.object_mutation_labels.contains_key(&id)
            || self.binary_storage_label_ref(id).is_some()
            || self.is_module_namespace(id)
        {
            return None;
        }
        let property = RuntimePropertyKey::String(key.clone());
        let target = self.ordinary_own_property_read_object(id, &property)?;
        if !matches!(
            target
                .property_labels()
                .and_then(|labels| labels.get_exact(key)),
            None | Some(Label::Public)
        ) {
            return None;
        }
        // A borrowed map lookup can build a cold projection of the entire
        // object (including unrelated array elements). Resolve the live slot
        // once. The fallback map already owns its values and can lend one
        // directly, without cloning dynamic payloads on a rejected read.
        let properties = &target.properties;
        let decode = |tagged: TaggedVal| {
            if tagged.is_inline_str() {
                return None;
            }
            FastScalar::from_public_prop(
                &tagged.try_to_scalar_value()?,
                &self.closure_method_metadata,
            )
        };
        let value = if let Some(slot) = properties.ordinary_slot_of(name) {
            if properties.is_shaped() {
                decode(properties.get_ordinary_slot_tagged(slot)?)?
            } else {
                FastScalar::from_public_prop(
                    properties.get_ordinary_slot(slot)?,
                    &self.closure_method_metadata,
                )?
            }
        } else {
            let index = Self::canonical_array_index_key(name)?;
            if let Some(tagged) = properties.get_index_tagged(index) {
                decode(tagged)?
            } else {
                // No packed slot. Sparse entries live in the map.
                FastScalar::from_public_prop(
                    properties.get_index(index)?,
                    &self.closure_method_metadata,
                )?
            }
        };
        fold_own_string_property_found_mode(self.config.witness_mode, witness, name, id);
        Some(value)
    }

    /// Evaluate a bounded, same-program leaf before opening a native callback
    /// boundary. Stage the registers, witness and at most one cell update.
    /// A miss therefore runs CallMethod at the original IP with the original
    /// arguments, hook counters, budget, GC request and caller state.
    ///
    /// The caller has already admitted the isolated call site and snapshot.
    /// Keep both physical register windows, even though no Rust frame needs to
    /// wait for the guest. Later snapshot and collection preflights observe them.
    pub(super) fn try_fast_public_callback(
        &mut self,
        module: &Ir3Module,
        callee: &Value,
        receiver: &Value,
        arguments: &[Value],
    ) -> Option<Value> {
        let window = self.public_callback_window(module, callee, receiver, arguments)?;
        self.run_public_callback(module, callee, arguments, window, CallbackUse::General)
    }

    fn public_callback_window(
        &self,
        module: &Ir3Module,
        callee: &Value,
        receiver: &Value,
        arguments: &[Value],
    ) -> Option<CallbackWindow> {
        self.admit_callback_window(
            module,
            callee,
            receiver,
            arguments,
            CallbackPlacement::Nested,
        )
    }

    /// An existing Public result must survive the callback. The ordinary
    /// dispatcher therefore parks the caller even for a same-module leaf.
    /// The caller has already checked the aggregate label and preflighted
    /// the owner, depth, argument count and snapshot.
    pub(super) fn try_fast_isolated_public_callback(
        &mut self,
        module: &Ir3Module,
        callee: &Value,
        receiver: &Value,
        arguments: &[Value],
    ) -> Option<Value> {
        if self.pending_hostcall_result_label != Some(Label::Public)
            || self.active_inline_callback_context_label != Some(Label::Public)
        {
            return None;
        }
        let window = self.admit_callback_window(
            module,
            callee,
            receiver,
            arguments,
            CallbackPlacement::Isolated,
        )?;
        self.run_public_callback(module, callee, arguments, window, CallbackUse::General)
    }

    fn admit_callback_window(
        &self,
        module: &Ir3Module,
        callee: &Value,
        receiver: &Value,
        arguments: &[Value],
        placement: CallbackPlacement,
    ) -> Option<CallbackWindow> {
        let (identity, program) = self.top_level_compact_tier1.as_ref()?;
        if !identity.matches(module)
            || !self.all_register_labels_public
            || !self.pc_label_stack.is_empty()
            || !self.pending_lazy_seeds.is_empty()
            || !self.seeded_register_labels.is_empty()
            || !self.mapped_argument_bindings.is_empty()
            || self.profiling_data.is_some()
            || self.state_capture_tick.is_some()
            || self.active_generated_function_artifact.is_some()
            || self.pending_exception.is_some()
            || self.pending_exception_label != Label::Public
            || self.pending_return.is_some()
            || self.pending_finally_entry.is_some()
            || (placement == CallbackPlacement::Nested
                && self.pending_hostcall_result_label.is_some())
            || self.generator_delegation.is_some()
            || self
                .active_execution_context_label()
                .is_some_and(|label| *label != Label::Public)
            || self.effective_call_depth().saturating_add(1) >= self.config.max_call_depth
            || self.native_run_loop_depth
                > self
                    .config
                    .max_call_depth
                    .min(super::MAX_NATIVE_RUN_LOOP_DEPTH)
            || arguments.len() > CALLBACK_REGISTERS
            || !Self::static_register_value(receiver)
            || !arguments.iter().all(Self::static_register_value)
        {
            return None;
        }
        let (function_index, environment) = match callee {
            Value::Function(index) => (*index, None),
            Value::Closure(id) => {
                if self
                    .closure_module_origins
                    .get(id)
                    .is_some_and(|origin| origin != &module.header.source_label)
                    || self.closure_generated_function_artifacts.contains_key(id)
                    || self.closure_method_metadata.contains_key(id)
                    || self.closure_lexical_super_metadata.contains_key(id)
                    || self.arrow_derived_this.contains_key(id)
                    || self
                        .arrow_lexical_this
                        .get(id)
                        .is_some_and(|(value, label)| {
                            *label != Label::Public || !Self::static_register_value(value)
                        })
                {
                    return None;
                }
                let closure = self.closures.get(*id as usize)?;
                (
                    closure.function_index,
                    Some(closure.captured_env.as_slice()),
                )
            }
            _ => return None,
        };
        let meta = program.fast_call_fn(function_index)?;
        let width = usize::from(meta.frame_size);
        let max_regs = self.config.max_registers as usize;
        let wrapper_width = 2 + arguments.len();
        if width > CALLBACK_REGISTERS || width.max(wrapper_width) > max_regs {
            return None;
        }

        // A nested callback writes warm, zero-payload registers. An
        // isolated callback starts at zero in fresh, empty files, then
        // discards both frames. The caller's dirty tail stays intact.
        let wrapper_base = match placement {
            CallbackPlacement::Nested => self.register_base.checked_add(self.register_width)?,
            CallbackPlacement::Isolated => 0,
        };
        let frame_base = wrapper_base.checked_add(wrapper_width)?;
        let physical_end = frame_base.checked_add(max_regs)?;
        let end = frame_base + width;
        if physical_end > register_file_slot_limit(self.config.max_call_depth, max_regs) {
            return None;
        }
        if placement == CallbackPlacement::Nested
            && (physical_end > self.registers.len().min(self.register_labels.len())
                || self.register_dirty_end > end
                || !self.registers[wrapper_base..end]
                    .iter()
                    .all(Self::static_register_value))
        {
            return None;
        }

        // No dynamic values/labels in either frame. Conservatively bound both
        // scope copies, both frame headers, the empty callee scope and the
        // CallMethod/Halt site simultaneously. Near a limit, let the ordinary
        // path decide the precise refusal point and collect at its safe points.
        let scope_depth =
            environment.map_or_else(|| self.scope_chain.depth(), |frames| frames.len());
        if scope_depth >= self.config.max_scope_depth as usize {
            return None;
        }
        let frame_bytes =
            MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES + std::mem::size_of::<Option<ObjectId>>() as u64;
        let extra = Self::isolated_call_site_bytes()
            .saturating_add(2 * frame_bytes + MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES)
            .saturating_add(environment.map_or(0, Self::estimate_scope_chain_bytes))
            .saturating_add(Self::estimate_scope_chain_bytes(&self.scope_chain.frames));
        // Both the parked caller and the live scope can be charged during
        // an isolated call. Check the combined peak even though a successful
        // staged evaluation allocates neither file.
        let extra = match placement {
            CallbackPlacement::Nested => extra,
            CallbackPlacement::Isolated => {
                extra.checked_add(self.module_execution_snapshot_memory_bytes())?
            }
        };
        let peak = self.estimated_memory_bytes.checked_add(extra)?;
        let (no_stress, _, objects, bytes) = self.fast_quantum_gc_params();
        if !no_stress
            || self.heap.live_len() >= objects
            || peak >= bytes
            || self.memory_request_exceeds_budget(peak, self.config.max_total_memory_bytes)
        {
            return None;
        }

        // Frame-width verification applies within this function only. A
        // fall-through into the next function must resume normal dispatch.
        let body_limit = module
            .function_table
            .get(function_index as usize + 1)
            .map_or(program.fast_ops_slice().len(), |next| next.entry as usize);
        Some(CallbackWindow {
            placement,
            meta,
            body_limit,
            wrapper_base,
            frame_base,
            end,
            frame_bytes: extra,
        })
    }

    fn run_public_callback(
        &mut self,
        module: &Ir3Module,
        callee: &Value,
        arguments: &[Value],
        window: CallbackWindow,
        usage: CallbackUse,
    ) -> Option<Value> {
        use FastOpcode as Op;
        const MAX_STEPS: usize = 32;

        let hook = self.hook.as_ref();
        if hook.is_some_and(|h| h.instruction_hooks_enabled()) {
            return None;
        }
        let call_hook = hook.filter(|h| h.call_hooks_enabled());
        if call_hook.is_some_and(|h| h.neutral_calls_before_sample() == 0) {
            return None;
        }
        let CallbackWindow {
            meta, body_limit, ..
        } = window;
        let mut locals = [FastScalar::Undefined; CALLBACK_REGISTERS];
        let copied = arguments.len().min(usize::from(meta.arity));
        for (reg, arg) in locals[..copied].iter_mut().zip(arguments) {
            *reg = FastScalar::from_value(arg)?;
        }
        let (_, program) = self.top_level_compact_tier1.as_ref()?;
        let body = program
            .fast_ops_slice()
            .get(meta.entry as usize..body_limit)?;
        let mut witness = self.nondeterminism_trace.deterministic_witness;
        let mut observations = 0u64;
        let mut cell_write = None;
        let mut result = None;
        let mut pc = 0usize;
        let mut branches = 0u64;
        for executed in 1..=MAX_STEPS {
            let op = body.get(pc)?;
            pc += 1;
            let lhs = || locals[usize::from(op.lhs)];
            let value = match op.opcode {
                Op::Return | Op::ReturnUndefined => {
                    let value = if op.opcode == Op::Return {
                        lhs()
                    } else {
                        FastScalar::Undefined
                    };
                    result = Some((value, executed as u64));
                    break;
                }
                Op::Jump | Op::JumpIf | Op::JumpIfNot | Op::JumpIfNullish => {
                    // A Public condition does not push a PC label. Only follow
                    // forward edges within this activation. A backedge needs
                    // the normal loop counters and promotion checks.
                    let taken = match op.opcode {
                        Op::Jump => true,
                        Op::JumpIfNullish => {
                            matches!(lhs(), FastScalar::Null | FastScalar::Undefined)
                        }
                        _ => fast_is_truthy(&lhs().into_value()) == (op.opcode == Op::JumpIf),
                    };
                    if taken {
                        let target = usize::try_from(op.payload)
                            .ok()?
                            .checked_sub(meta.entry as usize)?;
                        if target < pc || target >= body.len() {
                            return None;
                        }
                        pc = target;
                    }
                    branches += 1;
                    continue;
                }
                Op::LoadInt => {
                    let n = op.payload as i64;
                    if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) {
                        FastScalar::Int(n)
                    } else {
                        FastScalar::Float(Float64::new(n as f64))
                    }
                }
                Op::LoadFloat => FastScalar::Float(Float64::new(f64::from_bits(op.payload))),
                Op::LoadBool => FastScalar::Bool(op.payload != 0),
                Op::LoadNull => FastScalar::Null,
                Op::LoadUndefined => FastScalar::Undefined,
                Op::Move => lhs(),
                // Parking may expose scope aliases or require a property
                // observation under the temporary aggregate. Isolated
                // evaluation covers register-only operations.
                Op::GetPropertyStatic | Op::LoadScoped | Op::StoreScoped
                    if window.placement == CallbackPlacement::Isolated =>
                {
                    return None;
                }
                // A comparison reuses the physical window only. Read current
                // cells on every call, and let the ordinary comparator handle
                // writes and any result whose ToNumber can call guest code.
                Op::StoreScoped if usage == CallbackUse::ReadOnlyComparison => return None,
                Op::GetPropertyStatic => {
                    let key = module.constant_pool.get(op.payload as usize)?;
                    let value = self.callback_own_field(lhs(), key, &mut witness)?;
                    // reflect_observe_own_data_property charges one extra unit
                    // in a callback context, even when both labels are Public.
                    observations += u64::from(self.active_inline_callback_context_label.is_some());
                    value
                }
                Op::LoadScoped | Op::StoreScoped => {
                    // The pushed callee scope is empty. Follow the *current*
                    // captured cells, including per-iteration replacements.
                    // A second access after a tentative store might alias it.
                    if cell_write.is_some() {
                        return None;
                    }
                    let name = module.constant_pool.get(op.payload as usize)?.as_str()?;
                    let scopes = match callee {
                        Value::Closure(id) => &self.closures.get(*id as usize)?.captured_env,
                        _ => &self.scope_chain.frames,
                    };
                    let binding = scopes.iter().rev().find_map(|frame| frame.get(name))?;
                    let state = binding.state.try_borrow().ok()?;
                    if !state.initialized || state.label != Label::Public {
                        return None;
                    }
                    if op.opcode == Op::StoreScoped {
                        let new = lhs();
                        if binding.kind.is_immutable()
                            || state.live_export.is_some()
                            || !self.mapped_argument_aliases.is_empty()
                            || !Self::static_register_value(&state.value)
                            || new.is_object_like()
                        {
                            return None;
                        }
                        cell_write = Some((&binding.state, new));
                        continue;
                    }
                    FastScalar::from_value(&state.value)?
                }
                Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Div
                | Op::Mod
                | Op::Lt
                | Op::Lte
                | Op::Gt
                | Op::Gte
                | Op::StrictEq
                | Op::StrictNotEq => {
                    lhs().callback_binary(op.opcode, locals[usize::from(op.rhs)])?
                }
                _ => return None,
            };
            locals[usize::from(op.dst)] = value;
        }
        let (value, body_steps) = result?;
        if usage == CallbackUse::ReadOnlyComparison && value.is_object_like() {
            return None;
        }
        let steps = body_steps + 2; // The same CallMethod and Halt as the trampoline.
        let next = self
            .instructions_executed
            .checked_add(steps + observations)?;
        if next > self.config.instruction_budget
            || self
                .config
                .cancellation_token
                .as_ref()
                .is_some_and(|token| {
                    token.is_cancelled()
                        || self.config.checkpoint_density == 0
                        || self.instructions_executed / self.config.checkpoint_density
                            != next / self.config.checkpoint_density
                })
        {
            return None;
        }

        // Acquiring the cell is the last fallible step. One initialized
        // Public scalar replaces another, so the shared cell's payload charge
        // stays zero in every snapshot. No live export or arguments alias can
        // publish the store. Neither branches nor StoreScoped write a register.
        let body_writes = body_steps - branches - u64::from(cell_write.is_some());
        if let Some((cell, scalar)) = cell_write {
            cell.try_borrow_mut().ok()?.value = scalar.into_value();
        }
        self.nondeterminism_trace.deterministic_witness = witness;
        if let Some(hook) = call_hook {
            hook.record_unsampled_neutral_calls(1);
        }
        match window.placement {
            CallbackPlacement::Nested => {
                self.publish_callback_frames(window, callee, arguments, value, &locals);
            }
            CallbackPlacement::Isolated => {
                // The caller's files and pending result are restored
                // verbatim. Only the fact that a callback ran escapes.
                self.mark_inline_callback_started();
                self.gc_nested_request = None;
                self.last_post_run_epoch = None;
            }
        }
        self.advance_public_callbacks(window, steps, body_writes, 1);
        self.instructions_executed = next;
        Some(value.into_value())
    }

    #[inline]
    fn publish_callback_frames(
        &mut self,
        window: CallbackWindow,
        callee: &Value,
        arguments: &[Value],
        value: FastScalar,
        locals: &[FastScalar],
    ) {
        let CallbackWindow {
            wrapper_base,
            frame_base,
            end,
            ..
        } = window;
        debug_assert_eq!(frame_base - wrapper_base, 2 + arguments.len());
        debug_assert!(locals.len() >= end - frame_base);
        self.mark_inline_callback_started();
        self.gc_nested_request = None;
        self.mutate_registers_by_bytes(0, 0, |registers| {
            value.write_into_static(&mut registers[wrapper_base]);
            registers[wrapper_base + 1] = callee.clone();
            registers[wrapper_base + 2..frame_base].clone_from_slice(arguments);
            for (slot, &scalar) in registers[frame_base..end].iter_mut().zip(locals) {
                scalar.write_into_static(slot);
            }
        });
        self.register_dirty_end = end;
    }

    #[inline]
    fn advance_public_callbacks(
        &mut self,
        window: CallbackWindow,
        steps_per_call: u64,
        body_writes: u64,
        count: u64,
    ) {
        let wrapper_width = window.frame_base - window.wrapper_base;
        let copied = (wrapper_width - 2).min(usize::from(window.meta.arity));
        // A nested call clears both frames. Frame publication has
        // already advanced the epoch once. A single isolated call has
        // no publication and only the callee clear (fresh wrapper file),
        // so the same subtraction gives its exact remaining write count.
        debug_assert!(window.placement == CallbackPlacement::Nested || count == 1);
        let writes = 2 + (wrapper_width + copied) as u64 + body_writes;
        self.seed_epoch = self
            .seed_epoch
            .wrapping_add(writes.wrapping_mul(count).wrapping_sub(1));
        let steps = steps_per_call * count;
        self.tier_i_instructions_executed = self.tier_i_instructions_executed.saturating_add(steps);
        self.tier_i_specialized_instructions_executed = self
            .tier_i_specialized_instructions_executed
            .saturating_add(steps);
    }

    /// Own tagged slots need neither a getter nor a label lookup. The live
    /// value and the callback body (including captured cells, sampled hooks,
    /// cancellation and instruction fuel) are still checked on every visit.
    fn public_array_visit(
        &mut self,
        module: &Ir3Module,
        visits: &mut ArrayVisits<'_>,
        index: usize,
    ) -> Option<(Value, Value)> {
        // Consume before any possible bailout. Never carry the proof through
        // a generic get, a missed callback, or an observable output store.
        let previous = visits.admitted.take();
        let id = visits.id;
        let array = self.heap.get(id.0 as usize)?;
        if previous.is_none()
            && (!array.is_array
                || array.typed_array.is_some()
                || array.brand().is_some()
                || !array.property_labels_exact_empty()
                || array.properties.get_ordinary_int("length").is_none()
                || self.object_mutation_labels.contains_key(&id)
                || self.binary_storage_label_ref(id).is_some())
        {
            return None;
        }
        let n = u32::try_from(index).ok()?;
        let tagged = array.properties.get_index_tagged(n)?;
        // Even a zero-arity leaf stages all three arguments. Inline strings
        // would add a charged payload to the wrapper frame.
        if tagged.is_inline_str() {
            return None;
        }
        let element = tagged.try_to_scalar_value()?;
        debug_assert!(Self::static_register_value(&element));
        let arguments = [element, Value::Int(i64::from(n)), Value::Object(id)];
        let (window, limit) = if let Some(admission) = previous {
            admission
        } else {
            let window =
                self.public_callback_window(module, visits.callback, visits.this_arg, &arguments)?;
            let snapshot_bytes = self
                .preflight_inline_method_call_with_labels(
                    Some(module),
                    visits.callback,
                    arguments.len(),
                    None,
                    None,
                    0,
                )
                .ok()?;
            // Either transient peak can refuse before the next call. The
            // collector fires at equality, the memory limit only above it.
            // The number of heap objects cannot change on a packed append.
            let (_, _, _, trigger) = self.fast_quantum_gc_params();
            let gc_cap = trigger.checked_sub(1)?.checked_sub(window.frame_bytes)?;
            let memory_cap = self
                .fast_quantum_max_base_mem(self.config.max_total_memory_bytes)?
                .checked_sub(window.frame_bytes.max(snapshot_bytes))?;
            (window, gc_cap.min(memory_cap))
        };
        if self.estimated_memory_bytes > limit {
            return None;
        }
        let outcome = self.run_public_callback(
            module,
            visits.callback,
            &arguments,
            window,
            CallbackUse::General,
        )?;
        visits.admitted = Some((window, limit));
        let [element, _, _] = arguments;
        Some((element, outcome))
    }

    /// Predicate methods and forEach snapshot length once, but read a live
    /// element on each visit. Only the find family and typed-array algorithms
    /// visit missing indices. A callback can change the next descriptor,
    /// shorten the array, throw or reenter this same method.
    pub(super) fn array_callback_scan(
        &mut self,
        module: &Ir3Module,
        builtin: &super::BuiltinFunction,
        receiver: Option<Value>,
        args: super::RegRange,
    ) -> Result<Value, InterpreterError> {
        use BuiltinFunctionKind as K;
        let kind = builtin.kind;
        let typed = Self::is_typed_array_prototype_builtin(builtin);
        let method = match kind {
            K::ArrayForEach => "Array.prototype.forEach",
            K::ArrayFind => "Array.prototype.find",
            K::ArrayFindIndex => "Array.prototype.findIndex",
            K::ArrayFindLast => "Array.prototype.findLast",
            K::ArrayFindLastIndex => "Array.prototype.findLastIndex",
            K::ArraySome => "Array.prototype.some",
            K::ArrayEvery => "Array.prototype.every",
            _ => {
                return Err(InterpreterError::InternalError {
                    details: "unexpected array callback scan".into(),
                });
            }
        };
        let (id, callback, this_arg, len) =
            self.array_callback_receiver(receiver, args, typed, method)?;
        let reverse = matches!(kind, K::ArrayFindLast | K::ArrayFindLastIndex);
        let return_element = matches!(kind, K::ArrayFind | K::ArrayFindLast);
        let return_index = matches!(kind, K::ArrayFindIndex | K::ArrayFindLastIndex);
        let visits_holes = typed || return_index || return_element;
        let predicate = kind != K::ArrayForEach;
        let mut observed = Label::Public;
        let mut result = match kind {
            K::ArraySome => Value::Bool(false),
            K::ArrayEvery => Value::Bool(true),
            K::ArrayFindIndex | K::ArrayFindLastIndex => Value::Int(-1),
            _ => Value::Undefined,
        };
        let mut visits = ArrayVisits {
            id,
            callback: &callback,
            this_arg: &this_arg,
            admitted: None,
        };
        for offset in 0..len {
            let index = if reverse { len - 1 - offset } else { offset };
            let fast = self.public_array_visit(module, &mut visits, index);
            let (element, outcome) = if let Some(pair) = fast {
                pair
            } else {
                let element = self.array_loop_element(Some(module), id, index, visits_holes)?;
                if predicate && let Some(label) = self.pending_hostcall_result_label.as_ref() {
                    observed = observed.join(label);
                }
                let Some(element) = element else { continue };
                let saved = if return_element {
                    element.clone()
                } else {
                    Value::Undefined
                };
                let (outcome, label) = self.invoke_labeled_array_callback(
                    Some(module),
                    &callback,
                    this_arg.clone(),
                    element,
                    index,
                    id,
                )?;
                if predicate {
                    observed = observed.join(&label);
                }
                (saved, outcome)
            };
            if predicate && outcome.is_truthy() != (kind == K::ArrayEvery) {
                result = if return_element {
                    element
                } else if return_index {
                    Value::Int(i64::try_from(index).unwrap_or(i64::MAX))
                } else {
                    Value::Bool(kind == K::ArraySome)
                };
                break;
            }
        }
        if observed != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(result)
    }

    /// Map keeps the original indices and length. Filter compacts the
    /// accepted elements and carries selection provenance even over rejects.
    pub(super) fn array_callback_transform(
        &mut self,
        module: &Ir3Module,
        builtin: &super::BuiltinFunction,
        receiver: Option<Value>,
        args: super::RegRange,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let filtering = builtin.kind == BuiltinFunctionKind::ArrayFilter;
        let method = if filtering {
            "Array.prototype.filter"
        } else {
            "Array.prototype.map"
        };
        let (id, callback, this_arg, len) = self.array_callback_receiver(
            receiver,
            args,
            Self::is_typed_array_prototype_builtin(builtin),
            method,
        )?;
        let allocation =
            self.array_species_allocation(module, id, if filtering { 0 } else { len as u64 })?;
        let result = allocation.object;
        if !allocation.intrinsic {
            // A constructor can leak its result, return the receiver, or
            // return a proxy. All of its property definitions are observable.
            return self.with_custom_array_species_result(
                id,
                result,
                args,
                receiver_register,
                |core| {
                    core.generic_iterate_result(
                        module,
                        id,
                        builtin.kind,
                        len as u64,
                        &callback,
                        &this_arg,
                        Some(result),
                    )
                },
            );
        }
        let mut prefix = Label::Public;
        if filtering {
            let mut source = self.join_arg_range_label(args)?;
            if let Some(register) = receiver_register {
                source = self.join_owned_label_with_temporary_budget(
                    source,
                    self.get_register_label(register)?,
                )?;
            }
            prefix = self.array_result_prefix_label(id, result, &source)?;
            self.record_array_result_prefix_label(result, &prefix)?;
        }
        let mut visits = ArrayVisits {
            id,
            callback: &callback,
            this_arg: &this_arg,
            admitted: None,
        };
        let mut out = 0usize;
        for index in 0..len {
            let (element, outcome, label) = if let Some((element, outcome)) =
                self.public_array_visit(module, &mut visits, index)
            {
                (element, outcome, Label::Public)
            } else {
                let Some(element) = self.array_index_get(Some(module), id, index)? else {
                    continue;
                };
                let saved = if filtering {
                    element.clone()
                } else {
                    Value::Undefined
                };
                let (outcome, label) =
                    self.with_gc_nested_request(vec![Value::Object(result)], |core| {
                        core.invoke_labeled_array_callback(
                            Some(module),
                            &callback,
                            this_arg.clone(),
                            element,
                            index,
                            id,
                        )
                    })?;
                (saved, outcome, label)
            };
            let packed = if filtering {
                // An admitted visit proves a public own length and a public
                // return, with no pending or source mutation label. Check the
                // output as well before eliding the zero-byte Public join.
                if visits.admitted.is_none()
                    || prefix != Label::Public
                    || self.object_mutation_labels.contains_key(&result)
                {
                    prefix = self.array_result_prefix_label(id, result, &prefix.max(label))?;
                    self.record_array_result_prefix_label(result, &prefix)?;
                }
                if !outcome.is_truthy() {
                    continue;
                }
                let packed = self.define_array_callback_result(result, out, element, &prefix)?;
                out += 1;
                packed
            } else {
                self.define_array_callback_result(result, index, outcome, &label)?
            };
            if !packed {
                visits.admitted = None;
            }
        }
        if filtering {
            self.set_object_property(
                result,
                "length".to_owned(),
                Value::Int(i64::try_from(out).unwrap_or(i64::MAX)),
            )?;
        }
        Ok(Value::Object(result))
    }

    /// Only the merge owns this comparison function. It permutes private
    /// indices between calls and cannot change the VM. A successful scalar
    /// leaf leaves the same receiver, caller, zero-payload windows, scope,
    /// heap, GC thresholds and snapshot size. Reuse that admission until the
    /// first miss. Hooks, cancellation, numeric operations and every budget
    /// tick are still evaluated for each pair in the original order.
    #[inline]
    pub(super) fn sort_comparisons<'a>(
        &'a mut self,
        module: Option<&'a Ir3Module>,
        comparator: &'a Value,
    ) -> impl FnMut(&Value, &Value) -> Result<std::cmp::Ordering, InterpreterError> + 'a {
        let mut callbacks = SortCallbacks {
            core: self,
            comparator,
            pending: None,
        };
        let mut admitted = None;
        move |a, b| {
            callbacks.core.charge_native_hole_read()?;
            if let Some(order) = callbacks.compare_binary(module, a, b) {
                return Ok(order);
            }
            Self::sort_comparison_after_miss(&mut callbacks, module, &mut admitted, a, b)
        }
    }

    // Keep the frame publication, argument cloning and possible guest
    // calls out of the private merge's already-admitted inner loop.
    #[inline(never)]
    fn sort_comparison_after_miss(
        callbacks: &mut SortCallbacks<'_>,
        module: Option<&Ir3Module>,
        admitted: &mut Option<CallbackWindow>,
        a: &Value,
        b: &Value,
    ) -> Result<std::cmp::Ordering, InterpreterError> {
        let comparator = callbacks.comparator;
        callbacks.flush();
        let scalar = |v: &Value| {
            matches!(
                v,
                Value::Int(_) | Value::Float(_) | Value::Bool(_) | Value::Null
            )
        };
        // Clear before any possible guest operation, including a
        // comparator's return-value conversion or a sampled call.
        let records = matches!((a, b), (Value::Object(_), Value::Object(_)));
        let previous = admitted.take().filter(|_| !records);
        if let Some(module) = module
            && matches!(comparator, Value::Closure(_) | Value::Function(_))
            && (records || (scalar(a) && scalar(b)))
        {
            let arguments = [a.clone(), b.clone()];
            let window = previous.or_else(|| {
                let window = callbacks.core.public_callback_window(
                    module,
                    comparator,
                    &Value::Undefined,
                    &arguments,
                )?;
                callbacks
                    .core
                    .preflight_inline_method_call_with_argument_label(
                        Some(module),
                        comparator,
                        arguments.len(),
                        None,
                    )
                    .ok()?;
                Some(window)
            });
            if let Some(window) = window
                && previous.is_none()
            {
                callbacks.pending = BinaryComparisons::admit(callbacks.core, window);
                if let Some(order) = callbacks.compare_binary(Some(module), a, b) {
                    return Ok(order);
                }
                callbacks.pending = None;
            }
            if !records
                && let Some(window) = window
                && let Some(result) = callbacks.core.run_public_callback(
                    module,
                    comparator,
                    &arguments,
                    window,
                    CallbackUse::ReadOnlyComparison,
                )
            {
                // A staged comparison has only Public observations and a
                // primitive result. All effects are committed at Return.
                debug_assert!(scalar(&result) || matches!(result, Value::Undefined));
                let number = Self::coerce_to_float(&result).ok_or_else(|| {
                    InterpreterError::InternalError {
                        details: "read-only scalar comparator returned a non-scalar".into(),
                    }
                })?;
                *admitted = Some(window);
                return Ok(number
                    .partial_cmp(&0.0)
                    .unwrap_or(std::cmp::Ordering::Equal));
            }
        }
        let ordering =
            callbacks
                .core
                .generic_sort_compare(module, a.clone(), b.clone(), comparator)?;
        callbacks.core.observe_scoped_callback_result()?;
        Ok(ordering)
    }

    /// Whether `comparator` is a verified pure scope-inert leaf function/closure
    /// whose body consists exclusively of side-effect-free scalar/branch/return
    /// FastOps with register indices strictly within `frame_size`.
    pub(super) fn is_pure_leaf_sort_comparator(
        &self,
        module: &Ir3Module,
        comparator: &Value,
    ) -> bool {
        let func_idx = match comparator {
            Value::Function(idx) => *idx,
            Value::Closure(cid) => {
                if self.closure_generated_function_artifacts.contains_key(cid)
                    || self.closure_method_metadata.contains_key(cid)
                    || self.closure_lexical_super_metadata.contains_key(cid)
                    || self.arrow_lexical_this.contains_key(cid)
                    || self.arrow_derived_this.contains_key(cid)
                    || self
                        .closure_module_origins
                        .get(cid)
                        .is_some_and(|origin| origin != &module.header.source_label)
                {
                    return false;
                }
                let Some(closure) = self.closures.get(*cid as usize) else {
                    return false;
                };
                closure.function_index
            }
            _ => return false,
        };
        let Some(func) = module.function_table.get(func_idx as usize) else {
            return false;
        };
        if func_idx == 0
            || func.is_generator
            || func.rest_param_index.is_some()
            || func.frame_size == 0
            || func.frame_size > 32
            || func.arity > func.frame_size
        {
            return false;
        }
        let start = func.entry as usize;
        let end = module
            .function_table
            .get(func_idx as usize + 1)
            .map_or(module.instructions.len(), |next| next.entry as usize);
        if start >= end || end > module.instructions.len() || end - start > 64 {
            return false;
        }
        let frame_size = func.frame_size as usize;
        module.instructions[start..end].iter().all(|instr| {
            let Some(op) = compile_fast_instruction(instr) else {
                return false;
            };
            use FastOpcode as Op;
            match op.opcode {
                Op::LoadInt | Op::LoadFloat | Op::LoadBool | Op::LoadNull | Op::LoadUndefined => {
                    usize::from(op.dst) < frame_size
                }
                Op::Move
                | Op::UnaryNeg
                | Op::UnaryPlus
                | Op::Inc
                | Op::Dec
                | Op::LogicalNot
                | Op::BitNot
                | Op::Void => usize::from(op.dst) < frame_size && usize::from(op.lhs) < frame_size,
                Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Div
                | Op::Mod
                | Op::Lt
                | Op::Lte
                | Op::Gt
                | Op::Gte
                | Op::Eq
                | Op::StrictEq
                | Op::NotEq
                | Op::StrictNotEq
                | Op::BitAnd
                | Op::BitOr
                | Op::BitXor
                | Op::Shl
                | Op::Shr
                | Op::Ushr => {
                    usize::from(op.dst) < frame_size
                        && usize::from(op.lhs) < frame_size
                        && usize::from(op.rhs) < frame_size
                }
                Op::Return => usize::from(op.lhs) < frame_size,
                Op::ReturnUndefined => true,
                Op::Jump => {
                    let target = op.payload as usize;
                    target >= start && target < end
                }
                Op::JumpIf | Op::JumpIfNot | Op::JumpIfNullish => {
                    let target = op.payload as usize;
                    target >= start && target < end && usize::from(op.lhs) < frame_size
                }
                _ => false,
            }
        })
    }

    /// General fast-path stable merge sort for `Array.prototype.sort(cmp)` when
    /// `cmp` is any verified scope-inert leaf function/closure (e.g. `(a, b) => a - b`,
    /// `(a, b) => b - a`, `(a, b) => a < b ? -1 : a > b ? 1 : 0`, or property-key
    /// comparators). Returns `Ok(Err(elements))` unchanged when ineligible, or
    /// `Ok(Ok(sorted))` when executed, seamlessly falling back to canonical
    /// `sort_compare` on any comparison that hits an unsupported operand/op/budget.
    pub(super) fn try_fast_merge_sort_with_leaf_comparator(
        &mut self,
        module: &Ir3Module,
        comparator: &Value,
        elements: Vec<Value>,
        context_label: &Label,
    ) -> Result<Result<Vec<Value>, Vec<Value>>, InterpreterError> {
        const MAX_COMPARATOR_STEPS: u64 = 64;
        const CALLBACK_TRAMPOLINE_STEPS: u64 = 2;

        let len = elements.len();
        if len < 2
            || !matches!(*context_label, Label::Public)
            || !self.all_register_labels_public
            || self
                .active_execution_context_label()
                .is_some_and(|label| !matches!(*label, Label::Public))
            || self
                .active_inline_callback_context_label
                .as_ref()
                .is_some_and(|label| !matches!(*label, Label::Public))
            || self
                .pending_hostcall_result_label
                .as_ref()
                .is_some_and(|label| !matches!(*label, Label::Public))
            || self.profiling_data.is_some()
            || self.state_capture_tick.is_some()
            || self.active_generated_function_artifact.is_some()
            || self.effective_call_depth() >= self.config.max_call_depth
            || self.hook.as_ref().is_some_and(|hook| {
                hook.instruction_hooks_enabled()
                    || hook.call_hooks_enabled()
                    || hook.allocation_hooks_enabled()
            })
        {
            return Ok(Err(elements));
        }

        let func_idx = match comparator {
            Value::Function(idx) => *idx,
            Value::Closure(cid) => {
                if self.closure_generated_function_artifacts.contains_key(cid)
                    || self.closure_method_metadata.contains_key(cid)
                    || self.closure_lexical_super_metadata.contains_key(cid)
                    || self.arrow_lexical_this.contains_key(cid)
                    || self.arrow_derived_this.contains_key(cid)
                    || self
                        .closure_module_origins
                        .get(cid)
                        .is_some_and(|origin| origin != &module.header.source_label)
                {
                    return Ok(Err(elements));
                }
                let Some(closure) = self.closures.get(*cid as usize) else {
                    return Ok(Err(elements));
                };
                closure.function_index
            }
            _ => return Ok(Err(elements)),
        };

        let Some(func) = module.function_table.get(func_idx as usize) else {
            return Ok(Err(elements));
        };
        if func_idx == 0
            || func.is_generator
            || func.rest_param_index.is_some()
            || func.frame_size == 0
            || func.frame_size > 32
            || func.arity > func.frame_size
        {
            return Ok(Err(elements));
        }
        let start = func.entry as usize;
        let end = module
            .function_table
            .get(func_idx as usize + 1)
            .map_or(module.instructions.len(), |next| next.entry as usize);
        if start >= end || end > module.instructions.len() || end - start > 64 {
            return Ok(Err(elements));
        }
        let frame_size = func.frame_size as usize;
        let mut body_ops = Vec::with_capacity(end - start);
        for instr in &module.instructions[start..end] {
            let Some(op) = compile_fast_instruction(instr) else {
                return Ok(Err(elements));
            };
            use FastOpcode as Op;
            let regs_ok = match op.opcode {
                Op::LoadInt | Op::LoadFloat | Op::LoadBool | Op::LoadNull | Op::LoadUndefined => {
                    usize::from(op.dst) < frame_size
                }
                Op::Move
                | Op::UnaryNeg
                | Op::UnaryPlus
                | Op::Inc
                | Op::Dec
                | Op::LogicalNot
                | Op::BitNot
                | Op::Void => usize::from(op.dst) < frame_size && usize::from(op.lhs) < frame_size,
                Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Div
                | Op::Mod
                | Op::Lt
                | Op::Lte
                | Op::Gt
                | Op::Gte
                | Op::Eq
                | Op::StrictEq
                | Op::NotEq
                | Op::StrictNotEq
                | Op::BitAnd
                | Op::BitOr
                | Op::BitXor
                | Op::Shl
                | Op::Shr
                | Op::Ushr => {
                    usize::from(op.dst) < frame_size
                        && usize::from(op.lhs) < frame_size
                        && usize::from(op.rhs) < frame_size
                }
                Op::Return => usize::from(op.lhs) < frame_size,
                Op::ReturnUndefined => true,
                Op::Jump => {
                    let target = op.payload as usize;
                    target >= start && target < end
                }
                Op::JumpIf | Op::JumpIfNot | Op::JumpIfNullish => {
                    let target = op.payload as usize;
                    target >= start && target < end && usize::from(op.lhs) < frame_size
                }
                _ => false,
            };
            if !regs_ok {
                return Ok(Err(elements));
            }
            body_ops.push(op);
        }

        #[derive(Clone, Copy)]
        enum LeafScalar {
            Undefined,
            Null,
            Bool(bool),
            Int(i64),
            Float(Float64),
            Object(u32),
        }

        impl LeafScalar {
            #[inline(always)]
            fn from_value(value: &Value) -> Option<Self> {
                match value {
                    Value::Undefined => Some(Self::Undefined),
                    Value::Null => Some(Self::Null),
                    Value::Bool(b) => Some(Self::Bool(*b)),
                    Value::Int(n) => Some(Self::Int(*n)),
                    Value::Float(f) => Some(Self::Float(*f)),
                    Value::Object(id) => Some(Self::Object(id.0)),
                    _ => None,
                }
            }

            #[inline(always)]
            fn from_numeric_value(value: Value) -> Option<Self> {
                match value {
                    Value::Int(n) => Some(Self::Int(n)),
                    Value::Float(f) => Some(Self::Float(f)),
                    _ => None,
                }
            }

            #[inline(always)]
            fn as_f64(self) -> Option<f64> {
                match self {
                    Self::Int(n) => Some(n as f64),
                    Self::Float(f) => Some(f.inner()),
                    _ => None,
                }
            }

            #[inline(always)]
            fn is_truthy(self) -> bool {
                match self {
                    Self::Undefined | Self::Null => false,
                    Self::Bool(b) => b,
                    Self::Int(n) => n != 0,
                    Self::Float(f) => {
                        let v = f.inner();
                        v != 0.0 && !v.is_nan()
                    }
                    Self::Object(_) => true,
                }
            }

            #[inline(always)]
            fn is_nullish(self) -> bool {
                matches!(self, Self::Undefined | Self::Null)
            }

            #[inline(always)]
            fn to_ordering(self) -> Option<std::cmp::Ordering> {
                match self {
                    Self::Int(n) => Some(n.cmp(&0)),
                    Self::Float(f) => {
                        let n = f.inner();
                        if n < 0.0 {
                            Some(std::cmp::Ordering::Less)
                        } else if n > 0.0 {
                            Some(std::cmp::Ordering::Greater)
                        } else {
                            Some(std::cmp::Ordering::Equal)
                        }
                    }
                    Self::Bool(b) => Some(if b {
                        std::cmp::Ordering::Greater
                    } else {
                        std::cmp::Ordering::Equal
                    }),
                    Self::Null | Self::Undefined => Some(std::cmp::Ordering::Equal),
                    Self::Object(_) => None,
                }
            }
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum DiffReg {
            Unknown,
            ParamA,
            ParamB,
            DiffAB,
            DiffBA,
        }

        let arity = (func.arity as usize).min(2);
        let diff_comparator: Option<(bool, u64)> = if arity >= 2 && body_ops.len() <= 8 {
            let mut state = [DiffReg::Unknown; 32];
            state[0] = DiffReg::ParamA;
            state[1] = DiffReg::ParamB;
            let mut detected = None;
            for (idx, op) in body_ops.iter().enumerate() {
                use FastOpcode as Op;
                match op.opcode {
                    Op::Move => {
                        let dst = usize::from(op.dst);
                        let src = usize::from(op.lhs);
                        if dst >= 32 || src >= 32 {
                            break;
                        }
                        state[dst] = state[src];
                    }
                    Op::Sub => {
                        let dst = usize::from(op.dst);
                        let lhs = usize::from(op.lhs);
                        let rhs = usize::from(op.rhs);
                        if dst >= 32 || lhs >= 32 || rhs >= 32 {
                            break;
                        }
                        state[dst] = match (state[lhs], state[rhs]) {
                            (DiffReg::ParamA, DiffReg::ParamB) => DiffReg::DiffAB,
                            (DiffReg::ParamB, DiffReg::ParamA) => DiffReg::DiffBA,
                            _ => DiffReg::Unknown,
                        };
                    }
                    Op::Return => {
                        let src = usize::from(op.lhs);
                        if src < 32 {
                            let steps = (idx as u64) + 1;
                            detected = match state[src] {
                                DiffReg::DiffAB => Some((true, steps)),
                                DiffReg::DiffBA => Some((false, steps)),
                                _ => None,
                            };
                        }
                        break;
                    }
                    _ => break,
                }
            }
            detected
        } else {
            None
        };

        let scratch_bytes = Self::estimate_value_vec_bytes(&elements);
        self.json_reserve_temporary(scratch_bytes)?;
        let outcome = (|| -> Result<Vec<Value>, InterpreterError> {
            let mut sort_label = context_label.clone();
            let mut source = elements;
            let budget_limit = self.config.instruction_budget;
            let mut exec_ticks = self.instructions_executed;

            // Fast pure-i64 bottom-up stable merge sort for canonical `(a, b) => a - b`
            // / `(a, b) => b - a` comparators when all elements are safe ints and the
            // worst-case comparison tick count fits within the instruction budget.
            if let Some((ascending, body_steps)) = diff_comparator
                && sort_label == Label::Public
                && self.config.cancellation_token.is_none()
                && source.iter().all(|v| matches!(v, Value::Int(_)))
            {
                let call_ticks = body_steps.saturating_add(CALLBACK_TRAMPOLINE_STEPS);
                let log2_ceil = u64::from(usize::BITS - (len - 1).leading_zeros());
                let max_comparisons = (len as u64).saturating_mul(log2_ceil);
                let budget_fits = max_comparisons
                    .checked_mul(call_ticks)
                    .and_then(|total| exec_ticks.checked_add(total))
                    .is_some_and(|end| end <= budget_limit);
                if budget_fits {
                    let mut nums: Vec<i64> = Vec::new();
                    let mut scratch_nums: Vec<i64> = Vec::new();
                    if nums.try_reserve_exact(len).is_ok()
                        && scratch_nums.try_reserve_exact(len).is_ok()
                    {
                        for v in &source {
                            if let Value::Int(n) = *v {
                                nums.push(n);
                            }
                        }
                        let mut comparisons = 0u64;
                        let mut width = 1usize;
                        while width < len {
                            scratch_nums.clear();
                            let mut start_idx = 0usize;
                            while start_idx < len {
                                let middle = start_idx.saturating_add(width).min(len);
                                let end_idx =
                                    start_idx.saturating_add(width.saturating_mul(2)).min(len);
                                let (mut left, mut right) = (start_idx, middle);
                                while left < middle && right < end_idx {
                                    comparisons += 1;
                                    let lv = nums[left];
                                    let rv = nums[right];
                                    let take_right = if ascending { lv > rv } else { rv > lv };
                                    if take_right {
                                        scratch_nums.push(rv);
                                        right += 1;
                                    } else {
                                        scratch_nums.push(lv);
                                        left += 1;
                                    }
                                }
                                scratch_nums.extend_from_slice(&nums[left..middle]);
                                scratch_nums.extend_from_slice(&nums[right..end_idx]);
                                start_idx = end_idx;
                            }
                            std::mem::swap(&mut nums, &mut scratch_nums);
                            width = width.saturating_mul(2);
                        }
                        self.instructions_executed =
                            exec_ticks.saturating_add(comparisons.saturating_mul(call_ticks));
                        for (slot, n) in source.iter_mut().zip(nums) {
                            *slot = Value::Int(n);
                        }
                        return Ok(source);
                    }
                }
            }

            let mut merged: Vec<Value> = Vec::new();
            merged
                .try_reserve_exact(len)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;

            let mut local_regs = [LeafScalar::Undefined; 32];

            let mut width = 1usize;
            while width < len {
                if self
                    .config
                    .cancellation_token
                    .as_ref()
                    .is_some_and(crate::checkpoint::CancellationToken::is_cancelled)
                {
                    self.instructions_executed = exec_ticks;
                    return Err(InterpreterError::Cancelled);
                }
                merged.clear();
                let mut start_idx = 0usize;
                let mut run_count = 0usize;
                while start_idx < len {
                    if run_count & 255 == 255
                        && self
                            .config
                            .cancellation_token
                            .as_ref()
                            .is_some_and(crate::checkpoint::CancellationToken::is_cancelled)
                    {
                        self.instructions_executed = exec_ticks;
                        return Err(InterpreterError::Cancelled);
                    }
                    run_count += 1;
                    let middle = start_idx.saturating_add(width).min(len);
                    let end_idx = start_idx.saturating_add(width.saturating_mul(2)).min(len);
                    let (mut left, mut right) = (start_idx, middle);
                    while left < middle && right < end_idx {
                        // A committed comparison includes CallMethod and Halt,
                        // in addition to the bounded comparator body. Let the
                        // canonical callback find the exact refusal point when
                        // the full cost cannot fit, including counter overflow.
                        let fast_ord = if let Some((ascending, body_steps)) = diff_comparator
                            && sort_label == Label::Public
                            && exec_ticks
                                .checked_add(body_steps + CALLBACK_TRAMPOLINE_STEPS)
                                .is_some_and(|ticks| ticks <= budget_limit)
                            && let (Some(a), Some(b)) =
                                (number_as_f64(&source[left]), number_as_f64(&source[right]))
                        {
                            let d = if ascending { a - b } else { b - a };
                            let ord = if d < 0.0 {
                                std::cmp::Ordering::Less
                            } else if d > 0.0 {
                                std::cmp::Ordering::Greater
                            } else {
                                std::cmp::Ordering::Equal
                            };
                            exec_ticks += body_steps + CALLBACK_TRAMPOLINE_STEPS;
                            Some(ord)
                        } else if sort_label == Label::Public
                            && exec_ticks
                                .checked_add(MAX_COMPARATOR_STEPS + CALLBACK_TRAMPOLINE_STEPS)
                                .is_some_and(|ticks| ticks <= budget_limit)
                            && let (Some(a_val), Some(b_val)) = (
                                LeafScalar::from_value(&source[left]),
                                LeafScalar::from_value(&source[right]),
                            )
                        {
                            local_regs[..frame_size].fill(LeafScalar::Undefined);
                            if arity >= 1 {
                                local_regs[0] = a_val;
                            }
                            if arity >= 2 {
                                local_regs[1] = b_val;
                            }
                            let mut rel_ip = 0usize;
                            let mut step_count = 0u64;
                            let mut ret_val: Option<LeafScalar> = None;
                            while step_count < MAX_COMPARATOR_STEPS {
                                let Some(&op) = body_ops.get(rel_ip) else {
                                    break;
                                };
                                step_count += 1;
                                use FastOpcode as Op;
                                match op.opcode {
                                    Op::LoadInt => {
                                        let v = op.payload as i64;
                                        local_regs[usize::from(op.dst)] =
                                            if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&v) {
                                                LeafScalar::Int(v)
                                            } else {
                                                LeafScalar::Float(Float64::new(v as f64))
                                            };
                                        rel_ip += 1;
                                    }
                                    Op::LoadFloat => {
                                        local_regs[usize::from(op.dst)] = LeafScalar::Float(
                                            Float64::new(f64::from_bits(op.payload)),
                                        );
                                        rel_ip += 1;
                                    }
                                    Op::LoadBool => {
                                        local_regs[usize::from(op.dst)] =
                                            LeafScalar::Bool(op.payload != 0);
                                        rel_ip += 1;
                                    }
                                    Op::LoadNull => {
                                        local_regs[usize::from(op.dst)] = LeafScalar::Null;
                                        rel_ip += 1;
                                    }
                                    Op::LoadUndefined => {
                                        local_regs[usize::from(op.dst)] = LeafScalar::Undefined;
                                        rel_ip += 1;
                                    }
                                    Op::Move => {
                                        local_regs[usize::from(op.dst)] =
                                            local_regs[usize::from(op.lhs)];
                                        rel_ip += 1;
                                    }
                                    Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod => {
                                        let lv = local_regs[usize::from(op.lhs)];
                                        let rv = local_regs[usize::from(op.rhs)];
                                        let val = if let (LeafScalar::Int(a), LeafScalar::Int(b)) =
                                            (lv, rv)
                                        {
                                            match op.opcode {
                                                Op::Add => js_int_add(a, b),
                                                Op::Sub => js_int_sub(a, b),
                                                Op::Mul => js_int_mul(a, b),
                                                Op::Div => {
                                                    fast_js_number_to_value(a as f64 / b as f64)
                                                }
                                                Op::Mod => js_int_mod(a, b),
                                                _ => unreachable!(),
                                            }
                                        } else if let (Some(a), Some(b)) =
                                            (lv.as_f64(), rv.as_f64())
                                        {
                                            fast_js_number_to_value(match op.opcode {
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
                                        let Some(res) = LeafScalar::from_numeric_value(val) else {
                                            break;
                                        };
                                        local_regs[usize::from(op.dst)] = res;
                                        rel_ip += 1;
                                    }
                                    Op::UnaryNeg => {
                                        let res = match local_regs[usize::from(op.lhs)] {
                                            LeafScalar::Int(n)
                                                if n != 0
                                                    && (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER)
                                                        .contains(&n) =>
                                            {
                                                LeafScalar::Int(-n)
                                            }
                                            LeafScalar::Float(f)
                                                if !f.is_nan() && f.inner() != 0.0 =>
                                            {
                                                let Some(v) = LeafScalar::from_numeric_value(
                                                    fast_js_number_to_value(-f.inner()),
                                                ) else {
                                                    break;
                                                };
                                                v
                                            }
                                            _ => break,
                                        };
                                        local_regs[usize::from(op.dst)] = res;
                                        rel_ip += 1;
                                    }
                                    Op::UnaryPlus => {
                                        let res = match local_regs[usize::from(op.lhs)] {
                                            LeafScalar::Int(n) => LeafScalar::Int(n),
                                            LeafScalar::Float(f) => LeafScalar::Float(f),
                                            LeafScalar::Bool(b) => LeafScalar::Int(i64::from(b)),
                                            _ => break,
                                        };
                                        local_regs[usize::from(op.dst)] = res;
                                        rel_ip += 1;
                                    }
                                    Op::Inc | Op::Dec => {
                                        let delta: i64 = if op.opcode == Op::Inc { 1 } else { -1 };
                                        let LeafScalar::Int(n) = local_regs[usize::from(op.lhs)]
                                        else {
                                            break;
                                        };
                                        let Some(stepped) = n.checked_add(delta).filter(|v| {
                                            (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(v)
                                        }) else {
                                            break;
                                        };
                                        local_regs[usize::from(op.dst)] = LeafScalar::Int(stepped);
                                        rel_ip += 1;
                                    }
                                    Op::LogicalNot => {
                                        let t = local_regs[usize::from(op.lhs)].is_truthy();
                                        local_regs[usize::from(op.dst)] = LeafScalar::Bool(!t);
                                        rel_ip += 1;
                                    }
                                    Op::BitNot => {
                                        let LeafScalar::Int(n) = local_regs[usize::from(op.lhs)]
                                        else {
                                            break;
                                        };
                                        local_regs[usize::from(op.dst)] =
                                            LeafScalar::Int(!(n as i32) as i64);
                                        rel_ip += 1;
                                    }
                                    Op::Void => {
                                        local_regs[usize::from(op.dst)] = LeafScalar::Undefined;
                                        rel_ip += 1;
                                    }
                                    Op::Lt | Op::Lte | Op::Gt | Op::Gte => {
                                        let (Some(a), Some(b)) = (
                                            local_regs[usize::from(op.lhs)].as_f64(),
                                            local_regs[usize::from(op.rhs)].as_f64(),
                                        ) else {
                                            break;
                                        };
                                        let c = match op.opcode {
                                            Op::Lt => a < b,
                                            Op::Lte => a <= b,
                                            Op::Gt => a > b,
                                            Op::Gte => a >= b,
                                            _ => unreachable!(),
                                        };
                                        local_regs[usize::from(op.dst)] = LeafScalar::Bool(c);
                                        rel_ip += 1;
                                    }
                                    Op::Eq | Op::StrictEq | Op::NotEq | Op::StrictNotEq => {
                                        let strict =
                                            matches!(op.opcode, Op::StrictEq | Op::StrictNotEq);
                                        let negate =
                                            matches!(op.opcode, Op::NotEq | Op::StrictNotEq);
                                        let eq = match (
                                            local_regs[usize::from(op.lhs)],
                                            local_regs[usize::from(op.rhs)],
                                        ) {
                                            (LeafScalar::Int(a), LeafScalar::Int(b)) => a == b,
                                            (LeafScalar::Float(a), LeafScalar::Float(b)) => {
                                                a.inner() == b.inner()
                                            }
                                            (LeafScalar::Int(a), LeafScalar::Float(b)) => {
                                                (a as f64) == b.inner()
                                            }
                                            (LeafScalar::Float(a), LeafScalar::Int(b)) => {
                                                a.inner() == (b as f64)
                                            }
                                            (LeafScalar::Bool(a), LeafScalar::Bool(b)) => a == b,
                                            (LeafScalar::Object(a), LeafScalar::Object(b)) => {
                                                a == b
                                            }
                                            (LeafScalar::Undefined, LeafScalar::Undefined)
                                            | (LeafScalar::Null, LeafScalar::Null) => true,
                                            (LeafScalar::Null, LeafScalar::Undefined)
                                            | (LeafScalar::Undefined, LeafScalar::Null) => !strict,
                                            _ => break,
                                        };
                                        local_regs[usize::from(op.dst)] =
                                            LeafScalar::Bool(if negate { !eq } else { eq });
                                        rel_ip += 1;
                                    }
                                    Op::BitAnd
                                    | Op::BitOr
                                    | Op::BitXor
                                    | Op::Shl
                                    | Op::Shr
                                    | Op::Ushr => {
                                        let (LeafScalar::Int(a), LeafScalar::Int(b)) = (
                                            local_regs[usize::from(op.lhs)],
                                            local_regs[usize::from(op.rhs)],
                                        ) else {
                                            break;
                                        };
                                        let l = a as i32;
                                        let r = b as i32;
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
                                        local_regs[usize::from(op.dst)] = LeafScalar::Int(out);
                                        rel_ip += 1;
                                    }
                                    Op::Jump => {
                                        let target = (op.payload as usize) - start;
                                        // Taken backedges update canonical loop counters
                                        // and may emit promotion events. Discard this
                                        // local-only speculation before replaying them.
                                        if target < rel_ip {
                                            break;
                                        }
                                        rel_ip = target;
                                    }
                                    Op::JumpIf => {
                                        if local_regs[usize::from(op.lhs)].is_truthy() {
                                            let target = (op.payload as usize) - start;
                                            if target < rel_ip {
                                                break;
                                            }
                                            rel_ip = target;
                                        } else {
                                            rel_ip += 1;
                                        }
                                    }
                                    Op::JumpIfNot => {
                                        if !local_regs[usize::from(op.lhs)].is_truthy() {
                                            let target = (op.payload as usize) - start;
                                            if target < rel_ip {
                                                break;
                                            }
                                            rel_ip = target;
                                        } else {
                                            rel_ip += 1;
                                        }
                                    }
                                    Op::JumpIfNullish => {
                                        if local_regs[usize::from(op.lhs)].is_nullish() {
                                            let target = (op.payload as usize) - start;
                                            if target < rel_ip {
                                                break;
                                            }
                                            rel_ip = target;
                                        } else {
                                            rel_ip += 1;
                                        }
                                    }
                                    Op::Return => {
                                        ret_val = Some(local_regs[usize::from(op.lhs)]);
                                        break;
                                    }
                                    Op::ReturnUndefined => {
                                        ret_val = Some(LeafScalar::Undefined);
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                            if let Some(rv) = ret_val
                                && let Some(ord) = rv.to_ordering()
                            {
                                // Charge exact trampoline CallMethod + body + Halt ticks.
                                exec_ticks += step_count + CALLBACK_TRAMPOLINE_STEPS;
                                Some(ord)
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        let ordering = if let Some(ord) = fast_ord {
                            ord
                        } else {
                            // Flush batched ticks before canonical fallback. Both
                            // callback wrappers use CallMethod, which does not record
                            // ordinary Call hotness; do not invent function counters
                            // or promotion events for a successful fast comparison.
                            self.instructions_executed = exec_ticks;
                            let ord = self.sort_compare(
                                module,
                                comparator,
                                &source[left],
                                &source[right],
                                &sort_label,
                            )?;
                            if let Some(label) = self.pending_hostcall_result_label.as_ref() {
                                sort_label = sort_label.join(label);
                            }
                            exec_ticks = self.instructions_executed;
                            ord
                        };
                        if ordering == std::cmp::Ordering::Greater {
                            let val = copy_static_value(&source[right])
                                .unwrap_or_else(|| source[right].clone());
                            merged.push(val);
                            right += 1;
                        } else {
                            let val = copy_static_value(&source[left])
                                .unwrap_or_else(|| source[left].clone());
                            merged.push(val);
                            left += 1;
                        }
                    }
                    merged.extend_from_slice(&source[left..middle]);
                    merged.extend_from_slice(&source[right..end_idx]);
                    start_idx = end_idx;
                }
                std::mem::swap(&mut source, &mut merged);
                width = width.saturating_mul(2);
            }
            self.instructions_executed = exec_ticks;
            if sort_label != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(sort_label))?;
            }
            Ok(source)
        })();
        self.json_release_temporary(scratch_bytes);
        outcome.map(Ok)
    }
}

#[cfg(test)]
mod tests {
    use super::{fast_js_number_to_value, numeric_array_index};
    use crate::ast::ParseGoal;
    use crate::baseline_interpreter::{
        CompactTier1Program, Float64, InterpreterConfig, InterpreterCore, LaneRouter,
        MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, TraceHandoff, Value,
    };
    use crate::ir_contract::Ir3Instruction;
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

    fn suspended_pair(
        module: &crate::ir_contract::Ir3Module,
    ) -> (InterpreterCore, InterpreterCore) {
        let run = || {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = test_capabilities();
            let mut core = InterpreterCore::new(config, "parked-yield");
            core.jit_set_hot_threshold(u64::MAX);
            core.execute(module).expect("run through the first yield");
            core
        };
        let mut fast = run();
        let owner = fast.generators[0].owner_module.clone();
        let identity = crate::baseline_interpreter::EntryModuleIdentity::new(module, Some(owner));
        fast.top_level_compact_tier1 = Some((
            identity,
            std::sync::Arc::new(CompactTier1Program::compile(module).unwrap()),
        ));
        (fast, run())
    }

    fn assert_same_suspension(actual: &InterpreterCore, reference: &InterpreterCore) {
        let a = &actual.generators[0];
        let b = &reference.generators[0];
        assert_eq!(a.phase, b.phase);
        assert_eq!(a.resume_dst, b.resume_dst);
        for ip in 0..a.owner_module.instructions.len() {
            assert_eq!(
                actual.jit_get_loop_iteration_count(ip),
                reference.jit_get_loop_iteration_count(ip),
                "backedge at ip {ip}",
            );
        }
        let x = a.execution.as_ref().unwrap();
        let y = b.execution.as_ref().unwrap();
        assert_eq!(x.pending_exception, y.pending_exception);
        assert_eq!(x.pending_exception_label, y.pending_exception_label);
        assert_eq!(x.pending_captures, y.pending_captures);
        assert_eq!(x.catch_frames.len(), y.catch_frames.len());
        assert_eq!(x.finally_frames.len(), y.finally_frames.len());
        assert_eq!(x.pc_label_stack.len(), y.pc_label_stack.len());
        assert_eq!(
            (
                x.ip,
                x.register_dirty_end,
                x.register_len,
                x.register_label_len
            ),
            (
                y.ip,
                y.register_dirty_end,
                y.register_len,
                y.register_label_len
            )
        );
        assert_eq!(x.registers, y.registers);
        assert_eq!(x.register_labels, y.register_labels);
        assert_eq!(actual.registers.value, reference.registers.value);
        assert_eq!(actual.ip, reference.ip);
        assert_eq!(
            actual.instructions_executed,
            reference.instructions_executed
        );
        assert_eq!(actual.seed_epoch, reference.seed_epoch);
        assert_eq!(
            actual.nondeterminism_trace.deterministic_witness,
            reference.nondeterminism_trace.deterministic_witness
        );
        assert_eq!(actual.events.len(), reference.events.len());
        assert_eq!(actual.jit_get_statistics(), reference.jit_get_statistics());
        assert_eq!(
            actual.gc_get_remembered_set(),
            reference.gc_get_remembered_set()
        );
        assert_eq!(
            actual.estimated_memory_bytes(),
            reference.estimated_memory_bytes()
        );
        assert_eq!(
            actual.estimated_memory_bytes(),
            actual.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn parked_generator_yield_leaves_a_cold_result_shape_to_ordinary_resume() {
        let module =
            lower_script("function* f(){let i=0;while(true)yield i++;} let it=f();it.next();it");
        let (mut fast, mut reference) = suspended_pair(&module);
        assert!(fast.shape_table.has_iterator_result_descriptor());
        fast.shape_table.clear();
        reference.shape_table.clear();
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        assert!(!fast.shape_table.has_iterator_result_descriptor());
        assert_same_suspension(&fast, &reference);
        let next = |core: &mut InterpreterCore| {
            core.generator_next(&module, 0, Value::Undefined, super::Label::Public)
                .unwrap()
        };
        assert_eq!(next(&mut fast), next(&mut reference));
        assert!(fast.shape_table.has_iterator_result_descriptor());
        assert_same_suspension(&fast, &reference);
        let actual = fast
            .try_parked_generator_yield(0, &Value::Undefined)
            .expect("warm descriptor")
            .unwrap();
        assert_eq!(actual, next(&mut reference));
        assert_same_suspension(&fast, &reference);
    }

    #[test]
    fn parked_generator_yield_preserves_scalar_frame_and_iteration_results() {
        for source in [
            "function* f(){let i=0;while(true)yield i++;} let it=f();it.next();it",
            "function* f(n){for(let i=0;i<n;++i)yield i%11;} let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i)yield i/7;} let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i)yield -(i%2);} let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i)yield 1/(i%2);} let it=f(200);it.next();it",
            "function* f(n){while(n>0){yield n;--n;}} let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){if(i%2)yield i*3;else yield i/8;}}let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){yield -(i%3)?i+1:i;}}let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){yield (i%3)/2?i*2:i;}}let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){yield (i%2===1)?i*3:i/8;}}let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){yield (i%11)!==4?i:0;}}let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){yield (i%2?i:null)??7;}}let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){yield (i&1)?i*3:i/8;}}let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){yield ((-i>>>33)^i)|1;}}let it=f(200);it.next();it",
            "function* f(n){for(let i=0;i<n;++i){yield 1/(i%2)?i:-1;}}let it=f(200);it.next();it",
        ] {
            let module = lower_script(source);
            let (mut fast, mut reference) = suspended_pair(&module);
            for step in 1..=64 {
                let arg = if step % 2 == 0 {
                    Value::Int(-1)
                } else {
                    Value::Undefined
                };
                let actual = fast
                    .try_parked_generator_yield(0, &arg)
                    .expect("parked scalar yield")
                    .unwrap();
                let expected = reference
                    .generator_next(&module, 0, arg, super::Label::Public)
                    .unwrap();
                assert_eq!(actual, expected, "{source} at {step}");
                let Value::Object(id) = actual.0 else {
                    unreachable!("iterator result")
                };
                assert_eq!(fast.heap[id.0 as usize], reference.heap[id.0 as usize]);
                assert_same_suspension(&fast, &reference);
            }
        }
    }

    #[test]
    fn parked_generator_yield_discards_a_branch_when_the_selected_arm_needs_guest_code() {
        let module = lower_script(
            "function* f(n){for(let i=0;i<n;++i){if(i%2)yield {x:i};else yield i;}}
             let it=f(5);it.next();it",
        );
        let (mut fast, mut reference) = suspended_pair(&module);
        let heap_len = fast.heap.len();
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        assert_eq!(fast.heap.len(), heap_len);
        assert_same_suspension(&fast, &reference);
        for _ in 1..5 {
            let actual = fast.generator_next(&module, 0, Value::Undefined, super::Label::Public);
            let expected =
                reference.generator_next(&module, 0, Value::Undefined, super::Label::Public);
            assert_eq!(actual, expected);
            let (Value::Object(id), _) = actual.unwrap() else {
                unreachable!("iterator result")
            };
            assert_eq!(fast.heap[id.0 as usize], reference.heap[id.0 as usize]);
            assert_same_suspension(&fast, &reference);
        }
        assert_eq!(
            fast.generator_next(&module, 0, Value::Undefined, super::Label::Public),
            reference.generator_next(&module, 0, Value::Undefined, super::Label::Public),
        );
    }

    #[test]
    fn parked_generator_yield_declines_before_any_partial_effect() {
        use super::Label;
        let module =
            lower_script("function* f(n){for(let i=0;i<n;++i)yield i;}let it=f(3);it.next();it");
        let (mut fast, mut reference) = suspended_pair(&module);
        let original_budget = fast.config.instruction_budget;
        let limit = fast.config.max_total_memory_bytes;
        let before = fast.heap.len();
        for left in 0..5 {
            fast.config.instruction_budget = fast.instructions_executed + left;
            assert!(
                fast.try_parked_generator_yield(0, &Value::Undefined)
                    .is_none()
            );
            assert_same_suspension(&fast, &reference);
        }
        fast.config.instruction_budget = original_budget;
        fast.config.max_total_memory_bytes = fast.estimated_memory_bytes();
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        fast.config.max_total_memory_bytes = limit;
        fast.set_gc_stress_interval(Some(1));
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        fast.set_gc_stress_interval(None);
        fast.config.cancellation_token = Some(crate::checkpoint::CancellationToken::new());
        fast.config.checkpoint_density = 1;
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        fast.config.cancellation_token = None;
        let cancelled = crate::checkpoint::CancellationToken::new();
        cancelled.cancel();
        fast.config.checkpoint_density = 1_000_000;
        fast.config.cancellation_token = Some(cancelled);
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        fast.config.cancellation_token = None;
        let frame = fast.generators[0].execution.as_mut().unwrap();
        frame.register_labels[0] = Label::Secret;
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        fast.generators[0]
            .execution
            .as_mut()
            .unwrap()
            .register_labels[0] = Label::Public;
        // The next loop iteration must emit a promotion. Only ordinary
        // dispatch can do that at the right instruction boundary.
        let ip = (0..module.instructions.len())
            .find(|&ip| fast.jit_get_loop_iteration_count(ip) > 0)
            .expect("the first true loop condition reached its body");
        fast.jit_set_hot_threshold(fast.jit_get_loop_iteration_count(ip) + 1);
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        fast.jit_set_hot_threshold(u64::MAX);
        assert!(
            fast.try_parked_generator_yield(0, &Value::str("sent"))
                .is_none()
        );
        assert_eq!(fast.heap.len(), before);
        assert_same_suspension(&fast, &reference);
        for _ in 0..2 {
            let actual = fast
                .try_parked_generator_yield(0, &Value::Undefined)
                .unwrap()
                .unwrap();
            let expected = reference
                .generator_next(&module, 0, Value::Undefined, Label::Public)
                .unwrap();
            assert_eq!(actual, expected);
            assert_same_suspension(&fast, &reference);
        }
        assert!(
            fast.try_parked_generator_yield(0, &Value::Undefined)
                .is_none()
        );
        assert_same_suspension(&fast, &reference);
        assert_eq!(
            fast.generator_next(&module, 0, Value::Undefined, Label::Public),
            reference.generator_next(&module, 0, Value::Undefined, Label::Public)
        );
    }

    #[test]
    fn parked_generator_yield_executes_under_the_public_entrypoint() {
        let source = "function* numbers(n){for(let i=0;i<n;++i)yield i%17;}
                    const it=numbers(128);let total=0;
                    for(let k=0;k<128;++k)total+=it.next().value;
                    total";
        let module = lower_script(source);
        let program = CompactTier1Program::compile(&module).unwrap();
        for threshold in [1, 2, 7, 48] {
            let run = |plan: Option<&CompactTier1Program>| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                let mut core = InterpreterCore::new(config, "yield-entry");
                core.jit_set_hot_threshold(threshold);
                let value = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .unwrap()
                    .value;
                assert_eq!(value, Value::Int((0..128).map(|i| i % 17).sum()));
                core
            };
            let reference = run(None);
            let actual = run(Some(&program));
            assert_same_suspension(&actual, &reference);
        }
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

    const GLOBAL_RUN: &str = r#"
        var a=3,b=5,i=0,v=0;
        while(i<6) {
            v=Math.abs(i);
            a=(a+v)&255;
            b=(b+a*97)&4095;
            a=(a+b*23)&65535;
            i++;
        }
        a+b+v
    "#;

    #[test]
    fn global_run_after_call_stops_at_the_same_ip_as_scalar_dispatch() {
        use crate::baseline_interpreter::InterpreterError;
        use crate::checkpoint::{CancellationToken, CheckpointGuard, DensityConfig, LoopSite};

        let module = lower_script(GLOBAL_RUN);
        let program = CompactTier1Program::compile(&module).unwrap();
        let (start, quantum) = (0..module.instructions.len())
            .find_map(|ip| {
                let q = program.fast_dispatch_quantum_at(ip)?;
                (q.header_scc_id == 0).then_some((ip, q))
            })
            .expect("global arithmetic after a call should admit a linear run");
        assert_eq!(quantum.scc_lo as usize, start);
        assert!(program.fast_loop_quantum_at(start).is_none());
        let end = start + quantum.scc_contiguous_len as usize;
        let body = &module.instructions[start..end];
        let reads = body
            .iter()
            .filter(|op| matches!(op, Ir3Instruction::LoadName { .. }))
            .count();
        assert!(reads >= 4);
        let cost = u64::from(quantum.max_iter_cost);
        assert_eq!(cost, (body.len() + 2 * reads) as u64);

        // Stop scalar dispatch immediately after the call. Use a fresh
        // core for every budget so a cut inside a property observation can
        // never alter the next prefix.
        let prefix = |budget| {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            cfg.instruction_budget = budget;
            let mut core = InterpreterCore::new(cfg, "global-run");
            core.prepare_execution(&module).unwrap();
            assert!(matches!(
                core.run_loop_labeled_with_compact_tier1(&module, None),
                Err(InterpreterError::BudgetExhausted { .. })
            ));
            core
        };
        let mut fast = (1..=128)
            .map(prefix)
            .find(|core| core.ip == start)
            .expect("first iteration must reach the run");
        let before = fast.instructions_executed;
        let reference = prefix(before + cost);
        assert_eq!(reference.ip, end);
        let token = CancellationToken::new();
        let guard = |token: CancellationToken| {
            Some(CheckpointGuard::new(
                LoopSite::BytecodeDispatch,
                "global-run",
                "global-run",
                DensityConfig {
                    max_iterations: 1000,
                    max_total_iterations: 1000,
                },
                token,
            ))
        };
        let mut live = guard(token.clone());
        fast.config.instruction_budget = before + cost - 1;
        assert!(!fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut live));
        fast.config.instruction_budget += 1;
        fast.config.checkpoint_density = before + cost;
        assert!(!fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut live));
        fast.config.checkpoint_density = 1000;
        let mut cancelled = guard(token.clone());
        token.cancel();
        assert!(!fast.execute_hoisted_fast_tarjan_quantum(
            &module,
            &program,
            quantum,
            &mut cancelled
        ));
        assert_eq!(fast.instructions_executed, before);
        assert_eq!(fast.ip, start);
        assert_eq!(live.take().unwrap().total_iterations(), 0);
        let mut live = guard(CancellationToken::new());
        assert!(fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut live));
        assert_eq!(live.unwrap().total_iterations(), body.len() as u64);
        assert_eq!(fast.ip, end);
        assert_eq!(fast.instructions_executed, before + cost);
        assert_eq!(fast.nondeterminism_trace, reference.nondeterminism_trace);
        assert_eq!(fast.registers.value, reference.registers.value);
        assert_eq!(fast.register_labels, reference.register_labels);
        assert_eq!(
            fast.estimated_memory_bytes,
            reference.estimated_memory_bytes
        );
        assert_eq!(fast.seed_epoch, reference.seed_epoch);
        for key in ["a", "b", "v", "i"] {
            assert_eq!(
                fast.global_object_data_property(key),
                reference.global_object_data_property(key)
            );
        }
    }

    #[test]
    fn global_run_revalidates_a_getter_installed_between_iterations() {
        let changing = r#"
            var a=3,b=5,i=0,v=0,t=0;
            globalThis.r=11;
            while(i<32) {
                if(i===12) Object.defineProperty(globalThis,"r",{
                    get(){t++;return 13;}, configurable:true
                });
                v=String.fromCharCode(i).length;
                a=(a+v)&255;
                b=(b+a*97)&4095;
                a=(a+b*23+r)&65535;
                i++;
            }
            a+b+t
        "#;
        for (src, expected) in [(GLOBAL_RUN, 11949), (changing, 44098)] {
            let module = lower_script(src);
            let program = CompactTier1Program::compile(&module).unwrap();
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                let mut core = InterpreterCore::new(config, "global-run");
                let result = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .unwrap();
                assert_eq!(result.value, Value::Int(expected));
                (
                    result.instructions_executed,
                    core.seed_epoch,
                    core.estimated_memory_bytes,
                    core.gc_get_remembered_set(),
                    core.nondeterminism_trace.clone(),
                )
            };
            assert_eq!(run(Some(&program)), run(None));
        }
    }

    fn budgeted_hooks() -> std::sync::Arc<crate::guardplane_adapter::GuardplaneAdapter> {
        use crate::expected_loss_selector::LossMatrix;
        use crate::guardplane_adapter::{GuardplaneAdapter, GuardplaneExtensionContext};
        use crate::runtime_config::RuntimeConfig;

        std::sync::Arc::new(GuardplaneAdapter::budgeted_tripwires_from_runtime_config(
            GuardplaneExtensionContext::new("ext:callback", Default::default(), Default::default()),
            LossMatrix::balanced(),
            &RuntimeConfig::default(),
            SecurityEpoch::from_raw(1),
        ))
    }

    #[test]
    fn fast_tarjan_leaf_batch_keeps_the_complete_last_frame() {
        assert_leaf_batch(
            "function run(n) {
                function add(x,y) { return x+y; }
                let sum=4; for(let i=0;i<n;++i) sum+=add(i,1);
                return sum;
             } run(20000);",
            1,
        );
    }

    #[test]
    fn fast_tarjan_leaf_batch_counts_calls_separately_from_backedges() {
        assert_leaf_batch(
            "function run(n) {
                function add(x,y) { return x+y; }
                let sum=4; for(let i=0;i<n;++i) sum+=add(i,1)+add(i,2);
                return sum;
             } run(20000);",
            2,
        );
        assert_leaf_batch(
            "function run(n) {
                function add(x,y) { return x+y; }
                let sum=4; for(let i=0;i<n;++i) sum+=add(add(i,3),add(i,7));
                return sum;
             } run(20000);",
            3,
        );
    }

    #[test]
    fn fast_tarjan_leaf_batch_reads_the_current_public_environment() {
        assert_leaf_batch(
            "function run(n) {
                let delta=13;
                function add(x,y) { return x+y+delta; }
                let sum=4; for(let i=0;i<n;++i) sum+=add(i,1);
                return sum;
             } run(20000);",
            1,
        );
        assert_leaf_batch(
            "function run(n) {
                const delta=3, scale=7;
                function add(x,y) { return (x+delta)*scale-y; }
                let sum=4; for(let i=0;i<n;++i) sum+=add(i,1)+add(i,2);
                return sum;
             } run(20000);",
            2,
        );
    }

    fn assert_leaf_batch(source: &str, calls_per_trip: u64) {
        use super::{InterpreterError, leaf_loop};
        use crate::baseline_interpreter::EntryModuleIdentity;

        let module = lower_script(source);
        let program = CompactTier1Program::compile(&module).unwrap();
        let at_header = |verified: bool| {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            cfg.instruction_budget = 300;
            let mut core = InterpreterCore::new(cfg, "leaf-batch");
            core.prepare_execution(&module).unwrap();
            // This test stops scalar dispatch mid-loop, below the entry point
            // that normally binds the verified widths to the running module.
            if verified {
                let widths = CompactTier1Program::verified_frame_widths(&module).unwrap();
                assert_eq!(widths, program.verified_function_frame_clear_widths);
                core.entry_frame_widths = Some((EntryModuleIdentity::new(&module, None), widths));
            }
            loop {
                assert!(matches!(
                    core.run_loop_labeled_with_compact_tier1(&module, None),
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
                if program.fast_loop_quantum_at(core.ip).is_some() {
                    break;
                }
                assert!(core.config.instruction_budget < 350);
                core.config.instruction_budget = core.instructions_executed + 1;
            }
            core
        };
        let mut fast = at_header(true);
        let mut reference = at_header(true);
        let header = fast.ip;
        let quantum = program.fast_loop_quantum_at(header).unwrap();
        // Without verification the ordinary call opens a full-width frame.
        // A shorter batch cannot account for this larger dirty tail.
        let mut wide = at_header(false);
        assert_eq!(wide.ip, header);
        assert!(wide.register_dirty_end > fast.register_dirty_end);
        let wide_registers = wide.registers.value.clone();
        let wide_labels = wide.register_labels.clone();
        let wide_end = wide.register_dirty_end;
        assert!(
            leaf_loop::attempt(
                &mut wide,
                &module,
                &program,
                quantum,
                leaf_loop::Limits {
                    iterations: 113,
                    calls: u64::MAX,
                    ticks: u64::MAX,
                    bytes: u64::MAX,
                    checkpoint: None,
                    special_closures: u8::MAX,
                },
            )
            .is_none()
        );
        assert_eq!(wide.registers.value, wide_registers);
        assert_eq!(wide.register_labels, wide_labels);
        assert_eq!(wide.register_dirty_end, wide_end);
        let start = fast.instructions_executed;
        let epoch = fast.seed_epoch;
        let original = fast.registers.value.clone();
        if let Some(key) = module.instructions.iter().find_map(|op| match op {
            Ir3Instruction::LoadScoped {
                name_pool_index, ..
            } => Some(*name_pool_index),
            _ => None,
        }) {
            use super::{
                FastOpcode, Label, MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES,
                MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES,
            };
            let call = program.fast_ops_slice()[quantum.scc_lo as usize..header]
                .iter()
                .find(|op| op.opcode == FastOpcode::Call)
                .unwrap();
            let Value::Closure(cid) = original[fast.register_base + usize::from(call.lhs)] else {
                panic!("expected a captured function");
            };
            let frames = &fast.closures.get(cid as usize).unwrap().captured_env;
            let key = module.constant_pool[key as usize].as_str().unwrap();
            let binding = frames
                .iter()
                .rev()
                .find_map(|frame| frame.get(key))
                .unwrap();
            let cell = binding.state.clone();
            let peak = fast.estimated_memory_bytes
                + MEMORY_ESTIMATE_CALL_FRAME_BASE_BYTES
                + (1 + frames.len() + fast.scope_chain.depth()) as u64
                    * MEMORY_ESTIMATE_SCOPE_FRAME_BASE_BYTES;
            let attempt = |core: &mut InterpreterCore, bytes| {
                leaf_loop::attempt(
                    core,
                    &module,
                    &program,
                    quantum,
                    leaf_loop::Limits {
                        iterations: 113,
                        calls: u64::MAX,
                        ticks: u64::MAX,
                        bytes,
                        checkpoint: None,
                        special_closures: u8::MAX,
                    },
                )
            };
            assert!(attempt(&mut fast, peak - 1).is_none());
            {
                let mut borrowed = cell.borrow_mut();
                assert!(attempt(&mut fast, peak).is_none());
                borrowed.label = Label::Secret;
            }
            assert!(attempt(&mut fast, peak).is_none());
            cell.borrow_mut().label = Label::Public;
            cell.borrow_mut().initialized = false;
            assert!(attempt(&mut fast, peak).is_none());
            cell.borrow_mut().initialized = true;
            let value = cell.borrow().value.clone();
            cell.borrow_mut().value = Value::Int(MAX_SAFE_INTEGER + 1);
            assert!(attempt(&mut fast, peak).is_none());
            cell.borrow_mut().value = value;
            assert_eq!(fast.registers.value, original);
            assert_eq!(fast.seed_epoch, epoch);
            let mut boundary = at_header(true);
            assert_eq!(attempt(&mut boundary, peak).unwrap().iterations, 113);
        }
        for (iters, calls, ticks, bytes) in [
            (7, u64::MAX, u64::MAX, u64::MAX),
            (128, 8 * calls_per_trip - 1, u64::MAX, u64::MAX),
            (128, u64::MAX, 7, u64::MAX),
            (128, u64::MAX, u64::MAX, fast.estimated_memory_bytes),
        ] {
            assert!(
                leaf_loop::attempt(
                    &mut fast,
                    &module,
                    &program,
                    quantum,
                    leaf_loop::Limits {
                        iterations: iters,
                        calls,
                        ticks,
                        bytes,
                        checkpoint: None,
                        special_closures: u8::MAX
                    },
                )
                .is_none()
            );
            assert_eq!(fast.registers.value, original);
        }
        use crate::checkpoint::{CancellationToken, CheckpointGuard, DensityConfig, LoopSite};
        let token = CancellationToken::new();
        let guard = || {
            CheckpointGuard::new(
                LoopSite::BytecodeDispatch,
                "leaf-batch",
                "leaf-batch",
                DensityConfig {
                    max_iterations: 37,
                    max_total_iterations: 500_000,
                },
                token.clone(),
            )
        };
        fast.config.checkpoint_density = 37;
        let cancelled = guard();
        token.cancel();
        token.reset();
        assert!(cancelled.is_cancel_pending());
        assert!(
            leaf_loop::attempt(
                &mut fast,
                &module,
                &program,
                quantum,
                leaf_loop::Limits {
                    iterations: 113,
                    calls: u64::MAX,
                    ticks: u64::MAX,
                    bytes: u64::MAX,
                    special_closures: u8::MAX,
                    checkpoint: Some(&cancelled),
                },
            )
            .is_none()
        );
        assert_eq!(fast.registers.value, original);
        assert_eq!(fast.register_dirty_end, reference.register_dirty_end);
        assert_eq!(cancelled.total_iterations(), 0);

        let live = guard();
        let batch = leaf_loop::attempt(
            &mut fast,
            &module,
            &program,
            quantum,
            leaf_loop::Limits {
                iterations: 128,
                calls: 114 * calls_per_trip - 1,
                ticks: u64::MAX,
                bytes: u64::MAX,
                special_closures: u8::MAX,
                checkpoint: None,
            },
        )
        .expect("warm arithmetic call and overlapping source/result window");
        assert!(batch.ticks > 20 * fast.config.checkpoint_density);
        assert_eq!(live.total_iterations(), 0);
        assert_eq!(batch.iterations, 113);
        assert_eq!(batch.calls, 113 * calls_per_trip);
        assert_eq!(fast.ip, header);
        assert_eq!(fast.instructions_executed, start);
        assert_eq!(fast.seed_epoch, epoch);
        // The real quantum should reuse one plan over many polls and
        // advance the guard for exactly the committed opcodes, once.
        let mut guarded = at_header(true);
        guarded.config.checkpoint_density = 37;
        guarded.config.instruction_budget =
            start + batch.ticks + u64::from(quantum.max_iter_cost).max(8);
        let mut checkpoint = Some(live);
        assert!(guarded.execute_hoisted_fast_tarjan_quantum(
            &module,
            &program,
            quantum,
            &mut checkpoint,
        ));
        let committed = checkpoint.unwrap();
        assert_eq!(committed.total_iterations(), batch.ticks);
        assert_eq!(committed.virtual_time(), batch.ticks);
        assert_eq!(guarded.ip, header);
        assert_eq!(guarded.registers.value, fast.registers.value);
        assert_eq!(guarded.seed_epoch, epoch + batch.writes);
        assert_eq!(guarded.instructions_executed, start + batch.ticks);
        reference.config.instruction_budget = start + batch.ticks;
        assert!(matches!(
            reference.run_loop_labeled_with_compact_tier1(&module, None),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(reference.ip, header);
        assert_eq!(reference.instructions_executed, start + batch.ticks);
        assert_eq!(reference.seed_epoch, epoch + batch.writes);
        assert_eq!(reference.register_dirty_end, batch.dirty_end);
        assert_eq!(
            guarded.jit_function_call_counts.get(&batch.function),
            reference.jit_function_call_counts.get(&batch.function)
        );
        assert_eq!(
            guarded.jit_loop_iteration_counts.get(header + 1),
            reference.jit_loop_iteration_counts.get(header + 1)
        );
        assert_eq!(reference.registers.value, fast.registers.value);
        assert_eq!(reference.register_labels, fast.register_labels);
        assert_eq!(
            reference.estimated_memory_bytes,
            fast.estimated_memory_bytes
        );
        assert_eq!(reference.nondeterminism_trace, fast.nondeterminism_trace);
        assert_eq!(
            reference
                .jit_function_call_counts
                .get(&batch.function)
                .copied()
                .unwrap(),
            fast.jit_function_call_counts
                .get(&batch.function)
                .copied()
                .unwrap_or(0)
                + batch.calls
        );
    }

    fn at_fast_call(
        module: &super::Ir3Module,
        program: &CompactTier1Program,
        opcode: super::FastOpcode,
    ) -> InterpreterCore {
        use super::InterpreterError;
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.granted_capabilities = test_capabilities();
        // A global callee may need several ticks to resolve. Retrying
        // the same LoadName with one spare tick never reaches its Call.
        for budget in 1..100 {
            cfg.instruction_budget = budget;
            let mut core = InterpreterCore::new(cfg.clone(), "recursive-entry");
            core.prepare_execution(module).unwrap();
            // Both execution lanes use these verified widths at the public
            // entry point. This test drives the lower-level dispatcher.
            core.entry_frame_widths = Some((
                crate::baseline_interpreter::EntryModuleIdentity::new(module, None),
                CompactTier1Program::verified_frame_widths(module).unwrap(),
            ));
            assert!(matches!(
                core.run_loop_labeled_with_compact_tier1(module, None),
                Err(InterpreterError::BudgetExhausted { .. })
            ));
            if program.fast_ops_slice()[core.ip].opcode == opcode {
                return core;
            }
        }
        panic!("no call at budgets 1..100: {:?}", module.instructions);
    }

    fn recursive_call_prefix(source: &str, opcode: super::FastOpcode) {
        use super::{FastOpcode, InterpreterError, Label};
        let module = lower_script(source);
        let program = CompactTier1Program::compile(&module).unwrap();
        let mut fast = at_fast_call(&module, &program, opcode);
        let mut slow = at_fast_call(&module, &program, opcode);
        let start = (fast.ip, fast.instructions_executed, fast.seed_epoch);
        fast.config.instruction_budget = fast.instructions_executed + 1024;
        if opcode == FastOpcode::Call {
            let (&id, (original, label)) = fast.arrow_lexical_this.first_key_value().unwrap();
            assert_eq!(*label, Label::Public);
            let original = original.clone();
            fast.arrow_lexical_this
                .insert(id, (original.clone(), Label::Secret));
            assert!(!fast.execute_hoisted_fast_call_quantum(&module, &program, &mut None));
            fast.arrow_lexical_this
                .insert(id, (Value::Int(7), Label::Public));
            assert!(!fast.execute_hoisted_fast_call_quantum(&module, &program, &mut None));
            fast.arrow_lexical_this
                .insert(id, (original, Label::Public));
            assert_eq!(
                start,
                (fast.ip, fast.instructions_executed, fast.seed_epoch)
            );
            assert!(fast.execute_hoisted_fast_call_quantum(&module, &program, &mut None));
        } else {
            let op = program.fast_ops_slice()[fast.ip];
            assert!(program.fast_dispatch_quantum_at(fast.ip).is_none());
            fast.active_inline_callback_context_label = Some(Label::Secret);
            assert!(!fast.execute_fast_method_chain(&module, &program, op, &mut None));
            fast.active_inline_callback_context_label = None;
            assert_eq!(
                start,
                (fast.ip, fast.instructions_executed, fast.seed_epoch)
            );
            assert!(fast.execute_fast_method_chain(&module, &program, op, &mut None));
            assert!(
                fast.call_stack
                    .iter()
                    .all(|f| f.super_home_object.is_some())
            );
        }
        assert!(fast.instructions_executed > start.1 + 128);
        assert!(fast.instructions_executed <= fast.config.instruction_budget);
        assert!(fast.call_stack.len() > 1);
        slow.config.instruction_budget = fast.instructions_executed;
        assert!(matches!(
            slow.run_loop_labeled_with_compact_tier1(&module, None),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_call_state(&fast, &slow);
        fast.config.instruction_budget = 100_000;
        slow.config.instruction_budget = 100_000;
        assert_eq!(
            fast.run_loop_labeled(&module).unwrap(),
            slow.run_loop_labeled(&module).unwrap()
        );
        assert_eq!(fast.instructions_executed, slow.instructions_executed);
    }

    fn assert_call_state(fast: &InterpreterCore, slow: &InterpreterCore) {
        assert_eq!(fast.instructions_executed, slow.instructions_executed);
        assert_eq!(fast.ip, slow.ip);
        assert_eq!(fast.seed_epoch, slow.seed_epoch);
        assert_eq!(fast.registers.value, slow.registers.value);
        assert_eq!(fast.register_labels, slow.register_labels);
        assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
        assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
        assert_eq!(fast.call_stack.len(), slow.call_stack.len());
        for (a, b) in fast.call_stack.iter().zip(slow.call_stack.iter()) {
            assert_eq!(a.this_value, b.this_value);
            assert_eq!(a.this_label, b.this_label);
            assert_eq!(a.super_home_object, b.super_home_object);
            assert_eq!(a.super_value, b.super_value);
            assert_eq!(a.return_ip, b.return_ip);
            assert_eq!(a.function_index, b.function_index);
            assert_eq!(a.register_base, b.register_base);
        }
    }

    #[test]
    fn fast_call_windows_hand_off_only_sustained_loops_at_the_verified_header() {
        use super::{FastOpcode, InterpreterError};
        use crate::baseline_interpreter::integer_loop;

        for n in [12, 10_000] {
            let module = lower_script(&format!(
                "function sum(n) {{
                    let s=0;
                    for(let i=0; i<n; i++) s+=i;
                    return s;
                 }}
                 sum({n});"
            ));
            let program = CompactTier1Program::compile(&module).unwrap();
            let start = || {
                let mut core = at_fast_call(&module, &program, FastOpcode::Call);
                core.jit_hot_threshold = 32;
                core.config.instruction_budget = 100_000;
                core
            };
            let mut fast = start();
            let mut slow = start();
            let catch_up = |fast: &InterpreterCore, slow: &mut InterpreterCore| {
                slow.config.instruction_budget = fast.instructions_executed;
                assert!(matches!(
                    slow.run_loop_labeled_with_compact_tier1(&module, None),
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
                assert_call_state(fast, slow);
                assert_eq!(fast.jit_function_call_counts, slow.jit_function_call_counts);
                assert_eq!(fast.events, slow.events);
                for ip in 0..module.instructions.len() {
                    assert_eq!(
                        fast.jit_loop_iteration_counts.get(ip),
                        slow.jit_loop_iteration_counts.get(ip)
                    );
                }
            };
            assert!(fast.execute_hoisted_fast_call_quantum(&module, &program, &mut None));
            catch_up(&fast, &mut slow);
            if n == 12 {
                assert!(fast.call_stack.is_empty());
            } else {
                assert_eq!(fast.call_stack.len(), 1);
                let q = program.fast_loop_quantum_at(fast.ip).expect("loop header");
                let edge = (q.scc_lo + q.scc_contiguous_len - 1) as usize;
                assert_eq!(fast.jit_loop_iteration_counts.get(edge), 32);
                integer_loop::PUBLISHED_ITERATIONS.set(0);
                assert!(fast.execute_hoisted_fast_tarjan_quantum(&module, &program, q, &mut None));
                assert_eq!(integer_loop::PUBLISHED_ITERATIONS.get(), 4096);
                catch_up(&fast, &mut slow);
            }
            slow.config.instruction_budget = 100_000;
            let completed = fast
                .run_loop_labeled_with_compact_tier1(&module, Some(&program))
                .unwrap();
            assert_eq!(completed, slow.run_loop_labeled(&module).unwrap());
            assert_eq!(completed.value, Value::Int(n * (n - 1) / 2));
            assert_eq!(fast.instructions_executed, slow.instructions_executed);
        }
    }

    #[test]
    fn fast_call_windows_keep_nested_loop_hooks_and_partial_budgets() {
        assert_leaf_accounting(
            "function sum(n) { let s=0; for(let i=0; i<n; i++) s+=i; return s; }
             function wrapped(n) { return sum(n) + 3; }
             wrapped(10000);",
            2,
            49_995_003,
        );
    }

    #[test]
    fn fast_method_arrow_recursion_materializes_each_lexical_receiver() {
        recursive_call_prefix(
            "const go=n=>n<2?n:go(n-1)+go(n-2); go(16);",
            super::FastOpcode::Call,
        );
    }

    #[test]
    fn fast_method_recursion_keeps_caller_and_home_on_budget_exit() {
        recursive_call_prefix(
            "const a={f(n){return n<2?n:this.f(n-1)+this.f(n-2)}}; a.f(16);",
            super::FastOpcode::CallMethod,
        );
    }

    #[test]
    fn fast_method_chains_handle_method_replacement_and_accessor_exits() {
        for (src, expected) in [
            (
                "const a={v:2,f(n){return n?this.f(n-1)+1:this.v}};const b={v:9,f:a.f};b.f(35);",
                44,
            ),
            (
                "const a={f(n){if(n===11)this.f=x=>x*2;return this.f(n-1)+1}};a.f(25);",
                35,
            ),
            (
                "const p={v:5};const o={__proto__:p,f(n){return n?this.f(n-1)+1:super.v}};o.f(33);",
                38,
            ),
            (
                "let i=0;const o={f(n){return n?this.f(n-1)+1:this.v},get v(){i++;return 7}};o.f(45)+i;",
                53,
            ),
        ] {
            let module = lower_script(src);
            let plan = CompactTier1Program::compile(&module).unwrap();
            let run = |program| {
                let mut cfg = InterpreterConfig::quickjs_defaults();
                cfg.granted_capabilities = test_capabilities();
                let mut core = InterpreterCore::new(cfg, "method-chain");
                let result = core
                    .execute_with_trace_handoff(&module, program, TraceHandoff::RetainInCore)
                    .unwrap();
                assert_eq!(result.value, Value::Int(expected), "{src}");
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
                (
                    core.instructions_executed,
                    core.seed_epoch,
                    core.nondeterminism_trace.clone(),
                )
            };
            assert_eq!(run(Some(&plan)), run(None), "{src}");
        }
    }

    #[test]
    fn fast_method_arrow_binding_distinguishes_undefined_from_the_property_receiver() {
        use super::Label;

        let module = lower_script("const owner={make(){return ()=>this}}; owner.make();");
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = test_capabilities();
        let mut core = InterpreterCore::new(config, "borrowed-arrow");
        let Value::Closure(id) = core.execute(&module).unwrap().value else {
            unreachable!("factory returns an arrow")
        };
        let receiver = core.alloc_object_with_prototype(None).unwrap();
        let (Value::Object(owner), Label::Public) = core.arrow_lexical_this.get(&id).unwrap()
        else {
            unreachable!("lexical receiver")
        };
        let owner = *owner;
        assert_ne!(receiver, owner);
        let resolve = |core: &InterpreterCore| {
            core.resolve_closure_method_cold(
                &module,
                id,
                core.special_closure_meta_mask(&module),
                receiver,
            )
        };
        let binding = resolve(&core).unwrap();
        assert_eq!(binding.this_object, Some(owner));
        assert_eq!(binding.super_home_object, None);
        for value in [Value::Object(owner), Value::Undefined] {
            core.arrow_lexical_this.insert(id, (value, Label::Secret));
            assert!(resolve(&core).is_none());
        }
        core.arrow_lexical_this
            .insert(id, (Value::Int(7), Label::Public));
        assert!(resolve(&core).is_none());
        core.arrow_lexical_this
            .insert(id, (Value::Undefined, Label::Public));
        let binding = resolve(&core).unwrap();
        assert_eq!(binding.this_object, None);
        assert_eq!(binding.super_home_object, None);
    }

    #[test]
    fn fast_method_arrow_calls_keep_the_outer_receiver_and_constructor_rules() {
        for (source, expected) in [
            (
                "const scope={x:7,make(){return v=>this.x+v}};let f=scope.make(),s=0;
              for(let i=0;i<80;i++)s+=f(i);s;",
                3720,
            ),
            (
                "const scope={x:7,make(){return v=>this.x+v}};let o={x:10,f:scope.make()},s=0;
              for(let i=0;i<80;i++)s+=o.f(i);s;",
                3720,
            ),
            (
                "function make(){'use strict';return n=>this===undefined?n+3:9}
              let f=make(),s=0;for(let i=0;i<80;i++)s+=f(i);s;",
                3400,
            ),
            (
                "function make(){'use strict';return n=>this===undefined?n+3:9}
              let o={f:make()},s=0;for(let i=0;i<80;i++)s+=o.f(i);s;",
                3400,
            ),
            (
                "const p={f(){return this.x}},o={__proto__:p,x:7,make(){return ()=>super.f()}};
              let b={f:o.make(),x:99},s=0;for(let i=0;i<80;i++)s+=b.f();s;",
                560,
            ),
            (
                "function make(){'use strict';return n=>this+n}
              let f=make.call(7),s=0;for(let i=0;i<80;i++)s+=f(i);s;",
                3720,
            ),
            (
                "const p={f(){return this.x}},o={__proto__:p,x:7,make(){return ()=>super.f()}};
              let f=o.make(),s=0;for(let i=0;i<80;i++)s+=f();s;",
                560,
            ),
        ] {
            assert_fast_matches_tier_r(source, Value::Int(expected), 100_000);
        }
        for (source, expected) in [
            (
                "let n=0;const f=()=>{n++;};for(let i=0;i<80;i++)try{new f()}
              catch(e){if(e instanceof TypeError)n+=3}n;",
                Value::Int(240),
            ),
            (
                "let f;let o={x:7,make(){f=n=>n<1?this.x:f(n-1)+1;}};o.make();f(30);",
                Value::Int(37),
            ),
            (
                "let f;let o={x:7,make(){f=n=>n<1?this:f(n-1);}};o.make();f(30)===o;",
                Value::Bool(true),
            ),
        ] {
            let module = lower_script(source);
            let program = CompactTier1Program::compile(&module).unwrap();
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                let mut core = InterpreterCore::new(config, "arrow-this");
                let result = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .unwrap();
                assert_eq!(result.value, expected, "{source}");
                (
                    result.instructions_executed,
                    result.completion_label,
                    core.seed_epoch,
                    core.nondeterminism_trace.clone(),
                )
            };
            assert_eq!(run(None), run(Some(&program)), "{source}");
        }
    }

    #[test]
    fn fast_call_windows_keep_returned_children_until_the_next_call() {
        for (body, expected) in [
            ("let a = hop(wide, x); return short(a);", 16),
            ("let a = short(x); return hop(wide, a);", 19),
        ] {
            let module = lower_script(&format!(
                "function wide(x) {{ let a=x+1; let b=x*3; return a+b; }}
                 function short(x) {{ return x+1; }}
                 function hop(f,x) {{ return f(x)+2; }}
                 function run(hop,wide,short,x) {{ {body} }}
                 run(hop,wide,short,3);"
            ));
            let program = CompactTier1Program::compile(&module).unwrap();
            let mut used_compact = false;
            for budget in 1..=96 {
                let run = |plan| {
                    let mut config = InterpreterConfig::quickjs_defaults();
                    config.granted_capabilities = test_capabilities();
                    config.instruction_budget = budget;
                    let mut core = InterpreterCore::new(config, "call-window");
                    let result = core
                        .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                        .map(|result| result.value);
                    (core, result)
                };
                let (fast, actual) = run(Some(&program));
                let (ordinary, reference) = run(None);
                let case = format!("{body} at budget {budget}");
                assert_eq!(actual, reference, "{case}");
                assert_eq!(
                    fast.instructions_executed, ordinary.instructions_executed,
                    "{case}"
                );
                assert_eq!(fast.seed_epoch, ordinary.seed_epoch, "{case}");
                assert_eq!(
                    fast.register_dirty_end, ordinary.register_dirty_end,
                    "{case}"
                );
                assert_eq!(fast.registers.value, ordinary.registers.value, "{case}");
                assert_eq!(fast.register_labels, ordinary.register_labels, "{case}");
                assert_eq!(
                    fast.estimated_memory_bytes, ordinary.estimated_memory_bytes,
                    "{case}"
                );
                assert_eq!(
                    fast.nondeterminism_trace, ordinary.nondeterminism_trace,
                    "{case}"
                );
                used_compact |= fast.tier_i_specialized_instructions_executed != 0;
                if budget == 96 {
                    assert_eq!(actual, Ok(Value::Int(expected)), "{case}");
                }
            }
            assert!(used_compact, "{body}");
        }
    }

    #[test]
    fn fast_tarjan_leaf_loop_matches_hook_budgets_and_promotions() {
        assert_leaf_accounting(
            "function run(n) {
                function fold(x,i) { return ((x+i)*73)%10000001; }
                let sum=4; for(let i=0;i<n;++i) sum=fold(sum,i);
                return sum;
             } run(2051);",
            2052,
            (0_i64..2051).fold(4, |a, b| ((a + b) * 73) % 10000001),
        );
        // A tripwire or promotion can fall between any two calls. A
        // partial trip must resume at the exact call that triggered it.
        assert_leaf_accounting(
            "function run(n) {
                function add(x,y) { return x+y; }
                let sum=4; for(let i=0;i<n;++i) sum+=add(add(i,3),add(i,7));
                return sum;
             } run(2051);",
            6154,
            4 + 2051 * (2050 + 10),
        );
    }

    #[test]
    fn recursive_call_reuse_preserves_frames_events_and_debug_counts() {
        use super::{WitnessMode, recursive_call::REUSED_CALLS};
        const SOURCE: &str = "
            function steps(n) {
                if (n<2) return n;
                return steps(n-1)+steps(n-2);
            }
            var i=0,total=0;
            while(i<28) { total=total+steps(10); i=i+1; }
            total;";
        let module = lower_script(SOURCE);
        let program = CompactTier1Program::compile(&module).unwrap();
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::ComposableV1,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::BoundaryOnly,
        ] {
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                config.witness_mode = mode;
                config.instruction_budget = 100_000;
                config.checkpoint_density = 97;
                config.cancellation_token = Some(crate::checkpoint::CancellationToken::new());
                let mut core = InterpreterCore::new(config, "recursive-call");
                core.jit_hot_threshold = 24;
                let result = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .expect("integer self recursion");
                assert_eq!(result.value, Value::Int(28 * 55));
                core
            };
            let scalar = run(None);
            REUSED_CALLS.set(0);
            let fast = run(Some(&program));
            assert!(
                REUSED_CALLS.get() > 0,
                "no completed subcall reused for {mode:?}"
            );
            assert_eq!(fast.instructions_executed, scalar.instructions_executed);
            assert_eq!(fast.seed_epoch, scalar.seed_epoch);
            assert_eq!(fast.nondeterminism_trace, scalar.nondeterminism_trace);
            assert_eq!(fast.events, scalar.events);
            assert_eq!(
                fast.jit_function_call_counts,
                scalar.jit_function_call_counts
            );
            assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
            assert_eq!(fast.registers.value, scalar.registers.value);
            assert_eq!(fast.register_labels, scalar.register_labels);
            assert_eq!(fast.estimated_memory_bytes, scalar.estimated_memory_bytes);
            assert_eq!(fast.gc_get_remembered_set(), scalar.gc_get_remembered_set());
        }
        // 177 activations per root. Include sampled calls and exact returns
        // in the middle of both halves of the tree.
        assert_leaf_accounting(SOURCE, 28 * 177, 28 * 55);
    }

    #[test]
    fn recursive_call_reuse_keeps_tagged_subtrees_at_exact_return_boundaries() {
        use super::{WitnessMode, recursive_call::REUSED_TAGGED};
        // A single call, no enclosing loop. The result and many of the
        // intermediate integers need more than a signed 32-bit slot.
        const SRC: &str = "function paths(n) {
            if(n<2) return 4000000000;
            return paths(n-1) + paths(n-2);
        } paths(16);";
        let module = lower_script(SRC);
        let program = CompactTier1Program::compile(&module).unwrap();
        let answer = 1_597 * 4_000_000_000_i64;
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::ComposableV1,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::BoundaryOnly,
        ] {
            let run = |plan, budget| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                config.instruction_budget = budget;
                config.checkpoint_density = 47;
                config.cancellation_token = Some(crate::checkpoint::CancellationToken::new());
                config.witness_mode = mode;
                let mut core = InterpreterCore::new(config, "tagged-subtrees");
                core.jit_hot_threshold = 53;
                let result = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .map(|result| result.value);
                (core, result)
            };
            let (reference, result) = run(None, 100_000);
            assert_eq!(result, Ok(Value::Int(answer)));
            let ticks = reference.instructions_executed;
            for budget in [ticks / 3, ticks - 4, ticks - 1, ticks] {
                let (scalar, expected) = run(None, budget);
                REUSED_TAGGED.set(0);
                let (fast, actual) = run(Some(&program), budget);
                assert!(
                    REUSED_TAGGED.get() > 0,
                    "no tagged reuse at {budget} in {mode:?}"
                );
                assert_eq!(actual, expected);
                if budget < ticks {
                    assert!(matches!(
                        actual,
                        Err(super::InterpreterError::BudgetExhausted { .. })
                    ));
                } else {
                    assert_eq!(actual, Ok(Value::Int(answer)));
                }
                assert_call_state(&fast, &scalar);
                assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
                assert_eq!(
                    fast.jit_function_call_counts,
                    scalar.jit_function_call_counts
                );
                assert_eq!(fast.events, scalar.events);
                assert!(fast.heap.value == scalar.heap.value);
            }
        }
        assert_leaf_accounting(SRC, 2 * 1_597 - 1, answer);
    }

    #[test]
    fn recursive_call_reuse_respects_stack_and_cancellation_before_publishing() {
        let module = lower_script(
            "function recur(n){if(n<1)return 7;return recur(n-1)+recur(n-1);}
             var i=0,total=0;while(i<20){total=total+recur(i);i=i+1;}total;",
        );
        let program = CompactTier1Program::compile(&module).unwrap();
        for cancelled in [false, true] {
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                config.instruction_budget = 100_000;
                config.max_call_depth = 6;
                config.checkpoint_density = 83;
                let token = crate::checkpoint::CancellationToken::new();
                if cancelled {
                    token.cancel();
                }
                config.cancellation_token = Some(token);
                let mut core = InterpreterCore::new(config, "recursive-call-limit");
                let error = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .expect_err("stack or cancellation should stop the call");
                (core, error)
            };
            let (scalar, expected) = run(None);
            let (fast, observed) = run(Some(&program));
            assert_eq!(observed, expected);
            assert_eq!(
                matches!(observed, super::InterpreterError::Cancelled),
                cancelled
            );
            assert_eq!(fast.instructions_executed, scalar.instructions_executed);
            assert_eq!(fast.seed_epoch, scalar.seed_epoch);
            assert_eq!(fast.nondeterminism_trace, scalar.nondeterminism_trace);
            assert_eq!(
                fast.jit_function_call_counts,
                scalar.jit_function_call_counts
            );
            assert_eq!(fast.registers.value, scalar.registers.value);
        }
    }

    #[test]
    fn recursive_call_reuse_is_local_and_declines_effectful_or_dynamic_paths() {
        use super::recursive_call::REUSED_CALLS;
        // A different recurrence and argument order. Rebinding the callee
        // between two loops must be observed even if its slot stays put.
        REUSED_CALLS.set(0);
        assert_fast_matches_tier_r(
            "function fan(n) { if(n<=0) return 3; return fan(n-2)^fan(n-1); }
             var i=0,s=0;while(i<18){s=s+fan(7);i=i+1;}
             fan=function(n){return n*2;};
             i=0;while(i<20){s=s+fan(7);i=i+1;}s;",
            Value::Int(280),
            100_000,
        );
        assert!(REUSED_CALLS.get() > 0);
        for (src, expected) in [
            (
                "var count=0;function tree(n){count++;if(n<1)return 1;
             return tree(n-1)+tree(n-1);}var s=0,i=0;
             while(i<25){s=s+tree(4);i=i+1;}s+count;",
                25 * (16 + 31),
            ),
            (
                "function tree(n){if(n<1)return 0.5;
             return tree(n-1)+tree(n-1);}var s=0,i=0;
             while(i<25){s=s+tree(4);i=i+1;}s;",
                25 * 8,
            ),
            (
                "function tree(n){if(n<1)return 2;
             return tree(n-1)+other(n-1);}function other(n){return n;}
             var s=0,i=0;while(i<25){s=s+tree(4);i=i+1;}s;",
                25 * 8,
            ),
        ] {
            REUSED_CALLS.set(0);
            assert_fast_matches_tier_r(src, Value::Int(expected), 100_000);
            assert_eq!(REUSED_CALLS.get(), 0, "unexpected reuse in {src}");
        }
    }

    fn assert_leaf_accounting(source: &str, calls: u64, reference_sum: i64) {
        let module = lower_script(source);
        let program = CompactTier1Program::compile(&module).unwrap();
        for budget in [
            250, 251, 252, 253, 254, 255, 256, 257, 258, 259, 260, 261, 262, 263, 264, 265, 266,
            267, 3001, 10302, 100000,
        ] {
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                config.instruction_budget = budget;
                let mut core = InterpreterCore::new(config, "leaf-tripwires");
                core.jit_hot_threshold = 24;
                let hook = budgeted_hooks();
                core.hook = Some(hook.clone());
                let result = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .map(|result| result.value);
                (core, hook, result)
            };
            let (fast, observed, actual) = run(Some(&program));
            let (ordinary, reference, expected) = run(None);
            assert_eq!(actual, expected, "budget {budget}");
            assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
            assert_eq!(fast.seed_epoch, ordinary.seed_epoch, "budget {budget}");
            assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
            assert_eq!(fast.registers.value, ordinary.registers.value);
            assert_eq!(fast.register_labels, ordinary.register_labels);
            assert_eq!(fast.register_dirty_end, ordinary.register_dirty_end);
            assert_eq!(
                fast.gc_get_remembered_set(),
                ordinary.gc_get_remembered_set()
            );
            assert_eq!(fast.nondeterminism_trace, ordinary.nondeterminism_trace);
            assert_eq!(
                fast.jit_function_call_counts,
                ordinary.jit_function_call_counts
            );
            assert_eq!(fast.events, ordinary.events);
            assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
            assert_eq!(observed.decision_records(), reference.decision_records());
            if budget == 100000 {
                assert_eq!(actual, Ok(Value::Int(reference_sum)));
                assert_eq!(observed.tripwire_stats().unwrap().calls, calls);
            } else {
                assert!(matches!(
                    actual,
                    Err(super::InterpreterError::BudgetExhausted { .. })
                ));
            }
        }
    }

    #[test]
    fn fast_tarjan_leaf_loop_deoptimizes_before_numeric_or_dynamic_effects() {
        for (function, initial, expected) in [
            ("return x+1;", "9007199254740892", "9007199254740992"),
            ("return (74-i)*0;", "1", "0"),
            ("return (73-i)%3;", "1", "-2"),
            ("return i===81?'x':x+1;", "1", "'x111111111111111111'"),
            ("return (x<<1)^i;", "1", "1886424659"),
        ] {
            let source = format!(
                "function loop(n) {{
                    function change(x,i) {{ {function} }}
                    let result={initial}; for(let i=0;i<n;++i) result=change(result,i);
                    return result;
                 }} loop(100) === {expected};"
            );
            assert_fast_matches_tier_r(&source, Value::Bool(true), 50000);
        }
    }

    #[test]
    fn fast_method_loop_loads_the_current_receiver_and_respects_nested_this() {
        assert_fast_matches_tier_r(
            r#"
            function bare() { "use strict"; return this; }
            class Counter {
                constructor() { this.x = 1; }
                go(other) {
                    let sum = 0;
                    for (let i=0; i<200; i++) {
                        this.x = this.x + 1;
                        sum = sum + this.x + other.read();
                        if (bare() !== undefined) throw i;
                    }
                    return sum;
                }
            }
            new Counter().go({x: 2, read() { return this.x; }});
            "#,
            Value::Int(20_700),
            1_000_000,
        );
        assert_fast_matches_tier_r(
            r#"
            class Base { constructor() { this.x = 2; } }
            class Child extends Base {
                constructor() {
                    const read = () => {
                        let sum = 0;
                        for (let i = 0; i < 80; i++) sum = sum + this.x;
                        return sum;
                    };
                    let rejected = 0;
                    try { read(); } catch (e) { if (e instanceof ReferenceError) rejected = 1; }
                    super();
                    this.x = read() + rejected;
                }
            }
            new Child().x;
            "#,
            Value::Int(161),
            1_000_000,
        );
    }

    #[test]
    fn fast_method_public_home_admits_loops_and_direct_calls_only_at_neutral_boundaries() {
        use super::{FastOpcode, Label};
        use crate::baseline_interpreter::InterpreterError;

        let module = lower_script(
            r#"
            function inc(n) { return n + 1; }
            const receiver = { go(n) {
                let total = 0;
                for (let i=0; i<n; i++) total = inc(total);
                return total;
            }};
            receiver.go(5000);
        "#,
        );
        let program = CompactTier1Program::compile(&module).unwrap();
        for at_call in [false, true] {
            // Stop the ordinary interpreter at a real method instruction.
            // This preserves the callee's registers, scopes and home object.
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            cfg.instruction_budget = 300;
            let mut core = InterpreterCore::new(cfg, "public-method-entry");
            core.prepare_execution(&module).unwrap();
            loop {
                assert!(matches!(
                    core.run_loop_labeled_with_compact_tier1(&module, None),
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
                if core
                    .call_stack
                    .last()
                    .is_some_and(|frame| frame.super_home_object.is_some())
                    && if at_call {
                        program.fast_ops_slice()[core.ip].opcode == FastOpcode::Call
                    } else {
                        program.fast_loop_quantum_at(core.ip).is_some()
                    }
                {
                    break;
                }
                assert!(core.config.instruction_budget < 500);
                core.config.instruction_budget = core
                    .config
                    .instruction_budget
                    .max(core.instructions_executed)
                    + 1;
            }
            let entry = (core.ip, core.instructions_executed, core.seed_epoch);
            assert!(core.quantum_outer_receiver().is_some());
            core.call_stack.last_mut().unwrap().this_label = Label::Secret;
            assert!(core.quantum_outer_receiver().is_none());
            core.call_stack.last_mut().unwrap().this_label = Label::Public;
            assert!(core.quantum_outer_receiver().is_some());
            let admit = |core: &mut InterpreterCore| {
                if at_call {
                    core.execute_hoisted_fast_call_quantum(&module, &program, &mut None)
                } else {
                    core.execute_hoisted_fast_tarjan_quantum(
                        &module,
                        &program,
                        program.fast_loop_quantum_at(entry.0).unwrap(),
                        &mut None,
                    )
                }
            };
            assert!(!admit(&mut core));
            core.config.instruction_budget = 1_000_000;
            core.call_stack.last_mut().unwrap().super_label = Label::Secret;
            assert!(!admit(&mut core));
            core.call_stack.last_mut().unwrap().super_label = Label::Public;
            core.active_inline_callback_context_label = Some(Label::Public);
            assert!(!admit(&mut core));
            core.active_inline_callback_context_label = None;
            assert_eq!(
                entry,
                (core.ip, core.instructions_executed, core.seed_epoch)
            );
            assert!(admit(&mut core), "at_call={at_call}");
            assert!(core.instructions_executed > entry.1);
        }
    }

    #[test]
    fn fast_method_public_home_keeps_nested_hook_samples_and_dynamic_super() {
        let module = lower_script(
            r#"
            function inc(n) { return n + 1; }
            class Base { get offset() { return 7; } }
            class Counter extends Base {
                go(n) {
                    let total = 0;
                    for (let i=0; i<n; i++) total = inc(total);
                    return total + super.offset;
                }
            }
            const c = new Counter();
            const first = c.go(2051);
            Object.setPrototypeOf(Counter.prototype, {offset: 13});
            first + c.go(2051);
        "#,
        );
        let program = CompactTier1Program::compile(&module).unwrap();
        for budget in [300, 301, 302, 307, 10_000, 1_000_000] {
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                config.instruction_budget = budget;
                let mut core = InterpreterCore::new(config, "public-method-hook");
                let hook = budgeted_hooks();
                core.hook = Some(hook.clone());
                let outcome = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .map(|result| result.value);
                (core, hook, outcome)
            };
            let (fast, observed, actual) = run(Some(&program));
            let (slow, reference, expected) = run(None);
            if budget == 1_000_000 {
                assert_eq!(expected, Ok(Value::Int(4122)));
                assert!(observed.tripwire_stats().unwrap().calls >= 4102);
            } else {
                assert!(matches!(
                    expected,
                    Err(crate::baseline_interpreter::InterpreterError::BudgetExhausted { .. })
                ));
            }
            assert_eq!(actual, expected, "budget={budget}");
            assert_eq!(fast.instructions_executed, slow.instructions_executed);
            assert_eq!(fast.seed_epoch, slow.seed_epoch);
            assert_eq!(fast.estimated_memory_bytes(), slow.estimated_memory_bytes());
            assert_eq!(fast.register_labels, slow.register_labels);
            assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
            assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
            assert_eq!(observed.decision_records(), reference.decision_records());
        }
    }

    #[test]
    fn fast_method_constructor_samples_resume_and_track_receiver_allocations() {
        let script = |n: u32| {
            lower_script(&format!(
                "class Counter {{
                    constructor(value) {{ this.value = value; }}
                    bump() {{ this.value = this.value + 1; return this.value; }}
                 }}
                 var i = 0, sum = 0;
                 while (i < {n}) {{
                    var c = new Counter(i);
                    sum = sum + c.bump();
                    i = i + 1;
                 }}
                 sum;"
            ))
        };
        let run = |module: &crate::ir_contract::Ir3Module, plan| {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            cfg.instruction_budget = 1_000_000;
            let mut core = InterpreterCore::new(cfg, "construct-tripwires");
            let hook = budgeted_hooks();
            core.set_hook(hook.clone());
            let result = core
                .execute_with_trace_handoff(module, plan, TraceHandoff::RetainInCore)
                .unwrap();
            (core, hook, result)
        };
        let setup = run(&script(0), None).1.tripwire_stats().unwrap();
        let module = script(4099);
        let program = CompactTier1Program::compile(&module).unwrap();
        let (fast, observed, actual) = run(&module, Some(&program));
        let (slow, reference, expected) = run(&module, None);
        assert_eq!(actual.value, Value::Int(4099 * 4100 / 2));
        assert_eq!(actual.value, expected.value);
        assert_eq!(actual.instructions_executed, expected.instructions_executed);
        assert_eq!(fast.seed_epoch, slow.seed_epoch);
        assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
        assert_eq!(fast.register_labels, slow.register_labels);
        assert_eq!(fast.gc_get_remembered_set(), slow.gc_get_remembered_set());
        assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
        let stats = observed.tripwire_stats().unwrap();
        assert_eq!(stats.allocations, setup.allocations + 4099);
        assert_eq!(stats.calls, setup.calls + 2 * 4099);
        assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
        assert_eq!(observed.decision_records(), reference.decision_records());
        // The loop must resume after each sample, including the fourth.
        assert!(fast.tier_i_specialized_instructions_executed >= 4099 * 24);
    }

    #[test]
    fn fast_method_closure_origin_guard_tracks_insertion_replacement_and_reclamation() {
        let module = lower_script("0;");
        let mut other = module.clone();
        other.header.source_label = "other.js".into();
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "origins");
        let check = |core: &InterpreterCore| {
            assert_eq!(
                core.closures_memory_bytes(),
                core.closures_memory_bytes_by_walk()
            );
            for caller in [&module, &other] {
                let mask = core.special_closure_meta_mask(caller);
                for id in 0..=512 {
                    let foreign = core
                        .closure_module_origins
                        .get(&id)
                        .is_some_and(|origin| origin != &caller.header.source_label);
                    assert_eq!(
                        core.closure_has_special_call_meta(caller, id, mask),
                        foreign
                    );
                    assert_eq!(
                        core.resolve_closure_method_cold(caller, id, mask, super::ObjectId(0))
                            .is_none(),
                        foreign
                    );
                }
            }
        };
        check(&core);
        for id in 0..=512 {
            core.record_closure_program_provenance(id, &module);
        }
        check(&core);
        assert_eq!(
            core.special_closure_meta_mask(&module) & super::SPECIAL_CLOSURE_FOREIGN_ORIGIN,
            0
        );
        for id in [512, 0, 71] {
            core.record_closure_program_provenance(id, &other);
            check(&core);
            core.record_closure_program_provenance(id, &module);
            check(&core);
        }
        core.record_closure_program_provenance(512, &other);
        for id in 0..512 {
            core.remove_closure_program_provenance(id);
        }
        check(&core);
        assert_eq!(
            core.special_closure_meta_mask(&other) & super::SPECIAL_CLOSURE_FOREIGN_ORIGIN,
            0
        );
        core.record_closure_program_provenance(0, &module);
        check(&core);
        core.closure_module_origins.clear();
        check(&core);
        core.record_closure_program_provenance(0, &other);
        check(&core);
    }

    #[test]
    fn fast_method_closure_origin_guard_preserves_captured_calls_with_many_neighbors() {
        assert_fast_matches_tier_r(
            "function capture(x){return function(y){return x+y}}
             let extra=[];for(let j=0;j<130;++j)extra.push(capture(j));
             let f=capture(3), s=0; for(let i=0;i<1024;++i)s+=f(i);
             s+extra[129](5);",
            Value::Int(526982),
            1_000_000,
        );
    }

    #[test]
    fn fast_method_string_codes_match_the_builtin_at_utf16_boundaries() {
        use super::{FastScalar, JsString};
        use crate::baseline_interpreter::BuiltinFunction;
        use crate::ir_contract::RegRange;

        let module = lower_script("0;");
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "codes");
        let text = JsString::from_code_units(&[65, 0xd83d, 0xde00, 0xd800, 66, 0xdc00]);
        let float = |x| Value::Float(Float64::new(x));
        core.seed_register(1, Value::Str(text.clone())).unwrap();
        for point in [false, true] {
            let mut builtin = if point {
                BuiltinFunction::string_code_point_at()
            } else {
                BuiltinFunction::string_char_code_at()
            };
            core.seed_register(0, Value::BuiltinFunction(builtin.clone()))
                .unwrap();
            for arg in (-1..=6).map(Value::Int).map(Some).chain([
                None,
                Some(Value::Undefined),
                Some(Value::Null),
                Some(Value::Bool(true)),
                Some(float(f64::NAN)),
                Some(float(-0.5)),
                Some(float(1.9)),
                Some(float(f64::INFINITY)),
                Some(float(f64::NEG_INFINITY)),
                Some(Value::Int(i64::MAX)),
            ]) {
                let count = u32::from(arg.is_some());
                if let Some(arg) = arg {
                    core.seed_register(2, arg).unwrap();
                }
                let args = RegRange { start: 2, count };
                let expected = if point {
                    core.string_code_point_at_impl(&module, &text, args)
                } else {
                    core.string_char_code_at_impl(&module, &text, args)
                }
                .unwrap();
                let got = core
                    .quantum_string_code(0, 1, 2..2 + count as usize)
                    .map(FastScalar::into_value);
                assert_eq!(got, Some(expected));
            }
            core.seed_register(2, Value::Str("0x1".into())).unwrap();
            assert!(core.quantum_string_code(0, 1, 2..3).is_none());
            assert!(core.quantum_string_code(0, 0, 2..2).is_none());
            builtin.bound_object = Some(0);
            core.seed_register(0, Value::BuiltinFunction(builtin))
                .unwrap();
            assert!(core.quantum_string_code(0, 1, 2..2).is_none());
        }
    }

    #[test]
    fn fast_method_string_codes_stay_in_the_quantum_across_calls() {
        assert_reads_stay_in_quantum(
            r#"let text = "a\uD83D\uDE00\uD800", s = 0;"#,
            &[
                "text.charCodeAt(i & 3)",
                "text.codePointAt(i & 3)",
                "text.charAt(i & 3).length",
                "text.at((i & 3) - 4).length",
                "text[i & 3].length",
                "text['2'].length",
                "text[-0].length",
            ],
        );
    }

    #[test]
    fn fast_function_own_reads_stay_in_quantum() {
        assert_reads_stay_in_quantum(
            "function f(x) { return x; } f.cost = 7; let s = 0, key = 'cost';",
            &["f.cost", "f[key]"],
        );
        assert_reads_stay_in_quantum("const f = x => x; f.cost = 9; let s = 0;", &["f.cost"]);
    }

    #[test]
    fn fast_function_own_reads_stop_when_the_stored_label_changes() {
        use super::{JsString, Label, RuntimePropertyKey};

        let module = lower_script("function f() {} f.cost = 7; f;");
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = test_capabilities();
        let mut core = InterpreterCore::new(config, "function-property");
        let function = core.execute(&module).unwrap().value;
        let key = JsString::from("cost");
        let owner = core
            .fast_function_read_owner(&module, &function, &key)
            .expect("public own field");
        core.set_own_property_label(owner, "cost", &Label::Secret)
            .unwrap();
        assert!(
            core.fast_function_read_owner(&module, &function, &key)
                .is_none()
        );
        assert_eq!(
            core.runtime_property_label(owner, &RuntimePropertyKey::String(key)),
            Label::Secret
        );
    }

    #[test]
    fn fast_function_own_reads_recheck_owner_value_and_descriptor() {
        for (src, answer) in [
            (
                "function f() {} function g() {} f.cost=3; g.cost=7;
                 let s=0; for(let i=0;i<80;i++) s+=(i&1?f:g).cost; s;",
                400,
            ),
            (
                "function f() {} f.cost=2; let s=0;
                 for(let i=0;i<80;i++){if(i===37) f.cost=5; s+=f.cost;} s;",
                289,
            ),
            // Build the descriptor outside the loop. Creating the getter
            // inside the branch splits the compact loop into two entries.
            (
                "function f() {} f.cost=2; let s=0, calls=0;
                 const desc={get(){calls++;return this===f?5:0;}};
                 for(let i=0;i<80;i++){
                   if(i===37) Object.defineProperty(f,'cost',desc);
                   s+=f.cost;
                 } calls*1000+s;",
                43289,
            ),
            (
                "function f() {} Object.setPrototypeOf(f,{cost:5}); f.cost=2; let s=0;
                 for(let i=0;i<80;i++){if(i===37) delete f.cost; s+=f.cost;} s;",
                289,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(answer), 100_000);
        }
    }

    fn at_read_loop_header(
        module: &super::Ir3Module,
        program: &CompactTier1Program,
        mode: super::WitnessMode,
    ) -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = test_capabilities();
        config.witness_mode = mode;
        // A multi-tick store or name resolution can exhaust the budget
        // without advancing the IP. Re-execute from the beginning so the
        // selected prefix has exactly the charges of an uninterrupted run.
        for budget in 300..400 {
            config.instruction_budget = budget;
            let mut core = InterpreterCore::new(config.clone(), "read-loop");
            core.prepare_execution(module).unwrap();
            if module
                .instructions
                .iter()
                .any(|op| matches!(op, Ir3Instruction::Call { .. }))
            {
                // Use the physical callee windows of the public entry point.
                core.entry_frame_widths = Some((
                    crate::baseline_interpreter::EntryModuleIdentity::new(module, None),
                    CompactTier1Program::verified_frame_widths(module).unwrap(),
                ));
            }
            assert!(matches!(
                core.run_loop_labeled_with_compact_tier1(module, None),
                Err(super::InterpreterError::BudgetExhausted { .. })
            ));
            if program
                .fast_loop_quantum_at(core.ip)
                .is_some_and(|q| q.header_scc_id != 0)
            {
                return core;
            }
        }
        panic!(
            "no warm header at budgets 300..400 for {mode:?}: {:?}",
            module.instructions
        );
    }

    #[test]
    fn fast_function_own_reads_batch_both_header_and_body() {
        for src in [
            "const f=function(){}; f.cost=7; f.limit=300; let sum=0;
             for(let i=0;i<f.limit;i++) sum += f.cost; sum;",
            "const f=x=>x; f.cost=7; let sum=0, key='cost';
             for(let i=0;i<300;i++) sum += f[key]; sum;",
        ] {
            assert_fast_matches_tier_r(src, Value::Int(2100), 100_000);
            assert_property_batch(src, 37, 0, 0);
        }
    }

    #[test]
    fn shape_loop_batches_string_units_points_and_lengths() {
        for (src, answer, reduced) in [
            ("const t='ABCDE'; let s=17; for(let i=0;i<300;++i) s+=t.charCodeAt(i%5); s;", 20117, 112),
            (r"const t='A\uD83D\uDE00\uD800', key='codePointAt'; let s=0;
              for(let i=0;i<300;i++) s+=t[key](i&3); s;", 18052875, 112),
            (r"const t='A\uD83D\uDE00\uD800'.repeat(80); let s=0;
              for(let i=0;i<t.length;++i) s+=t.charCodeAt(i); s;", 13404000, 0),
            ("const t='xy'; String.prototype.tag=42; let s=0;
              for(let i=0;i<300;i++) s+=t.charCodeAt(i&1); s;", 36150, 112),
            ("const t='abc', saved=String.prototype.charCodeAt; String.prototype.charCodeAt=saved;
              let s=0; for(let i=0;i<300;i++) s+=t.charCodeAt(i%3); s;", 29400, 112),
            ("const t='ab';let s=0;for(let i=0;i<300;i++)s+=t.charCodeAt(i%t.length);s;", 29250, 112),
            ("const t='ABCDE'; let s=17; for(let i=301;i>0;--i) s-=t.charCodeAt(i%5); s;", -20149, 112),
            ("const t='ABCDE'; let s=17; for(let i=0;i<300;++i) s+=t.charCodeAt(i&4); s;", 20109, 0),
            ("const t='ABCDE'; let s=0; for(let i=0;i<300;++i) s+=t.charCodeAt(i%(s%4+1)); s;", 19701, 0),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(answer), 100_000);
            assert_property_batch(src, 113, reduced, 0);
        }
    }

    #[test]
    fn shape_loop_string_out_of_range_and_method_changes_match_tier_r() {
        assert_fast_matches_tier_r(
            "const t='AB'; let s=9007199254731991; for(let i=0;i<300;++i) s+=t.charCodeAt(i%2); s;",
            Value::Float(Float64::new(9_007_199_254_751_722.0)),
            100_000,
        );
        for (src, answer) in [
            (
                "const t='ABCDE'; let s=0; for(let i=0;i<300;++i) s+=t.charCodeAt(i%6); s!==s?1:0;",
                1,
            ),
            (
                "const t='ABCDE'; let s=0; for(let i=0;i<300;++i) s+=t.charCodeAt(i/2); s!==s?1:0;",
                1,
            ),
            (
                "let s=0; for(let i=0;i<300;i++) s+='abc'.charCodeAt(i%3); s;",
                29400,
            ),
            (
                "const t='x'.repeat(180); let s=0;
              for(let i=0;i<200;i++) s+=t.charCodeAt(i); s!==s?1:0;",
                1,
            ),
            (
                "const t='x'.repeat(180); let s=0;
              for(let i=0;i<200;i++) s+=t.codePointAt(i); s!==s?1:0;",
                1,
            ),
            (
                "const t='x'.repeat(180); let n=0;
              for(let i=0;i<200;i++) n+=t.codePointAt(i)===undefined?1:0; n;",
                20,
            ),
            (
                "const t='abc', p=String.prototype, f=function(){return 7;};
              let s=0; for(let i=0;i<300;i++){
              if(i===155)p.charCodeAt=f;
              s+=t.charCodeAt(i%3);} s;",
                16204,
            ),
            (
                "const t='ab', p=String.prototype, f=p.charCodeAt;
                 let s=0,n=0; for(let i=0;i<300;i++){
                   if(i===155) Object.defineProperty(p,'charCodeAt',{get(){++n;return f;}});
                   s+=t.charCodeAt(i&1);
                 } n*100000+s;",
                14529250,
            ),
            (
                "const t='ab', p=String.prototype; let s=0;
                 Object.prototype.charCodeAt=function(){ return 12; };
                 for(let i=0;i<300;i++){
                   if(i===155) delete p.charCodeAt;
                   s+=t.charCodeAt(i&1);
                 } s;",
                16852,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(answer), 100_000);
        }
    }

    #[test]
    fn fast_tarjan_descriptor_change_exits_before_the_scalar_instruction() {
        let src = "const o={x:7};let s=0;for(let i=0;i<200;++i){
                       if(i===90) delete o.x;
                       s+=i;
                   } s+(o.x===undefined?1:0);";
        assert_fast_matches_tier_r(src, Value::Int(19_901), 100_000);
        let module = lower_script(src);
        let program = CompactTier1Program::compile(&module).unwrap();
        let exit = module
            .instructions
            .iter()
            .position(|op| matches!(op, Ir3Instruction::DeleteProperty { .. }))
            .unwrap();
        let at_header = || {
            at_read_loop_header(
                &module,
                &program,
                super::WitnessMode::CanonicalPropertyResolution,
            )
        };
        let mut fast = at_header();
        let mut slow = at_header();
        let quantum = program.fast_loop_quantum_at(fast.ip).unwrap();
        fast.config.instruction_budget = 100_000;
        assert!(fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut None));
        assert_eq!(fast.ip, exit);
        slow.config.instruction_budget = fast.instructions_executed;
        assert!(matches!(
            slow.run_loop_labeled_with_compact_tier1(&module, None),
            Err(super::InterpreterError::BudgetExhausted { .. })
        ));
        assert_call_state(&fast, &slow);
        assert!(fast.heap.value == slow.heap.value);
        assert_eq!(fast.events, slow.events);

        let mandatory = lower_script("const o={x:7};for(let i=0;i<200;++i) delete o.x;");
        let plan = CompactTier1Program::compile(&mandatory).unwrap();
        assert!(
            (0..mandatory.instructions.len()).all(|ip| plan.fast_loop_quantum_at(ip).is_none())
        );
    }

    #[test]
    fn shape_loop_reduces_only_invariant_or_forwarded_reads() {
        for (src, answer, reduced, stores) in [
            (
                "const a=[3,11,5,7], b=a; let s=0;
                 for(let i=0;i<300;++i) s=s+a[0]-b[2]+a[3]; s;",
                1500,
                112,
                0,
            ),
            (
                "const a=[3,11,5,7], k=1; let s=0;
                 for(let i=0;i<300;++i) s+=a[k]; s;",
                3300,
                112,
                0,
            ),
            (
                "const a=[3,11,5,7]; let s=0;
                 for(let i=0;i<300;++i) s+=a[2]+a[i&3]+a[1]; s;",
                6750,
                0,
                0,
            ),
            (
                "const f=x=>x; f.cost=7; let sum=0, key='cost';
                 for(let i=0;i<300;i++) sum += f[key]; sum;",
                2100,
                112,
                0,
            ),
            (
                "const o={x:7,y:0}, alias=o; let sum=0;
                 for(let i=0;i<300;++i){o.y=i; sum+=alias.y+o.x;} sum+o.y;",
                47249,
                112,
                1,
            ),
            (
                "const o={y:0}; let s=0;
                 for(let i=300;i>0;--i){o.y=i; s+=o.y;} s+o.y;",
                45151,
                112,
                1,
            ),
            (
                "const o={y:0}; let s=0;
                 for(let i=0;i<300;++i){s+=o.y; o.y=i;} s+o.y;",
                44850,
                0,
                1,
            ),
            (
                "const o={y:0}; let s=0;
                 for(let i=0;i<300;++i){o.y=i+1; s+=o.y;} s+o.y;",
                45450,
                0,
                1,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(answer), 100_000);
            assert_property_batch(src, 113, reduced, stores);
        }
    }

    #[test]
    fn global_number_batches_preserve_aliases_and_postfix_scratch() {
        for (src, expected, reduced) in [
            (
                "var i=0,s=0;while(i<300){s=s+i;i=i+1;}s;",
                Value::Int(44850),
                112,
            ),
            (
                "var i=300,s=2147483648;while(0<i){s=s+i;i=i-1;}s;",
                Value::Int(2147528798),
                112,
            ),
            (
                "var s=0;for(var i=0;i<300;i++)s+=i;s;",
                Value::Int(44850),
                112,
            ),
            (
                "var i=0,s=0;while(i<300){s=s+i;s=s+i;i=i+1;}s;",
                Value::Int(89700),
                112,
            ),
            (
                "var i=0,s=0;while(i<300){s=(s+i)^57;i=i+1;}s;",
                Value::Int(46194),
                112,
            ),
            (
                "var i=0,s=-91;while(i<301){s=(s^i)&65535;i=i+1;}s;",
                Value::Int(65161),
                112,
            ),
            (
                "var i=0,s=0;while(i<300){s=s+(i%7);i=i+1;}s;",
                Value::Int(897),
                112,
            ),
            (
                "var i=301,s=7;while(i>0){s=s-(i%11);i=i-1;}s;",
                Value::Int(-1488),
                112,
            ),
            (
                "var i=0,s=0.25;while(i<300){s=s+i*0.5/2.0;s=s*1.0-0.125;i=i+1;}s;",
                Value::Float(Float64::new(11175.25)),
                0,
            ),
        ] {
            assert_fast_matches_tier_r(src, expected, 100_000);
            assert_property_batch(src, 113, reduced, 1);
        }
    }

    #[test]
    fn global_own_reads_batch_stable_receivers_with_exact_witness_order() {
        for (src, expected, reduced) in [
            (
                "var a={x:7,y:8,z:9,u:4},s=3,i=0;
                 while(i<300){s=s+a.x+a.y+a.z+a.u;i=i+1;}s;",
                Value::Int(8403),
                112,
            ),
            (
                "var a=[5,7,8,2],s=7,i=0;
                 while(i<300){s=s+a[0]-a[1]+a[2];i=i+1;}s;",
                Value::Int(1807),
                112,
            ),
            (
                "var a={x:7},s=0,i=0;const k='x';
                 while(i<300){s=s+a[k];i=i+1;}s;",
                Value::Int(2100),
                112,
            ),
            (
                "var a={x:7},s=0.25,i=0;
                 while(i<300){s=s+a.x*0.5;i=i+1;}s;",
                Value::Float(Float64::new(1050.25)),
                0,
            ),
        ] {
            assert_fast_matches_tier_r(src, expected, 100_000);
            assert_property_batch(src, 113, reduced, 1);
        }
    }

    #[test]
    fn global_own_stores_batch_recycled_receivers_and_last_alias_wins() {
        for (src, expected, owners, reduced) in [
            (
                "var a={x:0,y:0,z:0},i=0;
                 while(i<300){a.x=i;a.y=i+1;a.z=i+2;i=i+1;} a.x+a.y+a.z;",
                900,
                2,
                112,
            ),
            (
                "var a={x:0},b=a,i=0;
                 while(i<300){a.x=i;b.x=i+4;i=i+1;} a.x;",
                303,
                2,
                112,
            ),
            (
                "var a={x:0},b={x:0},i=300;
                 while(i>0){a.x=i+1;b.x=i*3;i=i-1;} a.x*10+b.x;",
                23,
                3,
                112,
            ),
            (
                "var a={x:0},i=0;
                 while(i<300){a.x=i+2147483600;i=i+1;} a.x;",
                2_147_483_899,
                2,
                112,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(expected), 100_000);
            assert_property_batch(src, 113, reduced, owners);
        }
    }

    #[test]
    fn global_own_stores_observe_setters_readbacks_and_nonwritable_slots() {
        for (src, expected) in [
            (
                "var n=0,a={set x(v){n+=v;}},i=0;while(i<300){a.x=i;i=i+1;}n;",
                44850,
            ),
            (
                "var a=Object.freeze({x:7}),i=0;while(i<300){a.x=i;i=i+1;}a.x;",
                7,
            ),
            (
                "var a={x:0},b=a,i=0;while(i<300){a.x=i;b.x=b.x+1;i=i+1;}a.x;",
                300,
            ),
            ("var a={x:0},i=0;while(i<300){a.x=a;i=i+1;}a.x===a?1:0;", 1),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(expected), 100_000);
        }
    }

    #[test]
    fn global_own_reads_respect_mutable_owners_keys_holes_and_accessors() {
        for (src, expected) in [
            (
                "var a=globalThis,s=0,i=0;while(i<300){s=s+a.i;i=i+1;}s;",
                44850,
            ),
            (
                "var a=[5,7,8,2],s=7,i=0;while(i<300){s=s+a[i&3];i=i+1;}s;",
                1657,
            ),
            (
                "var a=[5,7,8,2],s=7,i=0;delete a[1];Array.prototype[1]=42;
              while(i<300){s=s+a[1];i=i+1;}s;",
                12607,
            ),
            (
                "var a={x:7},s=0,i=0;while(i<300){if(i===155)a={x:-1};s=s+a.x;i=i+1;}s;",
                940,
            ),
            (
                "var n=0,a={get x(){n++;return 7;}},s=0,i=0;
              while(i<300){s=s+a.x;i=i+1;}n*100000+s;",
                30002100,
            ),
            (
                "var a=[1,2],s=0,i=0;while(i<300){s=s+a[1];a[1]=i;i=i+1;}s;",
                44553,
            ),
            (
                "var a={x:1},s=0,i=0;while(i<300){s=s+a.x;a.x=i;i=i+1;}s;",
                44552,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(expected), 100_000);
        }
    }

    #[test]
    fn global_call_batches_keep_closure_values_frames_and_charges() {
        for (src, expected) in [
            (
                "function add(a,b){return a+b;}var s=0,i=0;
              while(i<300){s=s+add(i,1);i=i+1;}s;",
                45150,
            ),
            (
                "function make(a,b,c){return function(x){return x+a+b+c;};}
              var add=make(1,2,3),s=0,i=0;while(i<300){s=s+add(i);i=i+1;}s;",
                46650,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(expected), 100_000);
            assert_property_batch(src, 113, 112, 1);
        }
        assert_leaf_accounting(
            "function make(a){return function(x){return x+a;};}
             var add=make(7),s=0,i=0;while(i<2051){s=s+add(i);i=i+1;}s;",
            2052,
            2051 * (1025 + 7),
        );
    }

    #[test]
    fn global_branch_batches_charge_only_taken_paths_in_order() {
        // Per period: executed ticks, extra name-resolution ticks and
        // physical writes, independently counted from the lowered paths.
        for (src, answer, cycles, period, costs) in [
            (
                "var i=0,s=0;while(i<300){
                   if((i&1)===0){s=s+i;}else{s=s-i;}i=i+1;}s;",
                -150,
                56,
                2,
                [49, 20, 24],
            ),
            (
                "var i=0,s=0;while(i<300){
                   if(i<250)s=s+1;if(i>=1&&i<=250)s=s+1;i=i+1;}s;",
                500,
                112,
                1,
                [35, 14, 17],
            ),
            (
                "var i=0,s=0;while(i<300){
                   if((i&1)===0&&i<250)s=s+1;
                   if((i&3)===0||i>250)s=s+1;i=i+1;}s;",
                237,
                28,
                4,
                [128, 48, 63],
            ),
            (
                "var i=301,s=0;while(i>0){if(i%3===1)s=s+7;i=i-1;}s;",
                707,
                37,
                3,
                [53, 20, 27],
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(answer), 100_000);
            assert_observed_batch(
                src,
                cycles * period,
                (cycles - 2) * period,
                1,
                Some((period, costs.map(|cost| cost * cycles))),
            );
        }
    }

    #[test]
    fn global_branch_batches_respect_crossings_carries_and_unsafe_increments() {
        for (src, answer) in [
            ("var i=0,s=0;while(i<3500){if(i===155)s=s+1;i=i+1;}s;", 1),
            (
                "var i=0,s=0;while(i<300){if(i<130)s=s+1;if(i>=130)s=s-2;i=i+1;}s;",
                -210,
            ),
            (
                "var i=0,s=9007199254740899;while(i<300){
                if((i&1)===0)s=s+3;else s=s-2;i=i+1;}s;",
                9007199254740990,
            ),
            (
                "var i=0,s=0;while(i<300){if(s<64)s=s+1;else s=s+i;i=i+1;}s;",
                42898,
            ),
            (
                "var i=0,s=0;while(i<300){if((i&3)===1)i=i+1;else s=s-i;i=i+1;}s;",
                -22425,
            ),
            (
                "var i=0,s=0;while(i<300){if((i&7)<2)s=s+i;else s=s+1;i=i+1;}s;",
                11510,
            ),
            (
                "var i=0,s=0;while(i<1400){if(i%3===1)s=s-i;else s=s+7;i=i+1;}s;",
                -320369,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(answer), 100_000);
        }
    }

    #[test]
    fn repeated_witness_reuses_folds_without_skipping_guest_effects_or_budgets() {
        let module = lower_script(
            "function update(n) {
                const r = {x: 7, y: 0};
                let sum = 0;
                for (let i=0; i<n; i++) {r.y = i; sum += r.y;}
                return sum + r.y;
             }
             update(10000);",
        );
        let program = CompactTier1Program::compile(&module).unwrap();
        let run = |plan, budget| {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = test_capabilities();
            config.instruction_budget = budget;
            let mut core = InterpreterCore::new(config, "repeated-property");
            core.jit_hot_threshold = 24;
            let result = core
                .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                .map(|result| result.value);
            (core, result)
        };
        let (_, full) = run(Some(&program), 1_000_000);
        assert_eq!(full, Ok(Value::Int(50_004_999)));
        let shared = program.clone();
        for budget in [1_000_000, 82_005] {
            let (fast, actual) = run(Some(&shared), budget);
            let (reference, expected) = run(None, budget);
            assert_eq!(actual, expected);
            if budget == 82_005 {
                assert!(matches!(
                    actual,
                    Err(super::InterpreterError::BudgetExhausted { .. })
                ));
            } else {
                assert!(program.witness_folds.hits() >= 2);
            }
            assert_eq!(fast.instructions_executed, reference.instructions_executed);
            assert_eq!(fast.seed_epoch, reference.seed_epoch);
            assert_eq!(fast.nondeterminism_trace, reference.nondeterminism_trace);
            assert_eq!(fast.registers.value, reference.registers.value);
            for ip in 0..module.instructions.len() {
                assert_eq!(
                    fast.jit_loop_iteration_counts.get(ip),
                    reference.jit_loop_iteration_counts.get(ip),
                    "backedge at {ip} with budget {budget}"
                );
            }
        }
    }

    fn assert_property_batch(src: &str, trips: u64, reduced: u64, stores: u64) {
        assert_observed_batch(src, trips, reduced, stores, None);
    }

    fn assert_observed_batch(
        src: &str,
        trips: u64,
        reduced: u64,
        stores: u64,
        branch: Option<(u64, [u64; 3])>,
    ) {
        use super::{FastOpcode as Op, InterpreterError, ModuleIcKey, WitnessMode, shape_loop};
        use crate::checkpoint::{CancellationToken, CheckpointGuard, DensityConfig, LoopSite};

        let module = lower_script(src);
        let program = CompactTier1Program::compile(&module).unwrap();
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::ComposableV1,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::BoundaryOnly,
        ] {
            let mut fast = at_read_loop_header(&module, &program, mode);
            let mut slow = at_read_loop_header(&module, &program, mode);
            let header = fast.ip;
            let quantum = program.fast_loop_quantum_at(header).unwrap();
            let cost = u64::from(quantum.max_iter_cost);
            let lo = quantum.scc_lo as usize;
            let ops = &program.fast_ops_slice()[lo..lo + quantum.scc_contiguous_len as usize];
            let names = ops.iter().filter(|op| op.opcode == Op::LoadName).count() as u64;
            let calls = ops.iter().filter(|op| op.opcode == Op::Call).count() as u64;
            // The call fixtures use the final function in the module.
            let callee = module.function_table.last().unwrap();
            let callee_ticks = calls * (module.instructions.len() as u64 - u64::from(callee.entry));
            let property_stores = ops
                .iter()
                .filter(|op| {
                    matches!(
                        op.opcode,
                        Op::SetProperty
                            | Op::SetPropertySloppy
                            | Op::SetPropertyStatic
                            | Op::SetPropertySloppyStatic
                    )
                })
                .count() as u64;
            let extra_ticks = 2 * names + 4 * property_stores;
            // Warm a full period, then require the actual batch so
            // scalar fallback cannot pass these tests.
            for _ in 0..branch.map_or(1, |(period, _)| period) {
                // Returning to the caller requires a full iteration of
                // headroom even halfway through the body. Leave one tick
                // too little to admit the next trip at its header.
                let before = fast.instructions_executed;
                let headroom = if calls == 0 { 0 } else { cost - 1 };
                fast.config.instruction_budget = before + cost + callee_ticks + headroom;
                assert!(
                    fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut None)
                );
                if calls > 0 {
                    assert_eq!(
                        fast.instructions_executed - before,
                        cost + callee_ticks,
                        "{src}"
                    );
                }
                assert_eq!(fast.ip, header, "warm-up left the loop in {mode:?}: {src}");
            }
            let cache = fast
                .ic_store
                .take_or_create(ModuleIcKey::for_module(&module, mode));
            let witness = fast.nondeterminism_trace.deterministic_witness;
            let attempt =
                |core: &mut InterpreterCore,
                 checkpoint: Option<&CheckpointGuard>,
                 cache: &super::super::shape_ic::ModuleIcTable| {
                    shape_loop::attempt(
                        core,
                        &module,
                        &program,
                        cache,
                        quantum,
                        witness,
                        shape_loop::Limits {
                            iterations: trips,
                            array_headroom: 0,
                            leaf: Some(super::leaf_loop::Limits {
                                iterations: trips,
                                calls: trips.max(1),
                                ticks: 10_000,
                                bytes: u64::MAX,
                                special_closures: u8::MAX,
                                checkpoint,
                            }),
                            checkpoint,
                            ticks: 10_000,
                            max_iter_cost: cost,
                            ticks_until_checkpoint: 64,
                            current_backedges: 0,
                            witness_mode: mode,
                        },
                    )
                };
            let token = CancellationToken::new();
            let guard = CheckpointGuard::new(
                LoopSite::BytecodeDispatch,
                "read-loop",
                "read-loop",
                DensityConfig {
                    max_iterations: 64,
                    max_total_iterations: 10_000,
                },
                token.clone(),
            );
            fast.config.checkpoint_density = 64;
            let initial = fast.registers.value.clone();
            let globals = |core: &InterpreterCore| {
                ops.iter()
                    .filter(|op| op.opcode == Op::PutName)
                    .map(|op| {
                        let id = core.name_resolving_global_object().unwrap();
                        let key = module.constant_pool[op.payload as usize].as_str().unwrap();
                        core.heap
                            .get(id.0 as usize)
                            .unwrap()
                            .properties
                            .get_value(key)
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            };
            let initial_globals = globals(&fast);
            let receivers = |core: &InterpreterCore| {
                let mut objects = Vec::new();
                if names != 0 && property_stores != 0 {
                    let gid = core.name_resolving_global_object().unwrap();
                    let globals = &core.heap.get(gid.0 as usize).unwrap().properties;
                    for op in ops.iter().filter(|op| op.opcode == Op::LoadName) {
                        let name = module.constant_pool[op.payload as usize].as_str().unwrap();
                        if let Some(Value::Object(id)) = globals.get_value(name) {
                            objects.push((id, core.heap.get(id.0 as usize).unwrap().clone()));
                        }
                    }
                }
                objects
            };
            let initial_receivers = receivers(&fast);
            if names != 0 {
                // An absent index witness can be encoded from the live pair.
                // A populated slot for a different pair must still miss.
                for (offset, op) in ops.iter().enumerate() {
                    if op.opcode != Op::GetProperty {
                        continue;
                    }
                    let mut stale = cache.clone();
                    if let super::IpIcSlot::IndexRead { last_index, .. } =
                        &mut stale.slots[lo + offset]
                    {
                        *last_index ^= 1;
                        assert!(matches!(
                            attempt(&mut fast, None, &stale),
                            shape_loop::AttemptOutcome::Ineligible
                        ));
                        assert_eq!(fast.registers.value, initial);
                        assert_eq!(globals(&fast), initial_globals);
                        assert_eq!(fast.nondeterminism_trace.deterministic_witness, witness);
                    }
                }
                let store_ip = lo + ops.iter().position(|op| op.opcode == Op::PutName).unwrap();
                for ip in [header, store_ip] {
                    let mut stale = cache.clone();
                    let super::IpIcSlot::GlobalName {
                        scope_stamp,
                        writable,
                        ..
                    } = &mut stale.slots[ip]
                    else {
                        panic!("expected warmed global binding at {ip}");
                    };
                    if ip == header {
                        *scope_stamp ^= 1;
                    } else {
                        *writable = false;
                    }
                    assert!(
                        matches!(
                            attempt(&mut fast, None, &stale),
                            shape_loop::AttemptOutcome::Ineligible
                        ),
                        "stale binding at {ip} in {mode:?}: {src}"
                    );
                    assert_eq!(fast.registers.value, initial);
                    assert_eq!(globals(&fast), initial_globals);
                }
            }
            token.cancel();
            token.reset();
            assert!(matches!(
                attempt(&mut fast, Some(&guard), &cache),
                shape_loop::AttemptOutcome::CancelPending
            ));
            assert_eq!(fast.registers.value, initial);
            assert_eq!(globals(&fast), initial_globals);
            assert_eq!(fast.nondeterminism_trace.deterministic_witness, witness);
            assert_eq!(receivers(&fast), initial_receivers);
            let shape_loop::AttemptOutcome::Ran(batch) = attempt(&mut fast, None, &cache) else {
                panic!("property slots did not batch: {src} {mode:?}");
            };
            assert_eq!(batch.iterations, trips);
            assert_eq!(batch.reduced, reduced, "{src} {mode:?}");
            let [ticks, extra, writes] = branch.map_or(
                [
                    trips * (u64::from(quantum.scc_contiguous_len) + extra_ticks + callee_ticks),
                    trips * extra_ticks,
                    trips
                        * (ops.len() as u64 - 1
                            + property_stores
                            + callee_ticks
                            + calls * u64::from(callee.arity)),
                ],
                |(_, costs)| costs,
            );
            assert_eq!(batch.ticks, ticks, "{src} {mode:?}");
            assert_eq!(batch.extra_ticks, extra, "{src} {mode:?}");
            assert_eq!(batch.calls.map_or(0, |(_, n)| n), calls * trips);
            if names != 0 {
                assert_eq!(batch.writes, writes, "{src} {mode:?}");
                let mut expected = vec![fast.name_resolving_global_object().unwrap()];
                for (id, _) in &initial_receivers {
                    if !expected.contains(id) {
                        expected.push(*id);
                    }
                }
                assert_eq!(batch.written_oids(), expected.as_slice());
            }
            assert_eq!(batch.written_oids().len() as u64, stores);
            slow.config.instruction_budget = fast.instructions_executed + batch.ticks;
            assert!(matches!(
                slow.run_loop_labeled_with_compact_tier1(&module, None),
                Err(InterpreterError::BudgetExhausted { .. })
            ));
            assert_eq!(slow.ip, header);
            assert_eq!(fast.registers.value, slow.registers.value);
            assert_eq!(globals(&fast), globals(&slow));
            assert_eq!(receivers(&fast), receivers(&slow));
            if names != 0 {
                assert_eq!(
                    fast.seed_epoch + batch.writes,
                    slow.seed_epoch,
                    "{src} {mode:?}"
                );
            }
            if let Some((function, calls)) = batch.calls {
                assert_eq!(batch.dirty_end, slow.register_dirty_end);
                assert_eq!(
                    fast.jit_function_call_counts[&function] + calls,
                    slow.jit_function_call_counts[&function]
                );
            }
            for id in batch.written_oids() {
                let index = id.0 as usize;
                assert_eq!(fast.heap.get(index).unwrap(), slow.heap.get(index).unwrap());
            }
            assert_eq!(
                batch.det_witness,
                slow.nondeterminism_trace.deterministic_witness
            );
        }
    }

    fn assert_reads_stay_in_quantum(setup: &str, reads: &[&str]) {
        use super::InterpreterError;

        for read in reads {
            let module = lower_script(&format!(
                "{setup} for (let i=0; i<2000; ++i) s += {read}; s;"
            ));
            let program = CompactTier1Program::compile(&module).unwrap();
            let at_header =
                || at_read_loop_header(&module, &program, super::WitnessMode::default());
            let mut fast = at_header();
            let mut slow = at_header();
            let quantum = program.fast_loop_quantum_at(fast.ip).unwrap();
            let start = fast.instructions_executed;
            fast.config.instruction_budget = start + 2048;
            assert!(
                fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut None)
            );
            assert!(
                fast.instructions_executed > start + 128,
                "left the loop on {read} with {setup}"
            );
            slow.config.instruction_budget = fast.instructions_executed;
            assert!(matches!(
                slow.run_loop_labeled_with_compact_tier1(&module, None),
                Err(InterpreterError::BudgetExhausted { .. })
            ));
            assert_eq!(fast.instructions_executed, slow.instructions_executed);
            assert_eq!(fast.ip, slow.ip);
            assert_eq!(fast.seed_epoch, slow.seed_epoch);
            assert_eq!(fast.registers.value, slow.registers.value);
            assert_eq!(fast.register_labels, slow.register_labels);
            assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
            assert_eq!(fast.events, slow.events);
            assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
            assert_eq!(
                fast.hostcall_telemetry().records(),
                slow.hostcall_telemetry().records()
            );
            assert_eq!(
                fast.hostcall_telemetry().drop_counts(),
                slow.hostcall_telemetry().drop_counts()
            );
        }
    }

    #[test]
    fn fast_method_string_codes_preserve_callee_and_index_effects() {
        for (src, answer) in [
            (
                r#"let s=0,t='a\uD83D\uDE00\uD800'; for(let i=0;i<80;i++){
                    s+=t.at((i&3)-4).charCodeAt(); s+=t.charAt((i&3)+0.4).charCodeAt();
                } s;"#,
                6703280,
            ),
            (
                r#"let s=0,t='abc';for(let i=0;i<80;i++){s+=t.at(-4)===undefined?1:0;
                   s+=t.charAt(-1)===''?1:0;s+=t.at()==='a'?1:0;} s;"#,
                240,
            ),
            (
                r#"let n=0,s=0,t='ab'; const k={valueOf(){n++;String.prototype.charAt=()=>'$';return 1;}};
                   for(let i=0;i<80;i++)s+=t.charAt(i===37?k:0).charCodeAt(); n*100000+s;"#,
                105199,
            ),
            (
                r#"let n=0,s=0; Object.defineProperty(String.prototype,'1',{get(){++n;return 'X'}});
                   for(let i=0;i<80;i++)s+='AB'[i&1].charCodeAt(0); n*100000+s;"#,
                5240,
            ),
            (
                r#"let n=0,s=0; Object.defineProperty(String.prototype,'1',{get(){++n;return 'X'}});
                   for(let i=0;i<80;i++)s+='A'[i&1].charCodeAt(0); n*100000+s;"#,
                4006120,
            ),
            (
                r#"let n=0,s=0; Object.defineProperty(String.prototype,'1',{get(){++n;return 'X'}});
                   for(let i=0;i<80;i++)s+=(i&1?'AB':'A')['1'].charCodeAt(0); n*100000+s;"#,
                4006160,
            ),
            (
                r#"let s=0; String.prototype['01']='Z';String.prototype['-0']='W';
                   for(let i=0;i<80;i++){s+='AB'[i&1?'01':'-0'].charCodeAt();
                   s+='AB'[-0].charCodeAt();} s;"#,
                12280,
            ),
            (
                r#"let n=0,s=0,k={toString(){++n;return '1'}};
                   for(let i=0;i<80;i++)s+='AB'[i===37?k:i&1].charCodeAt(0); n*100000+s;"#,
                105240,
            ),
            (
                r#"let s=0;for(let i=0;i<80;i++)s+='a\uD83D\uDE00\uD800'[i&3].charCodeAt(); s;"#,
                3351640,
            ),
            (
                r#"let s=0; for(let i=0;i<80;i++){
                    if(i===37)String.prototype.charCodeAt=String.prototype.codePointAt;
                    s+='\uD83D\uDE00'.charCodeAt(0);} s;"#,
                7574225,
            ),
            (
                "let s=0;for(let i=0;i<80;i++)s+='abc'.charCodeAt(
                i===37?(String.prototype.charCodeAt=()=>3,1):0);s;",
                3813,
            ),
            (
                "let n=0,s=0;const idx={valueOf(){n++;return 1;}};
              for(let i=0;i<80;i++)s+='abc'.charCodeAt(i===37?idx:0);n*100000+s;",
                107761,
            ),
            (
                "let n=0,s=0;const idx={valueOf(){n++;throw 7;}};
              for(let i=0;i<80;i++){try{s+='abc'.codePointAt(i===37?idx:0)}
              catch(e){s+=e;}}n*100000+s;",
                107670,
            ),
            (
                "let n=0,s=0;for(let i=0;i<80;i++){try{s+='abc'.codePointAt(i===37?1n:0)}
              catch(e){if(e instanceof TypeError)n++;}}n*100000+s;",
                107663,
            ),
        ] {
            let module = lower_script(src);
            let program = CompactTier1Program::compile(&module).unwrap();
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                let mut core = InterpreterCore::new(config, "codes");
                let result = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .unwrap();
                assert_eq!(result.value, Value::Int(answer), "{src}");
                (
                    result.instructions_executed,
                    result.completion_label,
                    core.seed_epoch,
                    core.nondeterminism_trace.clone(),
                )
            };
            assert_eq!(run(None), run(Some(&program)), "{src}");
        }
    }

    #[test]
    fn fast_method_numeric_math_matches_hostcall_tags_and_float_bits() {
        use crate::baseline_interpreter::{BuiltinFunction, BuiltinFunctionKind as K};
        use crate::hostcall_telemetry::{RecorderConfig, TelemetryRecorder};
        use crate::ir_contract::RegRange;

        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.granted_capabilities = test_capabilities();
        let mut core = InterpreterCore::new(cfg, "math-exact");
        core.telemetry_recorder = TelemetryRecorder::new(RecorderConfig {
            channel_capacity: 0,
            ..Default::default()
        });
        let float = |x| Value::Float(Float64::new(x));
        let inputs = [
            Value::Int(i64::MIN),
            Value::Int(-1),
            Value::Int(0),
            Value::Int(9_007_199_254_740_993),
            Value::Int(i64::MAX),
            float(f64::NEG_INFINITY),
            float(-1.5),
            float(-0.5),
            float(-0.0),
            float(0.0),
            float(f64::from_bits(1)),
            float(0.5f64.next_down()),
            float(0.5),
            float(f64::MAX),
            float(f64::INFINITY),
            float(f64::NAN),
        ];
        let mut calls = 0;
        for (kind, arity) in [
            (K::MathCeil, 1),
            (K::MathFloor, 1),
            (K::MathRound, 1),
            (K::MathAbs, 1),
            (K::MathSqrt, 1),
            (K::MathFround, 1),
            (K::MathTrunc, 1),
            (K::MathImul, 2),
            (K::MathAtan2, 2),
            (K::MathPow, 2),
            (K::MathMax, 2),
            (K::MathMin, 2),
            (K::MathHypot, 2),
        ] {
            let tag = format!("builtin:{kind:?}");
            core.seed_register(0, Value::BuiltinFunction(BuiltinFunction::new_kind(kind)))
                .unwrap();
            let args = RegRange {
                start: 1,
                count: arity,
            };
            for a in &inputs {
                core.seed_register(1, a.clone()).unwrap();
                for b in inputs
                    .iter()
                    .take(if arity == 1 { 1 } else { inputs.len() })
                {
                    core.seed_register(2, b.clone()).unwrap();
                    let expected = core.dispatch_builtin_hostcall(&tag, args, None).unwrap();
                    let actual = core
                        .quantum_numeric_call(0, None, 1..1 + arity as usize, 1)
                        .unwrap();
                    let mut result = Value::Undefined;
                    actual.write_into_static(&mut result);
                    match (&result, &expected) {
                        (Value::Float(x), Value::Float(y)) => {
                            assert_eq!(
                                x.inner().to_bits(),
                                y.inner().to_bits(),
                                "{tag} {a:?} {b:?}"
                            );
                        }
                        _ => assert_eq!(result, expected, "{tag} {a:?} {b:?}"),
                    }
                    calls += 1;
                }
            }
            core.seed_register(1, Value::str("8")).unwrap();
            assert!(
                core.quantum_numeric_call(0, None, 1..1 + arity as usize, 1)
                    .is_none()
            );
        }
        // The slow and fast calls each refused one record. Speculative
        // nonnumeric calls must leave no extra trace before falling back.
        assert_eq!(
            core.telemetry_recorder.drop_counts().channel_full,
            calls * 2
        );
    }

    #[test]
    fn global_name_quantum_rechecks_public_values_even_without_a_shape_change() {
        for name in ["JSON", "Object", "setTimeout", "Date"] {
            let module = lower_script(&format!("{name};"));
            let index = module
                .instructions
                .iter()
                .find_map(|op| match op {
                    Ir3Instruction::LoadName {
                        name_pool_index, ..
                    } if module.constant_pool[*name_pool_index as usize].as_str() == Some(name) => {
                        Some(*name_pool_index)
                    }
                    _ => None,
                })
                .expect("free identifier");
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            let mut core = InterpreterCore::new(cfg, "realm-slot");
            core.inject_runtime_globals().unwrap();
            let global = core.name_resolving_global_object().unwrap();
            let original = core.global_object_data_property(name).unwrap();
            let mut slot = None;
            for _ in 0..2 {
                assert_eq!(
                    core.quantum_realm_value(&module, index, global, &mut slot),
                    Some(original.clone()),
                    "{name}"
                );
            }
            let shape = slot.as_ref().expect("public data slot").shape;
            let replacement = core.global_object_data_property("Array").unwrap();
            core.put_runtime_name(name, replacement, false).unwrap();
            assert_eq!(core.ensure_plain_object_shape_id(global), shape);
            assert_eq!(
                core.quantum_realm_value(&module, index, global, &mut slot),
                None
            );
            assert_eq!(
                core.quantum_realm_value(&module, index, global, &mut None),
                None
            );
            core.put_runtime_name(name, original.clone(), false)
                .unwrap();
            assert_eq!(core.ensure_plain_object_shape_id(global), shape);
            assert_eq!(
                core.quantum_realm_value(&module, index, global, &mut slot),
                Some(original)
            );
            core.heap
                .value
                .get_mut(global.0 as usize)
                .unwrap()
                .property_labels_mut()
                .insert(name.to_string(), super::Label::Secret);
            assert_eq!(
                core.quantum_realm_value(&module, index, global, &mut slot),
                None
            );
            assert_eq!(
                core.quantum_realm_value(&module, index, global, &mut None),
                None
            );
        }
    }

    #[test]
    fn fast_method_math_keeps_telemetry_order_live_bindings_and_budget_edges() {
        use crate::deterministic_replay::WitnessMode;
        use crate::hostcall_telemetry::{RecorderConfig, TelemetryRecorder};

        let cases = [
            (
                r#"const absolute = Math.abs;
            let sum = 0;
            for (let i=0; i<257; ++i) {
                sum += Math.max(i % 7, 3);
                sum += absolute(i - 97);
            }
            sum;"#,
                18461,
            ),
            (
                r#"const orig = Math, m = orig.abs;
            let s = 0;
            for (let i=0; i<1024; ++i) {
                if (i===210) orig.abs = x => x + 5;
                if (i===362) globalThis.Math = {abs: x => x - 3};
                if (i===640) { globalThis.Math = orig; orig.abs = m; }
                s += Math.abs(50 - i);
            }
            s;"#,
                152982,
            ),
            (
                r#"const original = Math;
            let n = 0, s = 0;
            const alt = {get abs(){ ++n; return original.abs; }};
            for (let i=0; i<600; ++i) {
                if (i===100) Object.defineProperty(globalThis, "Math", {
                    get(){ ++n; return alt; }, configurable: true
                });
                s += Math.abs(i - 211);
            }
            s + n;"#,
                98832,
            ),
            (
                r#"const J = JSON, O = Object;
            let n = 0;
            for (let i=0; i<257; ++i) {
                if (J === JSON) ++n;
                if (O == Object) ++n;
                if (Array !== O) ++n;
            }
            n;"#,
                771,
            ),
            (
                r#"const intrinsic = Object, J = JSON;
            let n = 0, reads = 0;
            for (let i=0; i<512; ++i) {
                if (i===100) globalThis.Object = Array;
                if (i===200) globalThis.Object = intrinsic;
                if (i===300) intrinsic.defineProperty(globalThis, "JSON", {
                    get(){ ++reads; return J; }, configurable: true
                });
                if (Object === intrinsic) ++n;
                if (JSON === J) ++n;
            }
            n + reads;"#,
                1136,
            ),
            (
                r#"let expected = JSON;
            function same(JSON){ return expected === JSON; }
            let n = 0;
            for (let i=0; i<333; ++i) {
                if (same(i)) ++n;
                if (same(expected)) ++n;
            }
            n;"#,
                333,
            ),
        ];
        for (index, (source, answer)) in cases.into_iter().enumerate() {
            let module = lower_script(source);
            let program = CompactTier1Program::compile(&module).unwrap();
            for mode in [
                WitnessMode::CanonicalPropertyResolution,
                WitnessMode::ComposableV1,
                WitnessMode::BoundaryOnly,
                WitnessMode::CompactDiagnosticTuple,
            ] {
                for (capacity, budget) in [
                    (0, 1_000_000),
                    (3, 1_000_000),
                    (4096, 1_000_000),
                    (9, 382),
                    (9, 383),
                    (9, 384),
                    (9, 385),
                ] {
                    let run = |plan| {
                        let mut cfg = InterpreterConfig::quickjs_defaults();
                        cfg.granted_capabilities = test_capabilities();
                        cfg.instruction_budget = budget;
                        cfg.witness_mode = mode;
                        let mut core = InterpreterCore::new(cfg, "math-tripwires");
                        let hook = budgeted_hooks();
                        core.set_hook(hook.clone());
                        core.telemetry_recorder = TelemetryRecorder::new(RecorderConfig {
                            channel_capacity: capacity,
                            ..Default::default()
                        });
                        let result = core
                            .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                            .map(|r| (r.value, r.completion_label));
                        (core, hook, result)
                    };
                    let (slow, reference, expected) = run(None);
                    let (fast, observed, actual) = run(Some(&program));
                    assert_eq!(
                        actual, expected,
                        "case={index} {mode:?} capacity={capacity} budget={budget}"
                    );
                    if budget == 1_000_000 {
                        assert_eq!(actual.unwrap().0, Value::Int(answer));
                        if index == 0 {
                            assert_eq!(fast.telemetry_recorder.len(), capacity.min(514));
                            assert_eq!(
                                fast.telemetry_recorder.drop_counts().channel_full,
                                514u64.saturating_sub(capacity as u64)
                            );
                            if capacity == 3 && mode == WitnessMode::BoundaryOnly {
                                assert!(fast.tier_i_specialized_instructions_executed > 257 * 10);
                            }
                        }
                    } else {
                        assert!(matches!(
                            actual,
                            Err(super::InterpreterError::BudgetExhausted { .. })
                        ));
                    }
                    assert_eq!(fast.instructions_executed, slow.instructions_executed);
                    assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
                    assert_eq!(fast.events, slow.events);
                    assert_eq!(fast.seed_epoch, slow.seed_epoch);
                    assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
                    assert_eq!(fast.register_dirty_end, slow.register_dirty_end);
                    assert_eq!(fast.registers.value, slow.registers.value);
                    assert_eq!(fast.register_labels, slow.register_labels);
                    assert_eq!(fast.gc_get_remembered_set(), slow.gc_get_remembered_set());
                    assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
                    assert_eq!(observed.decision_records(), reference.decision_records());
                    let a = fast.hostcall_telemetry();
                    let b = slow.hostcall_telemetry();
                    assert_eq!(a.records(), b.records());
                    assert_eq!(a.rolling_hash(), b.rolling_hash());
                    assert_eq!(a.drop_counts(), b.drop_counts());
                }
            }
        }
    }

    #[test]
    fn fast_method_loop_preserves_sampled_call_and_allocation_order() {
        let module = lower_script(
            r#"
            const receiver = { add(a,b) { return a + b; } };
            const items = [];
            let total = 0;
            for (let i=0; i<2051; i++) {
                items.push(receiver.add(i,1));
                const row = { n: items.pop() };
                total += row.n;
            }
            total;
            "#,
        );
        let program = CompactTier1Program::compile(&module).unwrap();
        let run = |plan| {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = test_capabilities();
            config.instruction_budget = 1_000_000;
            let mut core = InterpreterCore::new(config, "method-tripwires");
            let hook = budgeted_hooks();
            core.hook = Some(hook.clone());
            let result = core
                .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                .unwrap();
            (core, hook, result)
        };
        let (fast, observed, actual) = run(Some(&program));
        let (slow, reference, expected) = run(None);
        assert_eq!(actual.value, Value::Int(2051 * 2052 / 2));
        assert_eq!(actual.value, expected.value);
        assert_eq!(actual.instructions_executed, expected.instructions_executed);
        assert_eq!(fast.seed_epoch, slow.seed_epoch);
        assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
        assert_eq!(fast.register_labels, slow.register_labels);
        assert_eq!(fast.gc_get_remembered_set(), slow.gc_get_remembered_set());
        assert_eq!(
            fast.nondeterminism_trace.deterministic_witness,
            slow.nondeterminism_trace.deterministic_witness
        );
        let stats = observed.tripwire_stats().unwrap();
        assert_eq!(stats.calls, 2051);
        assert!(stats.allocations >= 2051);
        assert!(stats.observations >= 6);
        assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
        assert_eq!(observed.decision_records(), reference.decision_records());
        assert!(fast.tier_i_specialized_instructions_executed > 2051 * 10);
    }

    #[test]
    fn fast_method_empty_removals_require_writable_length_even_between_samples() {
        use crate::baseline_interpreter::{PropertyAttributes, RuntimePropertyKey};
        use crate::ir_contract::RegRange;

        let mut module = lower_script("0;");
        module.function_table.clear();
        module.instructions = vec![
            Ir3Instruction::CallMethod {
                receiver: 1,
                callee: 2,
                args: RegRange { start: 3, count: 0 },
                dst: 0,
            },
            Ir3Instruction::Jump { target: 0 },
        ];
        let program = CompactTier1Program::compile(&module).unwrap();
        let quantum = program.fast_loop_quantum_at(0).expect("method quantum");
        for name in ["pop", "shift"] {
            for writable in [false, true] {
                for monitored in [false, true] {
                    let make_core = || {
                        let mut config = InterpreterConfig::quickjs_defaults();
                        config.granted_capabilities = test_capabilities();
                        config.instruction_budget = u64::from(quantum.max_iter_cost);
                        let mut core = InterpreterCore::new(config, "method-length");
                        let id = core.alloc_array_from_values(&[]).unwrap();
                        core.set_own_property_attributes(
                            id,
                            &RuntimePropertyKey::String("length".into()),
                            PropertyAttributes {
                                writable,
                                configurable: false,
                                enumerable: false,
                            },
                        )
                        .unwrap();
                        core.set_reg(0, Value::Int(17));
                        core.set_reg(1, Value::Object(id));
                        core.set_reg(
                            2,
                            Value::BuiltinFunction(
                                InterpreterCore::array_prototype_method(name).unwrap(),
                            ),
                        );
                        core.sync_estimated_memory_bytes().unwrap();
                        let hook = budgeted_hooks();
                        if monitored {
                            core.hook = Some(hook.clone());
                        }
                        (core, hook)
                    };
                    let (mut fast, observed) = make_core();
                    let (mut slow, reference) = make_core();
                    assert_eq!(
                        fast.execute_hoisted_fast_tarjan_quantum(
                            &module, &program, quantum, &mut None
                        ),
                        writable,
                        "{name}, writable={writable}, monitored={monitored}"
                    );
                    assert_eq!(
                        fast.registers.value[0],
                        if writable {
                            Value::Undefined
                        } else {
                            Value::Int(17)
                        }
                    );
                    assert_eq!(
                        fast.run_loop_labeled(&module).unwrap_err(),
                        slow.run_loop_labeled(&module).unwrap_err()
                    );
                    assert_eq!(fast.ip, slow.ip);
                    assert_eq!(fast.instructions_executed, slow.instructions_executed);
                    assert_eq!(fast.seed_epoch, slow.seed_epoch);
                    assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
                    assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
                    assert_eq!(observed.tripwire_stats().unwrap().calls, 0);
                    assert_eq!(observed.tripwire_stats().unwrap().allocations, 0);
                    assert_eq!(observed.decision_records(), reference.decision_records());
                }
            }
        }
    }

    #[test]
    fn public_callback_matches_nested_call_at_every_tripwire_sample() {
        use crate::baseline_interpreter::{ClosureValue, EntryModuleIdentity};
        use crate::ifc_artifacts::Label;
        use std::sync::Arc;

        let module = lower_script("function diff(a, b) { return a - b; } diff;");
        let plan = Arc::new(CompactTier1Program::compile(&module).unwrap());
        let make_core = || {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = test_capabilities();
            config.max_registers = 32;
            let mut core = InterpreterCore::new(config, "callback-parity");
            core.top_level_compact_tier1 =
                Some((EntryModuleIdentity::new(&module, None), Arc::clone(&plan)));
            let previous = core.closures_memory_bytes();
            core.closures.push(ClosureValue {
                function_index: 1,
                captured_env: core.scope_chain.snapshot(),
            });
            core.record_closure_program_provenance(0, &module);
            core.apply_closures_memory_delta(previous).unwrap();
            let hook = budgeted_hooks();
            core.hook = Some(hook.clone());
            (core, hook)
        };
        let (mut fast, observed) = make_core();
        let (mut reference, expected) = make_core();
        let callee = Value::Closure(0);
        for i in 1..=2051 {
            let (a, label) = match i {
                11 => (Value::str("31"), None),
                12 => (Value::Float(Float64::new(-0.0)), None),
                13 => (Value::Float(Float64::new(f64::INFINITY)), None),
                42 => (Value::Int(i), Some(Label::Secret)),
                43 => (Value::Int(i), Some(Label::Public)),
                _ => (Value::Int(i), None),
            };
            let args = vec![a, Value::Int(i / 2), Value::Int(123)];
            let before = fast.tier_i_specialized_instructions_executed;
            let (result, started) = fast.invoke_inline_method_call_tracking_callback_start(
                Some(&module),
                callee.clone(),
                Value::Undefined,
                args.clone(),
                label.clone(),
            );
            reference
                .preflight_inline_method_call_with_argument_label(
                    Some(&module),
                    &callee,
                    args.len(),
                    label.as_ref(),
                )
                .unwrap();
            let canonical = reference.invoke_inline_method_call_with_labels_preflighted(
                Some(&module),
                callee.clone(),
                Value::Undefined,
                args,
                label,
                None,
            );
            assert!(started);
            assert_eq!(result, canonical, "call {i}");
            if i == 2 {
                assert_eq!(result.unwrap(), (Value::Int(1), Label::Public));
                // Exercised the fused CallMethod, Sub, Return and Halt.
                assert_eq!(fast.tier_i_specialized_instructions_executed - before, 4);
            } else if i == 42 {
                assert_eq!(result.unwrap(), (Value::Int(21), Label::Secret));
            }
            assert_eq!(fast.instructions_executed, reference.instructions_executed);
            assert_eq!(fast.seed_epoch, reference.seed_epoch, "call {i}");
            assert_eq!(fast.register_dirty_end, reference.register_dirty_end);
            assert_eq!(fast.registers.value, reference.registers.value);
            assert_eq!(fast.register_labels, reference.register_labels);
            assert_eq!(
                fast.estimated_memory_bytes,
                reference.estimated_memory_bytes
            );
            assert_eq!(
                fast.jit_function_call_counts,
                reference.jit_function_call_counts
            );
        }
        let stats = observed.tripwire_stats().unwrap();
        assert_eq!(stats.calls, 2051);
        assert!(stats.observations >= 3);
        assert_eq!(observed.tripwire_stats(), expected.tripwire_stats());
        assert_eq!(observed.decision_records(), expected.decision_records());
    }

    #[test]
    fn public_callback_isolated_restores_the_caller_at_every_tripwire_sample() {
        use crate::baseline_interpreter::{ClosureValue, EntryModuleIdentity};
        use crate::ifc_artifacts::Label;
        use std::sync::Arc;

        let module = lower_script("function diff(a, b) { return a - b; } diff;");
        let plan = Arc::new(CompactTier1Program::compile(&module).unwrap());
        let make_core = || {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = test_capabilities();
            config.max_registers = 32;
            let mut core = InterpreterCore::new(config, "isolated-callback");
            core.top_level_compact_tier1 =
                Some((EntryModuleIdentity::new(&module, None), Arc::clone(&plan)));
            let previous = core.closures_memory_bytes();
            core.closures.push(ClosureValue {
                function_index: 1,
                captured_env: core.scope_chain.snapshot(),
            });
            core.record_closure_program_provenance(0, &module);
            core.apply_closures_memory_delta(previous).unwrap();
            core.write_reg(0, Value::str("caller and destination"))
                .unwrap();
            core.write_reg(31, Value::str("end of caller")).unwrap();
            core.active_inline_callback_context_label = Some(Label::Public);
            core.replace_pending_hostcall_result_label(Some(Label::Public))
                .unwrap();
            let hook = budgeted_hooks();
            core.hook = Some(hook.clone());
            (core, hook)
        };
        let (mut fast, observed) = make_core();
        let (mut reference, expected) = make_core();
        let callee = Value::Closure(0);
        let original = fast.registers.value.clone();
        for i in 1..=2051 {
            let mut args = vec![Value::Int(i), Value::Int(i / 2)];
            match i {
                7 => args.push(Value::Int(123)),
                11 => args[0] = Value::str("31"),
                12 => args[0] = Value::Float(Float64::new(-0.0)),
                13 => args[0] = Value::Float(Float64::new(2.5)),
                _ => {}
            }
            let label = Some(if i == 42 {
                Label::Secret
            } else {
                Label::Public
            });
            let before = fast.tier_i_specialized_instructions_executed;
            let (result, started) = fast.invoke_inline_method_call_tracking_callback_start(
                Some(&module),
                callee.clone(),
                Value::Undefined,
                args.clone(),
                label.clone(),
            );
            reference
                .preflight_inline_method_call_with_argument_label(
                    Some(&module),
                    &callee,
                    args.len(),
                    label.as_ref(),
                )
                .unwrap();
            // Go directly to the ordinary CallMethod + Return trampoline.
            let canonical = reference.invoke_inline_method_call_with_labels_preflighted(
                Some(&module),
                callee.clone(),
                Value::Undefined,
                args,
                label,
                None,
            );
            assert!(started);
            assert_eq!(result, canonical, "call {i}");
            if i == 2 {
                assert_eq!(result.unwrap(), (Value::Int(1), Label::Public));
                assert_eq!(fast.tier_i_specialized_instructions_executed - before, 4);
            } else if i == 42 {
                assert_eq!(result.unwrap(), (Value::Int(21), Label::Secret));
            }
            assert_eq!(fast.instructions_executed, reference.instructions_executed);
            assert_eq!(fast.seed_epoch, reference.seed_epoch, "call {i}");
            assert_eq!(fast.register_dirty_end, reference.register_dirty_end);
            assert_eq!(fast.registers.value, original);
            assert_eq!(fast.registers.value, reference.registers.value);
            assert_eq!(fast.register_labels, reference.register_labels);
            assert_eq!(fast.pending_hostcall_result_label, Some(Label::Public));
            assert_eq!(
                fast.pending_hostcall_result_label,
                reference.pending_hostcall_result_label
            );
            assert_eq!(
                fast.active_inline_callback_context_label,
                reference.active_inline_callback_context_label
            );
            assert_eq!(
                fast.estimated_memory_bytes,
                reference.estimated_memory_bytes
            );
            assert_eq!(fast.module_snapshot_in_flight_bytes, 0);
            assert_eq!(
                fast.jit_function_call_counts,
                reference.jit_function_call_counts
            );
        }
        assert_eq!(observed.tripwire_stats().unwrap().calls, 2051);
        assert_eq!(observed.tripwire_stats(), expected.tripwire_stats());
        assert_eq!(observed.decision_records(), expected.decision_records());
    }

    #[test]
    fn public_callback_isolated_refusals_do_not_consume_the_call() {
        use crate::baseline_interpreter::EntryModuleIdentity;
        use crate::ifc_artifacts::Label;
        use std::sync::Arc;

        let module = lower_script("function map(x, i) { return (i * 37 + 5) % 997; } map;");
        let plan = Arc::new(CompactTier1Program::compile(&module).unwrap());
        for case in [
            "plain",
            "no context",
            "secret",
            "fuel",
            "cancel",
            "snapshot",
            "depth",
        ] {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.granted_capabilities = test_capabilities();
            config.max_registers = 32;
            let mut core = InterpreterCore::new(config, "isolated-refusal");
            core.top_level_compact_tier1 =
                Some((EntryModuleIdentity::new(&module, None), Arc::clone(&plan)));
            core.active_inline_callback_context_label = Some(Label::Public);
            core.replace_pending_hostcall_result_label(Some(Label::Public))
                .unwrap();
            let args = [Value::Undefined, Value::Int(3)];
            let callee = Value::Function(1);
            let preflight = core
                .preflight_inline_method_call_with_labels(
                    Some(&module),
                    &callee,
                    args.len(),
                    Some(&Label::Public),
                    None,
                    0,
                )
                .unwrap();
            match case {
                "plain" => {}
                "no context" => core.active_inline_callback_context_label = None,
                "secret" => core
                    .replace_pending_hostcall_result_label(Some(Label::Secret))
                    .unwrap(),
                "fuel" => core.config.instruction_budget = 3,
                "cancel" => {
                    let token = crate::checkpoint::CancellationToken::new();
                    token.cancel();
                    core.config.cancellation_token = Some(token);
                }
                "snapshot" => {
                    core.config.max_total_memory_bytes = core
                        .estimated_memory_bytes()
                        .checked_add(preflight)
                        .unwrap()
                }
                "depth" => core.config.max_call_depth = 1,
                _ => unreachable!(),
            }
            let saved = core.pending_hostcall_result_label.clone();
            let before = core.seed_epoch;
            let registers = core.registers.value.clone();
            let memory = core.estimated_memory_bytes;
            let outcome =
                core.try_fast_isolated_public_callback(&module, &callee, &Value::Undefined, &args);
            if case == "plain" {
                assert_eq!(outcome, Some(Value::Int(116)));
            } else {
                assert_eq!(outcome, None, "{case}");
                assert_eq!(core.instructions_executed, 0, "{case}");
                assert_eq!(core.seed_epoch, before, "{case}");
            }
            assert_eq!(core.pending_hostcall_result_label, saved);
            assert_eq!(core.registers.value, registers);
            assert_eq!(core.estimated_memory_bytes, memory);
        }
    }

    #[test]
    fn public_callback_numeric_edges_match_the_unfused_trampoline_bit_for_bit() {
        use crate::baseline_interpreter::EntryModuleIdentity;
        use std::sync::Arc;

        for expr in [
            "a+b", "a-b", "a*b", "a/b", "a%b", "a===b", "a!==b", "a<b", "a<=b", "a>b", "a>=b",
        ] {
            let module = lower_script(&format!("function f(a,b) {{ return {expr}; }} f;"));
            let plan = Arc::new(CompactTier1Program::compile(&module).unwrap());
            let make_core = || {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.max_registers = 32;
                config.granted_capabilities = test_capabilities();
                let mut core = InterpreterCore::new(config, "callback-edges");
                core.top_level_compact_tier1 =
                    Some((EntryModuleIdentity::new(&module, None), Arc::clone(&plan)));
                core
            };
            let (mut fast, mut ordinary) = (make_core(), make_core());
            let float = |f| Value::Float(Float64::new(f));
            let pairs = [
                (Value::Int(7), Value::Int(3)),
                (Value::Int(-4), Value::Int(2)),
                (Value::Int(MAX_SAFE_INTEGER), Value::Int(2)),
                (Value::Int(MIN_SAFE_INTEGER), Value::Int(-1)),
                (float(-0.0), Value::Int(-3)),
                (Value::Int(-1), float(0.0)),
                (Value::Int(0), Value::Int(0)),
                (float(f64::INFINITY), float(f64::NEG_INFINITY)),
                (float(f64::from_bits(0x7ff8_0000_0000_0123)), Value::Int(0)),
                (float(2.5), Value::Int(2)),
                (Value::Bool(true), Value::Int(1)),
                (Value::Null, Value::Undefined),
            ];
            let callee = Value::Function(1);
            for (ix, (a, b)) in pairs.into_iter().enumerate() {
                let args = vec![a, b];
                let before = fast.tier_i_specialized_instructions_executed;
                let actual = fast
                    .invoke_inline_method_call_with_argument_label(
                        Some(&module),
                        callee.clone(),
                        Value::Undefined,
                        args.clone(),
                        None,
                    )
                    .unwrap();
                ordinary
                    .preflight_inline_method_call_with_argument_label(
                        Some(&module),
                        &callee,
                        args.len(),
                        None,
                    )
                    .unwrap();
                let expected = ordinary
                    .invoke_inline_method_call_with_labels_preflighted(
                        Some(&module),
                        callee.clone(),
                        Value::Undefined,
                        args,
                        None,
                        None,
                    )
                    .unwrap();
                assert_eq!(actual, expected, "{expr}, pair {ix}");
                if let (Value::Float(a), Value::Float(b)) = (&actual.0, &expected.0) {
                    assert_eq!(
                        a.inner().to_bits(),
                        b.inner().to_bits(),
                        "{expr}, pair {ix}"
                    );
                }
                if ix == 1 {
                    assert_eq!(
                        fast.tier_i_specialized_instructions_executed - before,
                        4,
                        "{expr}"
                    );
                }
                assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
                assert_eq!(fast.seed_epoch, ordinary.seed_epoch, "{expr}, pair {ix}");
                assert_eq!(
                    fast.registers.value, ordinary.registers.value,
                    "{expr}, pair {ix}"
                );
                assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
            }
        }
    }

    fn callback_with_capture(
        module: &crate::ir_contract::Ir3Module,
        mode: crate::deterministic_replay::WitnessMode,
    ) -> InterpreterCore {
        use crate::baseline_interpreter::EntryModuleIdentity;
        use std::sync::Arc;
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = test_capabilities();
        config.witness_mode = mode;
        config.max_registers = 32;
        let mut core = InterpreterCore::new(config, "callback-capture");
        core.entry_frame_widths = Some((
            EntryModuleIdentity::new(module, None),
            CompactTier1Program::verified_frame_widths(module).unwrap(),
        ));
        core.top_level_compact_tier1 = Some((
            EntryModuleIdentity::new(module, None),
            Arc::new(CompactTier1Program::compile(module).unwrap()),
        ));
        core
    }

    #[test]
    fn public_callback_transform_rechecks_the_growing_snapshot_peak() {
        use crate::ifc_artifacts::Label;

        let module = lower_script("function add(x,i){return x+i;} add;");
        let callback = Value::Function(1);
        let mut core = callback_with_capture(&module, Default::default());
        let id = core
            .alloc_array_from_values(&std::array::from_fn::<_, 8, _>(|_| Value::Int(7)))
            .unwrap();
        let result = core.alloc_array_with_length(8).unwrap();
        let mut visits = super::ArrayVisits {
            id,
            callback: &callback,
            this_arg: &Value::Undefined,
            admitted: None,
        };
        // Warm both ordinary windows. Give the next snapshot precisely two
        // integer appends' worth of headroom after the current live set.
        core.invoke_labeled_array_callback(
            Some(&module),
            &callback,
            Value::Undefined,
            Value::Int(7),
            0,
            id,
        )
        .unwrap();
        let charge = core
            .preflight_inline_method_call_with_labels(Some(&module), &callback, 3, None, None, 0)
            .unwrap();
        let start = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = start + charge + 8;
        for i in 0..3 {
            let (element, value) = core.public_array_visit(&module, &mut visits, i).unwrap();
            assert_eq!(element, Value::Int(7));
            assert_eq!(value, Value::Int(7 + i as i64));
            assert_eq!(
                core.define_array_callback_result(result, i, value, &Label::Public),
                Ok(true)
            );
        }
        assert_eq!(core.estimated_memory_bytes(), start + 12);
        let epoch = core.seed_epoch;
        let steps = core.instructions_executed;
        assert!(visits.admitted.is_some());
        assert!(core.public_array_visit(&module, &mut visits, 3).is_none());
        assert!(visits.admitted.is_none());
        assert!(matches!(
            core.invoke_labeled_array_callback(
                Some(&module),
                &callback,
                Value::Undefined,
                Value::Int(7),
                3,
                id,
            ),
            Err(super::InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.seed_epoch, epoch);
        assert_eq!(core.instructions_executed, steps);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn public_callback_transforms_match_observable_visits_and_partial_results() {
        use crate::baseline_interpreter::{
            BuiltinFunction, BuiltinFunctionKind as K, RuntimePropertyKey,
        };
        use crate::ifc_artifacts::Label;
        use crate::ir_contract::RegRange;

        let module = lower_script("function choose(x,i){return i!==4;} choose;");
        let callback = Value::Function(1);
        for kind in [K::ArrayMap, K::ArrayFilter] {
            let filtering = kind == K::ArrayFilter;
            let builtin = BuiltinFunction::new_kind(kind);
            for budget in (0..=45).chain([5119, 5120, 5121, 20_000]) {
                let len = if budget < 50 { 12 } else { 2053 };
                let mut values: Vec<_> = (0..len as i64).map(Value::Int).collect();
                values[3] = Value::str("a");
                values[6] = Value::str("a non-inline string");
                values[8] = Value::Float(Float64::new(-0.0));
                let make_core = || {
                    let mut core = callback_with_capture(&module, Default::default());
                    core.write_reg(0, callback.clone()).unwrap();
                    let id = core.alloc_array_from_values(&values).unwrap();
                    if budget == 5121 {
                        // A rejected element still taints later compacted positions.
                        core.set_own_runtime_property_label(
                            id,
                            &RuntimePropertyKey::String("4".into()),
                            &Label::Secret,
                        )
                        .unwrap();
                    }
                    core.config.instruction_budget = budget;
                    let hook = budgeted_hooks();
                    core.hook = Some(hook.clone());
                    (core, id, hook)
                };
                let (mut fast, id, observed) = make_core();
                let (mut ordinary, other, reference) = make_core();
                assert_eq!(id, other);
                let actual = fast.array_callback_transform(
                    &module,
                    &builtin,
                    Some(Value::Object(id)),
                    RegRange { start: 0, count: 1 },
                    None,
                );
                let result = ordinary
                    .array_species_allocation(&module, id, if filtering { 0 } else { len as u64 })
                    .unwrap()
                    .object;
                let expected = (|| {
                    let mut out = 0;
                    let mut prefix = Label::Public;
                    for i in 0..len {
                        let element = ordinary.array_index_get(Some(&module), id, i)?.unwrap();
                        let (value, label) = ordinary.with_gc_nested_request(
                            vec![Value::Object(result)],
                            |core| {
                                core.invoke_labeled_array_callback(
                                    Some(&module),
                                    &callback,
                                    Value::Undefined,
                                    element.clone(),
                                    i,
                                    id,
                                )
                            },
                        )?;
                        if filtering {
                            prefix = ordinary.array_result_prefix_label(
                                id,
                                result,
                                &prefix.max(label),
                            )?;
                            ordinary.record_array_result_prefix_label(result, &prefix)?;
                            if value.is_truthy() {
                                ordinary.create_labeled_data_property_or_throw(
                                    result,
                                    out.to_string(),
                                    element,
                                    &prefix,
                                )?;
                                out += 1;
                            }
                        } else {
                            ordinary.create_labeled_data_property_or_throw(
                                result,
                                i.to_string(),
                                value,
                                &label,
                            )?;
                        }
                    }
                    if filtering {
                        ordinary.set_object_property(result, "length".into(), Value::Int(out))?;
                    }
                    Ok::<_, super::InterpreterError>(Value::Object(result))
                })();
                assert_eq!(actual, expected, "kind={kind:?} budget={budget}");
                assert_eq!(
                    fast.heap[result.0 as usize],
                    ordinary.heap[result.0 as usize]
                );
                assert_eq!(
                    fast.pending_hostcall_result_label,
                    ordinary.pending_hostcall_result_label
                );
                assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
                assert_eq!(fast.seed_epoch, ordinary.seed_epoch);
                assert_eq!(fast.register_dirty_end, ordinary.register_dirty_end);
                assert_eq!(fast.registers.value, ordinary.registers.value);
                assert_eq!(fast.register_labels, ordinary.register_labels);
                assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
                assert_eq!(
                    fast.gc_get_remembered_set(),
                    ordinary.gc_get_remembered_set()
                );
                assert_eq!(fast.nondeterminism_trace, ordinary.nondeterminism_trace);
                assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
                assert_eq!(observed.decision_records(), reference.decision_records());
                if budget == 20_000 {
                    assert_eq!(actual, Ok(Value::Object(result)));
                    assert_eq!(observed.tripwire_stats().unwrap().calls, len as u64);
                    assert_eq!(
                        fast.array_like_length(result),
                        Ok(len - usize::from(filtering))
                    );
                }
            }
        }
    }

    #[test]
    fn public_callback_scan_checks_each_call_across_payloads_samples_and_refusals() {
        use crate::baseline_interpreter::{
            BuiltinFunction, BuiltinFunctionKind, RuntimePropertyKey,
        };
        use crate::ifc_artifacts::Label;
        use crate::ir_contract::RegRange;

        let module = lower_script("function pick(x,i){return i===2050;} pick;");
        let predicate = Value::Function(1);
        let builtin = BuiltinFunction::new_kind(BuiltinFunctionKind::ArrayFindIndex);
        for budget in (0..=45).chain([5118, 5119, 5120, 5121, 5122, 20_000]) {
            let len = if budget < 50 { 12 } else { 2053 };
            let mut values: Vec<_> = (0..len as i64).map(Value::Int).collect();
            values[4] = Value::str("a");
            values[7] = Value::str("side table");
            values[8] = Value::Float(Float64::new(-0.0));
            let make_core = || {
                let mut core = callback_with_capture(&module, Default::default());
                core.write_reg(0, predicate.clone()).unwrap();
                let id = core.alloc_array_from_values(&values).unwrap();
                assert!(core.heap[id.0 as usize].properties.is_dense_elems_active());
                if budget == 5121 {
                    core.set_own_runtime_property_label(
                        id,
                        &RuntimePropertyKey::String("6".into()),
                        &Label::Secret,
                    )
                    .unwrap();
                }
                core.config.instruction_budget = budget;
                let hook = budgeted_hooks();
                core.hook = Some(hook.clone());
                (core, id, hook)
            };
            let (mut scan, id, observed) = make_core();
            let (mut ordinary, other, reference) = make_core();
            assert_eq!(id, other);
            let actual = scan.array_callback_scan(
                &module,
                &builtin,
                Some(Value::Object(id)),
                RegRange { start: 0, count: 1 },
            );
            // Repeat admission, live element selection and label observations
            // independently at every index, even on adjacent scalar visits.
            let expected = (|| {
                for i in 0..len {
                    let element = ordinary.array_index_get(Some(&module), id, i)?.unwrap();
                    let (result, _) = ordinary.invoke_labeled_array_callback(
                        Some(&module),
                        &predicate,
                        Value::Undefined,
                        element,
                        i,
                        id,
                    )?;
                    if result.is_truthy() {
                        return Ok(Value::Int(i as i64));
                    }
                }
                Ok::<_, super::InterpreterError>(Value::Int(-1))
            })();
            assert_eq!(actual, expected, "budget={budget}");
            assert_eq!(
                scan.pending_hostcall_result_label,
                ordinary.pending_hostcall_result_label
            );
            assert_eq!(scan.instructions_executed, ordinary.instructions_executed);
            assert_eq!(scan.seed_epoch, ordinary.seed_epoch);
            assert_eq!(scan.register_dirty_end, ordinary.register_dirty_end);
            assert_eq!(scan.registers.value, ordinary.registers.value);
            assert_eq!(scan.register_labels, ordinary.register_labels);
            assert_eq!(scan.estimated_memory_bytes, ordinary.estimated_memory_bytes);
            assert_eq!(scan.nondeterminism_trace, ordinary.nondeterminism_trace);
            assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
            assert_eq!(observed.decision_records(), reference.decision_records());
            if budget == 20_000 {
                assert_eq!(actual, Ok(Value::Int(2050)));
                assert_eq!(observed.tripwire_stats().unwrap().calls, 2051);
                assert!(scan.tier_i_specialized_instructions_executed >= 2000 * 4);
            }
        }
    }

    #[test]
    fn public_callback_scan_uses_live_descriptors_cells_and_direction() {
        assert_fast_matches_tier_r(
            "const a=[]; for (let i=0;i<80;i++) a.push(i); let n=0;
             a.forEach(x=>{n+=x;});
             Object.defineProperty(a, 6, {get(){delete a[7]; return 300;}});
             let k=a.findIndex(x=>x===undefined);
             let last=a.findLast(x=>x===300);
             let first=a.find(x=>x>200);
             let end=a.findLastIndex(x=>x===undefined);
             let extra=a.some(x=>x===300)&&a.every(x=>x>=0)?1:0;
             n+first+last+k+end+extra;",
            Value::Int(3775),
            100_000,
        );
    }

    #[test]
    fn public_callback_forward_branches_meter_only_the_executed_path() {
        use crate::ifc_artifacts::Label;

        for expression in [
            "x > 0 ? x : -1",
            "x > 0 && x < 8",
            "x || 31",
            "x < 0 ? y : x ? x+1 : 7",
            "x ?? 31",
            "x > 20 || x < -40",
        ] {
            let module = lower_script(&format!(
                "function branch(x,y) {{ return {expression}; }} branch;"
            ));
            let callee = Value::Function(1);
            let ordinary = |core: &mut InterpreterCore, args: &[Value]| {
                core.preflight_inline_method_call_with_argument_label(
                    Some(&module),
                    &callee,
                    args.len(),
                    None,
                )
                .unwrap();
                core.invoke_inline_method_call_with_labels_preflighted(
                    Some(&module),
                    callee.clone(),
                    Value::Undefined,
                    args.to_vec(),
                    None,
                    None,
                )
                .unwrap()
            };
            let mut fast = callback_with_capture(&module, Default::default());
            let mut slow = callback_with_capture(&module, Default::default());
            let warm = [Value::Int(7), Value::Int(2)];
            assert_eq!(ordinary(&mut fast, &warm), ordinary(&mut slow, &warm));
            let mut cases = vec![
                Value::Int(-3),
                Value::Int(0),
                Value::Int(27),
                Value::Float(Float64::new(-0.0)),
                Value::Int(4),
            ];
            if matches!(expression, "x ?? 31" | "x || 31") {
                cases.extend([Value::Null, Value::Undefined, Value::Bool(false)]);
            }
            for x in cases {
                let args = [x, Value::Int(43)];
                let start = slow.instructions_executed;
                let (expected, label) = ordinary(&mut slow, &args);
                assert_eq!(label, Label::Public);
                let invoke = |core: &mut InterpreterCore| {
                    core.try_fast_public_callback(&module, &callee, &Value::Undefined, &args)
                };
                let before = fast.registers.value.clone();
                let epoch = fast.seed_epoch;
                for budget in start..slow.instructions_executed {
                    fast.config.instruction_budget = budget;
                    assert_eq!(invoke(&mut fast), None, "{expression} {args:?}");
                    assert_eq!(fast.instructions_executed, start);
                    assert_eq!(fast.registers.value, before);
                    assert_eq!(fast.seed_epoch, epoch);
                }
                fast.config.instruction_budget = slow.instructions_executed;
                assert_eq!(invoke(&mut fast), Some(expected), "{expression} {args:?}");
                assert_eq!(fast.instructions_executed, slow.instructions_executed);
                assert_eq!(fast.seed_epoch, slow.seed_epoch);
                assert_eq!(fast.registers.value, slow.registers.value);
                assert_eq!(fast.register_labels, slow.register_labels);
                assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
                assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
            }
        }
    }

    #[test]
    fn public_callback_tiebreak_reads_only_the_selected_fields() {
        use crate::deterministic_replay::WitnessMode;
        use crate::ifc_artifacts::Label;

        let module = lower_script("function cmp(a,b){return a.k-b.k || b.x-a.x;} cmp;");
        let callee = Value::Function(1);
        for mode in [
            WitnessMode::BoundaryOnly,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::CanonicalPropertyResolution,
        ] {
            let make = || {
                let mut core = callback_with_capture(&module, mode);
                core.active_inline_callback_context_label = Some(Label::Public);
                let mut records = Vec::new();
                for (key, extra) in [(7, 4), (5, 8), (7, 17), (7, 13)] {
                    let id = core
                        .alloc_object_with_properties(&[
                            ("k", Value::Int(key)),
                            ("x", Value::Int(extra)),
                        ])
                        .unwrap();
                    if extra == 13 {
                        core.set_own_property_label(id, "x", &Label::Secret)
                            .unwrap();
                    }
                    records.push(Value::Object(id));
                }
                (core, records)
            };
            let (mut fast, values) = make();
            let (mut slow, reference) = make();
            assert_eq!(values, reference);
            let ordinary = |core: &mut InterpreterCore, args: &[Value]| {
                core.preflight_inline_method_call_with_argument_label(
                    Some(&module),
                    &callee,
                    args.len(),
                    None,
                )
                .unwrap();
                core.invoke_inline_method_call_with_labels_preflighted(
                    Some(&module),
                    callee.clone(),
                    Value::Undefined,
                    args.to_vec(),
                    None,
                    None,
                )
                .unwrap()
            };
            assert_eq!(
                ordinary(&mut fast, &values[..2]),
                ordinary(&mut slow, &values[..2])
            );
            for (a, b, steps) in [(1, 3, 9), (0, 2, 14), (3, 1, 9), (2, 0, 14)] {
                let args = [values[a].clone(), values[b].clone()];
                let start = fast.instructions_executed;
                let (expected, label) = ordinary(&mut slow, &args);
                assert_eq!(label, Label::Public);
                assert_eq!(slow.instructions_executed - start, steps);
                assert_eq!(
                    fast.try_fast_public_callback(&module, &callee, &Value::Undefined, &args),
                    Some(expected),
                );
                assert_eq!(fast.instructions_executed, slow.instructions_executed);
                assert_eq!(fast.seed_epoch, slow.seed_epoch);
                assert_eq!(fast.registers.value, slow.registers.value);
                assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
                assert_eq!(
                    fast.active_inline_callback_context_label,
                    Some(Label::Public)
                );
            }
            let args = [values[0].clone(), values[3].clone()];
            let trace = fast.nondeterminism_trace.clone();
            let epoch = fast.seed_epoch;
            assert_eq!(
                fast.try_fast_public_callback(&module, &callee, &Value::Undefined, &args),
                None,
            );
            assert_eq!(fast.nondeterminism_trace, trace);
            assert_eq!(fast.seed_epoch, epoch);
            assert_eq!(fast.instructions_executed, slow.instructions_executed);
            assert_eq!(ordinary(&mut fast, &args), (Value::Int(9), Label::Secret));
        }
    }

    #[test]
    fn public_callback_field_reuse_ends_before_a_getter_can_mutate_the_merge_head() {
        use crate::deterministic_replay::WitnessMode;
        use crate::ifc_artifacts::Label;
        use std::cmp::Ordering::{Greater, Less};

        let module = lower_script(
            "function cmp(a,b){return a.k-b.k;} function read(){this.target.k=11;return 6;} cmp;",
        );
        let callee = Value::Function(1);
        let run = |optimized: bool| {
            let mut core = callback_with_capture(&module, WitnessMode::CanonicalPropertyResolution);
            if !optimized {
                core.top_level_compact_tier1 = None;
            }
            core.active_inline_callback_context_label = Some(Label::Public);
            let mut record = |k| {
                Value::Object(
                    core.alloc_object_with_properties(&[("k", Value::Int(k))])
                        .unwrap(),
                )
            };
            let a = record(3);
            let b = record(7);
            let c = record(8);
            let getter = Value::Object(
                core.alloc_object_with_properties(&[
                    ("target", a.clone()),
                    (
                        "k",
                        Value::Accessor {
                            get: Some(std::sync::Arc::new(Value::Function(2))),
                            set: None,
                        },
                    ),
                ])
                .unwrap(),
            );
            core.invoke_inline_method_call_with_argument_label(
                Some(&module),
                callee.clone(),
                Value::Undefined,
                [a.clone(), b.clone()],
                None,
            )
            .unwrap();
            let start = core.tier_i_specialized_instructions_executed;
            {
                let mut compare = core.sort_comparisons(Some(&module), &callee);
                assert_eq!(compare(&a, &b).unwrap(), Less);
                assert_eq!(compare(&a, &c).unwrap(), Less);
                assert_eq!(compare(&c, &a).unwrap(), Greater);
                // a.k is evaluated before the getter changes it.
                assert_eq!(compare(&a, &getter).unwrap(), Less);
                assert_eq!(compare(&a, &b).unwrap(), Greater);
            }
            if optimized {
                assert!(core.tier_i_specialized_instructions_executed >= start + 18);
            }
            core
        };
        let fast = run(true);
        let slow = run(false);
        assert_eq!(fast.instructions_executed, slow.instructions_executed);
        assert_eq!(fast.native_hole_reads.get(), slow.native_hole_reads.get());
        assert_eq!(fast.registers.value, slow.registers.value);
        assert_eq!(fast.register_labels, slow.register_labels);
        assert_eq!(fast.seed_epoch, slow.seed_epoch);
        assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
        assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
    }

    #[test]
    fn public_callback_field_comparisons_match_observations_and_exit_frames() {
        use crate::checkpoint::CancellationToken;
        use crate::deterministic_replay::WitnessMode;
        use crate::ifc_artifacts::Label;

        for expression in ["a.k-b.k", "b.k-a.x", "a.k-a.x"] {
            let module = lower_script(&format!(
                "function cmp(a,b) {{ return {expression}; }} cmp;"
            ));
            let callee = Value::Function(1);
            for mode in [
                WitnessMode::BoundaryOnly,
                WitnessMode::CompactDiagnosticTuple,
                WitnessMode::CanonicalPropertyResolution,
            ] {
                for (budget, cancel) in [
                    (19, None),
                    (21, None),
                    (27, None),
                    (50_000, Some(11)),
                    (50_000, Some(1030)),
                    (50_000, None),
                ] {
                    let token = CancellationToken::new();
                    let make = |optimized: bool| {
                        let mut core = callback_with_capture(&module, mode);
                        if !optimized {
                            core.top_level_compact_tier1 = None;
                        }
                        let record = |core: &mut InterpreterCore, k, x| {
                            core.alloc_object_with_properties(&[("k", k), ("x", x)])
                                .unwrap()
                        };
                        let a = record(&mut core, Value::Int(7), Value::Int(3));
                        let b = record(&mut core, Value::Float(1.25.into()), Value::Int(-9));
                        let text = record(&mut core, Value::str("13"), Value::Int(1));
                        let secret = record(&mut core, Value::Int(8), Value::Int(9));
                        core.set_own_property_label(secret, "k", &Label::Secret)
                            .unwrap();
                        core.set_own_property_label(secret, "x", &Label::Secret)
                            .unwrap();
                        let values = [a, b, text, secret].map(Value::Object);
                        core.config.instruction_budget = 50_000;
                        core.config.cancellation_token = Some(token.clone());
                        core.config.checkpoint_density = 113;
                        core.active_inline_callback_context_label = Some(Label::Public);
                        let hook = budgeted_hooks();
                        core.set_hook(hook.clone());
                        core.invoke_inline_method_call_with_argument_label(
                            Some(&module),
                            callee.clone(),
                            Value::Undefined,
                            [values[0].clone(), values[1].clone()],
                            None,
                        )
                        .unwrap();
                        core.config.instruction_budget = core.instructions_executed + budget;
                        (core, values, hook)
                    };
                    let (mut fast, values, observed) = make(true);
                    let (mut slow, reference_values, reference) = make(false);
                    assert_eq!(values, reference_values);
                    let window = fast
                        .public_callback_window(&module, &callee, &Value::Undefined, &values[..2])
                        .expect("warm field comparison");
                    let plan = super::BinaryComparisons::admit(&fast, window).unwrap();
                    assert!(plan.fields.is_some());
                    assert_eq!(plan.ticks, 8);
                    let start = fast.tier_i_specialized_instructions_executed;
                    {
                        let mut compare = fast.sort_comparisons(Some(&module), &callee);
                        for i in 0..1037 {
                            if cancel == Some(i) {
                                token.cancel();
                            }
                            let left = match i {
                                31 => &values[2],
                                1033 => &values[3],
                                _ => &values[i % 2],
                            };
                            let right = match i {
                                7 => &Value::Undefined,
                                53 => &values[2],
                                _ => &values[1 - i % 2],
                            };
                            let actual = compare(left, right);
                            let expected = slow.charge_native_hole_read().and_then(|()| {
                                let order = slow.generic_sort_compare(
                                    Some(&module),
                                    left.clone(),
                                    right.clone(),
                                    &callee,
                                )?;
                                slow.observe_scoped_callback_result()?;
                                Ok(order)
                            });
                            assert_eq!(actual, expected, "{expression} at {i} budget {budget}");
                            if actual.is_err() {
                                assert!(cancel.is_some() || budget < 50_000);
                                break;
                            }
                        }
                    }
                    assert!(fast.tier_i_specialized_instructions_executed >= start + 12);
                    assert_eq!(fast.instructions_executed, slow.instructions_executed);
                    assert_eq!(fast.native_hole_reads.get(), slow.native_hole_reads.get());
                    assert_eq!(fast.seed_epoch, slow.seed_epoch);
                    assert_eq!(fast.register_dirty_end, slow.register_dirty_end);
                    assert_eq!(fast.registers.value, slow.registers.value);
                    assert_eq!(fast.register_labels, slow.register_labels);
                    assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
                    assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
                    assert_eq!(
                        fast.active_inline_callback_context_label,
                        slow.active_inline_callback_context_label
                    );
                    assert_eq!(
                        fast.pending_hostcall_result_label,
                        slow.pending_hostcall_result_label
                    );
                    assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
                    assert_eq!(observed.decision_records(), reference.decision_records());
                    if cancel.is_none() && budget == 50_000 {
                        assert_eq!(
                            fast.active_inline_callback_context_label,
                            Some(Label::Secret)
                        );
                        assert_eq!(observed.tripwire_stats().unwrap().calls, 1037);
                    }
                }
            }
        }
    }

    #[test]
    fn public_callback_integer_differences_preserve_promoted_results_and_mixed_exits() {
        use crate::ifc_artifacts::Label;

        for expression in ["a-b", "b-a", "a-a", "b-b"] {
            let module = lower_script(&format!(
                "function cmp(a,b) {{ return {expression}; }} cmp;"
            ));
            let callee = Value::Function(1);
            let make = |optimized: bool| {
                let mut core = callback_with_capture(&module, Default::default());
                if !optimized {
                    core.top_level_compact_tier1 = None;
                }
                core.config.instruction_budget = 50_000;
                core.active_inline_callback_context_label = Some(Label::Public);
                let hook = budgeted_hooks();
                core.set_hook(hook.clone());
                core.invoke_inline_method_call_with_argument_label(
                    Some(&module),
                    callee.clone(),
                    Value::Undefined,
                    [Value::Int(7), Value::Int(9)],
                    None,
                )
                .unwrap();
                (core, hook)
            };
            let (mut fast, observed) = make(true);
            let (mut slow, reference) = make(false);
            let extremes = [Value::Int(MAX_SAFE_INTEGER), Value::Int(-MAX_SAFE_INTEGER)];
            let window = fast
                .public_callback_window(&module, &callee, &Value::Undefined, &extremes)
                .expect("warm comparison");
            let plan = super::BinaryComparisons::admit(&fast, window).unwrap();
            assert!(plan.fields.is_none());
            assert_eq!(plan.op.opcode, super::FastOpcode::Sub);
            let pairs = [
                [Value::Int(1), Value::Int(1)],
                extremes,
                [Value::Float(Float64::new(-0.0)), Value::Int(0)],
                [Value::Int(-MAX_SAFE_INTEGER), Value::Int(MAX_SAFE_INTEGER)],
                [Value::Undefined, Value::Int(3)],
                [Value::Int(9), Value::Int(7)],
            ];
            // End runs on a promoted Number, on a signed zero and on an
            // ordinary fallback. Then check each transition in a single run.
            for count in 1..=pairs.len() {
                {
                    let mut compare = fast.sort_comparisons(Some(&module), &callee);
                    for [left, right] in &pairs[..count] {
                        slow.charge_native_hole_read().unwrap();
                        let expected = slow
                            .generic_sort_compare(
                                Some(&module),
                                left.clone(),
                                right.clone(),
                                &callee,
                            )
                            .unwrap();
                        slow.observe_scoped_callback_result().unwrap();
                        assert_eq!(compare(left, right).unwrap(), expected, "{expression}");
                    }
                }
                assert_eq!(fast.instructions_executed, slow.instructions_executed);
                assert_eq!(fast.native_hole_reads.get(), slow.native_hole_reads.get());
                assert_eq!(fast.seed_epoch, slow.seed_epoch);
                assert_eq!(fast.register_dirty_end, slow.register_dirty_end);
                assert_eq!(fast.registers.value, slow.registers.value);
                assert_eq!(fast.register_labels, slow.register_labels);
                assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
                assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
                assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
                assert_eq!(observed.decision_records(), reference.decision_records());
            }
        }
    }

    #[test]
    fn public_callback_binary_comparisons_publish_the_last_frames_at_every_exit() {
        use crate::checkpoint::{CancellationToken, RevocationSignalOwner};
        use crate::ifc_artifacts::Label;

        let floating = ["b-a", "a/b", "b*b", "a===b", "a<b", "a+a"].map(|expr| (expr, false));
        let integers = ["a-b", "b-a", "a-a", "b-b"].map(|expr| (expr, true));
        for (expression, integer_rhs) in floating.into_iter().chain(integers) {
            let module = lower_script(&format!(
                "function cmp(a,b) {{ return {expression}; }} cmp;"
            ));
            let callee = Value::Function(1);
            for (cancel_at, revoke) in [
                (None, false),
                (Some(11), false),
                (Some(1029), false),
                (Some(7), true),
                (Some(1025), true),
            ] {
                let token = CancellationToken::new();
                let authority = RevocationSignalOwner::new();
                let token = if revoke {
                    token.with_revocation_signal(authority.signal())
                } else {
                    token
                };
                let make_core = |optimized: bool| {
                    let mut core = callback_with_capture(&module, Default::default());
                    if !optimized {
                        core.top_level_compact_tier1 = None;
                    }
                    core.config.instruction_budget = 50_000;
                    core.config.cancellation_token = Some(token.clone());
                    core.config.checkpoint_density = 113;
                    core.active_inline_callback_context_label = Some(Label::Public);
                    let hook = budgeted_hooks();
                    core.set_hook(hook.clone());
                    core.invoke_inline_method_call_with_argument_label(
                        Some(&module),
                        callee.clone(),
                        Value::Undefined,
                        vec![Value::Int(7), Value::Int(9)],
                        None,
                    )
                    .unwrap();
                    (core, hook)
                };
                let (mut fast, observed) = make_core(true);
                let (mut slow, reference) = make_core(false);
                let window = fast
                    .public_callback_window(
                        &module,
                        &callee,
                        &Value::Undefined,
                        &[Value::Int(7), Value::Int(9)],
                    )
                    .expect("warm comparison window");
                let plan = super::BinaryComparisons::admit(&fast, window).unwrap();
                assert!(plan.remaining >= 11 && plan.remaining < 30);
                let mut cancelled = false;
                {
                    let mut compare = fast.sort_comparisons(Some(&module), &callee);
                    for i in 0..1051 {
                        if cancel_at == Some(i) {
                            if revoke {
                                authority.invalidate();
                                token.reset();
                            } else {
                                token.cancel();
                            }
                            assert!(token.is_cancelled());
                        }
                        let left = match i {
                            42 => Value::Undefined,
                            123 => Value::Float(Float64::new(f64::NAN)),
                            799 => Value::Int(MAX_SAFE_INTEGER),
                            _ => Value::Int(i - 55),
                        };
                        // Exercise the same admission and sampled exits with
                        // integer pairs, including a promoted difference and
                        // ties. Keep the original mixed Number trace too.
                        let right = if integer_rhs {
                            Value::Int(if i == 799 { -MAX_SAFE_INTEGER } else { 55 - i })
                        } else {
                            Value::Float(Float64::new(if i == 55 { -0.0 } else { i as f64 / 3.0 }))
                        };
                        let actual = compare(&left, &right);
                        let expected = slow.charge_native_hole_read().and_then(|()| {
                            let order =
                                slow.generic_sort_compare(Some(&module), left, right, &callee)?;
                            slow.observe_scoped_callback_result()?;
                            Ok(order)
                        });
                        assert_eq!(actual, expected, "{expression} at {i}");
                        if actual.is_err() {
                            assert_eq!(actual, Err(super::InterpreterError::Cancelled));
                            cancelled = true;
                            break;
                        }
                    }
                }
                assert_eq!(
                    cancelled,
                    cancel_at.is_some(),
                    "{expression} at {cancel_at:?}"
                );
                assert_eq!(fast.instructions_executed, slow.instructions_executed);
                assert_eq!(fast.native_hole_reads.get(), slow.native_hole_reads.get());
                assert_eq!(fast.seed_epoch, slow.seed_epoch);
                assert_eq!(fast.register_dirty_end, slow.register_dirty_end);
                assert_eq!(fast.registers.value, slow.registers.value);
                assert_eq!(fast.register_labels, slow.register_labels);
                assert_eq!(fast.estimated_memory_bytes, slow.estimated_memory_bytes);
                assert_eq!(fast.nondeterminism_trace, slow.nondeterminism_trace);
                assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
                assert_eq!(observed.decision_records(), reference.decision_records());
                if cancel_at.is_none() {
                    assert_eq!(observed.tripwire_stats().unwrap().calls, 1051);
                }
            }
        }
    }

    #[test]
    fn public_callback_comparisons_recheck_samples_and_exact_budget_after_misses() {
        assert_comparison_budget_parity("function diff(a,b) { return b - a; } diff;", false);
        assert_comparison_budget_parity("function diff(a,b) { return a - b; } diff;", false);
        assert_comparison_budget_parity("function diff(a,b) { return b - b; } diff;", false);
    }

    #[test]
    fn public_callback_comparisons_preserve_captured_arithmetic_at_every_exit() {
        assert_comparison_budget_parity("let dir=-1; const diff=(a,b)=>(a-b)*dir; diff;", true);
    }

    fn assert_comparison_budget_parity(source: &str, captured: bool) {
        use crate::baseline_interpreter::{BindingKind, ScopeBinding};
        use crate::ifc_artifacts::Label;

        let module = lower_script(source);
        let comparator = if captured {
            Value::Closure(0)
        } else {
            Value::Function(1)
        };
        for budget in (1..=42).chain([5118, 5119, 5120, 5121, 5122, 20_000]) {
            let make_core = || {
                let mut core = callback_with_capture(&module, Default::default());
                if captured {
                    let cell = ScopeBinding::with_state(BindingKind::Let, Value::Int(-1), true);
                    capture_binding(&mut core, &module, "dir", cell);
                }
                core.config.instruction_budget = budget;
                core.active_inline_callback_context_label = Some(Label::Public);
                let hook = budgeted_hooks();
                core.hook = Some(hook.clone());
                (core, hook)
            };
            let (mut fast, observed) = make_core();
            let (mut ordinary, reference) = make_core();
            {
                let mut compare = fast.sort_comparisons(Some(&module), &comparator);
                for i in 1..=2051 {
                    let left = match i {
                        5 => Value::str("7"),
                        7 => Value::Undefined,
                        11 => Value::Float(Float64::new(-0.0)),
                        13 => Value::Float(Float64::new(f64::NAN)),
                        _ => Value::Int(i % 57),
                    };
                    let right = Value::Int(i % 61);
                    let actual = compare(&left, &right);
                    // Enter the ordinary comparator independently every
                    // time, including admission, conversion and observation.
                    let expected = ordinary.charge_native_hole_read().and_then(|()| {
                        let order = ordinary.generic_sort_compare(
                            Some(&module),
                            left,
                            right,
                            &comparator,
                        )?;
                        ordinary.observe_scoped_callback_result()?;
                        Ok(order)
                    });
                    assert_eq!(actual, expected, "budget={budget} pair={i}");
                    if actual.is_err() {
                        break;
                    }
                }
            }
            assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
            assert_eq!(
                fast.native_hole_reads.get(),
                ordinary.native_hole_reads.get()
            );
            assert_eq!(fast.seed_epoch, ordinary.seed_epoch);
            assert_eq!(fast.register_dirty_end, ordinary.register_dirty_end);
            assert_eq!(fast.registers.value, ordinary.registers.value);
            assert_eq!(fast.register_labels, ordinary.register_labels);
            assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
            assert_eq!(fast.nondeterminism_trace, ordinary.nondeterminism_trace);
            assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
            assert_eq!(observed.decision_records(), reference.decision_records());
            if budget == 20_000 {
                assert_eq!(observed.tripwire_stats().unwrap().calls, 2050);
                let steps = if captured { 6 } else { 4 };
                assert!(fast.tier_i_specialized_instructions_executed >= 2000 * steps);
            }
        }
    }

    #[test]
    fn public_callback_comparisons_reload_cells_and_decline_observable_effects() {
        use crate::baseline_interpreter::{BindingKind, ScopeBinding};
        use crate::ifc_artifacts::Label;
        use std::cmp::Ordering;

        for expression in ["(a-b)*dir", "dir=a", "dir"] {
            let module = lower_script(&format!("let dir=1; const cmp=(a,b)=>({expression}); cmp;"));
            let mut core = callback_with_capture(&module, Default::default());
            core.active_inline_callback_context_label = Some(Label::Public);
            let cell = ScopeBinding::with_state(BindingKind::Let, Value::Int(1), true);
            capture_binding(&mut core, &module, "dir", cell.clone());
            let comparator = Value::Closure(0);
            let args = [Value::Int(5), Value::Int(2)];
            core.invoke_inline_method_call_with_argument_label(
                Some(&module),
                comparator.clone(),
                Value::Undefined,
                args.to_vec(),
                None,
            )
            .unwrap();
            let window = core
                .public_callback_window(&module, &comparator, &Value::Undefined, &args)
                .unwrap();
            assert!(!window.meta.scope_inert_leaf);
            match expression {
                "(a-b)*dir" => {
                    let mut compare = core.sort_comparisons(Some(&module), &comparator);
                    assert_eq!(compare(&args[0], &args[1]), Ok(Ordering::Greater));
                    cell.state_mut().unwrap().value = Value::Int(-1);
                    assert_eq!(compare(&args[0], &args[1]), Ok(Ordering::Less));
                    cell.state_mut().unwrap().label = Label::Secret;
                }
                "dir=a" => cell.state_mut().unwrap().value = Value::Int(0),
                _ => {
                    let object = core.alloc_object_with_prototype(None).unwrap();
                    cell.state_mut().unwrap().value = Value::Object(object);
                }
            }
            let before = cell.snapshot_state().unwrap();
            let steps = core.instructions_executed;
            let epoch = core.seed_epoch;
            assert_eq!(
                core.run_public_callback(
                    &module,
                    &comparator,
                    &args,
                    window,
                    super::CallbackUse::ReadOnlyComparison,
                ),
                None
            );
            assert_eq!(cell.snapshot_state().unwrap(), before);
            assert_eq!(core.instructions_executed, steps);
            assert_eq!(core.seed_epoch, epoch);
        }
    }

    fn capture_binding(
        core: &mut InterpreterCore,
        module: &crate::ir_contract::Ir3Module,
        name: &str,
        cell: crate::baseline_interpreter::ScopeBinding,
    ) {
        use crate::baseline_interpreter::ClosureValue;
        let old_scope = core.scope_chain_memory_bytes();
        let old_closures = core.closures_memory_bytes();
        let old_stack = core.call_stack_memory_bytes();
        // IR3 disambiguates shadowed bindings by origin. Install the same
        // private cell name the lowered callback will actually read.
        let mut keys = module.constant_pool.iter().filter_map(|s| {
            let key = s.as_str()?;
            let (_, source) = crate::ir_contract::parse_capture_cell_name(key)?;
            (source == name).then_some(key)
        });
        let key = keys.next().expect("a lowered capture for this binding");
        assert!(keys.next().is_none(), "ambiguous test binding");
        core.scope_chain
            .current_mut()
            .unwrap()
            .insert_binding(key.to_owned(), cell);
        core.closures.push(ClosureValue {
            function_index: 1,
            captured_env: core.scope_chain.snapshot(),
        });
        core.record_closure_program_provenance(0, module);
        core.apply_scope_closure_call_stack_memory_delta(old_scope, old_closures, old_stack)
            .unwrap();
    }

    #[test]
    fn public_callback_field_reads_leave_cold_shapes_and_indices_unmaterialized() {
        use super::{FastScalar, JsString};
        use crate::ifc_artifacts::Label;

        let module = lower_script("const f=x=>x.id; f;");
        let mut core = callback_with_capture(&module, Default::default());
        let row = core
            .alloc_object_with_properties(&[
                ("id", Value::Int(17)),
                ("name", Value::str("a string in overflow")),
                ("live", Value::Bool(true)),
                ("longerThanTwelveBytes", Value::Int(42)),
            ])
            .unwrap();
        let array = core
            .alloc_array_from_values(&[
                Value::Int(6),
                Value::Object(row),
                Value::str("x"),
                Value::str("side table"),
            ])
            .unwrap();
        core.mutate_heap(|heap| {
            for id in [row, array] {
                let properties = &mut heap[id.0 as usize].properties;
                *properties = properties.clone();
            }
        });
        assert!(core.heap[row.0 as usize].properties.is_shaped());
        assert!(
            core.heap[array.0 as usize]
                .properties
                .get_index_tagged(1)
                .is_some()
        );
        let mut witness = core.nondeterminism_trace.deterministic_witness;
        for (id, name, expected) in [
            (row, "id", Some(Value::Int(17))),
            (row, "live", Some(Value::Bool(true))),
            (row, "longerThanTwelveBytes", Some(Value::Int(42))),
            (row, "absent", None),
            (row, "name", None),
            (array, "0", Some(Value::Int(6))),
            (array, "1", Some(Value::Object(row))),
            (array, "2", None),
            (array, "3", None),
            (array, "01", None),
            (array, "4294967295", None),
        ] {
            let before = witness;
            let actual = core.callback_own_field(
                FastScalar::Object(id),
                &JsString::from(name),
                &mut witness,
            );
            assert_eq!(actual.map(FastScalar::into_value), expected, "{name}");
            if expected.is_none() {
                assert_eq!(witness, before);
            }
            assert!(
                !core.heap[id.0 as usize]
                    .properties
                    .is_materialized_view_cached()
            );
        }
        core.set_own_property_label(row, "id", &Label::Secret)
            .unwrap();
        let before = witness;
        assert!(
            core.callback_own_field(FastScalar::Object(row), &JsString::from("id"), &mut witness,)
                .is_none()
        );
        assert_eq!(witness, before);
    }

    #[test]
    fn public_callback_field_reads_stage_witness_context_and_taint_together() {
        use crate::baseline_interpreter::{BindingKind, RuntimePropertyKey, ScopeBinding};
        use crate::deterministic_replay::WitnessMode;
        use crate::ifc_artifacts::Label;

        let module = lower_script("const target={id:1}; const f=x=>x.id===target.id; f;");
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::BoundaryOnly,
        ] {
            for scoped in [false, true] {
                let make_core = || {
                    let mut core = callback_with_capture(&module, mode);
                    core.active_inline_callback_context_label = scoped.then_some(Label::Public);
                    let left = core
                        .alloc_object_with_properties(&[("id", Value::Int(7))])
                        .unwrap();
                    let right = core
                        .alloc_object_with_properties(&[("id", Value::Int(7))])
                        .unwrap();
                    let binding =
                        ScopeBinding::with_state(BindingKind::Const, Value::Object(right), true);
                    capture_binding(&mut core, &module, "target", binding);
                    (core, left, right)
                };
                let (mut fast, left, right) = make_core();
                let (mut ordinary, other_left, other_right) = make_core();
                assert_eq!((left, right), (other_left, other_right));
                let callee = Value::Closure(0);
                let actual = |vm: &mut InterpreterCore| {
                    vm.invoke_inline_method_call_with_argument_label(
                        Some(&module),
                        callee.clone(),
                        Value::Undefined,
                        vec![Value::Object(left)],
                        None,
                    )
                    .unwrap()
                };
                let reference = |vm: &mut InterpreterCore| {
                    vm.preflight_inline_method_call_with_argument_label(
                        Some(&module),
                        &callee,
                        1,
                        None,
                    )
                    .unwrap();
                    vm.invoke_inline_method_call_with_labels_preflighted(
                        Some(&module),
                        callee.clone(),
                        Value::Undefined,
                        vec![Value::Object(left)],
                        None,
                        None,
                    )
                    .unwrap()
                };
                let attempt = |vm: &mut InterpreterCore| {
                    vm.try_fast_public_callback(
                        &module,
                        &callee,
                        &Value::Undefined,
                        &[Value::Object(left)],
                    )
                };
                // The first call grows both windows. The next is eligible only
                // with room for both property observations and the final Halt.
                assert_eq!(actual(&mut fast), reference(&mut ordinary));
                let cost = fast.instructions_executed;
                assert_eq!(cost, 7 + 2 * u64::from(scoped));
                let witness = fast.nondeterminism_trace.deterministic_witness;
                for remaining in 0..cost {
                    fast.config.instruction_budget = cost + remaining;
                    assert_eq!(attempt(&mut fast), None);
                    assert_eq!(fast.instructions_executed, cost);
                    assert_eq!(fast.nondeterminism_trace.deterministic_witness, witness);
                }
                fast.config.instruction_budget = 2 * cost;
                assert_eq!(attempt(&mut fast), Some(Value::Bool(true)));
                assert_eq!(reference(&mut ordinary), (Value::Bool(true), Label::Public));
                assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
                assert_eq!(
                    fast.nondeterminism_trace.deterministic_witness,
                    ordinary.nondeterminism_trace.deterministic_witness
                );
                assert_eq!(fast.registers.value, ordinary.registers.value);
                assert_eq!(fast.register_labels, ordinary.register_labels);
                assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
                assert_eq!(fast.seed_epoch, ordinary.seed_epoch);

                fast.config.instruction_budget = 1_000;
                // The second read is Secret. The tentative first read must be
                // discarded before the VM performs both real reads.
                let key = RuntimePropertyKey::String("id".into());
                for core in [&mut fast, &mut ordinary] {
                    core.set_own_runtime_property_label(right, &key, &Label::Secret)
                        .unwrap();
                }
                let before = fast.nondeterminism_trace.deterministic_witness;
                assert_eq!(attempt(&mut fast), None);
                assert_eq!(fast.nondeterminism_trace.deterministic_witness, before);
                let result = actual(&mut fast);
                assert_eq!(result, reference(&mut ordinary));
                assert_eq!(result.1, Label::Secret);
                assert_eq!(
                    fast.nondeterminism_trace.deterministic_witness,
                    ordinary.nondeterminism_trace.deterministic_witness
                );
            }
        }
    }

    #[test]
    fn public_callback_cell_update_commits_only_on_a_complete_return() {
        use crate::baseline_interpreter::{BindingKind, ScopeBinding};
        use crate::ifc_artifacts::Label;

        for (src, eligible) in [
            ("let acc=0; const add=x=>{acc+=x;}; add;", true),
            ("let acc=0; const put=x=>{acc=x; return acc;}; put;", false),
        ] {
            let module = lower_script(src);
            let make_core = || {
                let mut core = callback_with_capture(&module, Default::default());
                let cell = ScopeBinding::with_state(BindingKind::Let, Value::Int(0), true);
                capture_binding(&mut core, &module, "acc", cell.clone());
                (core, cell)
            };
            let (mut fast, cell) = make_core();
            let (mut ordinary, other) = make_core();
            let callee = Value::Closure(0);
            let invoke = |vm: &mut InterpreterCore| {
                vm.preflight_inline_method_call_with_argument_label(
                    Some(&module),
                    &callee,
                    1,
                    None,
                )
                .unwrap();
                vm.invoke_inline_method_call_with_labels_preflighted(
                    Some(&module),
                    callee.clone(),
                    Value::Undefined,
                    vec![Value::Int(3)],
                    None,
                    None,
                )
                .unwrap()
            };
            let attempt = |vm: &mut InterpreterCore| {
                vm.try_fast_public_callback(&module, &callee, &Value::Undefined, &[Value::Int(3)])
            };
            assert_eq!(invoke(&mut fast), invoke(&mut ordinary));
            let cost = fast.instructions_executed;
            fast.config.instruction_budget = 2 * cost - 1;
            assert_eq!(attempt(&mut fast), None);
            assert_eq!(cell.state().unwrap().value, Value::Int(3));
            fast.config.instruction_budget = 2 * cost;
            if eligible {
                assert_eq!(attempt(&mut fast), Some(Value::Undefined));
                assert_eq!(invoke(&mut ordinary), (Value::Undefined, Label::Public));
                assert_eq!(cell.state().unwrap().value, Value::Int(6));
            } else {
                assert_eq!(attempt(&mut fast), None);
                assert_eq!(cell.state().unwrap().value, Value::Int(3));
            }
            assert_eq!(
                cell.snapshot_state().unwrap(),
                other.snapshot_state().unwrap()
            );
            assert_eq!(fast.seed_epoch, ordinary.seed_epoch);
            assert_eq!(fast.registers.value, ordinary.registers.value);
            assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
            assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
        }
    }

    #[test]
    fn public_callback_miss_never_partially_commits() {
        use crate::baseline_interpreter::EntryModuleIdentity;
        use crate::ifc_artifacts::Label;
        use std::sync::Arc;

        let module = lower_script("function compute(a, b) { return a * 3 + b; } compute;");
        let plan = Arc::new(CompactTier1Program::compile(&module).unwrap());
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = test_capabilities();
        let mut core = InterpreterCore::new(config, "callback-admission");
        core.top_level_compact_tier1 = Some((EntryModuleIdentity::new(&module, None), plan));
        let callee = Value::Function(1);
        let args = [Value::Int(3), Value::Int(5)];
        // Warm both physical windows on the ordinary path.
        let result = core
            .invoke_inline_method_call_with_argument_label(
                Some(&module),
                callee.clone(),
                Value::Undefined,
                args.to_vec(),
                None,
            )
            .unwrap();
        assert_eq!(result, (Value::Int(14), Label::Public));
        let cost = core.instructions_executed;
        let epoch = core.seed_epoch;
        let original = core.registers.value.clone();
        let invoke = |vm: &mut InterpreterCore, args: &[Value]| {
            vm.try_fast_public_callback(&module, &callee, &Value::Undefined, args)
        };
        core.gc_nested_request = Some(vec![Value::Int(91)]);
        for remaining in 0..cost {
            core.config.instruction_budget = cost + remaining;
            assert_eq!(invoke(&mut core, &args), None);
        }
        core.config.instruction_budget = cost * 2;
        assert_eq!(invoke(&mut core, &[Value::Int(3), Value::str("!")]), None);
        core.active_inline_callback_context_label = Some(Label::Secret);
        assert_eq!(invoke(&mut core, &args), None);
        core.active_inline_callback_context_label = None;
        let token = crate::checkpoint::CancellationToken::new();
        core.config.cancellation_token = Some(token.clone());
        core.config.checkpoint_density = 1;
        assert_eq!(invoke(&mut core, &args), None);
        core.config.checkpoint_density = 1_000;
        token.cancel();
        assert_eq!(invoke(&mut core, &args), None);
        core.config.cancellation_token = None;
        core.set_gc_stress_interval(Some(1));
        assert_eq!(invoke(&mut core, &args), None);
        core.set_gc_stress_interval(None);
        let memory_limit = core.config.max_total_memory_bytes;
        core.config.max_total_memory_bytes = core.estimated_memory_bytes;
        assert_eq!(invoke(&mut core, &args), None);
        core.config.max_total_memory_bytes = memory_limit;
        let max_depth = core.config.max_call_depth;
        core.config.max_call_depth = 1;
        assert_eq!(invoke(&mut core, &args), None);
        core.config.max_call_depth = max_depth;
        assert_eq!(core.instructions_executed, cost);
        assert_eq!(core.seed_epoch, epoch);
        assert_eq!(core.registers.value, original);
        assert_eq!(core.gc_nested_request, Some(vec![Value::Int(91)]));
        assert_eq!(invoke(&mut core, &args), Some(Value::Int(14)));
        assert_eq!(core.instructions_executed, 2 * cost);
        assert!(core.gc_nested_request.is_none());
    }

    #[test]
    fn fast_leaf_sort_preserves_callback_hotness_and_backedge_events() {
        use crate::baseline_interpreter::ClosureValue;
        use crate::hash_tiers::ContentHash;
        use crate::ifc_artifacts::Label;
        use crate::ir_contract::{Ir3FunctionDesc, Ir3Instruction as I, Ir3Module};

        for branch in [
            "plain",
            "jump",
            "jump-if",
            "nullish",
            "untaken",
            "self-loop",
        ] {
            let body = match branch {
                "plain" => vec![],
                "jump" => vec![
                    I::LoadInt { dst: 2, value: 2 },
                    I::LoadInt { dst: 3, value: 1 },
                    I::Sub {
                        dst: 2,
                        lhs: 2,
                        rhs: 3,
                    },
                    I::JumpIf { cond: 2, target: 6 },
                    I::Jump { target: 7 },
                    I::Jump { target: 3 },
                ],
                "jump-if" => vec![
                    I::LoadInt { dst: 2, value: 2 },
                    I::LoadInt { dst: 3, value: 1 },
                    I::Sub {
                        dst: 2,
                        lhs: 2,
                        rhs: 3,
                    },
                    I::JumpIf { cond: 2, target: 3 },
                ],
                "nullish" => vec![
                    I::LoadNull { dst: 2 },
                    I::Jump { target: 5 },
                    I::LoadBool {
                        dst: 2,
                        value: false,
                    },
                    I::Jump { target: 6 },
                    I::JumpIfNullish { cond: 2, target: 3 },
                ],
                "untaken" => vec![
                    I::LoadBool {
                        dst: 2,
                        value: false,
                    },
                    I::JumpIf { cond: 2, target: 1 },
                    I::JumpIfNullish { cond: 2, target: 1 },
                ],
                "self-loop" => vec![
                    I::LoadNull { dst: 2 },
                    I::JumpIfNullish { cond: 2, target: 2 },
                ],
                _ => unreachable!(),
            };
            let mut module = Ir3Module::new(ContentHash::compute(b"sort-jit"), "sort-jit");
            module.instructions.push(I::Halt);
            module.instructions.extend(body);
            module.instructions.extend([
                I::Sub {
                    dst: 2,
                    lhs: 0,
                    rhs: 1,
                },
                I::Return { value: 2 },
            ]);
            module.function_table = vec![
                Ir3FunctionDesc {
                    entry: 0,
                    arity: 0,
                    frame_size: 4,
                    name: Some("main".to_string()),
                    is_generator: false,
                    rest_param_index: None,
                },
                Ir3FunctionDesc {
                    entry: 1,
                    arity: 2,
                    frame_size: 4,
                    name: Some("cmp".to_string()),
                    is_generator: false,
                    rest_param_index: None,
                },
            ];
            for closure in [false, true] {
                for isolated in [false, true] {
                    for mixed_operands in [false, true] {
                        for budget in [70, 1_000] {
                            let make_core = || {
                                let mut config = InterpreterConfig::quickjs_defaults();
                                config.instruction_budget = budget;
                                config.granted_capabilities = test_capabilities();
                                let mut core = InterpreterCore::new(config, "sort-jit");
                                let comparator = if closure {
                                    let previous = core.closures_memory_bytes();
                                    core.closures.push(ClosureValue {
                                        function_index: 1,
                                        captured_env: core.scope_chain.snapshot(),
                                    });
                                    core.record_closure_program_provenance(0, &module);
                                    core.apply_closures_memory_delta(previous).unwrap();
                                    Value::Closure(0)
                                } else {
                                    Value::Function(1)
                                };
                                if isolated {
                                    // Public provenance is admitted by the fast sorter,
                                    // but selects the isolated callback wrapper.
                                    core.replace_pending_hostcall_result_label(Some(Label::Public))
                                        .unwrap();
                                }
                                core.jit_set_hot_threshold(2);
                                core.jit_function_call_counts.insert(1, 1);
                                (core, comparator)
                            };
                            let (mut fast, comparator) = make_core();
                            let (mut canonical, reference_comparator) = make_core();
                            let mut elements: Vec<_> = (1..=16).rev().map(Value::Int).collect();
                            if mixed_operands {
                                // Run fast numeric comparisons both before and after
                                // a comparison needing canonical string conversion.
                                elements[4] = Value::str("12");
                            }
                            let fast_result = fast
                                .try_fast_merge_sort_with_leaf_comparator(
                                    &module,
                                    &comparator,
                                    elements.clone(),
                                    &Label::Public,
                                )
                                .map(|sorted| sorted.expect("eligible scalar comparator"));
                            let reference_result = canonical.merge_sort_with_comparator(
                                &module,
                                &reference_comparator,
                                elements,
                                &Label::Public,
                            );
                            assert_eq!(
                                fast_result, reference_result,
                                "{branch}: closure={closure}, isolated={isolated}, mixed={mixed_operands}, budget={budget}"
                            );
                            assert_eq!(fast.instructions_executed, canonical.instructions_executed);
                            assert_eq!(
                                fast.jit_function_call_counts,
                                canonical.jit_function_call_counts
                            );
                            assert_eq!(fast.jit_get_function_call_count(1), 1);
                            assert_eq!(fast.jit_get_statistics(), canonical.jit_get_statistics());
                            for ip in 0..module.instructions.len() {
                                assert_eq!(
                                    fast.jit_get_loop_iteration_count(ip),
                                    canonical.jit_get_loop_iteration_count(ip),
                                    "{branch}: loop counter at {ip}"
                                );
                            }
                            if matches!(branch, "jump" | "jump-if" | "nullish") {
                                assert!(canonical.jit_loop_iteration_counts.len() > 0);
                            }
                            if branch == "self-loop" {
                                // Canonical backedges are strictly backward: a
                                // taken branch to itself exhausts fuel without
                                // inventing loop hotness.
                                assert!(reference_result.is_err());
                                assert_eq!(canonical.jit_loop_iteration_counts.len(), 0);
                            }
                            assert_eq!(fast.events, canonical.events);
                            assert_eq!(fast.general_event_bytes, canonical.general_event_bytes);
                            assert_eq!(fast.dropped_event_count, canonical.dropped_event_count);
                            assert_eq!(fast.nondeterminism_trace, canonical.nondeterminism_trace);
                            assert_eq!(fast.json_parse_temporary_bytes, 0);
                            assert_eq!(canonical.json_parse_temporary_bytes, 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fast_leaf_sort_comparator_preserves_exact_budget_refusals() {
        use crate::baseline_interpreter::InterpreterError;
        use crate::hash_tiers::ContentHash;
        use crate::ifc_artifacts::Label;
        use crate::ir_contract::{Ir3FunctionDesc, Ir3Instruction, Ir3Module};

        // Two elements require exactly one comparator call. Exercise both
        // trampoline boundaries and the longest admitted bodies directly
        // against the canonical callback path: both public execution tiers
        // otherwise enter the same optimized Array.sort implementation.
        for body_steps in [2usize, 63, 64] {
            let mut module = Ir3Module::new(ContentHash::compute(b"sort-budget"), "sort-budget");
            module.instructions.push(Ir3Instruction::Halt);
            for _ in 2..body_steps {
                module
                    .instructions
                    .push(Ir3Instruction::LoadInt { dst: 2, value: 0 });
            }
            module.instructions.extend([
                Ir3Instruction::Sub {
                    dst: 2,
                    lhs: 0,
                    rhs: 1,
                },
                Ir3Instruction::Return { value: 2 },
            ]);
            module.function_table = vec![
                Ir3FunctionDesc {
                    entry: 0,
                    arity: 0,
                    frame_size: 3,
                    name: Some("main".to_string()),
                    is_generator: false,
                    rest_param_index: None,
                },
                Ir3FunctionDesc {
                    entry: 1,
                    arity: 2,
                    frame_size: 3,
                    name: Some("cmp".to_string()),
                    is_generator: false,
                    rest_param_index: None,
                },
            ];

            let call_ticks = body_steps as u64 + 2;
            for profile in [
                InterpreterConfig::quickjs_defaults(),
                InterpreterConfig::v8_defaults(),
            ] {
                for initial_ticks in [0u64, 17, u64::MAX - 65] {
                    for remaining in [call_ticks - 2, call_ticks - 1, call_ticks, call_ticks + 1] {
                        let budget = initial_ticks.saturating_add(remaining);
                        let make_core = || {
                            let mut config = profile.clone();
                            config.instruction_budget = budget;
                            config.granted_capabilities = test_capabilities();
                            let mut core = InterpreterCore::new(config, "sort-budget");
                            core.instructions_executed = initial_ticks;
                            core
                        };
                        let mut fast = make_core();
                        let mut canonical = make_core();
                        let elements = vec![Value::Int(2), Value::Int(1)];
                        let fast_result = fast
                            .try_fast_merge_sort_with_leaf_comparator(
                                &module,
                                &Value::Function(1),
                                elements.clone(),
                                &Label::Public,
                            )
                            .map(|sorted| sorted.expect("eligible scalar comparator"));
                        let canonical_result = canonical.merge_sort_with_comparator(
                            &module,
                            &Value::Function(1),
                            elements,
                            &Label::Public,
                        );
                        assert_eq!(
                            fast_result, canonical_result,
                            "body={body_steps}, initial={initial_ticks}, budget={budget}"
                        );
                        match fast_result {
                            Ok(sorted) => {
                                assert_eq!(sorted, vec![Value::Int(1), Value::Int(2)]);
                            }
                            Err(error) => assert_eq!(
                                error,
                                InterpreterError::BudgetExhausted {
                                    executed: budget,
                                    budget,
                                }
                            ),
                        }
                        assert_eq!(fast.instructions_executed, canonical.instructions_executed);
                        assert!(fast.instructions_executed <= budget);
                        assert_eq!(fast.json_parse_temporary_bytes, 0);
                        assert_eq!(canonical.json_parse_temporary_bytes, 0);
                    }
                }
            }
        }
    }

    #[test]
    fn fast_property_read_memory_refusal_preserves_tier_r_witness() {
        use crate::baseline_interpreter::InterpreterError;
        use crate::ir_contract::Ir3Instruction;

        // A refused fast read is retried at the same IP by Tier R. Exercise
        // both an empty quantum and a quantum with an already committed read,
        // with cold and populated ICs, so only the refused read is discarded.
        for kind in [
            "own",
            "index",
            "prototype",
            "global",
            "string-index",
            "char-at",
            "relative-at",
        ] {
            for cached in [false, true] {
                for committed_prefix in [false, true] {
                    let mut module = lower_script("0;");
                    module.function_table.clear();
                    module.constant_pool = vec!["payload".into()];
                    module.instructions.clear();
                    if committed_prefix {
                        module.instructions.push(Ir3Instruction::GetProperty {
                            obj: 4,
                            key: 5,
                            dst: 3,
                        });
                    }
                    module.instructions.push(if kind == "global" {
                        Ir3Instruction::LoadName {
                            dst: 0,
                            name_pool_index: 0,
                            allow_missing: false,
                        }
                    } else if matches!(kind, "char-at" | "relative-at") {
                        Ir3Instruction::CallMethod {
                            receiver: 1,
                            callee: 6,
                            args: crate::ir_contract::RegRange { start: 2, count: 1 },
                            dst: 0,
                        }
                    } else {
                        Ir3Instruction::GetProperty {
                            obj: 1,
                            key: 2,
                            dst: 0,
                        }
                    });
                    module.instructions.push(Ir3Instruction::Jump { target: 0 });
                    let program = CompactTier1Program::compile(&module).expect("read loop plan");
                    let quantum = program.fast_loop_quantum_at(0).expect("read loop quantum");
                    let payload = if matches!(kind, "string-index" | "char-at" | "relative-at") {
                        Value::Str(super::JsString::from_code_units(&[0xd83d]))
                    } else {
                        Value::str("payload".repeat(512))
                    };
                    let make_core = || {
                        let mut config = InterpreterConfig::quickjs_defaults();
                        config.instruction_budget = 100_000;
                        config.granted_capabilities = test_capabilities();
                        let mut core = InterpreterCore::new(config, "read-refusal");
                        let receiver = match kind {
                            "global" => {
                                core.inject_runtime_globals().expect("runtime globals");
                                let global =
                                    core.name_resolving_global_object().expect("global object");
                                core.set_object_property(
                                    global,
                                    "payload".to_string(),
                                    payload.clone(),
                                )
                                .expect("global payload");
                                Value::Object(global)
                            }
                            "string-index" | "char-at" | "relative-at" => Value::str("😀"),
                            "index" => Value::Object(
                                core.alloc_array_from_values(std::slice::from_ref(&payload))
                                    .expect("array payload"),
                            ),
                            _ => {
                                let object = core
                                    .alloc_object_with_properties(&[("payload", payload.clone())])
                                    .expect("object payload");
                                if kind == "prototype" {
                                    Value::Object(
                                        core.alloc_object_with_prototype(Some(object))
                                            .expect("inheriting receiver"),
                                    )
                                } else {
                                    Value::Object(object)
                                }
                            }
                        };
                        core.set_reg(1, receiver);
                        core.set_reg(
                            2,
                            match kind {
                                "index" | "string-index" | "char-at" => Value::Int(0),
                                "relative-at" => Value::Int(-2),
                                _ => Value::str("payload"),
                            },
                        );
                        if matches!(kind, "char-at" | "relative-at") {
                            use crate::baseline_interpreter::BuiltinFunction;
                            let method = if kind == "relative-at" {
                                BuiltinFunction::string_at()
                            } else {
                                BuiltinFunction::string_char_at()
                            };
                            core.set_reg(6, Value::BuiltinFunction(method));
                        }
                        let prefix = core
                            .alloc_object_with_properties(&[("value", Value::Int(7))])
                            .expect("committed-prefix object");
                        core.set_reg(4, Value::Object(prefix));
                        core.set_reg(5, Value::str("value"));
                        core.sync_estimated_memory_bytes()
                            .expect("fixture accounting");
                        if cached {
                            core.config.instruction_budget = core
                                .instructions_executed
                                .saturating_add(u64::from(quantum.max_iter_cost));
                            assert!(core.execute_hoisted_fast_tarjan_quantum(
                                &module, &program, quantum, &mut None,
                            ));
                            assert_eq!(core.ip, 0, "warm exactly one loop iteration");
                            assert_eq!(core.registers.value[0], payload);
                            core.set_reg(0, Value::Undefined);
                            core.config.instruction_budget = 100_000;
                        }
                        core.config.max_total_memory_bytes = core
                            .estimated_memory_bytes()
                            .saturating_add(InterpreterCore::estimate_value_bytes(&payload))
                            .saturating_sub(1);
                        core
                    };
                    let mut fast = make_core();
                    let mut reference = make_core();
                    assert_eq!(
                        fast.execute_hoisted_fast_tarjan_quantum(
                            &module, &program, quantum, &mut None,
                        ),
                        committed_prefix,
                        "{kind}, cached={cached}, prefix={committed_prefix}"
                    );
                    let actual = fast
                        .run_loop_labeled(&module)
                        .expect_err("fast fallback OOM");
                    let expected = reference.run_loop_labeled(&module).expect_err("Tier-R OOM");
                    assert!(matches!(
                        expected,
                        InterpreterError::MemoryBudgetExceeded { .. }
                    ));
                    assert_eq!(
                        actual, expected,
                        "{kind}, cached={cached}, prefix={committed_prefix}"
                    );
                    assert_eq!(fast.ip, reference.ip);
                    assert_eq!(fast.instructions_executed, reference.instructions_executed);
                    assert_eq!(fast.registers.value, reference.registers.value);
                    assert_eq!(fast.register_labels, reference.register_labels);
                    assert_eq!(fast.seed_epoch, reference.seed_epoch);
                    assert_eq!(
                        fast.estimated_memory_bytes(),
                        reference.estimated_memory_bytes()
                    );
                    assert_eq!(
                        fast.nondeterminism_trace, reference.nondeterminism_trace,
                        "a refused read must be witnessed only by Tier R: {kind}, cached={cached}, prefix={committed_prefix}"
                    );
                }
            }
        }
    }

    #[test]
    fn integer_loop_compiled_quantum_commits_exactly_the_admitted_prefix() {
        assert_integer_loop_prefix(None);
    }

    #[test]
    fn public_callback_register_loop_matches_tier_r_and_rejects_observations() {
        use super::Label;

        assert_integer_loop_prefix(Some(Label::Public));
        for call in ["sum.apply(null,[1000])", "Reflect.apply(sum,null,[1000])"] {
            assert_fast_matches_tier_r(
                &format!("function sum(n){{let s=1;for(let i=0;i<n;++i)s+=i;return s;}} {call};"),
                Value::Int(499501),
                100_000,
            );
        }
        let module = lower_script(
            "function read(n,o){let s=0;for(let i=0;i<n;++i)s+=o.x;return s;}
             read.apply(null,[256,{x:2}]);",
        );
        let program = CompactTier1Program::compile(&module).expect("property loop");
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "read");
        core.active_inline_callback_context_label = Some(Label::Public);
        let mut observed = false;
        for ip in 0..module.instructions.len() {
            if let Some(q) = program.fast_loop_quantum_at(ip) {
                observed = true;
                assert!(!core.public_callback_register_loop(&program, q));
            }
        }
        assert!(observed);
        assert_fast_matches_tier_r(
            "function read(n,o){let s=0;for(let i=0;i<n;++i)s+=o.x;return s;}
             read.apply(null,[256,{x:2}]);",
            Value::Int(512),
            100_000,
        );
    }

    fn assert_integer_loop_prefix(inline_context: Option<super::Label>) {
        use crate::baseline_interpreter::{InterpreterError, integer_loop};
        use crate::checkpoint::{CancellationToken, CheckpointGuard, DensityConfig, LoopSite};

        let module = lower_script("let s=4; for(let i=1;i<20000;++i) s=(s+i*i)%777037; s;");
        let program = CompactTier1Program::compile(&module).unwrap();
        let at_header = || {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            cfg.instruction_budget = 300;
            cfg.checkpoint_density = 37;
            let mut core = InterpreterCore::new(cfg, "integer-loop");
            core.prepare_execution(&module).unwrap();
            loop {
                assert!(matches!(
                    core.run_loop_labeled_with_compact_tier1(&module, None),
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
                if program.fast_loop_quantum_at(core.ip).is_some() {
                    break;
                }
                assert!(core.config.instruction_budget < 340);
                core.config.instruction_budget = core.instructions_executed + 1;
            }
            core
        };
        let mut fast = at_header();
        let mut reference = at_header();
        let start = fast.instructions_executed;
        let header = fast.ip;
        let quantum = program.fast_loop_quantum_at(header).unwrap();
        if inline_context.is_some() {
            fast.active_inline_callback_context_label = Some(super::Label::Secret);
            assert!(!fast.public_callback_register_loop(&program, quantum));
            fast.active_inline_callback_context_label = inline_context.clone();
            reference.active_inline_callback_context_label = inline_context.clone();
            assert!(fast.public_callback_register_loop(&program, quantum));
        }
        let width = quantum.scc_contiguous_len as usize;
        let body = quantum.scc_lo as usize;
        // The for loop jumps to its condition before the first update.
        // Every taken branch jumps back to the start of the arithmetic.
        assert_eq!(header, body + width - 2);
        let trips = 137;
        let mut snapshot = fast.registers.value.clone();
        let ops = &program.fast_ops_slice()[body..body + width];
        let batch = integer_loop::attempt(
            &mut snapshot[fast.register_base..],
            ops,
            integer_loop::Entry { body, header },
            trips,
            37 - start % 37,
            37,
            || false,
        )
        .expect("actual lowered loop admits a batch");
        assert_eq!(batch.iterations, trips);
        assert!(!batch.exited);
        let ticks = trips * width as u64;
        let token = CancellationToken::new();
        let mut guard = Some(CheckpointGuard::new(
            LoopSite::BytecodeDispatch,
            "integer-loop",
            "integer-loop",
            DensityConfig {
                max_iterations: 37,
                max_total_iterations: 500_000,
            },
            token,
        ));
        fast.config.instruction_budget = start + trips * u64::from(quantum.max_iter_cost);
        integer_loop::PUBLISHED_ITERATIONS.set(0);
        assert!(fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut guard));
        assert_eq!(integer_loop::PUBLISHED_ITERATIONS.get(), trips);
        let guard = guard.unwrap();
        assert_eq!(guard.total_iterations(), ticks);
        assert_eq!(guard.virtual_time(), ticks);
        assert_eq!(fast.instructions_executed, start + ticks);
        assert_eq!(fast.ip, header);
        assert_eq!(fast.active_inline_callback_context_label, inline_context);
        reference.config.instruction_budget = start + ticks;
        assert!(matches!(
            reference.run_loop_labeled_with_compact_tier1(&module, None),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(reference.ip, header);
        assert_eq!(snapshot, reference.registers.value);
        assert_eq!(fast.registers.value, reference.registers.value);
        assert_eq!(fast.register_labels, reference.register_labels);
        assert_eq!(fast.register_dirty_end, reference.register_dirty_end);
        assert_eq!(fast.seed_epoch, reference.seed_epoch);
        assert_eq!(
            fast.estimated_memory_bytes,
            reference.estimated_memory_bytes
        );
        assert_eq!(fast.nondeterminism_trace, reference.nondeterminism_trace);
        assert_eq!(fast.events, reference.events);
        assert_eq!(
            fast.jit_loop_iteration_counts.get(body + width - 1),
            reference.jit_loop_iteration_counts.get(body + width - 1)
        );
    }

    #[test]
    fn fast_tarjan_branch_mixed_paths_publish_the_real_compiled_registers() {
        let module =
            lower_script("let s=4; for(let i=0;i<2000;++i){if ((i&1)===0) s+=i; else s-=i;} s;");
        let program = CompactTier1Program::compile(&module).unwrap();
        let at_header = || {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            let mut core = InterpreterCore::new(cfg, "branch-prefix");
            core.prepare_execution(&module).unwrap();
            for budget in 300..340 {
                core.config.instruction_budget = budget;
                assert!(matches!(
                    core.run_loop_labeled_with_compact_tier1(&module, None),
                    Err(super::InterpreterError::BudgetExhausted { .. })
                ));
                if program.fast_loop_quantum_at(core.ip).is_some() {
                    break;
                }
            }
            core
        };
        let mut fast = at_header();
        let mut reference = at_header();
        let quantum = program.fast_loop_quantum_at(fast.ip).unwrap();
        let lo = quantum.scc_lo as usize;
        let end = lo + quantum.scc_contiguous_len as usize;
        assert_eq!(fast.ip + 2, end);
        let trips = 103;
        let mut snapshot = fast.registers.value.clone();
        let batch = super::branch_loop::attempt(
            &mut snapshot[fast.register_base..],
            &program.fast_ops_slice()[lo..end],
            lo,
            trips,
            13,
            37,
            || false,
        )
        .expect("admit the lowered conditional");
        assert_eq!(batch.iterations, trips);
        let mut periodic = fast.registers.value.clone();
        let folded = super::branch_loop::attempt(
            &mut periodic[fast.register_base..],
            &program.fast_ops_slice()[lo..end],
            lo,
            trips,
            u64::MAX,
            0,
            || false,
        )
        .expect("admit the same conditional without a short poll interval");
        assert_eq!(folded.reduced, trips - 1);
        assert_eq!(folded.ticks, batch.ticks);
        assert_eq!(folded.writes, batch.writes);
        assert_eq!(periodic, snapshot);
        reference.config.instruction_budget = reference.instructions_executed + batch.ticks;
        fast.config.instruction_budget =
            fast.instructions_executed + trips * u64::from(quantum.max_iter_cost);
        assert!(fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut None));
        assert!(matches!(
            reference.run_loop_labeled_with_compact_tier1(&module, None),
            Err(super::InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(snapshot, reference.registers.value);
        assert_eq!(fast.registers.value, reference.registers.value);
        assert_eq!(fast.ip, reference.ip);
        assert_eq!(fast.seed_epoch, reference.seed_epoch);
        assert_eq!(fast.instructions_executed, reference.instructions_executed);
        assert_eq!(
            fast.jit_loop_iteration_counts.get(end - 1),
            reference.jit_loop_iteration_counts.get(end - 1)
        );
        assert_eq!(fast.events, reference.events);
    }

    #[test]
    fn integer_loop_partial_budgets_and_promotions_match_scalar_execution() {
        for source in [
            "function f(x){return x+1;}function g(x){return 2*x;}var i=0,s=0;
             while(i<300){s=s+f(i);if(i===100)f=g;i=i+1;}s;",
            "function make(d){return function(x){d=d+1;return x+d;};}
             var f=make(2),i=0,s=0;while(i<300){s=s+f(i);i=i+1;}s;",
            "function f(x){return x+1;}var i=0,s=0;
             while(i<300){s=s+f(i);i=i+1;}s;",
            "var i=0,s=0;while(i<5031){s=s+i;i=i+1;}s;",
            "var s=0;for(var i=0;i<5041;i++)s+=i;s;",
            "var i=0,s=0.25;while(i<300){s=s+i*0.5/2.0;s=s*1.0-0.125;i=i+1;}s;",
            "var s=9007199254740899,i=0;while(i<300){s=s+i;i=i+1;}s;",
            "var i=0,s=0;while(i<300){s=(i-300)*0;i=i+1;}Object.is(s,-0);",
            "var i=0,s=0;while(i<300){s=s+i;i=i+1;i=i+1;}s;",
            "var i=0,s=0;while(i<300){s=s+i;if(i===150)Object.defineProperty(globalThis,'s',{writable:false});i=i+1;}s;",
            "let s=4; for(let i=0;i<5011;++i){if(i%3===0) s+=7; else s+=2;} s;",
            "let s=4; for(let i=5091;i>0;--i){if(2<i%5) s-=i; else s++;} s;",
            "let s=4; for(let i=0;i<5011;++i){if((i&5)===4) s+=i;} s;",
            "let s=3; for(let i=0;i<5011;++i) s=((s+i)^57)&65535; s;",
            "let s=9; for(let i=5047;i>0;--i) s=(((s-i)|99)&65535)^-3; s;",
            "let n=5; for(let i=5000;i>=0;--i) n+=i*3; n;",
            "let n=7; for(let i=0;i<5021;++i) n=(n*83+i)%777037; n;",
            "let n=9007199254740899; for(let i=2;i<800;++i) n+=i; n;",
            "let n=1; for(let i=384;i>=-10;--i) n=((i-1)*0)%8; Object.is(n,-0);",
            "let n=3; for(let i=0;i<501;++i) {if ((i&1)===0) n+=i; else n-=i;} n;",
            "let n=2; for(let i=525;i>0;--i){if((i&3)===0||i>412)n++;if(i>44&&i<=90)n+=i;} n;",
            "let n=9007199254740220; for(let i=0;i<517;++i) {if (i>=60) n+=i;} n;",
            "let n=3; for(let i=0;i<400;++i){if (i===275) n='a'; else n+=1;} n;",
            "let n=0; for(let i=0;i<380;++i){if(i===350)n=-3*0;else if(i<350)n=i;} Object.is(n,-0);",
            "let a={0:1,1:2,2:3,z:'ok'},n=0;for(let i=0;i<200;++i){let k=i%3;a[k]=i;n+=a[k];}n;",
            "let a={5:1,50000:2};for(let i=0;i<200;++i){let k=(i&1)?5:50000;a[k]=i;}a[5]+a[50000];",
        ] {
            let module = lower_script(source);
            let program = CompactTier1Program::compile(&module).unwrap();
            for budget in (316..331).chain([4096, 20_001, 100_000]) {
                let run = |plan| {
                    let mut cfg = InterpreterConfig::quickjs_defaults();
                    cfg.instruction_budget = budget;
                    cfg.granted_capabilities = test_capabilities();
                    let mut core = InterpreterCore::new(cfg, "integer-parity");
                    core.jit_hot_threshold = 64;
                    let result = core
                        .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                        .map(|out| out.value);
                    (core, result)
                };
                let (fast, actual) = run(Some(&program));
                let (scalar, expected) = run(None);
                assert_eq!(actual, expected, "{source} at {budget}");
                if budget == 100_000 {
                    assert!(actual.is_ok(), "{source}");
                }
                assert_eq!(fast.ip, scalar.ip);
                assert_eq!(fast.instructions_executed, scalar.instructions_executed);
                assert_eq!(fast.registers.value, scalar.registers.value);
                assert_eq!(fast.register_labels, scalar.register_labels);
                assert_eq!(fast.register_dirty_end, scalar.register_dirty_end);
                assert_eq!(fast.seed_epoch, scalar.seed_epoch);
                assert_eq!(fast.estimated_memory_bytes, scalar.estimated_memory_bytes);
                assert_eq!(fast.nondeterminism_trace, scalar.nondeterminism_trace);
                assert_eq!(fast.events, scalar.events);
                for ip in 0..module.instructions.len() {
                    assert_eq!(
                        fast.jit_loop_iteration_counts.get(ip),
                        scalar.jit_loop_iteration_counts.get(ip)
                    );
                }
            }
        }
    }

    #[test]
    fn fast_tarjan_bitwise_numbers_match_to_int32_across_binary64_exponents() {
        use super::{TaggedVal, bitwise_operand, tagged_bitwise_operand};
        for exponent in 0..=0x7ffu64 {
            for mantissa in [0, 1, 0x5_5555_5555_5555, (1 << 52) - 1] {
                for sign in [0, 1 << 63] {
                    let bits = sign | (exponent << 52) | mantissa;
                    let x = f64::from_bits(bits);
                    let expected = Some(InterpreterCore::js_to_int32(x));
                    assert_eq!(
                        bitwise_operand(&Value::Float(Float64::new(x))),
                        expected,
                        "{bits:x}"
                    );
                    assert_eq!(
                        tagged_bitwise_operand(TaggedVal::from_f64(x)),
                        expected,
                        "{bits:x}"
                    );
                }
            }
        }
        assert_eq!(bitwise_operand(&Value::Int(i64::MAX)), Some(-1));
        assert_eq!(bitwise_operand(&Value::str("7")), None);
        assert_eq!(bitwise_operand(&Value::Bool(true)), None);
        assert_eq!(tagged_bitwise_operand(TaggedVal::UNDEFINED), None);
        assert_eq!(tagged_bitwise_operand(TaggedVal::from_bool(true)), None);
    }

    #[test]
    fn fast_tarjan_bitwise_numbers_keep_operand_order_shift_masking_and_aliases() {
        for (expr, expected) in [
            ("(i+0.125)|0", 1023),
            ("(i/3.5)^(c+0.5)", 3),
            ("~(i/3.5)", -293),
            ("(i*1.5)&(c-1)", 1078),
            ("(i+2.5)<<(i/3)", -2145386496),
            ("(-i+0.75)>>(i/3)", -1),
            ("(-i+0.75)>>>2.5", 1073741568),
            ("((i+0.5)*4398046511103) | 1", -1023),
            ("((i+0.5)*1e19) ^ (i/7.25)", 1526726797),
            ("(i/0) | 1", 1),
            ("c | (c + 1.25)", -1),
        ] {
            assert_fast_matches_tier_r(
                &format!("var i=0,c=1;while(i<1024){{c={expr};i=i+1;}}c;"),
                Value::Int(expected),
                100_000,
            );
        }
        assert_fast_matches_tier_r(
            "function word(x){return (x<<3.5)^x;}
             var i=0,c=1;while(i<1024){c=word(i/7.5);i++;}c;",
            Value::Int(1224),
            100_000,
        );
        assert_fast_matches_tier_r(
            "var n=0,v={valueOf(){n++; return -1.5;}};
             for(var i=0;i<32;i++){n+=v^i;}n;",
            Value::Int(-528),
            100_000,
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
    fn fast_tarjan_indexed_data_stores_respect_prototypes_and_descriptors() {
        for (src, expected) in [
            (
                "let o={0:1,1:2,2:3,3:4,x:7},s=0;
                 for(let i=0;i<200;i++){let k=i&3; o[k]=i; s+=o[k];} s+o.x;",
                19_907,
            ),
            (
                "let o=Object.seal({5:0,50000:1}),s=0;
                 for(let i=0;i<200;i++){let k=(i&1)?5:50000; o[k]=i; s+=o[k];} s;",
                19_900,
            ),
            (
                "let o={0:1,1:2};Object.defineProperty(o,'1',{writable:false});
                 for(let i=0;i<200;i++){let k=i&1; o[k]=i;} o[0]+o[1];",
                200,
            ),
            (
                "let s=0; let o=Object.create({set 1(v){s+=v;}});o[0]=1;
                 for(let i=0;i<200;i++){let k=i&1; o[k]=i;} s+o[0];",
                10_198,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(expected), 100_000);
        }
    }

    #[test]
    fn fast_tarjan_literal_cache_misses_leave_no_partial_fields_or_charges() {
        use super::{FastOp, FastOpcode, IpIcSlot, ObjectId, TaggedVal};
        use crate::baseline_interpreter::dense_elems::SHAPE_FLAG_DEFAULT_DATA;
        use std::sync::Arc;

        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "literal");
        let empty = core.shape_table.empty_plain_shape_id();
        let sentinel = core.heap.value.len();
        core.heap.value.push_plain_empty(None, None, false, empty);
        let index = core.heap.value.len();
        let oid = ObjectId(u32::try_from(index).unwrap());
        let before = core.heap.value.estimated_bytes();
        let mut shape = empty;
        let mut caches = Vec::new();
        let mut ops = Vec::new();
        core.registers.value = vec![Value::Undefined, Value::Object(ObjectId(sentinel as u32))];
        for (i, key) in ["x", "y", "z"].into_iter().enumerate() {
            let (to, _, slot) = core
                .shape_table
                .transition_add_property(shape, key, SHAPE_FLAG_DEFAULT_DATA)
                .unwrap();
            caches.push(IpIcSlot::CreateProp {
                from_shape_id: shape,
                key: Arc::new(key.to_owned()),
                entry_base_bytes: 8,
                to_shape_id: to,
                to_slot: slot,
            });
            shape = to;
            let key_reg = 1 + 2 * i as u32;
            ops.push(
                FastOp::with_binary(FastOpcode::CreateDataProperty, 0, key_reg, key_reg + 1)
                    .unwrap(),
            );
            core.registers
                .value
                .extend([Value::str(key), Value::Int(i as i64)]);
        }
        let attempt = |core: &mut InterpreterCore, end, ops: &[FastOp], caches: &[IpIcSlot]| {
            core.push_cached_literal(oid, empty, 0, 1..end, ops, caches)
        };
        let end = core.registers.value.len();
        for i in 0..ops.len() {
            let key_reg = 2 + i * 2;
            let key = std::mem::replace(&mut core.registers.value[key_reg], Value::str("changed"));
            assert_eq!(attempt(&mut core, end, &ops, &caches), None);
            core.registers.value[key_reg] = key;
            core.registers.value[key_reg + 1] = Value::str("too long to inline");
            assert_eq!(attempt(&mut core, end, &ops, &caches), None);
            core.registers.value[key_reg + 1] = Value::Int(i as i64);
            let mut self_ref = ops.clone();
            self_ref[i].rhs = 0;
            assert_eq!(attempt(&mut core, end, &self_ref, &caches), None);
            self_ref[i] = ops[i];
            self_ref[i].lhs = 0;
            core.registers.value[1] = core.registers.value[key_reg].clone();
            assert_eq!(attempt(&mut core, end, &self_ref, &caches), None);
            core.registers.value[1] = Value::Object(ObjectId(sentinel as u32));
            assert_eq!(core.heap.value.estimated_bytes(), before);
            assert_eq!(core.heap.value.len(), index);
            let (id, object) = core.heap.value.get_with_shape(sentinel).unwrap();
            assert_eq!(id, empty);
            assert!(object.properties.is_plain_empty());
        }
        assert_eq!(attempt(&mut core, end - 1, &ops, &caches), None);
        let mut invalid = ops.clone();
        invalid[2].dst = 1;
        assert_eq!(attempt(&mut core, end, &invalid, &caches), None);
        invalid[2].opcode = FastOpcode::Jump;
        invalid[2].dst = 0;
        assert_eq!(attempt(&mut core, end, &invalid, &caches), None);
        caches.swap(0, 1);
        assert_eq!(attempt(&mut core, end, &ops, &caches), None);
        caches.swap(0, 1);
        let added = std::mem::size_of::<[TaggedVal; 3]>() as u64;
        assert_eq!(core.heap.value.len(), index);
        assert_eq!(core.heap.value.estimated_bytes(), before);
        assert_eq!(attempt(&mut core, end, &ops, &caches), Some(added));
        assert_eq!(attempt(&mut core, end, &ops, &caches), None);
        assert_eq!(core.heap.value.len(), index + 1);
        assert_eq!(
            core.heap.value.estimated_bytes(),
            before + super::MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES + added
        );
        let (id, object) = core.heap.value.get_with_shape(index).unwrap();
        assert_eq!(id, shape);
        assert_eq!(object.properties.get("x"), Some(&Value::Int(0)));
        assert_eq!(object.properties.get("y"), Some(&Value::Int(1)));
        assert_eq!(object.properties.get("z"), Some(&Value::Int(2)));
    }

    #[test]
    fn fast_tarjan_literal_budget_matches_across_the_inline_tag_boundary() {
        for fields in [
            "a:i,b:i+1",
            "a:i,b:i+1,c:'x'",
            "a:i,b:i+1,c:'x',d:true",
            "a:i,b:i+1,c:'x',d:true,e:null,f:1.75,g:i+2,h:i",
        ] {
            let source =
                format!("var n=0,i=0;while(i<157){{var o={{{fields}}};n+=o.a+o.b;i++;}}n;");
            assert_quantum_budgets(&source, 157 * 157);
        }
    }

    #[test]
    fn fast_tarjan_literal_partial_execution_keeps_heap_hooks_and_witness() {
        assert_quantum_budgets(
            "var n=0,i=0; while(i<132) {
                var k=i===75?'overflow':'ok';
                var o={x:i,y:i+2,z:k}; n+=o.x+o.y+o.z.length; i++;
            } n;",
            132 * 135 + 6,
        );
    }

    fn assert_quantum_budgets(source: &str, answer: i64) {
        // Sweep through a warmed iteration, then let the loop finish.
        let module = lower_script(source);
        let program = CompactTier1Program::compile(&module).unwrap();
        for budget in (1540..1588).chain([100_000]) {
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                config.instruction_budget = budget;
                let mut core = InterpreterCore::new(config, "quantum-prefix");
                core.jit_hot_threshold = 16;
                let hook = budgeted_hooks();
                core.hook = Some(hook.clone());
                let result = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .map(|result| result.value);
                (core, hook, result)
            };
            let (fast, observed, actual) = run(Some(&program));
            let (ordinary, reference, expected) = run(None);
            assert_eq!(actual, expected, "budget {budget}");
            if budget == 100_000 {
                assert_eq!(actual, Ok(Value::Int(answer)));
            } else {
                assert!(matches!(
                    actual,
                    Err(super::InterpreterError::BudgetExhausted { .. })
                ));
            }
            assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
            assert_eq!(fast.ip, ordinary.ip);
            assert_eq!(fast.registers.value, ordinary.registers.value);
            assert_eq!(fast.register_labels, ordinary.register_labels);
            assert_eq!(fast.register_dirty_end, ordinary.register_dirty_end);
            assert!(fast.heap.value == ordinary.heap.value, "heap at {budget}");
            let handlers = |core: &InterpreterCore| {
                core.catch_frames
                    .iter()
                    .map(|f| {
                        (
                            f.catch_target,
                            f.finally_target,
                            f.call_depth,
                            f.finally_frame_depth,
                        )
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(handlers(&fast), handlers(&ordinary), "handlers at {budget}");
            assert_eq!(fast.finally_frames.len(), ordinary.finally_frames.len());
            assert_eq!(
                fast.pending_hostcall_result_label,
                ordinary.pending_hostcall_result_label
            );
            assert_eq!(
                fast.active_inline_callback_context_label,
                ordinary.active_inline_callback_context_label
            );
            assert_eq!(
                fast.heap.value.estimated_bytes(),
                ordinary.heap.value.estimated_bytes()
            );
            assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
            assert_eq!(fast.seed_epoch, ordinary.seed_epoch);
            assert_eq!(
                fast.gc_get_remembered_set(),
                ordinary.gc_get_remembered_set()
            );
            assert_eq!(fast.nondeterminism_trace, ordinary.nondeterminism_trace);
            assert_eq!(fast.events, ordinary.events);
            assert_eq!(observed.tripwire_stats(), reference.tripwire_stats());
            assert_eq!(observed.decision_records(), reference.decision_records());
        }
    }

    #[test]
    fn compact_ascii_add_chain_stops_at_observable_or_unrepresentable_operands() {
        use super::{FastOp, FastOpcode, compact_ascii_add_chain};
        let add = |dst, lhs, rhs| FastOp::with_binary(FastOpcode::Add, dst, lhs, rhs).unwrap();
        let regs = [
            Value::Int(-12),
            Value::Str("x".into()),
            Value::Str("!".into()),
            Value::Int(7),
            Value::Str("é".into()),
            Value::Null,
            Value::Str("a".repeat(61).into()),
        ];
        let first = add(0, 1, 0);
        let second = add(0, 0, 2);
        let third = add(0, 0, 3);
        let run = |ops: &[FastOp], limit| {
            compact_ascii_add_chain(&regs, ops, limit, |_| None).map(|join| (join.text, join.count))
        };
        let prefix = Some(("x-12!".into(), 2));
        assert_eq!(run(&[first, second, third], 6), Some(("x-12!7".into(), 3)));
        assert_eq!(run(&[first, second, third], 5), prefix);
        assert_eq!(run(&[first, second, third], 4), None);
        assert_eq!(run(&[add(0, 0, 1), third], 5), Some(("-12x7".into(), 2)));
        assert_eq!(run(&[add(0, 0, 3), second], 64), None);
        assert_eq!(run(&[add(0, 4, 1), second], 64), None);
        for stop in [
            add(0, 0, 0), // the next operand reads the newly written temporary
            add(1, 0, 3), // different output register
            add(0, 1, 3), // overwritten value isn't the left operand
            add(0, 0, 4), // UTF-16 text
            add(0, 0, 5), // needs conversion
            add(0, 0, 6), // stack buffer full
            add(0, 0, 7), // outside this frame
            FastOp::BASELINE,
        ] {
            assert_eq!(run(&[first, second, stop, third], 128), prefix);
            assert_eq!(run(&[first, stop, third], 128), None);
        }
    }

    #[test]
    fn compact_ascii_add_chain_commits_only_consumed_name_reads() {
        use super::{FastOp, FastOpcode as Op, PropertyWitnessWords, compact_ascii_add_chain};
        let regs = [
            Value::Int(-12),
            Value::Str("x".into()),
            Value::Str("!".into()),
            Value::Int(7),
            Value::Int(0),
        ];
        let add = |rhs| FastOp::with_binary(Op::Add, 0, 0, rhs).unwrap();
        let load = |dst| FastOp::new(Op::LoadName, 0, dst, 0, 0, 0);
        let first = FastOp::with_binary(Op::Add, 0, 1, 0).unwrap();
        let rem = FastOp::with_binary(Op::Mod, 2, 2, 3).unwrap();
        let ops = [first, add(2), load(2), add(2), add(2), load(2), rem, add(2)];
        let w = PropertyWitnessWords::for_string_at_depth("v", super::ObjectId(2), 0);
        let run = |ops: &[FastOp], limit, last: Option<i64>| {
            compact_ascii_add_chain(&regs, ops, limit, |offset| match offset {
                2 => Some((13, &w)),
                5 => last.map(|v| (v, &w)),
                _ => None,
            })
            .map(|j| {
                (
                    j.text,
                    j.count,
                    j.temporary,
                    j.reads.iter().flatten().count(),
                )
            })
        };
        assert_eq!(
            run(&ops, 10, Some(15)),
            Some(("x-12!13131".into(), 8, Some((2, 1)), 2))
        );
        let before_mod = Some(("x-12!1313".into(), 5, Some((2, 13)), 1));
        assert_eq!(run(&ops, 9, Some(15)), before_mod);
        assert_eq!(run(&ops, 64, None), before_mod);
        assert_eq!(run(&ops, 64, Some(-14)), before_mod); // -0
        assert_eq!(run(&ops[..7], 64, Some(15)), before_mod);
        let mut zero = ops;
        zero[6] = FastOp::with_binary(Op::Mod, 2, 2, 4).unwrap();
        assert_eq!(run(&zero, 64, Some(15)), before_mod); // NaN
        for invalid in [load(0), load(3), load(6), FastOp::BASELINE] {
            let mut other = ops;
            other[2] = invalid;
            assert_eq!(
                run(&other, 64, Some(15)),
                Some(("x-12!".into(), 2, None, 0))
            );
        }
        let three = [
            first,
            add(2),
            load(2),
            add(2),
            load(2),
            add(2),
            load(2),
            add(2),
        ];
        let all = compact_ascii_add_chain(&regs, &three, 64, |ip| Some((ip as i64, &w)))
            .expect("all three guarded loads should fit");
        assert_eq!(all.text, super::JsString::from("x-12!246"));
        assert_eq!(all.temporary, Some((2, 6)));
        assert_eq!(all.reads.iter().flatten().count(), 3);
    }

    #[test]
    fn compact_ascii_add_chain_preserves_dynamic_temporaries_and_global_witnesses() {
        // The next iteration reuses the register holding the previous label
        // for two reads of i. The second one feeds a remainder.
        let source = r#"
            var i = 0, total = 0;
            while (i < 175) {
                var label = "unit-" + i + "/" + i + "=" + (i % 7);
                total += label.length;
                i = i + 1;
            }
            total;
        "#;
        super::JOINED_NAME_READS.set(0);
        assert_quantum_budgets(source, 2230);
        assert!(super::JOINED_NAME_READS.get() >= 2);
    }

    #[test]
    fn compact_ascii_add_chain_matches_tier_r_at_every_warm_budget_cut() {
        let source = r#"
            function labels(n) {
                let total = 0;
                for (let i = -n; i < n; i++) {
                    const label = "row[" + i + "]: " + i + " items; " + i;
                    total += label.length;
                }
                return total;
            }
            labels(125);
        "#;
        let module = lower_script(source);
        let program = CompactTier1Program::compile(&module).unwrap();
        assert!(program.fast_ops_slice().windows(3).any(|ops| {
            ops.iter()
                .all(|op| op.opcode == super::FastOpcode::Add && op.dst == ops[0].dst)
                && ops[1..]
                    .iter()
                    .all(|op| op.lhs == ops[0].dst && op.rhs != ops[0].dst)
        }));
        assert_fast_matches_tier_r(source, Value::Int(5721), 100_000);
        assert_quantum_budgets(source, 5721);
    }

    #[test]
    fn fast_tarjan_repeated_own_keys_keep_order_and_replace_data_only() {
        assert_literal_quantum_prefix(
            "var i=0, sum=0; while(i<1000) { var o={x:i,y:i+2,x:i+1}; sum+=o.x+o.y; i++; } sum;",
        );
        for (src, expected) in [
            (
                "var i=0,n=0;while(i<90){var o={x:1,y:i,x:i+1,x:i};n+=o.x+o.y;i++;} n;",
                8010,
            ),
            (
                "var i=0,n=0;while(i<90){var o={x:i,y:2,x:'id'};n+=o.x.length;i++;} n;",
                180,
            ),
            (
                "var i=0,n=0;while(i<90){var o={x:'overflow',y:i,x:i};n+=o.x;i++;} n;",
                4005,
            ),
            (
                "var i=0,n=0;while(i<90){var o={x:i,y:i,x:'overflow'};n+=o.x.length;i++;} n;",
                720,
            ),
            (
                "var i=0,h={v:2},n=0;while(i<90){var o={x:i,y:2,x:h};n+=o.x.v;i++;} n;",
                180,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(expected), 100_000);
        }
        assert_fast_matches_tier_r(
            "var i=0;while(i<90){var o={z:i,y:i,z:-0,x:i};i++;}
             Object.keys(o).join(',')==='z,y,x' && Object.is(o.z,-0);",
            Value::Bool(true),
            100_000,
        );
    }

    // Execute a real lowered loop from a warm header. Requiring several
    // allocations in a single quantum catches an early exit even if ordinary
    // dispatch would produce identical final output.
    fn assert_literal_quantum_prefix(source: &str) {
        let module = lower_script(source);
        let program = CompactTier1Program::compile(&module).unwrap();
        let at_header = || {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            cfg.cancellation_token = Some(crate::checkpoint::CancellationToken::new());
            // Restart each probe. A one-tick extension in the middle of
            // a multi-tick name read could keep retrying the same opcode.
            for budget in 256..400 {
                cfg.instruction_budget = budget;
                let mut core = InterpreterCore::new(cfg.clone(), "literal-quantum");
                core.prepare_execution(&module).unwrap();
                assert!(matches!(
                    core.run_loop_labeled_with_compact_tier1(&module, None),
                    Err(super::InterpreterError::BudgetExhausted { .. })
                ));
                if program.fast_loop_quantum_at(core.ip).is_some() {
                    return core;
                }
            }
            panic!("literal loop never reached a warm header: {source}");
        };
        let mut fast = at_header();
        let mut ordinary = at_header();
        let header = fast.ip;
        let quantum = program.fast_loop_quantum_at(header).unwrap();
        let live = fast.heap.value.live_len();
        fast.config.instruction_budget =
            fast.instructions_executed + 7 * u64::from(quantum.max_iter_cost);
        assert!(fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut None));
        assert_eq!(fast.ip, header);
        assert!(fast.heap.value.live_len() >= live + 3);
        ordinary.config.instruction_budget = fast.instructions_executed;
        assert!(matches!(
            ordinary.run_loop_labeled_with_compact_tier1(&module, None),
            Err(super::InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(fast.ip, ordinary.ip);
        assert_eq!(fast.instructions_executed, ordinary.instructions_executed);
        assert_eq!(fast.registers.value, ordinary.registers.value);
        assert_eq!(fast.register_labels, ordinary.register_labels);
        assert_eq!(fast.register_dirty_end, ordinary.register_dirty_end);
        assert_eq!(fast.seed_epoch, ordinary.seed_epoch);
        assert!(fast.heap.value == ordinary.heap.value);
        assert_eq!(
            fast.heap.value.estimated_bytes(),
            ordinary.heap.value.estimated_bytes()
        );
        assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
        assert_eq!(
            fast.gc_get_remembered_set(),
            ordinary.gc_get_remembered_set()
        );
        assert_eq!(fast.nondeterminism_trace, ordinary.nondeterminism_trace);
        assert_eq!(fast.events, ordinary.events);
    }

    #[test]
    fn fast_tarjan_string_key_checks_native_cancellation_even_between_checkpoints() {
        use crate::checkpoint::CancellationToken;
        use crate::ir_contract::{CapabilityTag, RegRange};
        let mut module = lower_script("0;");
        module.instructions = vec![
            Ir3Instruction::HostCall {
                capability: CapabilityTag("builtin:ToPropertyKey".into()),
                args: RegRange { start: 1, count: 1 },
                dst: 0,
            },
            Ir3Instruction::Jump { target: 0 },
        ];
        let program = CompactTier1Program::compile(&module).unwrap();
        let quantum = program.fast_loop_quantum_at(0).unwrap();
        for (len, cost) in [(0, 3), (64, 4), (65, 0)] {
            let token = CancellationToken::new();
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            cfg.instruction_budget = u64::from(quantum.max_iter_cost);
            cfg.cancellation_token = Some(token.clone());
            let mut core = InterpreterCore::new(cfg, "key-cancellation");
            let key = Value::str("q".repeat(len));
            core.set_reg(1, key.clone());
            core.sync_estimated_memory_bytes().unwrap();
            let before = core.seed_epoch;
            let bytes = core.estimated_memory_bytes();
            token.cancel();
            assert!(
                !core.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut None)
            );
            assert_eq!(core.instructions_executed, 0);
            assert_eq!(core.seed_epoch, before);
            assert_eq!(core.estimated_memory_bytes(), bytes);
            assert_eq!(core.ip, 0);
            token.reset();
            assert_eq!(
                core.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut None),
                cost != 0
            );
            assert_eq!(core.instructions_executed, cost);
            assert_eq!(core.seed_epoch, before + u64::from(cost != 0));
            assert_eq!(core.ip, 0);
            if cost != 0 {
                assert_eq!(core.registers.value[0], key);
            }
        }
    }

    #[test]
    fn fast_tarjan_computed_keys_preserve_work_ticks_and_property_identity() {
        let short = "var k='p',i=0,n=0;while(i<1000){var o={[k]:i,v:i+1};n+=o.p+o.v;i++;} n;";
        assert_literal_quantum_prefix(short);
        assert_literal_quantum_prefix(
            "var k='',i=0,n=0;while(i<1000){var o={[k]:i,v:i+1};n+=o.v;i++;} n;",
        );
        assert_quantum_budgets(short, 1_000_000);
        for width in [0, 1, 63, 64, 65, 128, 129] {
            let source = short
                .replace("'p'", &format!("'{}'", "x".repeat(width)))
                .replace("o.p", "o[k]");
            assert_fast_matches_tier_r(&source, Value::Int(1_000_000), 100_000);
            if width <= 64 {
                assert_literal_quantum_prefix(&source);
            }
        }
        for (src, answer) in [
            (
                "var i=0,n=0;while(i<100){var k=i%2?'x':'y';var o={a:i,[k]:i+1,b:i};n+=o[k];i++;} n;",
                5050,
            ),
            (
                "var i=0,n=0;while(i<100){var k=i%2?'x':'y';var o={x:2,[k]:i,y:i+2};n+=o.x+o.y;i++;} n;",
                7750,
            ),
            (
                "var k=Symbol('x'),i=0,n=0;while(i<50){var o={[k]:i,v:1};n+=o[k]+o.v;i++;} n;",
                1275,
            ),
            (
                "var k='__proto__',i=0,n=0;while(i<50){var o={[k]:i,v:1};n+=o[k]+o.v;i++;} n;",
                1275,
            ),
            (
                r"var k='\ud800',i=0,n=0;while(i<50){var o={[k]:i,v:1};n+=o[k]+o.v;i++;} n;",
                1275,
            ),
            (
                "var i=0,n=0;while(i<50){var o={[i]:i,v:1};n+=o[i]+o.v;i++;} n;",
                1275,
            ),
        ] {
            assert_fast_matches_tier_r(src, Value::Int(answer), 100_000);
        }
    }

    #[test]
    fn fast_tarjan_computed_keys_execute_observable_conversions_once_before_values() {
        for (source, answer) in [
            (
                "var t='',k={toString(){t+='K';return 'x'}};var i=0;while(i<20){var o={[k]:(t+='V',i)};i++;} t;",
                "KV".repeat(20),
            ),
            (
                "var t='',k={toString(){t+='K';throw 1}},i=0;while(i<5){try{var o={[k]:(t+='V',i)}}catch(e){t+='E'}i++;}t;",
                "KE".repeat(5),
            ),
        ] {
            let module = lower_script(source);
            let program = CompactTier1Program::compile(&module).unwrap();
            let run = |plan| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                let mut core = InterpreterCore::new(config, "literal-conversion");
                let result = core
                    .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                    .unwrap();
                assert_eq!(result.value, Value::str(answer.as_str()));
                (
                    result.instructions_executed,
                    core.seed_epoch,
                    core.estimated_memory_bytes,
                    core.nondeterminism_trace.clone(),
                    core.gc_get_remembered_set(),
                )
            };
            assert_eq!(run(Some(&program)), run(None));
        }
    }

    const GUARDED_GLOBAL_CASES: &[(&str, i64)] = &[
        (
            "var i=0,s=0;while(i<1024){try{if((i&127)===0)throw i;s=s+i;}catch(e){s=s+e+1;}i=i+1;} s;",
            523_784,
        ),
        (
            "var i=799,s=0;while(i>=0){try{if(i%49===21)throw i;s=s+3;}catch(e){s=s+e+1;}i=i-1;} s;",
            8_584,
        ),
        (
            "var i=0,s=11;while(i<719){try{if(i===241)throw i;s=s+i;}catch(e){s=7-e;}i=i+1;} s;",
            228_726,
        ),
        (
            "var i=0,s=0;while(i<500){try{if((i&63)===51)throw i;s=s+i;}catch(e){s=s-3-e;}i=i+1;} s;",
            120_326,
        ),
    ];

    #[test]
    fn fast_tarjan_guarded_global_runs_end_before_the_throw() {
        assert_batched_state_in_all_modes(
            GUARDED_GLOBAL_CASES,
            &super::shape_loop::GUARDED_GLOBAL_TRIPS,
        );
        for &(src, answer) in GUARDED_GLOBAL_CASES {
            assert_quantum_budgets(src, answer);
        }
    }

    #[test]
    fn fast_tarjan_guarded_global_runs_leave_dynamic_filters_and_finally_to_dispatch() {
        use super::shape_loop::GUARDED_GLOBAL_TRIPS;
        for (src, answer) in [
            (
                "var i=0,s=0;while(i<511){try{if((i&95)===2)throw 7;s=s+1;}catch(e){s=s+e;}i=i+1;}s;",
                559,
            ),
            (
                "var i=0,s=0,x=49;while(i<700){try{if(i%x===5)throw 7;s=s+1;}catch(e){s=s+e;x=x-1;}i=i+1;}s;",
                886,
            ),
            (
                "var i=0,s=0;while(i<300){try{if(i===99)throw i;s=s+1;}catch(e){s=s+e;}finally{s=s+2;}i=i+1;}s;",
                998,
            ),
        ] {
            GUARDED_GLOBAL_TRIPS.with(|total| total.set(0));
            assert_quantum_budgets(src, answer);
            assert_eq!(GUARDED_GLOBAL_TRIPS.with(|total| total.replace(0)), 0);
        }
    }

    const PACKED_EDIT_CASES: &[(&str, i64)] = &[
        (
            "var q=[],i=0;while(i<307){q.push(i);q.push(i+1);q.pop();i=i+1;} q.length+q[155]+q[306];",
            768,
        ),
        (
            "var q=[],i=0;while(i<900){q.push(i);if(q.length>23)q.shift();i=i+1;}q.length+q[0]+q[22];",
            1799,
        ),
        (
            "var q=[],i=0,n=401;while(i<=n){q[i]=7;i=i+1;}q.length+q[400];",
            409,
        ),
        (
            "var q=[1,2,3],a=q,i=0;while(i<540){a.push(i);q.shift();i=i+1;}a.length+q[0]+a[2];",
            1079,
        ),
        (
            "var q=[0,0,0,0],i=0;while(i<410){q[i%4]=i;i=i+1;}q[0]+q[1]+q[2]+q[3];",
            1630,
        ),
    ];

    #[test]
    fn fast_tarjan_global_array_commit_matches_partial_instructions_and_hooks() {
        for &(src, answer) in PACKED_EDIT_CASES {
            assert_quantum_budgets(src, answer);
        }
    }

    #[test]
    fn fast_tarjan_global_array_batches_execute_in_all_witness_modes() {
        assert_batched_state_in_all_modes(PACKED_EDIT_CASES, &super::shape_loop::ARRAY_BATCH_TRIPS);
    }

    fn assert_batched_state_in_all_modes(
        cases: &[(&str, i64)],
        trips: &'static std::thread::LocalKey<std::cell::Cell<u64>>,
    ) {
        use super::WitnessMode;
        for &(src, answer) in cases {
            let module = lower_script(src);
            let program = CompactTier1Program::compile(&module).unwrap();
            for mode in [
                WitnessMode::CanonicalPropertyResolution,
                WitnessMode::ComposableV1,
                WitnessMode::CompactDiagnosticTuple,
                WitnessMode::BoundaryOnly,
            ] {
                let run = |plan| {
                    let mut config = InterpreterConfig::quickjs_defaults();
                    config.granted_capabilities = test_capabilities();
                    config.instruction_budget = 100_000;
                    config.witness_mode = mode;
                    config.checkpoint_density = 64;
                    let mut core = InterpreterCore::new(config, "batched-state");
                    core.jit_hot_threshold = 16;
                    let result = core
                        .execute_with_trace_handoff(&module, plan, TraceHandoff::RetainInCore)
                        .unwrap();
                    assert_eq!(result.value, Value::Int(answer), "{mode:?} {src}");
                    core
                };
                trips.with(|total| total.set(0));
                let fast = run(Some(&program));
                let actual = trips.with(|total| total.replace(0));
                assert!(
                    actual > 200,
                    "only {actual} trips batched in {mode:?} {src}"
                );
                let ordinary = run(None);
                assert_eq!(trips.with(|total| total.get()), 0);
                assert!(fast.catch_frames.is_empty() && ordinary.catch_frames.is_empty());
                assert!(fast.finally_frames.is_empty() && ordinary.finally_frames.is_empty());
                assert_eq!(
                    fast.instructions_executed, ordinary.instructions_executed,
                    "{mode:?} {src}"
                );
                assert_eq!(fast.seed_epoch, ordinary.seed_epoch, "{mode:?} {src}");
                assert_eq!(fast.registers.value, ordinary.registers.value);
                assert_eq!(fast.register_labels, ordinary.register_labels);
                assert_eq!(fast.register_dirty_end, ordinary.register_dirty_end);
                assert!(fast.heap.value == ordinary.heap.value, "{mode:?} {src}");
                assert_eq!(fast.estimated_memory_bytes, ordinary.estimated_memory_bytes);
                assert_eq!(
                    fast.heap.value.estimated_bytes(),
                    ordinary.heap.value.estimated_bytes()
                );
                assert_eq!(
                    fast.gc_get_remembered_set(),
                    ordinary.gc_get_remembered_set()
                );
                assert_eq!(
                    fast.nondeterminism_trace, ordinary.nondeterminism_trace,
                    "{mode:?} {src}"
                );
                assert_eq!(fast.events, ordinary.events);
            }
        }
    }

    #[test]
    fn fast_tarjan_global_array_push_pop_requires_peak_headroom_and_poll() {
        use super::{InterpreterError, ModuleIcKey, WitnessMode, shape_loop};
        use crate::checkpoint::{CancellationToken, CheckpointGuard, DensityConfig, LoopSite};
        let module = lower_script("var q=[13],i=0;while(i<500){q.push(i);q.pop();i=i+1;} q[0];");
        let program = CompactTier1Program::compile(&module).unwrap();
        let mode = WitnessMode::CanonicalPropertyResolution;
        let mut fast = (320..400)
            .find_map(|budget| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                config.witness_mode = mode;
                config.instruction_budget = budget;
                config.checkpoint_density = 64;
                let mut core = InterpreterCore::new(config, "array-peak");
                core.prepare_execution(&module).unwrap();
                assert!(matches!(
                    core.run_loop_labeled_with_compact_tier1(&module, Some(&program)),
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
                program
                    .fast_loop_quantum_at(core.ip)
                    .filter(|q| q.header_scc_id != 0)
                    .map(|_| core)
            })
            .expect("a full warmed iteration ends in the budget sweep");
        let quantum = program.fast_loop_quantum_at(fast.ip).unwrap();
        let cache = fast
            .ic_store
            .take_or_create(ModuleIcKey::for_module(&module, mode));
        let witness = fast.nondeterminism_trace.deterministic_witness;
        let token = CancellationToken::new();
        let guard = CheckpointGuard::new(
            LoopSite::BytecodeDispatch,
            "array-peak",
            "array-peak",
            DensityConfig {
                max_iterations: 64,
                max_total_iterations: 10_000,
            },
            token.clone(),
        );
        let attempt = |core: &mut InterpreterCore, bytes, checkpoint| {
            shape_loop::attempt(
                core,
                &module,
                &program,
                &cache,
                quantum,
                witness,
                shape_loop::Limits {
                    iterations: 32,
                    array_headroom: bytes,
                    leaf: None,
                    checkpoint,
                    ticks: 10_000,
                    max_iter_cost: u64::from(quantum.max_iter_cost),
                    ticks_until_checkpoint: 64,
                    current_backedges: 0,
                    witness_mode: mode,
                },
            )
        };
        let registers = fast.registers.value.clone();
        let initial_heap = fast.heap.value.clone();
        let bytes = fast.heap.value.estimated_bytes();
        assert!(matches!(
            attempt(&mut fast, 3, None),
            shape_loop::AttemptOutcome::Ineligible
        ));
        token.cancel();
        token.reset();
        assert!(matches!(
            attempt(&mut fast, 4, Some(&guard)),
            shape_loop::AttemptOutcome::CancelPending
        ));
        assert_eq!(fast.registers.value, registers);
        assert!(fast.heap.value == initial_heap);
        assert_eq!(fast.heap.value.estimated_bytes(), bytes);
        assert_eq!(fast.nondeterminism_trace.deterministic_witness, witness);
        let shape_loop::AttemptOutcome::Ran(batch) = attempt(&mut fast, 4, None) else {
            panic!("a live one-element transient push fits exactly four bytes");
        };
        assert_eq!(batch.iterations, 32);
        assert_eq!(batch.heap_delta, 0);
        assert_eq!(fast.heap.value.estimated_bytes(), bytes);
        assert!(batch.det_witness.event_count > witness.event_count);
    }

    #[test]
    fn fast_tarjan_global_array_rechecks_descriptors_and_element_width() {
        use super::shape_loop::ARRAY_BATCH_TRIPS;
        for (src, answer) in [
            (
                "var q=[2],i=0,t=0; q.push=function(x){t+=x};while(i<200){q.push(i);i=i+1;}q.length+t;",
                19901,
            ),
            (
                "var q=[2],i=0,t=0; Array.prototype.shift=function(){t++;return 1};while(i<200){q.push(i);q.shift();i=i+1;}q.length+t;",
                401,
            ),
            (
                "var q=[2],i=0,t=0; Object.defineProperty(Array.prototype,'push',{get(){t++;return function(x){t+=x}}});while(i<200){q.push(i);i=i+1;}q.length+t;",
                20101,
            ),
            (
                "var q=[1,2],i=0; Object.freeze(q);while(i<200){q[0]=i;i=i+1;}q[0]+q.length;",
                3,
            ),
            (
                "var q=[1,2],i=0; Object.defineProperty(q,'length',{writable:false});while(i<200){q[2]=i;i=i+1;}q[0]+q.length;",
                3,
            ),
            (
                "var q=[1],i=0;while(i<200){q.push(i+2147483648);i=i+1;}q[200]+q.length;",
                2147484048,
            ),
        ] {
            ARRAY_BATCH_TRIPS.with(|total| total.set(0));
            assert_fast_matches_tier_r(src, Value::Int(answer), 100_000);
            assert_eq!(ARRAY_BATCH_TRIPS.with(|total| total.get()), 0, "{src}");
        }
    }

    #[test]
    fn fast_tarjan_packed_push_uses_the_live_tail_and_charges_the_exact_width() {
        use super::{Label, ObjectId};
        for objects in [false, true] {
            let mut core =
                InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "packed-push");
            let shapes = (
                core.shape_table.empty_array_shape_id(),
                core.shape_table.dense_array_with_length_shape_id(),
            );
            let desc = core.shape_table.dense_array_with_length_descriptor();
            let heap = &mut core.heap.value;
            let id = heap.len();
            heap.push_plain_empty(None, None, true, shapes.0);
            let elem = if objects {
                Value::Object(ObjectId(id as u32))
            } else {
                Value::Int(i64::from(i32::MIN))
            };
            let cost = if objects { 8 } else { 4 };
            for index in 0..8 {
                // Retain a live overflow cell in the tagged representation.
                let value = if objects && index == 3 {
                    Value::Str("side-table-text".into())
                } else {
                    elem.clone()
                };
                heap.append_plain_dense_index_or_init(
                    id,
                    index,
                    value,
                    u64::MAX,
                    desc.clone(),
                    shapes,
                )
                .unwrap();
            }
            assert_eq!(
                heap.shift_plain_dense_index(id, 8),
                Some((elem.clone(), cost))
            );
            let initial = heap.estimated_bytes();
            let mut scalar = heap.clone();
            let props = &heap.get(id).unwrap().properties;
            assert_eq!(props.get_ordinary_slot(0), Some(&Value::Int(7)));
            assert!(props.is_materialized_view_cached());
            for (index, value, budget, shape) in [
                (7, &elem, cost - 1, shapes.1),
                (6, &elem, cost, shapes.1),
                (8, &elem, cost, shapes.1),
                (7, &elem, cost, shapes.0),
                (7, &Value::Int(i64::MAX), u64::MAX, shapes.1),
            ] {
                assert_eq!(
                    heap.append_packed_array_element(id, index, value, budget, shape),
                    None
                );
                assert_eq!(heap.estimated_bytes(), initial);
                assert!(
                    heap.get(id)
                        .unwrap()
                        .properties
                        .is_materialized_view_cached()
                );
            }
            assert!(*heap == scalar);
            assert_eq!(
                heap.append_packed_array_element(id, 7, &elem, cost, shapes.1),
                Some(cost)
            );
            assert!(
                !heap
                    .get(id)
                    .unwrap()
                    .properties
                    .is_materialized_view_cached()
            );
            assert_eq!(
                scalar.append_plain_dense_index(id, 7, elem.clone(), cost),
                Ok(cost)
            );
            assert!(*heap == scalar);
            assert_eq!(heap.estimated_bytes(), initial + cost);
            assert_eq!(heap.estimated_bytes(), scalar.estimated_bytes());
            assert_eq!(
                heap.get(id).unwrap().properties.get_index_value(7),
                Some(elem.clone())
            );
            assert_eq!(
                heap.get(id).unwrap().properties.get_ordinary_slot(0),
                Some(&Value::Int(8))
            );

            heap.get_mut(id)
                .unwrap()
                .property_labels_mut()
                .insert("7".to_owned(), Label::Secret);
            heap.set_slot_shape_id(id, shapes.1);
            let labeled = heap.clone();
            assert_eq!(
                heap.append_packed_array_element(id, 8, &elem, cost, shapes.1),
                None
            );
            assert!(*heap == labeled);
        }
    }

    #[test]
    fn fast_tarjan_grown_length_cannot_buy_sparse_conversion_for_one_packed_slot() {
        for init_allowed in [false, true] {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = test_capabilities();
            let mut core = InterpreterCore::new(cfg, "packed-gap");
            let id = core
                .alloc_array_from_values(&[Value::Int(1), Value::Int(2)])
                .unwrap();
            core.set_object_property(id, "length".to_owned(), Value::Int(8))
                .unwrap();
            let slot = id.0 as usize;
            let before = core.heap.value.estimated_bytes();
            let snapshot = core.heap.value.get(slot).unwrap().clone();
            assert_eq!(snapshot.cached_dense_length, Some(8));
            assert_eq!(snapshot.properties.dense_elems_len(), 2);
            let element = Value::Int(99);
            let charge = snapshot
                .properties
                .predict_dense_push_delta(&element, false)
                .unwrap();
            let (released, acquired) = snapshot.properties.insert_delta("8", &element);
            assert!(acquired > released + charge);
            let result = if init_allowed {
                let shapes = (
                    core.shape_table.empty_array_shape_id(),
                    core.shape_table.dense_array_with_length_shape_id(),
                );
                core.heap.value.append_plain_dense_index_or_init(
                    slot,
                    8,
                    element.clone(),
                    charge,
                    None,
                    shapes,
                )
            } else {
                core.heap
                    .value
                    .append_plain_dense_index(slot, 8, element.clone(), charge)
            };
            assert_eq!(result, Err(element));
            assert_eq!(core.heap.value.get(slot), Some(&snapshot));
            assert_eq!(core.heap.value.estimated_bytes(), before);
        }
    }

    #[test]
    fn fast_tarjan_appends_after_growing_length_preserve_holes_and_accounting() {
        for (src, answer) in [
            (
                "var a=[1,2],i=0,n=0;a.length=8;while(i<100){n+=a.push(i);i++;} n;",
                Value::Int(5850),
            ),
            (
                "var a=[1,2],i=0,n=0;a.length=8;while(i<100){a[a.length]=i;n+=a.length;i++;} n;",
                Value::Int(5850),
            ),
            (
                "var a=[1,2],i=0,n=0;a[5]=20;while(i<100){a.push(i);n+=a.length;i++;} n;",
                Value::Int(5650),
            ),
            (
                "var a=[1,2],i=0;a.length=5;while(i<60){a.push(i,i+1);i++;} [a.length,a[1],a[4],a[5],a[124]].join(',');",
                Value::str("125,2,,0,60"),
            ),
            (
                "var a=[1,2],i=0;a.length=9;while(i<20){a.push(i);i++;} [a.length,a[0],a[8],a[9],a[28],8 in a].join(',');",
                Value::str("29,1,,0,19,false"),
            ),
        ] {
            assert_fast_matches_tier_r(src, answer, 100_000);
        }
    }

    #[test]
    fn fast_tarjan_indexed_object_literals_keep_dense_and_sparse_accounting() {
        let primary = "var i=0,n=0;while(i<1000){var o={0:i,x:i+1};n+=o[0]+o.x;i++;} n;";
        let packed = "var i=0,n=0;while(i<1000){var o={0:i,1:i+1,2:i+2};n+=o[0]+o[1]+o[2];i++;} n;";
        assert_literal_quantum_prefix(primary);
        assert_literal_quantum_prefix(packed);
        assert_quantum_budgets(primary, 1_000_000);
        for (src, answer) in [
            (packed, Value::Int(1_501_500)),
            (
                "var i=0,n=0;while(i<100){var o={0:'overflow',0:i,1:i+1};n+=o[0]+o[1];i++;} n;",
                Value::Int(10_000),
            ),
            (
                "var i=0,n=0;while(i<100){var o={a:i,0:i+1,4:i+2};n+=o[0]+o.a+o[4];i++;} n;",
                Value::Int(15_150),
            ),
            (
                "var i=0,n=0;while(i<100){var o={x:1,0:i+1,1:i+2,x:3};n+=o.x+o[0];i++;} n;",
                Value::Int(5350),
            ),
            (
                "var i=0,n=0;while(i<100){var o={0:i,length:i+1};n+=o.length;i++;} n;",
                Value::Int(5050),
            ),
            (
                "var i=0;while(i<100){var o={z:i,0:i,2:i+2,1:i+1,a:i,0:'last'};i++;} Object.keys(o).join(',')+'|'+o[0]+'|'+o[1];",
                Value::str("0,1,2,z,a|last|100"),
            ),
            (
                "var i=0;while(i<100){var o={4294967295:0,4294967294:i,'01':1,0:i-1};i++;} Object.keys(o).join(',')+'|'+o[4294967294]+'|'+o[0];",
                Value::str("0,4294967294,4294967295,01|99|98"),
            ),
            (
                "var i=0;while(i<100){var o={0:i,0:-0};i++;} Object.is(o[0],-0);",
                Value::Bool(true),
            ),
            (
                r#"var n=0,i=0;Object.defineProperty(Object.prototype,"0",{set(){n++;},configurable:true});while(i<30){var o={0:i,a:i};i++;}delete Object.prototype[0];n*100+o[0];"#,
                Value::Int(29),
            ),
        ] {
            assert_fast_matches_tier_r(src, answer, 100_000);
        }
    }

    #[test]
    fn fast_tarjan_empty_array_length_stores_keep_epochs_and_observation_ticks() {
        let empty = "var i=0,n=0;while(i<1000){var a=[];n+=a.length+i;i++;} n;";
        let nested =
            "var i=0,n=0;while(i<1000){var o={id:i,edges:[]};n+=o.id+o.edges.length;i++;} n;";
        assert_literal_quantum_prefix(empty);
        assert_literal_quantum_prefix(nested);
        assert_quantum_budgets(empty, 499_500);
        for (src, answer) in [
            (nested, Value::Int(499_500)),
            (
                "var i=0,n=0;while(i<100){var a=[];a.push(i);n+=a[0]+a.length;i++;} n;",
                Value::Int(5050),
            ),
            (
                "var i=0,n=0;while(i<100){var a=[];a.length=0;n+=a.length;i++;} n;",
                Value::Int(0),
            ),
            (
                "var i=0,n=0;while(i<100){var a=[i];a.length=0;n+=a.length;i++;} n;",
                Value::Int(0),
            ),
            (
                "var i=0,n=0;while(i<100){var a={length:i};a.length=0;n+=a.length;i++;} n;",
                Value::Int(0),
            ),
            (
                "var i=0;while(i<100){var a=[];i++;}var d=Object.getOwnPropertyDescriptor(a,'length');d.writable&&!d.configurable&&!d.enumerable&&d.value===0;",
                Value::Bool(true),
            ),
            (
                "var seen=0,i=0;Object.defineProperty(Object.prototype,'length',{set(){seen++;},configurable:true});while(i<100){var a=[];i++;}delete Object.prototype.length; seen+a.length;",
                Value::Int(0),
            ),
        ] {
            assert_fast_matches_tier_r(src, answer, 100_000);
        }
    }

    #[test]
    fn fast_tarjan_array_literals_keep_element_order_lengths_and_widening() {
        let packed = "var i=0,n=0;while(i<1000){var a=[i,i+1,i+2];n+=a[0]+a[2]+a.length;i++;} n;";
        assert_literal_quantum_prefix(packed);
        assert_quantum_budgets(packed, 1_004_000);
        for (src, answer) in [
            (
                "var i=0,n=0;while(i<100){var a=[i,i+0.5,i+1,null,'ab'];n+=a[1]*2+a[2]+a.length;i++;} n;",
                Value::Int(15_550),
            ),
            (
                "var i=0,n=0;while(i<100){var a=[i,'overflow',i+2];n+=a[0]+a[1].length+a[2];i++;} n;",
                Value::Int(10_900),
            ),
            (
                "var i=0,n=0,h={id:1};while(i<100){var a=[i,h,h];n+=a[1].id+a[2].id;i++;} n;",
                Value::Int(200),
            ),
            (
                "var i=0,n=0,k=Symbol('x');while(i<100){var a=[i,k];if(a[1]===k)n+=a[0];i++;} n;",
                Value::Int(4950),
            ),
            (
                "var i=0;while(i<100){var a=[i,-0,NaN];i++;} Object.is(a[1],-0)&&Number.isNaN(a[2]);",
                Value::Bool(true),
            ),
            (
                "var i=0,n=0;Object.defineProperty(Array.prototype,'0',{set(){n++;},configurable:true});while(i<90){var a=[i,2,3];i++;}delete Array.prototype[0];n*100+a[0]+a.length;",
                Value::Int(92),
            ),
        ] {
            assert_fast_matches_tier_r(src, answer, 100_000);
        }
    }

    #[test]
    fn fast_tarjan_array_literal_oom_preserves_the_partially_written_prefix() {
        use super::{InterpreterError, MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES};
        let mut module = lower_script("0;");
        module.instructions = vec![
            Ir3Instruction::NewArray { dst: 0 },
            Ir3Instruction::CreateDataProperty {
                obj: 0,
                key: 1,
                val: 2,
            },
            Ir3Instruction::Jump { target: 0 },
        ];
        let program = CompactTier1Program::compile(&module).unwrap();
        let quantum = program.fast_loop_quantum_at(0).unwrap();
        let element = std::mem::size_of::<i32>() as u64;
        let total = element + std::mem::size_of::<super::TaggedVal>() as u64;
        for headroom in [0, element - 1, element, total - 1, total] {
            let make_core = || {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.granted_capabilities = test_capabilities();
                config.instruction_budget = u64::from(quantum.max_iter_cost);
                let mut core = InterpreterCore::new(config, "literal-oom");
                core.set_reg(1, Value::str("0"));
                core.set_reg(2, Value::Int(7));
                core.sync_estimated_memory_bytes().unwrap();
                core.config.max_total_memory_bytes = core.estimated_memory_bytes()
                    + MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES
                    + headroom;
                core
            };
            let mut fast = make_core();
            let mut ordinary = make_core();
            assert!(
                fast.execute_hoisted_fast_tarjan_quantum(&module, &program, quantum, &mut None,)
            );
            if headroom < total {
                assert_eq!(fast.ip, 1);
                let Value::Object(id) = fast.registers.value[0] else {
                    panic!("array allocation must precede the element");
                };
                assert!(
                    fast.heap
                        .value
                        .get(id.0 as usize)
                        .unwrap()
                        .properties
                        .is_empty()
                );
            } else {
                assert_eq!(fast.ip, 0);
            }
            let actual = fast.run_loop_labeled(&module).unwrap_err();
            let expected = ordinary.run_loop_labeled(&module).unwrap_err();
            assert_eq!(actual, expected);
            if headroom < total {
                assert!(matches!(
                    expected,
                    InterpreterError::MemoryBudgetExceeded { .. }
                ));
                let Value::Object(id) = fast.registers.value[0] else {
                    panic!("array must survive a refused write");
                };
                let props = &fast.heap.value.get(id.0 as usize).unwrap().properties;
                assert_eq!(
                    props.get_index_value(0),
                    (headroom >= element).then_some(Value::Int(7))
                );
                assert!(!props.contains_key("length"));
            } else {
                assert!(matches!(expected, InterpreterError::BudgetExhausted { .. }));
            }
            assert_eq!(fast.ip, ordinary.ip);
            assert!(fast.heap.value == ordinary.heap.value);
            assert_eq!(fast.seed_epoch, ordinary.seed_epoch);
            assert_eq!(
                fast.estimated_memory_bytes(),
                ordinary.estimated_memory_bytes()
            );
            assert_eq!(
                fast.gc_get_remembered_set(),
                ordinary.gc_get_remembered_set()
            );
            assert_eq!(fast.nondeterminism_trace, ordinary.nondeterminism_trace);
        }
    }

    #[test]
    fn fast_tarjan_literal_transitions_preserve_names_and_distinct_objects() {
        for (source, expected) in [
            (
                "var i=0,n=0;while(i<100){var o={a:i,a:2,b:i};n+=o.a+o.b;i++;} n;",
                5150,
            ),
            (
                "var i=0,n=0;while(i<100){var o={a:i,0:3,b:i};n+=o[0]+o.a+o.b;i++;} n;",
                10200,
            ),
            (
                "var i=0,n=0;while(i<100){var o={a:i,b:i+1,c:3,d:4,e:5,f:6,g:7,h:8,j:i};n+=o.h+o.j;i++;} n;",
                5750,
            ),
            (
                "var i=0,n=0,p={v:2};while(i<100){var o={v:i,prev:p};n+=o.prev.v;p=o;i++;} n;",
                4853,
            ),
        ] {
            assert_fast_matches_tier_r(source, Value::Int(expected), 100_000);
        }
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
        let mut cfg_q = InterpreterConfig::quickjs_defaults();
        cfg_q.granted_capabilities = test_capabilities();
        let mut cfg_v = InterpreterConfig::v8_defaults();
        cfg_v.granted_capabilities = test_capabilities();
        let router = LaneRouter::with_configs(cfg_q, cfg_v);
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

    #[test]
    fn fast_tarjan_wave4_calls_closures_strings_and_append_match_tier_r_bit_for_bit() {
        assert_fast_matches_tier_r(
            r#"
                function add(a, b) {
                    return a + b;
                }
                var sum = 0;
                for (var i = 0; i < 10050; i++) {
                    sum = add(sum, i & 7);
                }
                sum;
            "#,
            Value::Int(35_169),
            2_000_000,
        );

        assert_fast_matches_tier_r(
            r#"
                function fib(n) {
                    if (n <= 1) {
                        return n;
                    }
                    return fib(n - 1) + fib(n - 2);
                }
                var total = 0;
                for (var i = 0; i < 4; i++) {
                    total = total + fib(12);
                }
                total;
            "#,
            Value::Int(144 * 4),
            1_000_000,
        );

        assert_fast_matches_tier_r(
            r#"
                function makeCounter(base, step) {
                    var acc = base;
                    return function(x) {
                        acc = acc + step + x;
                        return acc;
                    };
                }
                var next = makeCounter(10, 3);
                var out = 0;
                for (var i = 0; i < 300; i++) {
                    out = next(i & 3);
                }
                out;
            "#,
            Value::Int(10 + 300 * 3 + 75 * 6),
            500_000,
        );

        assert_fast_matches_tier_r(
            r#"
                var s = "";
                for (var i = 0; i < 64; i++) {
                    s = s + "a";
                }
                var flags = [];
                for (var j = 0; j < 64; j++) {
                    flags[j] = 1;
                }
                s.length + flags.length;
            "#,
            Value::Int(128),
            500_000,
        );
    }

    #[test]
    fn fast_tarjan_wave10b_class_construction_methods_and_edge_cases_match_tier_r_bit_for_bit() {
        // Core ES6 class instantiation + property initialization + prototype method call.
        // Verify explicitly that the hoisted Tarjan quantum stays on Tier-I for the
        // entire 200-iteration class loop (not just a 3-instruction pre-Construct prefix).
        let class_counter_src = r#"
                class Counter {
                    constructor(value) {
                        this.value = value;
                    }
                    bump() {
                        this.value = this.value + 1;
                        return this.value;
                    }
                }
                var i = 0;
                var sum = 0;
                while (i < 200) {
                    var c = new Counter(i);
                    sum = sum + c.bump();
                    i = i + 1;
                }
                sum;
            "#;
        assert_fast_matches_tier_r(class_counter_src, Value::Int(20_100), 500_000);
        let cc_mod = lower_script(class_counter_src);
        let cc_prog = CompactTier1Program::compile(&cc_mod).expect("compact program");
        let mut cc_cfg = InterpreterConfig::quickjs_defaults();
        cc_cfg.instruction_budget = 500_000;
        cc_cfg.granted_capabilities = test_capabilities();
        let mut cc_core = InterpreterCore::new(cc_cfg, "class-counter-hot");
        let cc_res = cc_core
            .execute_with_trace_handoff(&cc_mod, Some(&cc_prog), TraceHandoff::RetainInCore)
            .expect("Tier-I class Counter");
        assert_eq!(cc_res.value, Value::Int(20_100));
        assert!(
            cc_core.tier_i_specialized_instructions_executed >= 5_000,
            "expected ES6 class Counter loop to execute on hoisted Tier-I without Construct bailout, got {} specialized ops",
            cc_core.tier_i_specialized_instructions_executed
        );

        // Constructor explicit object return overrides `this`; primitive return is ignored.
        assert_fast_matches_tier_r(
            r#"
                function Boxed(v) {
                    this.v = v;
                    if ((v & 1) === 0) {
                        return { v: v * 10 };
                    }
                    return 999;
                }
                var total = 0;
                for (var i = 0; i < 100; i++) {
                    var b = new Boxed(i);
                    total = total + b.v;
                }
                total;
            "#,
            Value::Int(27_000),
            500_000,
        );

        // Class constructor called without `new` must bail through cold Baseline
        // `TypeError` throw path identically to Tier-R.
        let without_new_src = r#"
            class StrictBox {
                constructor(x) { this.x = x; }
            }
            var caught = 0;
            for (var i = 0; i < 10; i++) {
                try {
                    if (i === 5) {
                        StrictBox(i);
                    } else {
                        var b = new StrictBox(i);
                        caught = caught + b.x;
                    }
                } catch (e) {
                    caught = caught + 1000;
                }
            }
            caught;
        "#;
        let module = lower_script(without_new_src);
        let program = CompactTier1Program::compile(&module).expect("compact program");
        let mut cfg_r = InterpreterConfig::quickjs_defaults();
        cfg_r.instruction_budget = 200_000;
        cfg_r.granted_capabilities = test_capabilities();
        let res_r = InterpreterCore::new(cfg_r, "class-no-new-r")
            .execute(&module)
            .expect("Tier-R");
        let mut cfg_i = InterpreterConfig::quickjs_defaults();
        cfg_i.instruction_budget = 200_000;
        cfg_i.granted_capabilities = test_capabilities();
        let res_i = InterpreterCore::new(cfg_i, "class-no-new-i")
            .execute_with_trace_handoff(&module, Some(&program), TraceHandoff::RetainInCore)
            .expect("Tier-I");
        assert_eq!(res_i.value, Value::Int(1040));
        assert_eq!(res_i.value, res_r.value);
        assert_eq!(res_i.instructions_executed, res_r.instructions_executed);

        // Reassigning `C.prototype` mid-loop must invalidate ConstructSite IC,
        // and installing a setter on `Object.prototype` must invalidate PropAdd IC.
        let inv_src = r#"
            function Pair(x) { this.val = x; }
            Pair.prototype.read = function() { return this.val; };
            var sum = 0;
            var altProto = { read: function() { return this.val + 100; } };
            for (var i = 0; i < 20; i++) {
                if (i === 10) {
                    Pair.prototype = altProto;
                }
                var p = new Pair(i);
                sum = sum + p.read();
            }
            sum;
        "#;
        let inv_mod = lower_script(inv_src);
        let inv_prog = CompactTier1Program::compile(&inv_mod).expect("compact program");
        let mut cfg_r = InterpreterConfig::quickjs_defaults();
        cfg_r.instruction_budget = 200_000;
        cfg_r.granted_capabilities = test_capabilities();
        let res_r = InterpreterCore::new(cfg_r, "proto-inv-r")
            .execute(&inv_mod)
            .expect("Tier-R");
        let mut cfg_i = InterpreterConfig::quickjs_defaults();
        cfg_i.instruction_budget = 200_000;
        cfg_i.granted_capabilities = test_capabilities();
        let res_i = InterpreterCore::new(cfg_i, "proto-inv-i")
            .execute_with_trace_handoff(&inv_mod, Some(&inv_prog), TraceHandoff::RetainInCore)
            .expect("Tier-I");
        assert_eq!(res_i.value, Value::Int(1190));
        assert_eq!(res_i.value, res_r.value);
        assert_eq!(res_i.instructions_executed, res_r.instructions_executed);

        // Setter defined on Object.prototype mid-loop must invalidate PropAdd IC.
        let setter_src = r#"
            function Item(x) { this.tag = x; }
            var hits = 0;
            for (var i = 0; i < 16; i++) {
                if (i === 8) {
                    Object.defineProperty(Object.prototype, "tag", {
                        set: function(v) { hits = hits + v; },
                        configurable: true,
                    });
                }
                var it = new Item(i);
                if (i < 8) {
                    hits = hits + it.tag;
                }
            }
            delete Object.prototype.tag;
            hits;
        "#;
        let setter_mod = lower_script(setter_src);
        let setter_prog = CompactTier1Program::compile(&setter_mod).expect("compact program");
        let mut cfg_r = InterpreterConfig::quickjs_defaults();
        cfg_r.instruction_budget = 200_000;
        cfg_r.granted_capabilities = test_capabilities();
        let res_r = InterpreterCore::new(cfg_r, "setter-inv-r")
            .execute(&setter_mod)
            .expect("Tier-R");
        let mut cfg_i = InterpreterConfig::quickjs_defaults();
        cfg_i.instruction_budget = 200_000;
        cfg_i.granted_capabilities = test_capabilities();
        let res_i = InterpreterCore::new(cfg_i, "setter-inv-i")
            .execute_with_trace_handoff(&setter_mod, Some(&setter_prog), TraceHandoff::RetainInCore)
            .expect("Tier-I");
        assert_eq!(res_i.value, Value::Int(120));
        assert_eq!(res_i.value, res_r.value);
        assert_eq!(res_i.instructions_executed, res_r.instructions_executed);

        // Derived class (`extends`) must bail cleanly to Tier-R with exact semantics.
        let derived_src = r#"
            class Base {
                constructor(x) { this.x = x; }
            }
            class Sub extends Base {
                constructor(x, y) {
                    super(x);
                    this.y = y;
                }
                total() { return this.x + this.y; }
            }
            var acc = 0;
            for (var i = 0; i < 20; i++) {
                var s = new Sub(i, i + 1);
                acc = acc + s.total();
            }
            acc;
        "#;
        let derived_mod = lower_script(derived_src);
        let derived_prog = CompactTier1Program::compile(&derived_mod).expect("compact program");
        let mut cfg_r = InterpreterConfig::quickjs_defaults();
        cfg_r.instruction_budget = 200_000;
        cfg_r.granted_capabilities = test_capabilities();
        let res_r = InterpreterCore::new(cfg_r, "derived-r")
            .execute(&derived_mod)
            .expect("Tier-R");
        let mut cfg_i = InterpreterConfig::quickjs_defaults();
        cfg_i.instruction_budget = 200_000;
        cfg_i.granted_capabilities = test_capabilities();
        let res_i = InterpreterCore::new(cfg_i, "derived-i")
            .execute_with_trace_handoff(
                &derived_mod,
                Some(&derived_prog),
                TraceHandoff::RetainInCore,
            )
            .expect("Tier-I");
        assert_eq!(res_i.value, Value::Int(400));
        assert_eq!(res_i.value, res_r.value);
        assert_eq!(res_i.instructions_executed, res_r.instructions_executed);

        // Arrow closure capturing a derived constructor's shared `this` binding
        // (`arrow_derived_this`) must bail cleanly in Call/CallMethod.
        let derived_arrow_src = r#"
            class Base {
                constructor(x) { this.x = x; }
            }
            class Sub extends Base {
                constructor(x) {
                    var readThis = () => this.x;
                    super(x);
                    this.reader = readThis;
                }
            }
            var total = 0;
            for (var i = 0; i < 12; i++) {
                var s = new Sub(i);
                var fnRef = s.reader;
                total = total + fnRef() + s.reader();
            }
            total;
        "#;
        let da_mod = lower_script(derived_arrow_src);
        let da_prog = CompactTier1Program::compile(&da_mod).expect("compact program");
        let mut cfg_r = InterpreterConfig::quickjs_defaults();
        cfg_r.instruction_budget = 200_000;
        cfg_r.granted_capabilities = test_capabilities();
        let res_r = InterpreterCore::new(cfg_r, "derived-arrow-r")
            .execute(&da_mod)
            .expect("Tier-R");
        let mut cfg_i = InterpreterConfig::quickjs_defaults();
        cfg_i.instruction_budget = 200_000;
        cfg_i.granted_capabilities = test_capabilities();
        let res_i = InterpreterCore::new(cfg_i, "derived-arrow-i")
            .execute_with_trace_handoff(&da_mod, Some(&da_prog), TraceHandoff::RetainInCore)
            .expect("Tier-I");
        assert_eq!(res_i.value, Value::Int(132));
        assert_eq!(res_i.value, res_r.value);
        assert_eq!(res_i.instructions_executed, res_r.instructions_executed);

        // Adversarial PropAdd regression 1: canonical array-index string key `"0"`
        // on plain objects with and without an existing `"0"` entry must never
        // populate PropAdd or drift memory accounting.
        let idx_key_src = r#"
            var sum = 0;
            for (var i = 0; i < 16; i++) {
                var o = (i % 2 === 0) ? {} : { "0": 5 };
                var k = "0";
                o[k] = i + 1;
                sum = sum + o[k];
            }
            sum;
        "#;
        let idx_mod = lower_script(idx_key_src);
        let idx_prog = CompactTier1Program::compile(&idx_mod).expect("compact program");
        let mut cfg_r = InterpreterConfig::quickjs_defaults();
        cfg_r.instruction_budget = 200_000;
        cfg_r.granted_capabilities = test_capabilities();
        let mut core_r = InterpreterCore::new(cfg_r, "prop-add-idx-r");
        let res_r = core_r.execute(&idx_mod).expect("Tier-R");
        let mut cfg_i = InterpreterConfig::quickjs_defaults();
        cfg_i.instruction_budget = 200_000;
        cfg_i.granted_capabilities = test_capabilities();
        let mut core_i = InterpreterCore::new(cfg_i, "prop-add-idx-i");
        let res_i = core_i
            .execute_with_trace_handoff(&idx_mod, Some(&idx_prog), TraceHandoff::RetainInCore)
            .expect("Tier-I");
        assert_eq!(res_i.value, Value::Int(136));
        assert_eq!(res_i.value, res_r.value);
        assert_eq!(res_i.instructions_executed, res_r.instructions_executed);
        assert_eq!(
            core_i.estimated_memory_bytes(),
            core_r.estimated_memory_bytes()
        );
        assert_eq!(
            core_i.estimated_memory_bytes(),
            core_i.recompute_estimated_memory_bytes()
        );

        // Adversarial PropAdd regression 2: Small `{ b: 100 }` vs formerly-Large
        // `{ b: 100 }` (20 keys inserted then 19 deleted) adding `"a"` must never
        // alias `"a"` onto slot 0 (`"b"`).
        let large_tombstone_src = r#"
            function makeLargeReduced() {
                var o = {
                    b: 100, p1: 1, p2: 2, p3: 3, p4: 4, p5: 5, p6: 6, p7: 7,
                    p8: 8, p9: 9, p10: 10, p11: 11, p12: 12, p13: 13, p14: 14,
                    p15: 15, p16: 16, p17: 17, p18: 18, p19: 19
                };
                delete o.p1; delete o.p2; delete o.p3; delete o.p4; delete o.p5;
                delete o.p6; delete o.p7; delete o.p8; delete o.p9; delete o.p10;
                delete o.p11; delete o.p12; delete o.p13; delete o.p14; delete o.p15;
                delete o.p16; delete o.p17; delete o.p18; delete o.p19;
                return o;
            }
            var objs = [];
            for (var i = 0; i < 12; i++) {
                objs[i] = (i % 2 === 0) ? { b: 100 } : makeLargeReduced();
            }
            var total = 0;
            for (var i = 0; i < 12; i++) {
                var o = objs[i];
                o.a = i + 1;
                total = total + o.a * 1000 + o.b;
            }
            total;
        "#;
        let lt_mod = lower_script(large_tombstone_src);
        let lt_prog = CompactTier1Program::compile(&lt_mod).expect("compact program");
        let mut cfg_r = InterpreterConfig::quickjs_defaults();
        cfg_r.instruction_budget = 400_000;
        cfg_r.granted_capabilities = test_capabilities();
        let mut core_r = InterpreterCore::new(cfg_r, "prop-add-large-r");
        let res_r = core_r.execute(&lt_mod).expect("Tier-R");
        let mut cfg_i = InterpreterConfig::quickjs_defaults();
        cfg_i.instruction_budget = 400_000;
        cfg_i.granted_capabilities = test_capabilities();
        let mut core_i = InterpreterCore::new(cfg_i, "prop-add-large-i");
        let res_i = core_i
            .execute_with_trace_handoff(&lt_mod, Some(&lt_prog), TraceHandoff::RetainInCore)
            .expect("Tier-I");
        assert_eq!(res_i.value, Value::Int(79_200));
        assert_eq!(res_i.value, res_r.value);
        assert_eq!(res_i.instructions_executed, res_r.instructions_executed);
        assert_eq!(
            core_i.estimated_memory_bytes(),
            core_r.estimated_memory_bytes()
        );
    }

    #[test]
    fn fast_tarjan_wave11_try_catch_loops_match_tier_r_bit_for_bit() {
        let cases: &[(&str, &str, Value, u64)] = &[
            (
                "sparse_throw",
                r#"
                    var i = 0;
                    var sum = 0;
                    while (i < 1024) {
                        try {
                            if ((i & 127) === 0) {
                                throw i;
                            }
                            sum = sum + i;
                        } catch (err) {
                            sum = sum + err;
                        }
                        i = i + 1;
                    }
                    sum;
                "#,
                Value::Int(523_776),
                20_000,
            ),
            (
                "try_break_and_continue",
                r#"
                    var sum = 0;
                    var i = 0;
                    while (i < 100) {
                        i = i + 1;
                        try {
                            if (i === 50) {
                                break;
                            }
                            if ((i & 3) === 0) {
                                continue;
                            }
                            if ((i & 15) === 1) {
                                throw i * 2;
                            }
                            sum = sum + i;
                        } catch (e) {
                            sum = sum + e;
                        }
                    }
                    sum;
                "#,
                Value::Int(1_013),
                500,
            ),
            (
                "runtime_type_error_caught",
                r#"
                    var sum = 0;
                    for (var i = 0; i < 64; i++) {
                        try {
                            var o = (i & 15) === 0 ? null : { v: i };
                            sum = sum + o.v;
                        } catch (e) {
                            sum = sum + 1000;
                        }
                    }
                    sum;
                "#,
                Value::Int(5_920),
                500,
            ),
            (
                "nested_try_catch",
                r#"
                    var sum = 0;
                    for (var i = 0; i < 128; i++) {
                        try {
                            try {
                                if ((i & 31) === 0) {
                                    throw i;
                                }
                                sum = sum + i;
                            } catch (inner) {
                                if ((inner & 63) === 0) {
                                    throw inner + 10;
                                }
                                sum = sum + inner;
                            }
                        } catch (outer) {
                            sum = sum + outer;
                        }
                    }
                    sum;
                "#,
                Value::Int(8_148),
                1_000,
            ),
            (
                "try_catch_finally_falls_back_cleanly",
                r#"
                    var sum = 0;
                    for (var i = 0; i < 32; i++) {
                        try {
                            if ((i & 7) === 0) {
                                throw i;
                            }
                            sum = sum + i;
                        } catch (e) {
                            sum = sum + e;
                        } finally {
                            sum = sum + 1;
                        }
                    }
                    sum;
                "#,
                Value::Int(528),
                0,
            ),
            (
                "unconditional_throw_in_loop",
                r#"
                    var sum = 0;
                    for (var i = 0; i < 16; i++) {
                        try {
                            throw i + 1;
                        } catch (e) {
                            sum = sum + e;
                        }
                    }
                    sum;
                "#,
                Value::Int(136),
                0,
            ),
        ];

        for &(label, src, ref expected, min_specialized) in cases {
            let module = lower_script(src);
            let prog = CompactTier1Program::compile(&module).expect("compact program");
            let mut cfg_r = InterpreterConfig::quickjs_defaults();
            cfg_r.instruction_budget = 500_000;
            cfg_r.granted_capabilities = test_capabilities();
            let mut core_r = InterpreterCore::new(cfg_r, format!("w11-{label}-r"));
            let res_r = core_r.execute(&module).expect("Tier-R");

            let mut cfg_i = InterpreterConfig::quickjs_defaults();
            cfg_i.instruction_budget = 500_000;
            cfg_i.granted_capabilities = test_capabilities();
            let mut core_i = InterpreterCore::new(cfg_i, format!("w11-{label}-i"));
            let res_i = core_i
                .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
                .expect("Tier-I");

            assert_eq!(res_r.value, *expected, "Tier-R value mismatch for {label}");
            assert_eq!(
                res_i.value, res_r.value,
                "Tier-I value mismatch for {label}"
            );
            assert_eq!(
                res_i.instructions_executed, res_r.instructions_executed,
                "instruction count mismatch for {label}"
            );
            assert_eq!(
                core_i.estimated_memory_bytes(),
                core_r.estimated_memory_bytes(),
                "estimated_memory_bytes mismatch for {label}"
            );
            assert_eq!(
                core_i.estimated_memory_bytes(),
                core_i.recompute_estimated_memory_bytes(),
                "estimated_memory_bytes drift for {label}"
            );
            assert!(
                core_i.tier_i_specialized_instructions_executed >= min_specialized,
                "expected >= {min_specialized} hoisted Tier-I specialized ops for {label}, got {}",
                core_i.tier_i_specialized_instructions_executed
            );
        }
    }

    #[test]
    fn fast_tarjan_wave12a_alloc_shape_and_overwrite_parity() {
        let cases: &[(&str, &str, Value, u64)] = &[
            (
                "object_literal_create_prop_shape_transitions",
                r#"
                    var sum = 0;
                    for (var i = 0; i < 64; i++) {
                        var obj = { a: i, b: i + 1, c: i + 2 };
                        sum = sum + obj.a + obj.b + obj.c;
                    }
                    sum;
                "#,
                Value::Int(6_240),
                1_000,
            ),
            (
                "str_int_stack_concat_edge_cases",
                r#"
                    var total = 0;
                    var longPrefix = "0123456789012345678901234567890123456789012345678901234567891234";
                    for (var i = 0; i < 32; i++) {
                        var s1 = "x" + i;
                        var s2 = i + "y";
                        var s3 = "" + (-i);
                        var s4 = longPrefix + i;
                        var s5 = i + longPrefix;
                        total = total + s1.length + s2.length + s3.length + s4.length + s5.length;
                    }
                    total;
                "#,
                Value::Int(4_461),
                500,
            ),
            (
                "float_and_mixed_register_overwrite_fast",
                r#"
                    var acc = 0.5;
                    var tmp = "seed";
                    for (var i = 0; i < 64; i++) {
                        tmp = i * 1.25;
                        acc = acc + tmp;
                        if ((i & 7) === 0) {
                            tmp = "s" + i;
                        }
                    }
                    Math.round(acc * 4);
                "#,
                Value::Int(10_082),
                400,
            ),
            (
                "class_construct_push_plain_empty_and_prop_add",
                r#"
                    class Point {
                        constructor(x, y) {
                            this.x = x;
                            this.y = y;
                        }
                        sum() {
                            return this.x + this.y;
                        }
                    }
                    var total = 0;
                    for (var i = 0; i < 64; i++) {
                        var p = new Point(i, i * 2);
                        total = total + p.sum();
                    }
                    total;
                "#,
                Value::Int(6_048),
                1_000,
            ),
            (
                "empty_array_object_graph_in_hoisted_loop",
                r#"
                    var nodes = [];
                    var i = 0;
                    while (i < 40) {
                        nodes.push({ id: i, edges: [] });
                        i = i + 1;
                    }
                    var j = 0;
                    while (j < nodes.length) {
                        if (j + 1 < nodes.length) nodes[j].edges.push(nodes[j + 1]);
                        if (j + 2 < nodes.length) nodes[j].edges.push(nodes[j + 2]);
                        j = j + 1;
                    }
                    var count = 0;
                    var k = 0;
                    while (k < nodes.length) {
                        count = count + nodes[k].edges.length;
                        k = k + 1;
                    }
                    count;
                "#,
                Value::Int(77),
                400,
            ),
            (
                "global_accessors_keep_sibling_global_ic_and_invoke_getters",
                r#"
                    var calls = 0;
                    Object.defineProperty(globalThis, "customLazyGlobal", {
                        get: function () {
                            calls = calls + 1;
                            return 10;
                        },
                        configurable: true
                    });
                    var sum = 0;
                    for (var i = 0; i < 64; i++) {
                        sum = sum + i;
                        if ((i & 15) === 0) {
                            sum = sum + customLazyGlobal;
                        }
                    }
                    delete globalThis.customLazyGlobal;
                    sum * 10 + calls;
                "#,
                Value::Int(20_564),
                500,
            ),
            (
                "unary_neg_zero_and_float_parity",
                r#"
                    var acc = 0;
                    for (var i = 0; i < 40; i++) {
                        var negInt = -i;
                        var negFloat = -(i + 0.5);
                        var negNegZero = -(-0.0);
                        acc = acc + negInt + negFloat + negNegZero;
                    }
                    Math.round(acc * 2);
                "#,
                Value::Int(-3_160),
                600,
            ),
            (
                "postfix_zero_increment_returns_canonical_int_zero",
                r#"
                    var z = 0;
                    var first = z++;
                    first;
                "#,
                Value::Int(0),
                0,
            ),
        ];

        for &(label, src, ref expected, min_specialized) in cases {
            let module = lower_script(src);
            let prog = CompactTier1Program::compile(&module).expect("compact program");
            let mut cfg_r = InterpreterConfig::quickjs_defaults();
            cfg_r.instruction_budget = 500_000;
            cfg_r.granted_capabilities = test_capabilities();
            let mut core_r = InterpreterCore::new(cfg_r, format!("w12a-{label}"));
            let res_r = core_r.execute(&module).expect("Tier-R");

            let mut cfg_i = InterpreterConfig::quickjs_defaults();
            cfg_i.instruction_budget = 500_000;
            cfg_i.granted_capabilities = test_capabilities();
            let mut core_i = InterpreterCore::new(cfg_i, format!("w12a-{label}"));
            let res_i = core_i
                .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
                .expect("Tier-I");

            assert_eq!(res_r.value, *expected, "Tier-R value mismatch for {label}");
            assert_eq!(
                res_i.value, res_r.value,
                "Tier-I value mismatch for {label}"
            );
            assert_eq!(
                res_i.instructions_executed, res_r.instructions_executed,
                "instruction count mismatch for {label}"
            );
            assert_eq!(
                core_i.estimated_memory_bytes(),
                core_r.estimated_memory_bytes(),
                "estimated_memory_bytes mismatch for {label}"
            );
            assert_eq!(
                core_i.estimated_memory_bytes(),
                core_i.recompute_estimated_memory_bytes(),
                "estimated_memory_bytes drift for {label}"
            );
            assert_eq!(
                core_i.nondeterminism_trace, core_r.nondeterminism_trace,
                "nondeterminism_trace mismatch for {label}"
            );
            assert!(
                core_i.tier_i_specialized_instructions_executed >= min_specialized,
                "expected >= {min_specialized} hoisted Tier-I specialized ops for {label}, got {}",
                core_i.tier_i_specialized_instructions_executed
            );
        }
    }

    #[test]
    fn tier_i_registers_value_bytes_net_delta_avoids_saturating_sub_underflow() {
        // Starts with registers_value_bytes cached at 0, then in a single
        // Tier-I burst repeatedly loads a dynamic string into a register and
        // overwrites it with an integer so `reg_bytes_released > initial_bytes`.
        let src = r#"
            var sum = 0;
            for (var i = 0; i < 64; i++) {
                var s = "dynamic-register-payload";
                var n = i + 1;
                s = n;
                sum = sum + s;
            }
            sum;
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compact program");
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 500_000;
        cfg.granted_capabilities = test_capabilities();
        let mut core = InterpreterCore::new(cfg, "tier-i-reg-bytes-net-delta");
        // Prime `registers_value_bytes` cache to `Some(0)` before Tier-I runs.
        assert_eq!(core.registers_memory_bytes(), 0);
        assert_eq!(core.registers_value_bytes.get(), Some(0));

        let res = core
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I execution succeeds");
        assert_eq!(res.value, Value::Int(2080));
        assert!(
            core.tier_i_specialized_instructions_executed > 0,
            "expected Tier-I fast loop to execute"
        );
        // Triggers the debug_assert_eq! in `registers_memory_bytes()`.
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "cached register-file bytes must match exact register sum after Tier-I burst"
        );
    }

    #[test]
    fn fast_wave12d_numeric_diff_sort_and_closure_calls_match_tier_r_bit_for_bit() {
        let src = r#"
            function makeAdder(a, b, c) {
                return function (x, y) {
                    return x + y + a + b + c;
                };
            }
            var add = makeAdder(1, 2, 3);
            var sum = 0;
            for (var i = 0; i < 40; i++) {
                sum = sum + add(i, i * 2);
            }

            class Box {
                constructor(a, b) {
                    this.a = a;
                    this.b = b;
                }
                combine(k) {
                    return this.a * k + this.b;
                }
            }
            var total = 0;
            for (var j = 0; j < 20; j++) {
                var box = new Box(j, j + 1);
                total = total + box.combine(3);
            }

            var asc = [9007199254740991, -9007199254740991, 42, -7, 0, 42, 13, -100, 7, 1];
            asc.sort(function (a, b) { return a - b; });
            var desc = [5, -2, 9, 5, 0, -100, 17, 3];
            desc.sort(function (a, b) { return b - a; });
            var floats = [3.5, -0.0, NaN, Infinity, -Infinity, 0.0, -1.25, 2.5];
            floats.sort(function (a, b) { return a - b; });
            var mixed = ["10", "2", "1", 5, -3];
            mixed.sort(function (a, b) { return a - b; });
            var custom = [4, 1, 3, 2, 5];
            custom.sort(function (a, b) { return (a % 2) - (b % 2) || (a - b); });

            "" + sum + "|" + total + "|" + asc.join(",") + "|" + desc.join(",")
                + "|" + floats.join(",") + "|" + mixed.join(",") + "|" + custom.join(",");
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compact program");
        for profile in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            let mut tier_r_cfg = profile.clone();
            tier_r_cfg.instruction_budget = 2_000_000;
            tier_r_cfg.granted_capabilities = test_capabilities();
            let tier_i_cfg = tier_r_cfg.clone();

            let mut tier_r = InterpreterCore::new(tier_r_cfg, "wave12d-parity");
            let r_res = tier_r
                .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
                .expect("Tier-R execution succeeds");

            let mut tier_i = InterpreterCore::new(tier_i_cfg, "wave12d-parity");
            let i_res = tier_i
                .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
                .expect("Tier-I execution succeeds");

            assert!(
                tier_i.tier_i_specialized_instructions_executed > 0,
                "expected Tier-I fast path to execute"
            );
            assert_eq!(i_res.value, r_res.value);
            assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
            assert_eq!(
                tier_i.estimated_memory_bytes(),
                tier_r.estimated_memory_bytes()
            );
            assert_eq!(
                tier_i.estimated_memory_bytes(),
                tier_i.recompute_estimated_memory_bytes()
            );
            assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
            assert_eq!(tier_i.register_dirty_end, tier_r.register_dirty_end);
            assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        }
    }

    #[test]
    fn fast_wave12f_number_normalization_and_inplace_register_writes_match_tier_r() {
        let samples = [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.0,
            -0.0,
            f64::MIN_POSITIVE,
            -f64::MIN_POSITIVE,
            f64::from_bits(1),
            -f64::from_bits(1),
            0.5,
            -0.5,
            std::f64::consts::PI,
            -std::f64::consts::PI,
            1.0,
            -1.0,
            42.0,
            -42.0,
            MAX_SAFE_INTEGER as f64,
            MIN_SAFE_INTEGER as f64,
            (MAX_SAFE_INTEGER + 1) as f64,
            (MIN_SAFE_INTEGER - 1) as f64,
            1e20,
            -1e20,
            f64::MAX,
            f64::MIN,
        ];
        for sample in samples {
            assert_eq!(
                fast_js_number_to_value(sample),
                super::super::js_number_to_value(sample),
                "fast_js_number_to_value diverged for {sample:?} (bits={:#x})",
                sample.to_bits()
            );
        }

        assert_eq!(
            numeric_array_index(&Value::Float(Float64::new(-0.0))),
            Some(0)
        );
        assert_eq!(
            numeric_array_index(&Value::Float(Float64::new(0.0))),
            Some(0)
        );
        assert_eq!(
            numeric_array_index(&Value::Float(Float64::new(7.0))),
            Some(7)
        );
        assert_eq!(numeric_array_index(&Value::Float(Float64::new(3.5))), None);
        assert_eq!(numeric_array_index(&Value::Float(Float64::new(-1.0))), None);
        assert_eq!(
            numeric_array_index(&Value::Float(Float64::new(f64::NAN))),
            None
        );
        assert_eq!(
            numeric_array_index(&Value::Float(Float64::new(f64::INFINITY))),
            None
        );
        assert_eq!(
            numeric_array_index(&Value::Float(Float64::new(f64::from(u32::MAX - 1)))),
            Some(u32::MAX - 1)
        );
        assert_eq!(
            numeric_array_index(&Value::Float(Float64::new(f64::from(u32::MAX)))),
            None
        );

        let src = r#"
            var acc = 0.0;
            var i = 0;
            var flag = false;
            var tag = "seed";
            var box = { v: 0 };
            while (i < 60) {
                acc = acc + (i * 0.5) / 3.14159;
                acc = acc * 1.000001 - 0.000001;
                flag = (i % 2) === 0;
                if (i % 7 === 0) {
                    tag = "s" + i;
                } else {
                    tag = i;
                }
                box = { v: i, t: tag, f: flag };
                i = i + 1;
            }
            "" + Math.round(acc * 1000) + "|" + box.v + "|" + box.t + "|" + box.f;
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compact program");
        for profile in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            let mut cfg = profile.clone();
            cfg.instruction_budget = 2_000_000;
            cfg.granted_capabilities = test_capabilities();

            let mut tier_r = InterpreterCore::new(cfg.clone(), "wave12f-parity");
            let r_res = tier_r
                .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
                .expect("Tier-R execution succeeds");

            let mut tier_i = InterpreterCore::new(cfg, "wave12f-parity");
            let i_res = tier_i
                .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
                .expect("Tier-I execution succeeds");

            assert!(tier_i.tier_i_specialized_instructions_executed > 0);
            assert_eq!(i_res.value, r_res.value);
            assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
            assert_eq!(
                tier_i.estimated_memory_bytes(),
                tier_r.estimated_memory_bytes()
            );
            assert_eq!(
                tier_i.estimated_memory_bytes(),
                tier_i.recompute_estimated_memory_bytes()
            );
            assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
            assert_eq!(tier_i.register_dirty_end, tier_r.register_dirty_end);
            assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        }
    }

    #[test]
    fn fast_wave12h_compact_value_overwrite_and_index_ic_match_tier_r() {
        use super::super::{
            BuiltinModuleSpecifier, MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, js_int_add, js_int_mod,
            js_int_mul, js_int_sub,
        };
        use super::{
            FastScalar, fast_js_int_add, fast_js_int_mod, fast_js_int_mul, fast_js_int_sub,
        };

        assert_eq!(std::mem::size_of::<BuiltinModuleSpecifier>(), 8);
        assert_eq!(std::mem::size_of::<super::super::BuiltinFunction>(), 32);
        assert_eq!(std::mem::size_of::<Value>(), 32);
        assert_eq!(std::mem::size_of::<FastScalar>(), 16);
        assert_eq!(std::mem::size_of::<Option<FastScalar>>(), 16);

        let int_edges = [
            0,
            1,
            -1,
            2,
            -2,
            42,
            -42,
            MAX_SAFE_INTEGER,
            MIN_SAFE_INTEGER,
            MAX_SAFE_INTEGER - 1,
            MIN_SAFE_INTEGER + 1,
            i64::MAX,
            i64::MIN,
        ];
        for &a in &int_edges {
            for &b in &int_edges {
                assert_eq!(
                    fast_js_int_add(a, b).into_value(),
                    js_int_add(a, b),
                    "fast_js_int_add({a}, {b})"
                );
                assert_eq!(
                    fast_js_int_sub(a, b).into_value(),
                    js_int_sub(a, b),
                    "fast_js_int_sub({a}, {b})"
                );
                assert_eq!(
                    fast_js_int_mul(a, b).into_value(),
                    js_int_mul(a, b),
                    "fast_js_int_mul({a}, {b})"
                );
                assert_eq!(
                    fast_js_int_mod(a, b).into_value(),
                    js_int_mod(a, b),
                    "fast_js_int_mod({a}, {b})"
                );
            }
        }

        let empty = BuiltinModuleSpecifier::default();
        let a = BuiltinModuleSpecifier::from("alpha");
        let b = BuiltinModuleSpecifier::from(String::from("beta"));
        assert!(empty < a && a < b);
        assert_eq!(&*a, "alpha");
        assert_eq!(&*b, "beta");
        assert_eq!(format!("{a:?}"), "BuiltinModuleSpecifier(Some(\"alpha\"))");
        let wire = serde_json::to_string(&a).expect("serialize specifier");
        assert_eq!(wire, "\"alpha\"");
        let decoded: BuiltinModuleSpecifier =
            serde_json::from_str(&wire).expect("deserialize specifier");
        assert_eq!(decoded, a);

        let src = r#"
            var arr = [10, 20, 30, 40, 50, 60, 70, 80];
            var obj = { x: 1, y: 2.5, flag: false, ref: arr };
            var g = 0;
            function step(a, b) {
                if (a === 15) return "mid";
                if (a === 16) return null;
                if (a === 17) return undefined;
                if (a === 18) return obj;
                return a + b * 0.5;
            }
            var acc = 0;
            function bump(v) {
                acc = acc + v;
                return acc;
            }
            var sum = 0;
            var i = 0;
            while (i < 40) {
                sum = sum + arr[0] + arr[3] + arr[7] + arr[i % 8];
                arr[i % 8] = (i % 8) * 10 + (i % 5);
                obj.x = i;
                obj.y = i * 0.5;
                obj.flag = (i % 2) === 0;
                g = i;
                var r = step(i, i + 1);
                if (typeof r === "number") {
                    sum = sum + r;
                }
                if (i === 25) {
                    obj.x = "transition";
                    g = "global-str";
                } else if (i === 26) {
                    obj.x = 26;
                    g = 26;
                }
                bump(i);
                i = i + 1;
            }
            var mix = [100, 200];
            mix.tag = 7;
            var k = 0;
            var msum = 0;
            while (k < 10) {
                var key = (k % 2 === 0) ? 0 : "tag";
                msum = msum + mix[key];
                k = k + 1;
            }
            "" + sum + "|" + msum + "|" + obj.x + "|" + obj.y + "|" + obj.flag + "|" + g + "|" + acc + "|" + arr[3];
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compact program");
        for profile in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            let mut cfg = profile.clone();
            cfg.instruction_budget = 2_000_000;
            cfg.granted_capabilities = test_capabilities();

            let mut tier_r = InterpreterCore::new(cfg.clone(), "wave12h-parity");
            let r_res = tier_r
                .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
                .expect("Tier-R execution succeeds");

            let mut tier_i = InterpreterCore::new(cfg, "wave12h-parity");
            let i_res = tier_i
                .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
                .expect("Tier-I execution succeeds");

            assert!(tier_i.tier_i_specialized_instructions_executed > 0);
            assert_eq!(i_res.value, r_res.value);
            assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
            assert_eq!(
                tier_i.estimated_memory_bytes(),
                tier_r.estimated_memory_bytes()
            );
            assert_eq!(
                tier_i.estimated_memory_bytes(),
                tier_i.recompute_estimated_memory_bytes()
            );
            assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
            assert_eq!(tier_i.register_dirty_end, tier_r.register_dirty_end);
            assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        }
    }

    #[test]
    fn fast_wave13b_object_cap_create_prop_ic_regexp_cache_and_str_write_match_tier_r() {
        use super::{FastOpcode, format_i64_stack};

        let samples = [
            0i64,
            1,
            -1,
            9,
            -9,
            10,
            -10,
            42,
            -42,
            99,
            -99,
            100,
            -100,
            999,
            -999,
            1000,
            -1000,
            9999,
            10000,
            123_456_789,
            -987_654_321,
            i64::MAX,
            i64::MIN,
        ];
        for n in samples {
            let mut buf = [0u8; 24];
            assert_eq!(format_i64_stack(n, &mut buf), n.to_string());
        }

        // Verify NewObject compile-time literal property-count hint (`op.payload`).
        let lit_mod = lower_script(
            r#"
            var i = 0;
            while (i < 5) {
                var o2 = { idx: i, payload: "x" + i };
                var o3 = { a: i, b: i + 1, c: i + 2 };
                i = i + 1;
            }
            "#,
        );
        let lit_prog = CompactTier1Program::compile(&lit_mod).expect("compact program");
        let new_obj_hints: Vec<u64> = lit_prog
            .fast_ops_slice()
            .iter()
            .filter(|op| op.opcode == FastOpcode::NewObject)
            .map(|op| op.payload)
            .collect();
        assert!(
            new_obj_hints.contains(&2) && new_obj_hints.contains(&3),
            "expected NewObject literal hints 2 and 3, got {new_obj_hints:?}"
        );

        // Full Tier-I vs Tier-R parity covering NewObject cap hints, CreateDataProperty
        // IC-first + FastScalar, ArrayPush cached prototype tail invalidation,
        // RegExpTest hoisted proto + RegExp.prototype.exec override invalidation,
        // StringSubstr, and Str+Int / Int+Str hot string register replacement.
        let src = r#"
            class Counter {
                constructor(v) { this.value = v; }
                bump() { this.value = this.value + 1; return this.value; }
            }
            var re = /fox\d+bar/;
            var arr = [];
            var i = 0;
            var hits = 0;
            var sum = 0;
            while (i < 24) {
                var o = { a: i, b: i + 1, c: "x" + i };
                arr.push(o);
                var c = new Counter(i);
                sum = sum + c.bump() + o.a;
                var s = "quick" + i + "fox" + i + "bar" + (i % 7);
                if (re.test(s)) {
                    hits = hits + 1;
                }
                if (s.substr(0, 5) === "quick") {
                    sum = sum + 1;
                }
                if (i === 10) {
                    var origExec = RegExp.prototype.exec;
                    var execCalls = 0;
                    RegExp.prototype.exec = function(str) {
                        execCalls = execCalls + 1;
                        return origExec.call(this, str);
                    };
                    if (re.test("fox99bar")) {
                        hits = hits + execCalls * 10;
                    }
                    RegExp.prototype.exec = origExec;
                }
                i = i + 1;
            }
            // Verify Array.prototype and Object.prototype index mutations both
            // invalidate cached_array_proto_tail, including inside the same loop.
            var origLen = Array.prototype.length;
            var checkArr = [];
            var j = 0;
            while (j < 6) {
                if (j === 2) {
                    Array.prototype.push(777);
                }
                if (j === 4) {
                    Object.prototype[0] = 555;
                }
                checkArr.push(j);
                j = j + 1;
            }
            delete Object.prototype[0];
            Array.prototype.length = origLen;
            // Verify RegExp.prototype exact/symbol key addition invalidates cached proto exec.
            var sym = Symbol("re");
            var symHits = 0;
            var k = 0;
            while (k < 6) {
                if (k === 3) {
                    RegExp.prototype[sym] = 1;
                }
                if (re.test("fox" + k + "bar")) {
                    symHits = symHits + 1;
                }
                k = k + 1;
            }
            delete RegExp.prototype[sym];
            "" + sum + "|" + hits + "|" + arr.length + "|" + arr[5].c + "|" + checkArr[2] + "|" + symHits;
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compact program");
        for profile in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            let mut cfg = profile.clone();
            cfg.instruction_budget = 2_000_000;
            cfg.granted_capabilities = test_capabilities();

            let mut tier_r = InterpreterCore::new(cfg.clone(), "wave13b-parity");
            let r_res = tier_r
                .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
                .expect("Tier-R execution succeeds");

            let mut tier_i = InterpreterCore::new(cfg, "wave13b-parity");
            let i_res = tier_i
                .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
                .expect("Tier-I execution succeeds");

            assert!(tier_i.tier_i_specialized_instructions_executed > 0);
            assert_eq!(i_res.value, r_res.value);
            assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
            assert_eq!(
                tier_i.estimated_memory_bytes(),
                tier_r.estimated_memory_bytes()
            );
            assert_eq!(
                tier_i.estimated_memory_bytes(),
                tier_i.recompute_estimated_memory_bytes()
            );
            assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
            assert_eq!(tier_i.register_dirty_end, tier_r.register_dirty_end);
            assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        }
    }

    #[test]
    fn fast_wave14_array_shapes_builtin_reg_index_promotion_and_regexp_cache_match_tier_r() {
        let sec1 = r#"
            var q = [];
            var emptyArr = [];
            var i = 0;
            var popSum = 0;
            var emptyUndefs = 0;
            while (i < 40) {
                q.push(i);
                q.push(i + 1);
                popSum = popSum + q.pop();
                if (q.length > 8) {
                    popSum = popSum + q.shift();
                }
                if (emptyArr.pop() === undefined) {
                    emptyUndefs = emptyUndefs + 1;
                }
                if (emptyArr.shift() === undefined) {
                    emptyUndefs = emptyUndefs + 1;
                }
                i = i + 1;
            }
            // Hoist Object.prototype so `while (k < 6)` compiles as a pure
            // hoisted quantum and exercises mid-quantum `cached_array_proto_tail`
            // invalidation when `objProto[0]` is mutated while `Array.prototype`
            // remains unmaterialized.
            var objProto = Object.prototype;
            var afterObjProto = [];
            var k = 0;
            while (k < 6) {
                if (k === 3) {
                    objProto[0] = 999;
                }
                afterObjProto.push(k);
                k = k + 1;
            }
            delete Object.prototype[0];
            // Inherited `Object.prototype.length` on a fresh `[]` must bail to
            // Tier-R rather than assuming length 0.
            var inheritedLenArr = [];
            var inheritedLenOk = 0;
            objProto.length = 5;
            var p = 0;
            while (p < 2) {
                if (p === 0) {
                    inheritedLenArr.push(77);
                } else {
                    if (inheritedLenArr.pop() === 77) {
                        inheritedLenOk = inheritedLenOk + 1;
                    }
                }
                p = p + 1;
            }
            delete Object.prototype.length;
            "" + popSum + "|" + q.length + "|" + emptyUndefs + "|" + afterObjProto.length + "|" + inheritedLenOk;
        "#;
        let sec2 = r#"
            var n = 6;
            var a = [];
            var b = [];
            var r = 0;
            while (r < n) {
                var ra = [];
                var rb = [];
                var c = 0;
                while (c < n) {
                    ra.push((r + c) % 7);
                    rb.push((r - c) % 5);
                    c = c + 1;
                }
                a.push(ra);
                b.push(rb);
                r = r + 1;
            }
            var matSum = 0;
            r = 0;
            while (r < n) {
                var c2 = 0;
                while (c2 < n) {
                    var k2 = 0;
                    var acc = 0;
                    while (k2 < n) {
                        acc = acc + (a[r][k2] * b[k2][c2]);
                        k2 = k2 + 1;
                    }
                    matSum = matSum + acc;
                    c2 = c2 + 1;
                }
                r = r + 1;
            }
            "" + matSum;
        "#;
        let sec3 = r#"
            var re = /fox\d+bar/;
            var reHits = 0;
            var reCoercions = 0;
            var ownExecCalls = 0;
            var origExec = RegExp.prototype.exec;
            var badLastIndex = {
                valueOf: function() {
                    reCoercions = reCoercions + 1;
                    return 0;
                }
            };
            var customExec = function(str) {
                ownExecCalls = ownExecCalls + 1;
                return origExec.call(this, str);
            };
            function clearOwnExec(rx) {
                delete rx.exec;
            }
            var m = 0;
            while (m < 24) {
                var s = "quick" + m + "fox" + m + "bar";
                if (s.substr(0, 5) === "quick" && s.indexOf("fox") > 0) {
                    if (re.test(s)) {
                        reHits = reHits + 1;
                    }
                }
                if (m === 6) {
                    re.lastIndex = badLastIndex;
                    if (re.test("fox77bar")) {
                        reHits = reHits + 1;
                    }
                    re.lastIndex = 0;
                }
                if (m === 12) {
                    re.exec = customExec;
                    if (re.test("fox88bar")) {
                        reHits = reHits + 1;
                    }
                    clearOwnExec(re);
                }
                if (m === 18) {
                    re.compile("dog\\d+cat");
                    if (re.test("dog42cat")) {
                        reHits = reHits + 100;
                    }
                    if (re.test("fox99bar")) {
                        reHits = reHits + 1000;
                    }
                    re.compile("fox\\d+bar");
                }
                m = m + 1;
            }
            "" + reHits + "|" + reCoercions + "|" + ownExecCalls;
        "#;
        let combined = format!("{sec1}\n{sec2}\n{sec3}");
        for (label, src) in [
            ("sec1_queue_and_obj_proto", sec1),
            ("sec2_matrix_shapes_and_index_read", sec2),
            ("sec3_regexp_cache_invalidation", sec3),
            ("combined", combined.as_str()),
        ] {
            let module = lower_script(src);
            let prog = CompactTier1Program::compile(&module).expect("compact program");
            for profile in [
                InterpreterConfig::quickjs_defaults(),
                InterpreterConfig::v8_defaults(),
            ] {
                let mut cfg = profile.clone();
                cfg.instruction_budget = 2_000_000;
                cfg.granted_capabilities = test_capabilities();

                let mut tier_r = InterpreterCore::new(cfg.clone(), "wave14-parity");
                let r_res = tier_r
                    .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
                    .expect("Tier-R execution succeeds");

                let mut tier_i = InterpreterCore::new(cfg, "wave14-parity");
                let i_res = tier_i
                    .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
                    .expect("Tier-I execution succeeds");

                assert!(
                    tier_i.tier_i_specialized_instructions_executed > 0,
                    "{label}"
                );
                assert_eq!(i_res.value, r_res.value, "{label}: value");
                assert_eq!(
                    i_res.instructions_executed, r_res.instructions_executed,
                    "{label}: instructions_executed"
                );
                assert_eq!(
                    tier_i.estimated_memory_bytes(),
                    tier_r.estimated_memory_bytes(),
                    "{label}: estimated_memory_bytes"
                );
                assert_eq!(
                    tier_i.estimated_memory_bytes(),
                    tier_i.recompute_estimated_memory_bytes(),
                    "{label}: recompute_estimated_memory_bytes"
                );
                assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch, "{label}: seed_epoch");
                assert_eq!(
                    tier_i.register_dirty_end, tier_r.register_dirty_end,
                    "{label}: register_dirty_end"
                );
                assert_eq!(
                    tier_i.nondeterminism_trace, tier_r.nondeterminism_trace,
                    "{label}: nondeterminism_trace"
                );
            }
        }
    }

    #[test]
    fn fast_tarjan_return_from_callee_respects_exact_instruction_budget_exhaustion() {
        // Exercises BOTH Op::Return arms (scalar FastScalar return via `add`,
        // dynamic String return via `tag`) inside hoisted loops so returning
        // to the caller loop body (`fast_frames.is_empty()` at `ip != header_ip`)
        // never overshoots `instruction_budget` for any budget boundary.
        let src = r#"
            function add(a, b) {
                let t = a + b;
                let u = t * 3 - 1;
                return u;
            }
            function tag(n) {
                return "k" + n;
            }
            let sum = 0;
            let last = "";
            for (let i = 0; i < 50; i = i + 1) {
                let v = add(i, 1);
                sum = sum + v + i * 2 + 1;
                if (i % 5 === 0) {
                    last = tag(i);
                }
            }
            "" + sum + ":" + last;
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compact program");

        let mut saw_tier_i_exhaustion = false;
        for budget in 80u64..=240u64 {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.instruction_budget = budget;
            cfg.granted_capabilities = test_capabilities();

            let mut tier_r = InterpreterCore::new(cfg.clone(), "wave16-ret-budget");
            let r_res =
                tier_r.execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore);

            let mut tier_i = InterpreterCore::new(cfg, "wave16-ret-budget");
            let i_res =
                tier_i.execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore);

            let err_r = r_res.expect_err("Tier-R must exhaust tight budget");
            let err_i = i_res.expect_err("Tier-I must exhaust tight budget");
            assert_eq!(
                err_i, err_r,
                "budget={budget}: exact exhaustion error parity"
            );
            assert_eq!(
                tier_i.instructions_executed, tier_r.instructions_executed,
                "budget={budget}: exact instructions_executed"
            );
            assert!(
                tier_i.instructions_executed <= budget,
                "budget={budget}: never overshoot budget (got {})",
                tier_i.instructions_executed
            );
            assert_eq!(
                tier_i.nondeterminism_trace, tier_r.nondeterminism_trace,
                "budget={budget}: nondeterminism_trace"
            );
            if tier_i.tier_i_specialized_instructions_executed > 0 {
                saw_tier_i_exhaustion = true;
            }
        }
        assert!(
            saw_tier_i_exhaustion,
            "hoisted loop with callee returns must actually execute under Tier-I"
        );

        // Full completion parity across shared-key CreateProp/PropAdd + single-lookup
        // scalar & string dense-array index reads and overwrites/appends.
        let wave16_src = r#"
            function Pair(a, b) {
                this.first = a;
                this.second = b;
            }
            let nums = [1, 2, 3, 4];
            let strs = ["a", "bb", "ccc", "dddd"];
            let total = 0;
            let concat = "";
            for (let i = 0; i < 24; i = i + 1) {
                let lit = { idx: i, tag: "t" + i };
                let p = new Pair(i + 1, "p" + i);
                let slot = i % 4;
                nums[slot] = nums[slot] + lit.idx + p.first;
                total = total + nums[slot];
                concat = strs[slot] + ":" + lit.tag + ":" + p.second;
                if (i < 4) {
                    nums[4 + i] = i * 10;
                }
            }
            "" + total + "|" + nums.length + "|" + concat;
        "#;
        let w16_mod = lower_script(wave16_src);
        let w16_prog = CompactTier1Program::compile(&w16_mod).expect("compact program");
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_r = InterpreterCore::new(cfg.clone(), "wave16-parity-r");
        let r_res = tier_r
            .execute_with_trace_handoff(&w16_mod, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");
        let mut tier_i = InterpreterCore::new(cfg, "wave16-parity-r");
        let i_res = tier_i
            .execute_with_trace_handoff(&w16_mod, Some(&w16_prog), TraceHandoff::RetainInCore)
            .expect("Tier-I succeeds");

        assert!(tier_i.tier_i_specialized_instructions_executed > 0);
        assert_eq!(i_res.value, r_res.value);
        assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_i.recompute_estimated_memory_bytes()
        );
        assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
        assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
    }

    #[test]
    fn fast_tarjan_return_from_callee_checkpoint_guard_no_false_bail_and_cancels() {
        // Production `frankenctl` always installs a `CancellationToken` with
        // `checkpoint_density = 1000`. Returning from constructors/methods inside
        // a hoisted loop must check-and-advance `next_checkpoint_tick` in place
        // rather than ejecting to canonical Tier-R on every uncancelled checkpoint.
        let src = r#"
            class Counter {
                constructor(value) {
                    this.value = value;
                }
                bump() {
                    this.value = this.value + 1;
                    return this.value;
                }
            }
            var i = 0;
            var sum = 0;
            while (i < 1500) {
                var c = new Counter(i);
                sum = sum + c.bump();
                i = i + 1;
            }
            sum;
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compact program");

        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.checkpoint_density = 500;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_i_no_cp = InterpreterCore::new(cfg.clone(), "wave16b-no-cp-i");
        let no_cp_res = tier_i_no_cp
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I without checkpoint guard succeeds");

        cfg.cancellation_token = Some(crate::checkpoint::CancellationToken::new());

        let mut tier_r = InterpreterCore::new(cfg.clone(), "wave16b-cp");
        let r_res = tier_r
            .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");
        let mut tier_i = InterpreterCore::new(cfg.clone(), "wave16b-cp");
        let i_res = tier_i
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I succeeds");

        assert_eq!(i_res.value, r_res.value);
        assert_eq!(i_res.value, no_cp_res.value);
        assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        // Without false checkpoint ejections, an uncancelled checkpoint guard
        // executes the exact same Tier-I specialized op count as no guard.
        assert!(tier_i_no_cp.tier_i_specialized_instructions_executed > 0);
        assert_eq!(
            tier_i.tier_i_specialized_instructions_executed,
            tier_i_no_cp.tier_i_specialized_instructions_executed,
            "uncancelled checkpoint guard must not eject hoisted callee loops to Tier-R"
        );

        // Cancelled token still halts execution cleanly.
        let cancelled = crate::checkpoint::CancellationToken::new();
        cancelled.cancel();
        let mut cancel_cfg = cfg;
        cancel_cfg.cancellation_token = Some(cancelled);
        let mut tier_i_cancel = InterpreterCore::new(cancel_cfg, "wave16b-cp-cancel");
        let cancel_err = tier_i_cancel
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect_err("cancelled token must halt execution");
        assert!(
            matches!(cancel_err, super::InterpreterError::Cancelled),
            "expected Cancelled error, got {cancel_err:?}"
        );
    }

    #[test]
    fn tier_i_static_property_jump_if_not_and_return_undefined_match_tier_r() {
        let src = r#"
            function Box(x) {
                this.v = x;
                if (x < 0) return;
            }
            function step(box, i) {
                'use strict';
                if (i < 500) {
                    box.v = box.v + 1;
                    return;
                }
                box.v = box.v + 2;
            }
            let total = 0;
            let i = 0;
            while (i < 1000) {
                let b = new Box(i);
                step(b, i);
                total = total + b.v;
                i = i + 1;
            }
            total
        "#;
        let tree = CanonicalEs2020Parser
            .parse(src, ParseGoal::Script)
            .expect("parse");
        let ir0 = crate::ir_contract::Ir0Module::from_syntax_tree(tree, "static_ops_tier1.js");
        let ctx = LoweringContext::new("trace-static-t1", "dec-static-t1", "pol-static-t1");
        let module = lower_ir0_to_ir3(&ir0, &ctx).expect("lower").ir3;
        assert!(
            module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::GetPropertyStatic { .. })),
            "fixture must emit GetPropertyStatic"
        );
        assert!(
            module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::SetPropertyStatic { .. })),
            "fixture must emit SetPropertyStatic"
        );
        assert!(
            module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::SetPropertySloppyStatic { .. })),
            "fixture must emit SetPropertySloppyStatic"
        );
        assert!(
            module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::JumpIfNot { .. })),
            "fixture must emit JumpIfNot"
        );
        assert!(
            module
                .instructions
                .iter()
                .any(|i| matches!(i, Ir3Instruction::ReturnUndefined)),
            "fixture must emit ReturnUndefined"
        );

        let prog = CompactTier1Program::compile(&module).expect("compact tier1 program");
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_r = InterpreterCore::new(cfg.clone(), "static-ops");
        let r_res = tier_r
            .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");
        let mut tier_i = InterpreterCore::new(cfg, "static-ops");
        let i_res = tier_i
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I succeeds");

        assert_eq!(i_res.value, Value::Int(501_000));
        assert_eq!(i_res.value, r_res.value);
        assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_i.recompute_estimated_memory_bytes()
        );
        assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        assert!(
            tier_i.tier_i_specialized_instructions_executed >= 20_000,
            "expected >= 20_000 Tier-I specialized ops, got {}",
            tier_i.tier_i_specialized_instructions_executed
        );
    }

    #[test]
    fn wave18_outlined_ic_miss_and_single_tier_i_counter_match_tier_r() {
        let src = r#"
            var acc = 0;
            var tag = "init";
            var box = {};
            box.count = 0;
            box.label = "start";
            var i = 0;
            while (i < 600) {
                var fresh = {};
                fresh.k = i;
                fresh.s = (i & 1) === 0 ? "even-payload" : "odd";
                box.count = box.count + fresh.k;
                box.label = fresh.s;
                tag = box.label;
                acc = acc + box.count + tag.length;
                i = i + 1;
            }
            acc
        "#;
        let tree = CanonicalEs2020Parser
            .parse(src, ParseGoal::Script)
            .expect("parse");
        let ir0 = crate::ir_contract::Ir0Module::from_syntax_tree(tree, "wave18_outlined_ic.js");
        let ctx = LoweringContext::new("trace-w18-ic", "dec-w18-ic", "pol-w18-ic");
        let module = lower_ir0_to_ir3(&ir0, &ctx).expect("lower").ir3;
        let prog = CompactTier1Program::compile(&module).expect("compile Tier-I");

        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_r = InterpreterCore::new(cfg.clone(), "wave18-ic-r");
        let r_res = tier_r
            .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");
        let mut tier_i = InterpreterCore::new(cfg, "wave18-ic-r");
        let i_res = tier_i
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I succeeds");

        assert_eq!(i_res.value, r_res.value);
        assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_i.recompute_estimated_memory_bytes()
        );
        assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        assert!(
            tier_i.tier_i_specialized_instructions_executed >= 10_000,
            "expected >= 10_000 Tier-I specialized ops, got {}",
            tier_i.tier_i_specialized_instructions_executed
        );
        assert!(
            tier_i.tier_i_specialized_instructions_executed <= tier_i.tier_i_instructions_executed
        );
        // Single-op Tier-I prologue instructions execute outside the hoisted
        // quantum; the hoisted loop must account for virtually all Tier-I ops.
        assert!(
            tier_i.tier_i_instructions_executed - tier_i.tier_i_specialized_instructions_executed
                < 100
        );
    }

    #[test]
    fn wave18_sloppy_this_prologue_runs_in_tier_i_for_construct_and_method_and_bails_bare_call() {
        // 1. Sloppy constructor + sloppy prototype method stay in Tier-I without bailing.
        let construct_and_method_src = r#"
            function Pair(a, b) {
                this.a = a;
                this.b = b;
            }
            Pair.prototype.sum = function () {
                return this.a + this.b;
            };
            var total = 0;
            var i = 0;
            while (i < 500) {
                var p = new Pair(i, i + 1);
                total = total + p.sum();
                i = i + 1;
            }
            total
        "#;
        let mod_cm = lower_script(construct_and_method_src);
        let prog_cm = CompactTier1Program::compile(&mod_cm).expect("compile cm");
        assert!(
            prog_cm
                .fast_ops_slice()
                .iter()
                .any(|op| op.opcode == super::FastOpcode::SloppyThisPrologue),
            "sloppy constructor/method must compile builtin:SloppyThis prologue to SloppyThisPrologue"
        );
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_r_cm = InterpreterCore::new(cfg.clone(), "w18-sloppy-cm");
        let r_cm = tier_r_cm
            .execute_with_trace_handoff(&mod_cm, None, TraceHandoff::RetainInCore)
            .expect("Tier-R cm succeeds");
        let mut tier_i_cm = InterpreterCore::new(cfg.clone(), "w18-sloppy-cm");
        let i_cm = tier_i_cm
            .execute_with_trace_handoff(&mod_cm, Some(&prog_cm), TraceHandoff::RetainInCore)
            .expect("Tier-I cm succeeds");

        assert_eq!(i_cm.value, Value::Int(250_000));
        assert_eq!(i_cm.value, r_cm.value);
        assert_eq!(i_cm.instructions_executed, r_cm.instructions_executed);
        assert_eq!(
            tier_i_cm.estimated_memory_bytes(),
            tier_r_cm.estimated_memory_bytes()
        );
        assert_eq!(tier_i_cm.seed_epoch, tier_r_cm.seed_epoch);
        assert_eq!(
            tier_i_cm.nondeterminism_trace,
            tier_r_cm.nondeterminism_trace
        );
        assert!(
            tier_i_cm.tier_i_specialized_instructions_executed >= 10_000,
            "expected >= 10_000 Tier-I specialized ops across sloppy construct+method, got {}",
            tier_i_cm.tier_i_specialized_instructions_executed
        );

        // 2. Bare sloppy call (`this === undefined`) must bail cleanly to Tier-R
        // and resolve `globalThis` with bit-identical Tier-R state.
        let bare_call_src = r#"
            globalThis.tagVal = 7;
            function readGlobalTag() {
                return this.tagVal;
            }
            var acc = 0;
            var i = 0;
            while (i < 40) {
                acc = acc + readGlobalTag();
                i = i + 1;
            }
            acc
        "#;
        let mod_bare = lower_script(bare_call_src);
        let prog_bare = CompactTier1Program::compile(&mod_bare).expect("compile bare");
        let mut tier_r_bare = InterpreterCore::new(cfg.clone(), "w18-sloppy-bare");
        let r_bare = tier_r_bare
            .execute_with_trace_handoff(&mod_bare, None, TraceHandoff::RetainInCore)
            .expect("Tier-R bare succeeds");
        let mut tier_i_bare = InterpreterCore::new(cfg, "w18-sloppy-bare");
        let i_bare = tier_i_bare
            .execute_with_trace_handoff(&mod_bare, Some(&prog_bare), TraceHandoff::RetainInCore)
            .expect("Tier-I bare succeeds");

        assert_eq!(i_bare.value, Value::Int(280));
        assert_eq!(i_bare.value, r_bare.value);
        assert_eq!(i_bare.instructions_executed, r_bare.instructions_executed);
        assert_eq!(
            tier_i_bare.estimated_memory_bytes(),
            tier_r_bare.estimated_memory_bytes()
        );
        assert_eq!(tier_i_bare.seed_epoch, tier_r_bare.seed_epoch);
        assert_eq!(
            tier_i_bare.nondeterminism_trace,
            tier_r_bare.nondeterminism_trace
        );
    }

    #[test]
    fn wave18_aara_block_yields_at_fast_loop_header_without_cancellation_token() {
        // Regression test for `[RC-E1]` straight-line basic-block fallthrough
        // stepping over a Tarjan fast-loop header when `cancellation_token` is
        // `None`: after an iteration-0 bailout (lazy constructor prototype
        // materialization), iterations 1..N must immediately re-enter
        // `execute_hoisted_fast_tarjan_quantum` identically to the
        // checkpoint-guarded path.
        let src = r#"
            function Cell(v) {
                this.v = v;
            }
            var acc = 0;
            for (var i = 0; i < 500; i = i + 1) {
                var c = new Cell(i);
                acc = acc + c.v + 1;
            }
            acc
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compile compact");

        let mut cfg_no_cp = InterpreterConfig::quickjs_defaults();
        cfg_no_cp.instruction_budget = 2_000_000;
        cfg_no_cp.granted_capabilities = test_capabilities();

        let mut cfg_with_cp = cfg_no_cp.clone();
        cfg_with_cp.cancellation_token = Some(crate::checkpoint::CancellationToken::new());

        let mut tier_r = InterpreterCore::new(cfg_no_cp.clone(), "w18-aara-header");
        let r_res = tier_r
            .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");

        let mut tier_i_no_cp = InterpreterCore::new(cfg_no_cp, "w18-aara-header");
        let i_no_cp = tier_i_no_cp
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I without cancellation token succeeds");

        let mut tier_i_with_cp = InterpreterCore::new(cfg_with_cp, "w18-aara-header");
        let i_with_cp = tier_i_with_cp
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I with cancellation token succeeds");

        assert_eq!(i_no_cp.value, Value::Int(125_250));
        assert_eq!(i_no_cp.value, r_res.value);
        assert_eq!(i_with_cp.value, r_res.value);
        assert_eq!(i_no_cp.instructions_executed, r_res.instructions_executed);
        assert_eq!(i_with_cp.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i_no_cp.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(tier_i_no_cp.seed_epoch, tier_r.seed_epoch);
        assert_eq!(
            tier_i_no_cp.nondeterminism_trace,
            tier_r.nondeterminism_trace
        );
        assert_eq!(
            tier_i_no_cp.tier_i_specialized_instructions_executed,
            tier_i_with_cp.tier_i_specialized_instructions_executed,
            "AARA block fallthrough must yield at the fast-loop header so Tier-I specialized op count matches checkpointed dispatch"
        );
        assert!(
            tier_i_no_cp.tier_i_specialized_instructions_executed >= 6_000,
            "expected >= 6_000 Tier-I specialized ops after iteration-0 bailout, got {}",
            tier_i_no_cp.tier_i_specialized_instructions_executed
        );
    }

    #[test]
    fn wave19_hoisted_memory_ceiling_closure_mask_truthy_and_string_concat_match_tier_r() {
        // 1. Direct boundary equivalence of `fast_quantum_max_base_mem` vs
        //    `memory_request_exceeds_budget`, including `u64::MAX` overflow sentinel.
        for max_mem in [0u64, 128, 65_536, u64::MAX - 1, u64::MAX] {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.max_total_memory_bytes = max_mem;
            let core = InterpreterCore::new(cfg, "w19-mem-bound");
            let cap = core.fast_quantum_max_base_mem(max_mem);
            let mut probes = vec![
                0u64,
                1,
                127,
                128,
                129,
                65_535,
                65_536,
                65_537,
                u64::MAX - 1,
                u64::MAX,
            ];
            if let Some(c) = cap {
                probes.push(c.saturating_sub(1));
                probes.push(c);
                probes.push(c.saturating_add(1));
            }
            for req in probes {
                let fast_exceeds = cap.is_none_or(|c| req > c);
                let canon_exceeds = core.memory_request_exceeds_budget(req, max_mem);
                assert_eq!(
                    fast_exceeds, canon_exceeds,
                    "memory ceiling mismatch for max_mem={max_mem}, req={req}, cap={cap:?}"
                );
            }
        }
        // 1b. Active sandbox boundaries:
        //     - `max_memory_bytes == 0` must return `None` so Tier-I yields to
        //       Tier-R's exact per-instruction monotonic memory-growth ratchet.
        //     - `max_memory_bytes > 0` must match `memory_request_exceeds_budget`
        //       across finite ceilings and `u64::MAX`, including console usage.
        {
            let mut zero_cfg = InterpreterConfig::quickjs_defaults();
            zero_cfg.sandbox_policy.max_memory_bytes = 0;
            let zero_core = InterpreterCore::new(zero_cfg, "w19-zero-sandbox");
            zero_core
                .active_sandbox
                .set(Some(super::super::ActiveSandbox {
                    memory_ceiling_bytes: zero_core.sandbox_memory_usage(),
                    instruction_index: 0,
                    timestamp_tick: 0,
                }));
            assert!(
                zero_core
                    .fast_quantum_max_base_mem(zero_core.config.max_total_memory_bytes)
                    .is_none(),
                "zero-growth sandbox must force bailout to Tier-R"
            );
        }
        for ceiling in [0u64, 128, 65_536, u64::MAX - 1, u64::MAX] {
            let mut sb_cfg = InterpreterConfig::quickjs_defaults();
            sb_cfg.max_total_memory_bytes = u64::MAX;
            sb_cfg.sandbox_policy.max_memory_bytes = 65_536;
            let mut sb_core = InterpreterCore::new(sb_cfg, "w19-sb-bound");
            sb_core.console_output_bytes = 64;
            sb_core
                .active_sandbox
                .set(Some(super::super::ActiveSandbox {
                    memory_ceiling_bytes: ceiling,
                    instruction_index: 0,
                    timestamp_tick: 0,
                }));
            let cap = sb_core.fast_quantum_max_base_mem(sb_core.config.max_total_memory_bytes);
            let mut probes = vec![0u64, 1, 63, 64, 65, 128, 65_536, u64::MAX - 1, u64::MAX];
            if let Some(c) = cap {
                probes.push(c.saturating_sub(1));
                probes.push(c);
                probes.push(c.saturating_add(1));
            }
            for req in probes {
                let fast_exceeds = cap.is_none_or(|c| req > c);
                let canon_exceeds = sb_core
                    .memory_request_exceeds_budget(req, sb_core.config.max_total_memory_bytes);
                assert_eq!(
                    fast_exceeds, canon_exceeds,
                    "sandbox ceiling mismatch for ceiling={ceiling}, req={req}, cap={cap:?}"
                );
            }
        }

        // 2. End-to-end Tier-I vs Tier-R parity covering:
        //    - closure-to-closure calls (`special_closure_meta_mask == 0`,
        //      `ClosureTable::get`, `all_static_registers`, proven-static frame clear)
        //    - `Str + Int` and `Int + Str` (negative, zero, multi-digit, non-ASCII, >64B)
        //    - `fast_is_truthy` across Bool, Int, Float (0.0/NaN/1.5), Str, Undefined, Null, Object
        //    - safe-int and float `Lt`/`Lte`/`Gt`/`Gte`
        let src = r#"
            function makeAdder(base) {
                return function(x, y) {
                    return base + x + y;
                };
            }
            var add10 = makeAdder(10);
            var sum = 0;
            var last = "";
            var longPrefix = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
            var vals = [false, true, 0, 1, -0.0, 0.0 / 0.0, 1.5, "", "ok", undefined, null, {}];
            for (var i = 0; i < 400; i = i + 1) {
                var a = add10(i, i & 7);
                var s1 = "k" + (-i) + ":" + (i % 9);
                var s2 = (i - 10) + "π" + i;
                var s3 = (i === 399) ? (longPrefix + i) : s1;
                last = s2;
                var probe = vals[i % 12];
                var branchBonus = 0;
                if (probe) {
                    branchBonus = 3;
                }
                if (!probe) {
                    branchBonus = branchBonus + 1;
                }
                var cmpBonus = (i <= 200 ? 1 : 0) + (i >= 100 ? 2 : 0) + (a > 50 ? 1 : 0);
                sum = sum + a + s1.length + s2.length + s3.length + branchBonus + cmpBonus;
            }
            sum + last.length
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compile compact");
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_r = InterpreterCore::new(cfg.clone(), "w19-parity");
        let r_res = tier_r
            .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");
        let mut tier_i = InterpreterCore::new(cfg, "w19-parity");
        let i_res = tier_i
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I succeeds");

        assert_eq!(i_res.value, r_res.value);
        assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_i.recompute_estimated_memory_bytes()
        );
        assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
        assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        assert!(
            tier_i.tier_i_specialized_instructions_executed >= 5_000,
            "expected >= 5_000 Tier-I specialized ops, got {}",
            tier_i.tier_i_specialized_instructions_executed
        );

        // 3. Synthetic IR3 >2^53 integer comparison must match Tier-R f64 rounding
        //    (9_007_199_254_740_992 as f64 == 9_007_199_254_740_993 as f64).
        let mut big_mod = crate::ir_contract::Ir3Module::new(
            crate::hash_tiers::ContentHash::compute(b"w19-big-int-lt"),
            "w19-big-int-lt.js",
        );
        big_mod.instructions = vec![
            Ir3Instruction::LoadInt { dst: 0, value: 0 },
            Ir3Instruction::LoadInt { dst: 1, value: 4 },
            Ir3Instruction::LoadInt {
                dst: 2,
                value: 9_007_199_254_740_992,
            },
            Ir3Instruction::LoadInt {
                dst: 3,
                value: 9_007_199_254_740_993,
            },
            Ir3Instruction::LoadInt { dst: 4, value: 0 },
            // Loop header at IP 5:
            Ir3Instruction::Lt {
                dst: 5,
                lhs: 2,
                rhs: 3,
            },
            Ir3Instruction::JumpIf { cond: 5, target: 8 },
            Ir3Instruction::Inc { dst: 4, src: 4 },
            Ir3Instruction::Inc { dst: 0, src: 0 },
            Ir3Instruction::Lt {
                dst: 6,
                lhs: 0,
                rhs: 1,
            },
            Ir3Instruction::JumpIf { cond: 6, target: 5 },
            Ir3Instruction::Return { value: 4 },
        ];
        let big_prog = CompactTier1Program::compile(&big_mod).expect("compile big_mod");
        let mut big_cfg = InterpreterConfig::quickjs_defaults();
        big_cfg.instruction_budget = 10_000;
        big_cfg.granted_capabilities = test_capabilities();
        let mut big_r = InterpreterCore::new(big_cfg.clone(), "w19-big-lt");
        let br = big_r
            .execute_with_trace_handoff(&big_mod, None, TraceHandoff::RetainInCore)
            .expect("Tier-R big_mod");
        let mut big_i = InterpreterCore::new(big_cfg, "w19-big-lt");
        let bi = big_i
            .execute_with_trace_handoff(&big_mod, Some(&big_prog), TraceHandoff::RetainInCore)
            .expect("Tier-I big_mod");
        assert_eq!(bi.value, Value::Int(4));
        assert_eq!(bi.value, br.value);
        assert_eq!(bi.instructions_executed, br.instructions_executed);
        assert!(
            big_i.tier_i_specialized_instructions_executed >= 20,
            "expected >= 20 Tier-I specialized ops in big_mod loop, got {}",
            big_i.tier_i_specialized_instructions_executed
        );
    }

    #[test]
    fn wave20_pure_bit_float_scalar_hoisted_witness_and_index_fast_path_match_tier_r() {
        // 1. Exhaustive bit-exact check of pure-bit IEEE-754 `fast_js_number_to_scalar`
        //    and `fast_js_number_to_non_nan_scalar` against canonical `js_number_to_value`.
        let probes: [f64; 31] = [
            0.0,
            -0.0,
            f64::from_bits(1),                     // smallest positive subnormal
            f64::from_bits(0x8000_0000_0000_0001), // smallest negative subnormal
            f64::from_bits(0x000F_FFFF_FFFF_FFFF), // largest subnormal
            0.25,
            -0.25,
            0.5,
            -0.5,
            f64::from_bits(0x3FEF_FFFF_FFFF_FFFF), // 1.0 - ulp
            1.0,
            -1.0,
            f64::from_bits(0x3FF0_0000_0000_0001), // 1.0 + ulp
            1.5,
            -1.5,
            42.0,
            -42.0,
            3.141592653589793,
            (1i64 << 52) as f64 - 1.0,
            (1i64 << 52) as f64,
            -((1i64 << 52) as f64),
            ((1i64 << 52) as f64) + 0.5,
            MAX_SAFE_INTEGER as f64,
            -(MAX_SAFE_INTEGER as f64),
            9_007_199_254_740_992.0,  // 2^53 (first non-safe integer)
            -9_007_199_254_740_992.0, // -2^53
            1e20,
            -1e20,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ];
        for v in probes {
            let canon = super::super::js_number_to_value(v);
            let fast = super::fast_js_number_to_scalar(v).into_value();
            let non_nan = super::fast_js_number_to_non_nan_scalar(v);
            if v.is_nan() {
                assert!(non_nan.is_none(), "NaN must yield None");
                assert!(matches!(fast, Value::Float(f) if f.is_nan()));
                assert!(matches!(canon, Value::Float(f) if f.is_nan()));
            } else {
                let got = non_nan.expect("non-NaN must yield Some").into_value();
                assert_eq!(
                    got,
                    canon,
                    "non-NaN mismatch for {v:?} ({:#018x})",
                    v.to_bits()
                );
                assert_eq!(
                    fast,
                    canon,
                    "fast mismatch for {v:?} ({:#018x})",
                    v.to_bits()
                );
                if let (Value::Float(a), Value::Float(b)) = (&got, &canon) {
                    assert_eq!(
                        a.inner().to_bits(),
                        b.inner().to_bits(),
                        "float bit pattern mismatch for {v:?}"
                    );
                }
            }
        }
        // Check a signaling-NaN bit pattern too (abs_bits > 0x7FF0_0000_0000_0000).
        let snan = f64::from_bits(0x7FF0_0000_0000_0001);
        assert!(super::fast_js_number_to_non_nan_scalar(snan).is_none());

        // 2. End-to-end Tier-I vs Tier-R parity across:
        //    - Float arithmetic loop (non-int, exact-int, -0.0, >2^53, NaN bailout)
        //    - Global LoadName/PutName + monomorphic PropRead with hoisted det_witness
        //    - Dense array indexing with scalars, nested arrays (a[r][k]), and strings (cold path)
        //    - Closure LoadScoped/StoreScoped with Label::Public
        let src = r#"
            function makeAcc(seed) {
                var offset = seed;
                return function(x) {
                    offset = offset + 1;
                    return x + offset;
                };
            }
            var bump = makeAcc(5);
            var obj = { a: 1.5, b: 2, c: 3.25, d: 4 };
            var mat = [[1, 2, 3, 4], [5, 6, 7, 8], [9, 10, 11, 12], [13, 14, 15, 16]];
            var strs = ["alpha", "beta", "gamma", "delta"];
            var acc = 0.0;
            var sum = 0;
            var strLen = 0;
            var i = 0;
            while (i < 400) {
                acc = acc + (i * 0.5) / 3.14159;
                acc = acc * 1.0000001 - 0.0000001;
                var row = mat[i & 3];
                sum = sum + obj.a + obj.b + obj.c + obj.d + row[0] + row[3] + bump(i);
                strLen = strLen + strs[i & 3].length;
                i = i + 1;
            }
            var nanCheck = (0 / 0) !== (0 / 0) ? 1 : 0;
            var negZeroCheck = (1 / (-0.0 * 1)) < 0 ? 2 : 0;
            Math.floor(acc) + sum + strLen + nanCheck + negZeroCheck
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compile compact");
        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_r = InterpreterCore::new(cfg.clone(), "w20-parity");
        let r_res = tier_r
            .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");
        let mut tier_i = InterpreterCore::new(cfg, "w20-parity");
        let i_res = tier_i
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I succeeds");

        assert_eq!(i_res.value, r_res.value);
        assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_i.recompute_estimated_memory_bytes()
        );
        assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
        assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        assert!(
            tier_i.tier_i_specialized_instructions_executed >= 5_000,
            "expected >= 5_000 Tier-I specialized ops, got {}",
            tier_i.tier_i_specialized_instructions_executed
        );

        // 3. Speculative witness refusal parity: when `Op::GetProperty` / `Op::LoadName`
        //    returns a string that exceeds `max_total_memory_bytes`, hoisted `det_witness`
        //    must remain untouched on bailout so Tier-R records the exact same witness.
        let refusal_src = r#"
            var arr = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"];
            var s = "";
            var k = 0;
            while (k < 200) {
                s = s + arr[0];
                k = k + 1;
            }
            s.length
        "#;
        let refusal_mod = lower_script(refusal_src);
        let refusal_prog = CompactTier1Program::compile(&refusal_mod).expect("compile refusal");
        let mut refusal_cfg = InterpreterConfig::quickjs_defaults();
        refusal_cfg.instruction_budget = 200_000;
        refusal_cfg.granted_capabilities = test_capabilities();
        let probe_core = InterpreterCore::new(refusal_cfg.clone(), "w20-refusal-probe");
        refusal_cfg.max_total_memory_bytes =
            probe_core.estimated_memory_bytes().saturating_add(4_096);
        let mut ref_r = InterpreterCore::new(refusal_cfg.clone(), "w20-refusal");
        let r_err = ref_r
            .execute_with_trace_handoff(&refusal_mod, None, TraceHandoff::RetainInCore)
            .expect_err("Tier-R must hit memory budget");
        let mut ref_i = InterpreterCore::new(refusal_cfg, "w20-refusal");
        let i_err = ref_i
            .execute_with_trace_handoff(
                &refusal_mod,
                Some(&refusal_prog),
                TraceHandoff::RetainInCore,
            )
            .expect_err("Tier-I must hit memory budget identically");
        assert_eq!(i_err, r_err);
        assert_eq!(ref_i.instructions_executed, ref_r.instructions_executed);
        assert_eq!(ref_i.nondeterminism_trace, ref_r.nondeterminism_trace);
    }

    #[test]
    fn wave21_single_tick_counter_contiguous_scc_callee_stop_and_soa_globals_match_tier_r() {
        // 1. `Option<Value>` must use `Value`'s enum niche so `LargeKeyedValues::values`
        //    keeps exact power-of-2 (32-byte) stride on hot global/property slots.
        assert_eq!(
            std::mem::size_of::<Option<Value>>(),
            std::mem::size_of::<Value>()
        );
        assert!(std::mem::size_of::<Option<Value>>().is_power_of_two());

        // 2. Exercise EVERY multi-tick opcode (`LoadName`, `SetProperty` overwrite/add,
        //    dense array overwrite/append) alongside single-tick ops, `copy_other_scalar_into_static`
        //    / `overwrite_other_static_slot_from_ref` (Bool/Null/Undefined/Function/Closure),
        //    and nested callee frames.
        let src = r#"
            function helper(x, flag) {
                if (flag) {
                    return x + 3;
                }
                return x + 1;
            }
            function makeBump(seed) {
                var s = seed;
                return function(v) {
                    s = s + 1;
                    return v + s;
                };
            }
            var fnRef = helper;
            var cloRef = makeBump(10);
            var flag = true;
            var empty = null;
            var undef = undefined;
            var obj = { a: 1, b: 2.5, flag: false, f: helper, c: cloRef };
            var arr = [1, 2, 3, 4];
            var i = 0;
            var sum = 0;
            while (i < 200) {
                flag = (i & 1) === 0;
                obj.a = i;
                obj.b = i * 0.5;
                obj.flag = flag;
                arr[i & 3] = i + 1;
                if (i < 20) {
                    arr[arr.length] = i * 2;
                }
                var fresh = {};
                fresh.x = i;
                fresh.y = flag;
                var extra = (empty === null && undef === undefined) ? 1 : 0;
                sum = sum + fnRef(i, flag) + cloRef(i) + obj.a + obj.b + arr[i & 3] + fresh.x + extra;
                i = i + 1;
            }
            sum + arr.length
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compile compact");

        // Verify contiguous SCC metadata matches `fast_loop_scc_ids` across every IP.
        let fast_sccs = prog.fast_loop_scc_ids_slice();
        let mut saw_contiguous_quantum = false;
        for header_ip in 0..module.instructions.len() {
            if let Some(q) = prog.fast_loop_quantum_at(header_ip)
                && q.scc_contiguous_len > 0
            {
                saw_contiguous_quantum = true;
                let lo = q.scc_lo as usize;
                let len = q.scc_contiguous_len as usize;
                assert!(lo + len <= fast_sccs.len());
                for (ip, &scc) in fast_sccs.iter().enumerate() {
                    let in_range = ip.wrapping_sub(lo) < len;
                    assert_eq!(
                        in_range,
                        scc == q.header_scc_id,
                        "contiguous SCC range mismatch at ip={ip} for header={header_ip}"
                    );
                }
            }
        }
        assert!(
            saw_contiguous_quantum,
            "expected at least one contiguous Tarjan loop quantum"
        );

        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_r = InterpreterCore::new(cfg.clone(), "w21-parity");
        let r_res = tier_r
            .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");
        let mut tier_i = InterpreterCore::new(cfg, "w21-parity");
        let i_res = tier_i
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I succeeds");

        assert_eq!(i_res.value, r_res.value);
        assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_i.recompute_estimated_memory_bytes()
        );
        assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
        assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        assert!(
            tier_i.tier_i_specialized_instructions_executed >= 4_000,
            "expected >= 4_000 Tier-I ops, got {}",
            tier_i.tier_i_specialized_instructions_executed
        );

        // 3. Exact `callee_effective_stop` & `header_stop_tick` budget-exhaustion parity
        //    across tight budgets landing inside a callee frame.
        let callee_src = r#"
            function step(a, b) {
                var c = a + b;
                var d = c + 1;
                return d + a;
            }
            var i = 0;
            var acc = 0;
            while (i < 50) {
                acc = acc + step(i, 2);
                i = i + 1;
            }
            acc
        "#;
        let callee_mod = lower_script(callee_src);
        let callee_prog = CompactTier1Program::compile(&callee_mod).expect("compile callee");
        for budget in [120u64, 121, 122, 125, 128, 129, 130, 135, 140, 200] {
            let mut bcfg = InterpreterConfig::quickjs_defaults();
            bcfg.instruction_budget = budget;
            bcfg.granted_capabilities = test_capabilities();
            let mut br = InterpreterCore::new(bcfg.clone(), "w21-budget");
            let r_out =
                br.execute_with_trace_handoff(&callee_mod, None, TraceHandoff::RetainInCore);
            let mut bi = InterpreterCore::new(bcfg, "w21-budget");
            let i_out = bi.execute_with_trace_handoff(
                &callee_mod,
                Some(&callee_prog),
                TraceHandoff::RetainInCore,
            );
            assert_eq!(i_out.is_ok(), r_out.is_ok(), "budget={budget}");
            assert_eq!(
                bi.instructions_executed, br.instructions_executed,
                "budget={budget} ticks"
            );
            assert_eq!(
                bi.nondeterminism_trace, br.nondeterminism_trace,
                "budget={budget} witness"
            );
        }
    }

    #[test]
    fn wave22_create_prop_prop_add_and_single_switch_prop_read_match_tier_r() {
        let src = r#"
            function makeClosure(base) {
                var k = base;
                return function(x) {
                    k = k + 1;
                    return x + k;
                };
            }
            function Node(a, b, tag) {
                this.a = a;
                this.b = b;
                this.tag = tag;
            }
            var clo = makeClosure(5);
            var shapeA = { p: 1, q: 2.5, flag: true, empty: null, undef: undefined, fn: makeClosure, cl: clo };
            var shapeB = { extra: 9, p: 3, q: 4.5, flag: false };
            var i = 0;
            var sum = 0;
            while (i < 160) {
                var lit = {
                    a: i,
                    b: i * 0.5,
                    obj: shapeA,
                    flag: (i & 1) === 0,
                    empty: null,
                    undef: undefined,
                    label: "k" + (i & 7),
                    fn: makeClosure,
                    cl: clo
                };
                var n = new Node(i, i + 1.25, "n" + (i & 3));
                var poly = (i & 1) === 0 ? shapeA : shapeB;
                var extra = (lit.empty === null && lit.undef === undefined && lit.flag === ((i & 1) === 0)) ? 1 : 0;
                sum = sum + lit.a + lit.b + lit.obj.p + n.a + n.b + poly.p + poly.q + extra + lit.cl(1);
                i = i + 1;
            }
            sum
        "#;
        let module = lower_script(src);
        let prog = CompactTier1Program::compile(&module).expect("compile compact");

        let mut cfg = InterpreterConfig::quickjs_defaults();
        cfg.instruction_budget = 2_000_000;
        cfg.granted_capabilities = test_capabilities();

        let mut tier_r = InterpreterCore::new(cfg.clone(), "w22-parity");
        let r_res = tier_r
            .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
            .expect("Tier-R succeeds");
        let mut tier_i = InterpreterCore::new(cfg, "w22-parity");
        let i_res = tier_i
            .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
            .expect("Tier-I succeeds");

        assert_eq!(i_res.value, r_res.value);
        assert_eq!(i_res.instructions_executed, r_res.instructions_executed);
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_r.estimated_memory_bytes()
        );
        assert_eq!(
            tier_i.estimated_memory_bytes(),
            tier_i.recompute_estimated_memory_bytes()
        );
        assert_eq!(tier_i.seed_epoch, tier_r.seed_epoch);
        assert_eq!(tier_i.nondeterminism_trace, tier_r.nondeterminism_trace);
        assert!(
            tier_i.tier_i_specialized_instructions_executed >= 3_000,
            "expected >= 3_000 Tier-I ops, got {}",
            tier_i.tier_i_specialized_instructions_executed
        );
    }

    #[test]
    fn shape_loop_monomorphic_props_aliasing_overflow_and_budgets_match_tier_r() {
        use crate::deterministic_replay::WitnessMode;
        let cases: &[(&str, &str)] = &[
            (
                "monomorphic_4prop_rw",
                r#"
                    const o = { a: 1, b: 2, c: 3, d: 4 };
                    let sum = 0;
                    for (let i = 0; i < 600; i++) {
                        o.a = i;
                        sum += o.a + o.b + o.c + o.d;
                    }
                    sum
                "#,
            ),
            (
                "aliased_receiver_store_to_load",
                r#"
                    const o = { a: 10, b: 20 };
                    const alias = o;
                    let sum = 0;
                    for (let i = 0; i < 400; i++) {
                        o.a = i + 3;
                        sum += alias.a + o.b;
                    }
                    sum + o.a
                "#,
            ),
            (
                "function_backing_changes_at_one_read_site",
                r#"
                    function sum(f) {
                        let s = 0;
                        for (let i = 0; i < 150; ++i) s += f.cost;
                        return s;
                    }
                    const f = function(){}, g = function(){}, h = x => x;
                    f.cost = 2; g.cost = 5; h.padding = 1; h.cost = 7;
                    let result = sum(f) + sum(g) + sum(h);
                    f.cost = 11;
                    result += sum(f);
                    Object.defineProperty(g, "cost", {get(){return this === g ? 13 : 0;}});
                    result + sum(g)
                "#,
            ),
            (
                "smi_overflow_bails_and_replays_exact",
                r#"
                    const o = { a: 0, b: 1 };
                    let sum = 0;
                    for (let i = 0; i < 60; i++) {
                        o.a = 2147483630 + i;
                        sum += o.a + o.b;
                    }
                    sum + o.a
                "#,
            ),
            (
                "forwarded_counter_crosses_smi_limit",
                r#"
                    const o = {k: 0};
                    let sum = 0;
                    for (let i = 2147483548; i < 2147483770; ++i) {
                        o.k = i;
                        sum += o.k;
                    }
                    sum + o.k
                "#,
            ),
            (
                "invariant_read_reaches_inexact_sum",
                r#"
                    const o = {k: 7};
                    let sum = 9007199254740000;
                    for (let i = 0; i < 300; ++i) sum += o.k;
                    sum
                "#,
            ),
            (
                "neg_zero_mul_bails_exact",
                r#"
                    const o = { k: 0 };
                    let acc = 0;
                    for (let i = -30; i < 30; i++) {
                        o.k = i;
                        acc = o.k * 0;
                    }
                    1 / acc
                "#,
            ),
            (
                "pure_int_bitor_loop",
                r#"
                    let s = 0;
                    for (let i = 0; i < 600; i++) {
                        s = (s + i) | 0;
                    }
                    s
                "#,
            ),
            (
                "shaped_overflow_over_8_props",
                r#"
                    const o = { p0: 1, p1: 2, p2: 3, p3: 4, p4: 5, p5: 6, p6: 7, p7: 8, p8: 9, p9: 10 };
                    let sum = 0;
                    for (let i = 0; i < 300; i++) {
                        o.p9 = i;
                        sum += o.p0 + o.p8 + o.p9;
                    }
                    sum
                "#,
            ),
        ];

        for &(name, src) in cases {
            let module = lower_script(src);
            let prog = CompactTier1Program::compile(&module).expect("compile compact");
            for mode in [
                WitnessMode::CanonicalPropertyResolution,
                WitnessMode::ComposableV1,
                WitnessMode::CompactDiagnosticTuple,
                WitnessMode::BoundaryOnly,
            ] {
                let mut cfg = InterpreterConfig::quickjs_defaults();
                cfg.instruction_budget = 2_000_000;
                cfg.granted_capabilities = test_capabilities();
                cfg.witness_mode = mode;

                let mut tier_r = InterpreterCore::new(cfg.clone(), "shape-loop-parity");
                let r_res = tier_r
                    .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
                    .expect("Tier-R succeeds");
                let mut tier_i = InterpreterCore::new(cfg, "shape-loop-parity");
                let i_res = tier_i
                    .execute_with_trace_handoff(&module, Some(&prog), TraceHandoff::RetainInCore)
                    .expect("Tier-I succeeds");

                assert_eq!(i_res.value, r_res.value, "{name} mode={mode:?} value");
                assert_eq!(
                    i_res.instructions_executed, r_res.instructions_executed,
                    "{name} mode={mode:?} ticks"
                );
                assert_eq!(
                    tier_i.estimated_memory_bytes(),
                    tier_r.estimated_memory_bytes(),
                    "{name} mode={mode:?} est_mem"
                );
                assert_eq!(
                    tier_i.seed_epoch, tier_r.seed_epoch,
                    "{name} mode={mode:?} seed_epoch"
                );
                assert_eq!(
                    tier_i.nondeterminism_trace, tier_r.nondeterminism_trace,
                    "{name} mode={mode:?} witness"
                );
                assert_eq!(
                    tier_i.events, tier_r.events,
                    "{name} mode={mode:?} events (including tier_promotion)"
                );
            }
        }

        // Tight budget boundary sweep across warmup, batching, and promotion.
        let budget_mod = lower_script(cases[0].1);
        let budget_prog = CompactTier1Program::compile(&budget_mod).expect("compile budget");
        for budget in [150u64, 250, 500, 1500, 1600, 1620, 2000, 4000] {
            let mut bcfg = InterpreterConfig::quickjs_defaults();
            bcfg.instruction_budget = budget;
            bcfg.granted_capabilities = test_capabilities();
            let mut br = InterpreterCore::new(bcfg.clone(), "shape-loop-budget");
            let r_out =
                br.execute_with_trace_handoff(&budget_mod, None, TraceHandoff::RetainInCore);
            let mut bi = InterpreterCore::new(bcfg, "shape-loop-budget");
            let i_out = bi.execute_with_trace_handoff(
                &budget_mod,
                Some(&budget_prog),
                TraceHandoff::RetainInCore,
            );
            assert_eq!(i_out.is_ok(), r_out.is_ok(), "budget={budget}");
            assert_eq!(
                bi.instructions_executed, br.instructions_executed,
                "budget={budget} ticks"
            );
            assert_eq!(bi.seed_epoch, br.seed_epoch, "budget={budget} seed_epoch");
            assert_eq!(
                bi.nondeterminism_trace, br.nondeterminism_trace,
                "budget={budget} witness"
            );
            assert_eq!(bi.events, br.events, "budget={budget} events");
        }

        // Polymorphic-caller monomorphic-body loop (`PolyPropRead` inside `shape_loop`)
        // across all three witness modes.
        let poly_src = r#"
            function sumProps(o) {
                let s = 0;
                for (let i = 0; i < 150; i++) {
                    s += o.a + o.b;
                }
                return s;
            }
            sumProps({ a: 1, b: 2 }) + sumProps({ pad: 9, a: 3, b: 4 }) + sumProps({ a: 5, b: 6 })
        "#;
        let poly_mod = lower_script(poly_src);
        let poly_prog = CompactTier1Program::compile(&poly_mod).expect("compile poly");
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::ComposableV1,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::BoundaryOnly,
        ] {
            let mut pcfg = InterpreterConfig::quickjs_defaults();
            pcfg.instruction_budget = 2_000_000;
            pcfg.granted_capabilities = test_capabilities();
            pcfg.witness_mode = mode;

            let mut tr = InterpreterCore::new(pcfg.clone(), "shape-loop-poly");
            let rr = tr
                .execute_with_trace_handoff(&poly_mod, None, TraceHandoff::RetainInCore)
                .expect("poly Tier-R");
            let mut ti = InterpreterCore::new(pcfg, "shape-loop-poly");
            let ri = ti
                .execute_with_trace_handoff(&poly_mod, Some(&poly_prog), TraceHandoff::RetainInCore)
                .expect("poly Tier-I");
            assert_eq!(ri.value, rr.value, "poly mode={mode:?} value");
            assert_eq!(
                ri.instructions_executed, rr.instructions_executed,
                "poly mode={mode:?} ticks"
            );
            assert_eq!(
                ti.seed_epoch, tr.seed_epoch,
                "poly mode={mode:?} seed_epoch"
            );
            assert_eq!(
                ti.nondeterminism_trace, tr.nondeterminism_trace,
                "poly mode={mode:?} witness"
            );
            assert_eq!(ti.events, tr.events, "poly mode={mode:?} events");
        }

        // Cancellation checkpoint polling in `shape_loop`: pre-cancelled token
        // must discard scratch cleanly and abort via checkpoint.
        use crate::checkpoint::CancellationToken;
        let cancel_mod = lower_script(cases[0].1);
        let cancel_prog = CompactTier1Program::compile(&cancel_mod).expect("compile cancel");
        let token = CancellationToken::new();
        token.cancel();
        let mut ccfg = InterpreterConfig::quickjs_defaults();
        ccfg.instruction_budget = 2_000_000;
        ccfg.checkpoint_density = 64;
        ccfg.granted_capabilities = test_capabilities();
        ccfg.cancellation_token = Some(token);
        let mut core_c = InterpreterCore::new(ccfg, "shape-loop-cancel");
        let res = core_c.execute_with_trace_handoff(
            &cancel_mod,
            Some(&cancel_prog),
            TraceHandoff::RetainInCore,
        );
        assert!(
            res.is_err(),
            "pre-cancelled shape_loop must abort via checkpoint"
        );

        // WitnessMode isolation via ModuleIcKey: running the same module across
        // BoundaryOnly -> CompactDiagnosticTuple -> CanonicalPropertyResolution
        // on one core must never leak a `(0, 0)` BoundaryOnly sentinel witness.
        let iso_mod = lower_script(cases[0].1);
        let iso_prog = CompactTier1Program::compile(&iso_mod).expect("compile iso");
        let mut icfg = InterpreterConfig::quickjs_defaults();
        icfg.instruction_budget = 2_000_000;
        icfg.granted_capabilities = test_capabilities();
        icfg.witness_mode = WitnessMode::BoundaryOnly;
        let mut reuse_core = InterpreterCore::new(icfg, "shape-loop-ic-key");
        let b_out = reuse_core
            .execute_with_trace_handoff(&iso_mod, Some(&iso_prog), TraceHandoff::RetainInCore)
            .expect("boundary run");
        assert_eq!(b_out.value, Value::Int(185_100));
        assert_eq!(
            reuse_core
                .nondeterminism_trace
                .deterministic_witness
                .event_count,
            0
        );
        for mode in [
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::ComposableV1,
            WitnessMode::CanonicalPropertyResolution,
        ] {
            reuse_core.config.witness_mode = mode;
            let reuse_out = reuse_core
                .execute_with_trace_handoff(&iso_mod, Some(&iso_prog), TraceHandoff::RetainInCore)
                .expect("reuse mode run");
            let mut fresh_cfg = InterpreterConfig::quickjs_defaults();
            fresh_cfg.instruction_budget = 2_000_000;
            fresh_cfg.granted_capabilities = test_capabilities();
            fresh_cfg.witness_mode = mode;
            let mut fresh_r = InterpreterCore::new(fresh_cfg, "shape-loop-ic-key");
            let fresh_out = fresh_r
                .execute_with_trace_handoff(&iso_mod, None, TraceHandoff::RetainInCore)
                .expect("fresh Tier-R");
            assert_eq!(reuse_out.value, fresh_out.value, "reuse {mode:?} value");
            assert_eq!(
                reuse_core.nondeterminism_trace.deterministic_witness,
                fresh_r.nondeterminism_trace.deterministic_witness,
                "reuse {mode:?} witness"
            );
            assert!(
                reuse_core
                    .nondeterminism_trace
                    .deterministic_witness
                    .event_count
                    > 0,
                "reuse {mode:?} must fold non-zero events"
            );
        }
    }

    #[test]
    fn shape_loop_dense_packed_smi_and_array_length_header_match_tier_r() {
        use crate::deterministic_replay::WitnessMode;

        let cases: &[(&str, &str)] = &[
            (
                "fixed_and_dynamic_indices_bail_after_a_completed_prefix",
                "const a=[3,5,7,9], b={x:11}; let s=0;
                 for (let i=0;i<600;i++) s+=a[1]+b.x+a[i>>5]+a[0];
                 String(s);",
            ),
            (
                "index_written_later_is_loop_carried",
                "const a=[3,5,7,9]; let k=0, s=0;
                 for (let i=0;i<600;i++){s+=a[k]+a[3]; k=(k+1)&3;} s;",
            ),
            (
                "fixed_index_does_not_survive_alias_mutation",
                "const a=[3,5,7,9], b=a; let s=0;
                 for (let i=0;i<600;i++){s+=a[1]; b[1]=i;} s;",
            ),
            (
                "fixed_alias_read_bails_on_intermediate_overflow",
                "const a=[1000000,1]; let s=9007199234740991;
                 for (let i=0;i<150;i++){s+=a[0]; s-=a[1];} s;",
            ),
            (
                "dense_masked_read_2op_header",
                r#"
                    const arr = [];
                    for (let i = 0; i < 64; i++) arr.push((i * 7 + 3) | 0);
                    let sum = 0;
                    for (let i = 0; i < 600; i++) {
                        sum += arr[i & 63];
                    }
                    sum
                "#,
            ),
            (
                "dense_array_length_3op_header",
                r#"
                    const arr = [];
                    for (let i = 0; i < 400; i++) arr.push(i * 3 - 50);
                    let sum = 0;
                    for (let i = 0; i < arr.length; i++) {
                        sum += arr[i];
                    }
                    sum
                "#,
            ),
            (
                "dense_array_length_plus_shaped_prop",
                r#"
                    const arr = [];
                    for (let i = 0; i < 300; i++) arr.push(i + 1);
                    const cfg = { bias: 11, scale: 2 };
                    let sum = 0;
                    for (let i = 0; i < arr.length; i++) {
                        sum += arr[i] * cfg.scale + cfg.bias;
                    }
                    sum
                "#,
            ),
            (
                "dense_oob_positive_bail",
                r#"
                    const arr = [];
                    for (let i = 0; i < 40; i++) arr.push(i + 1);
                    let sum = 0;
                    for (let i = 0; i <= arr.length; i++) {
                        sum += arr[i];
                    }
                    String(sum)
                "#,
            ),
            (
                "dense_negative_index_bail",
                r#"
                    const arr = [];
                    for (let i = 0; i < 40; i++) arr.push(i + 1);
                    let sum = 0;
                    for (let i = 30; i >= -5; i--) {
                        sum += arr[i];
                    }
                    String(sum)
                "#,
            ),
            (
                "self_mutating_3op_header_bound",
                r#"
                    const o = { n: 200 };
                    let sum = 0;
                    for (let i = 0; i < o.n; i++) {
                        o.n = o.n - 1;
                        sum += i;
                    }
                    sum * 1000 + o.n
                "#,
            ),
            (
                "dense_overflow_rollback_with_witness",
                r#"
                    const arr = [];
                    for (let i = 0; i < 64; i++) arr.push(1000000);
                    let sum = 9007199234740991;
                    for (let i = 0; i < 50; i++) {
                        sum += arr[i & 63];
                    }
                    sum
                "#,
            ),
        ];

        for &(name, src) in cases {
            let module = lower_script(src);
            let program = CompactTier1Program::compile(&module).expect("compile compact");
            for mode in [
                WitnessMode::CanonicalPropertyResolution,
                WitnessMode::ComposableV1,
                WitnessMode::CompactDiagnosticTuple,
                WitnessMode::BoundaryOnly,
            ] {
                let mut cfg = InterpreterConfig::quickjs_defaults();
                cfg.instruction_budget = 2_000_000;
                cfg.granted_capabilities = test_capabilities();
                cfg.witness_mode = mode;

                let mut tier_r = InterpreterCore::new(cfg.clone(), "shape-loop-dense");
                let r_res = tier_r
                    .execute_with_trace_handoff(&module, None, TraceHandoff::RetainInCore)
                    .expect("Tier-R execution");

                let mut tier_i = InterpreterCore::new(cfg, "shape-loop-dense");
                let i_res = tier_i
                    .execute_with_trace_handoff(&module, Some(&program), TraceHandoff::RetainInCore)
                    .expect("Tier-I execution");

                assert_eq!(i_res.value, r_res.value, "{name} mode={mode:?} value");
                assert_eq!(
                    i_res.instructions_executed, r_res.instructions_executed,
                    "{name} mode={mode:?} ticks"
                );
                assert_eq!(
                    tier_i.estimated_memory_bytes(),
                    tier_r.estimated_memory_bytes(),
                    "{name} mode={mode:?} est_mem"
                );
                assert_eq!(
                    tier_i.seed_epoch, tier_r.seed_epoch,
                    "{name} mode={mode:?} seed_epoch"
                );
                assert_eq!(
                    tier_i.nondeterminism_trace, tier_r.nondeterminism_trace,
                    "{name} mode={mode:?} witness"
                );
                assert_eq!(tier_i.events, tier_r.events, "{name} mode={mode:?} events");
            }
        }

        // Tight instruction budget sweep on `for (let i = 0; i < arr.length; i++)`.
        let budget_mod = lower_script(cases[1].1);
        let budget_prog = CompactTier1Program::compile(&budget_mod).expect("compile dense budget");
        for budget in [4500u64, 5200, 5800, 6500, 7500] {
            let mut bcfg = InterpreterConfig::quickjs_defaults();
            bcfg.instruction_budget = budget;
            bcfg.granted_capabilities = test_capabilities();
            let mut br = InterpreterCore::new(bcfg.clone(), "shape-loop-dense-budget");
            let r_out =
                br.execute_with_trace_handoff(&budget_mod, None, TraceHandoff::RetainInCore);
            let mut bi = InterpreterCore::new(bcfg, "shape-loop-dense-budget");
            let i_out = bi.execute_with_trace_handoff(
                &budget_mod,
                Some(&budget_prog),
                TraceHandoff::RetainInCore,
            );
            assert_eq!(i_out.is_ok(), r_out.is_ok(), "dense budget={budget}");
            assert_eq!(
                bi.instructions_executed, br.instructions_executed,
                "dense budget={budget} ticks"
            );
            assert_eq!(
                bi.seed_epoch, br.seed_epoch,
                "dense budget={budget} seed_epoch"
            );
            assert_eq!(
                bi.nondeterminism_trace, br.nondeterminism_trace,
                "dense budget={budget} witness"
            );
            assert_eq!(bi.events, br.events, "dense budget={budget} events");
        }
    }
}
