//! Machine-free Tier-B S1 scalar-loop/function lowering into canonical
//! `S1NativeRegionPlan`, exact OSR/deopt register maps, deterministic
//! `--safe-mode` fallback, and optional `franken_native_capsule` bridge
//! (`bd-perf-v8-qjs-gap-closure-e3bf8.8` / `[PERF-W7]`).
//!
//! Respects `#![forbid(unsafe_code)]` and `ADR-0010` trust boundaries:
//! - FrankenEngine owns JS semantics and emits strictly backend-neutral,
//!   address-free, machine-code-free `S1NativeRegionPlan` plans.
//! - Plans commit via length-prefixed canonical SHA-256 (`ContentHash`) to the
//!   source `Ir3Module` hash, semantics/lowering schema versions, S1 op stream,
//!   OSR entry guards, and per-PC deoptimization safepoint tables.
//! - Every admitted region preserves exact Tier-R JS semantics, safe-integer
//!   overflow/negative-zero transitions, instruction-budget accounting, and
//!   `Label::Public` IFC non-interference (any taint, hostcall, capability
//!   requirement, dynamic property, or `--safe-mode` fails closed).
//! - Under `feature = "native-capsule-fixed-probe"`, structurally verified
//!   `SumToExclusiveU64` loops lower directly into `FixedNativeRegionPlanV0`
//!   and execute through the pinned Cranelift `franken_native_capsule` worker
//!   and runtime with two-phase authorization and retirement receipts.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::baseline_interpreter::{MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, Value};
use crate::hash_tiers::ContentHash;
use crate::ifc_artifacts::Label;
use crate::ir_contract::{InstrIndex, Ir3FunctionDesc, Ir3Instruction, Ir3Module, Reg};

/// Canonical schema identifier for machine-free Tier-B S1 native region plans.
pub const TIER_B_S1_PLAN_SCHEMA_V1: &str = "franken-engine.tier-b-s1-native-region-plan.v1";

/// Semantics version digest seed bound into every S1 plan hash.
pub const TIER_B_S1_SEMANTICS_V1: &str = "franken-engine.tier-b-s1-scalar-semantics.v1";

/// Lowering version digest seed bound into every S1 plan hash.
pub const TIER_B_S1_LOWERING_V1: &str = "franken-engine.tier-b-s1-ir3-lowering.v1";

/// Largest `n` such that `sum(0..n) = n * (n - 1) / 2 <= MAX_SAFE_INTEGER`
/// (`134_217_728 * 134_217_727 / 2 = 9_007_199_187_632_128 <= 9_007_199_254_740_991`).
/// Inputs above this bound cannot be represented losslessly as exact JS safe
/// integers and therefore fail closed / fall back to Tier-R.
pub const MAX_SAFE_SUM_TO_EXCLUSIVE_INPUT: u64 = 134_217_728;

/// Default maximum S1 operations allowed in a single lowered region.
pub const DEFAULT_MAX_S1_REGION_OPS: usize = 1024;

/// Default maximum frame register width eligible for S1 lowering.
pub const DEFAULT_MAX_S1_FRAME_REGISTERS: u32 = 256;

/// Policy and admission configuration for Tier-B S1 lowering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierBS1Config {
    /// Deterministic safe-mode kill switch (`--safe-mode`): refuses all Tier-B
    /// S1 admissions so execution stays strictly on Tier-R.
    pub safe_mode: bool,
    /// Maximum number of IR3/S1 instructions admitted into a single region.
    pub max_region_ops: usize,
    /// Maximum frame register count admitted into a single region.
    pub max_frame_registers: u32,
    /// Entry-module IFC flow label ceiling. Non-`Public` ceilings fail closed.
    pub entry_flow_label_ceiling: Label,
    /// Refuse modules with any declared `required_capabilities` (default `true`).
    pub require_zero_capabilities: bool,
}

impl Default for TierBS1Config {
    fn default() -> Self {
        Self {
            safe_mode: false,
            max_region_ops: DEFAULT_MAX_S1_REGION_OPS,
            max_frame_registers: DEFAULT_MAX_S1_FRAME_REGISTERS,
            entry_flow_label_ceiling: Label::Public,
            require_zero_capabilities: true,
        }
    }
}

/// Reason a module or candidate region was refused from Tier-B S1 admission.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S1RefusalReason {
    /// Operator or orchestrator enabled deterministic `--safe-mode`.
    SafeModeDisabled,
    /// Module entry flow ceiling exceeds `Label::Public`.
    NonPublicLabelFlow { ceiling: Label },
    /// Module requires ambient or hostcall capabilities.
    CapabilityEffectPresent { capability_count: usize },
    /// Region instruction count is zero or exceeds `max_region_ops`.
    RegionOpBudgetExceeded { op_count: usize, max_ops: usize },
    /// Frame register count exceeds `max_frame_registers`.
    FrameRegisterBudgetExceeded { frame_size: u32, max_registers: u32 },
    /// Function is a generator or uses unsupported prologue semantics.
    UnsupportedFunctionKind { function_index: u32 },
    /// Region contains an instruction outside the pure scalar S1 island.
    UnsupportedOpcode {
        ir3_ip: InstrIndex,
        mnemonic: String,
    },
    /// Branch target jumps outside the closed region without a valid exit edge.
    InvalidBranchTarget {
        ir3_ip: InstrIndex,
        target: InstrIndex,
    },
    /// Register index falls outside the declared frame window.
    RegisterOutOfBounds {
        ir3_ip: InstrIndex,
        reg: Reg,
        frame_size: u32,
    },
    /// ADR-0010 owner authorization is missing, still `proposed`, lacks a
    /// configured trusted owner key, or failed strict Ed25519 verification.
    Adr0010Unapproved { reason: String },
}

/// Classification of an admitted S1 region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S1RegionKind {
    /// Pure scalar natural loop (identified via IR3 backedge).
    ScalarLoop,
    /// Pure scalar leaf function (entire `Ir3FunctionDesc` body).
    ScalarFunction,
}

/// Expected runtime scalar value kind for OSR entry and deopt materialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S1SlotType {
    /// Any S1 scalar (`Int`, `Bool`, `Null`, `Undefined`) with `Label::Public`.
    PublicScalar,
    /// Signed safe integer (`Value::Int`) with `Label::Public`.
    PublicSafeInt,
}

/// Explicit bidirectional mapping between an S1 virtual slot and an IR3 register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct S1RegisterMapping {
    /// Virtual register index in the S1 region frame.
    pub s1_slot: u16,
    /// Corresponding IR3 register index in the Tier-R frame.
    pub ir3_reg: Reg,
    /// Required runtime type + IFC invariant at entry/deopt.
    pub slot_type: S1SlotType,
}

/// Branch target inside an S1 region: either an in-region S1 PC or a clean exit
/// back to a known IR3 instruction pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S1BranchTarget {
    /// In-region target PC (`0..ops.len()`).
    LocalPc(u32),
    /// Region exit edge back to Tier-R at `ir3_ip`.
    ExitIr3Ip(InstrIndex),
}

/// Machine-free S1 scalar opcode island (strict subset of `Ir3Instruction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S1Op {
    LoadInt { dst: u16, value: i64 },
    LoadBool { dst: u16, value: bool },
    LoadNull { dst: u16 },
    LoadUndefined { dst: u16 },
    Move { dst: u16, src: u16 },
    Add { dst: u16, lhs: u16, rhs: u16 },
    Sub { dst: u16, lhs: u16, rhs: u16 },
    Mul { dst: u16, lhs: u16, rhs: u16 },
    Div { dst: u16, lhs: u16, rhs: u16 },
    Mod { dst: u16, lhs: u16, rhs: u16 },
    UnaryNeg { dst: u16, src: u16 },
    UnaryPlus { dst: u16, src: u16 },
    Inc { dst: u16, src: u16 },
    Dec { dst: u16, src: u16 },
    LogicalNot { dst: u16, src: u16 },
    BitNot { dst: u16, src: u16 },
    Void { dst: u16, src: u16 },
    Lt { dst: u16, lhs: u16, rhs: u16 },
    Lte { dst: u16, lhs: u16, rhs: u16 },
    Gt { dst: u16, lhs: u16, rhs: u16 },
    Gte { dst: u16, lhs: u16, rhs: u16 },
    Eq { dst: u16, lhs: u16, rhs: u16 },
    StrictEq { dst: u16, lhs: u16, rhs: u16 },
    NotEq { dst: u16, lhs: u16, rhs: u16 },
    StrictNotEq { dst: u16, lhs: u16, rhs: u16 },
    BitAnd { dst: u16, lhs: u16, rhs: u16 },
    BitOr { dst: u16, lhs: u16, rhs: u16 },
    BitXor { dst: u16, lhs: u16, rhs: u16 },
    Shl { dst: u16, lhs: u16, rhs: u16 },
    Shr { dst: u16, lhs: u16, rhs: u16 },
    Ushr { dst: u16, lhs: u16, rhs: u16 },
    Jump { target: S1BranchTarget },
    JumpIf { cond: u16, target: S1BranchTarget },
    JumpIfNot { cond: u16, target: S1BranchTarget },
    JumpIfNullish { cond: u16, target: S1BranchTarget },
    Return { value: u16 },
    ReturnUndefined,
    Halt,
}

/// One lowered S1 instruction paired with its exact originating IR3 IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1Instruction {
    /// Originating `Ir3Module::instructions` index for exact deopt resumption.
    pub ir3_ip: InstrIndex,
    /// Lowered S1 operation.
    pub op: S1Op,
}

/// Exact reason an S1 execution bails out to Tier-R at a deopt safepoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum S1DeoptReason {
    /// A live-in register carried a non-`Label::Public` IFC label.
    NonPublicLabelGuardFailed,
    /// An operand did not satisfy the S1 scalar type guard (e.g. string/float/object).
    TypeGuardFailed,
    /// Arithmetic result fell outside `MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER`.
    IntegerOverflow,
    /// Operation would produce IEEE-754 `-0.0` (`-0`, `0 * -1`, `-4 % 2`, `0 / -1`).
    NegativeZeroTransition,
    /// Division or modulo by zero, or non-exact integer quotient.
    DivisionByZeroOrFractional,
    /// Deterministic instruction budget reached zero before the next op.
    InstructionBudgetExhausted,
    /// Deliberate test-injected mid-region deoptimization.
    InjectedDeopt,
}

/// On-Stack Replacement (OSR) entry descriptor binding live-in IR3 registers
/// and entry guards to an S1 region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1OsrEntryMap {
    /// IR3 instruction pointer where OSR enters the region.
    pub entry_ir3_ip: InstrIndex,
    /// Local S1 PC corresponding to `entry_ir3_ip` (always `0` for canonical plans).
    pub entry_s1_pc: u32,
    /// Sorted live-in registers that must be read from Tier-R and checked
    /// against `Label::Public` + scalar type guards on entry.
    pub live_in_registers: Vec<S1RegisterMapping>,
    /// Sorted live-out registers written by the region that must be materialized
    /// back into Tier-R on normal exit or deopt.
    pub live_out_registers: Vec<S1RegisterMapping>,
}

/// Exact deoptimization safepoint for one S1 PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1DeoptSafepoint {
    /// Local S1 PC at which the bailout check fires (before side effects).
    pub s1_pc: u32,
    /// Exact IR3 IP at which Tier-R resumes execution.
    pub resume_ir3_ip: InstrIndex,
    /// Deterministic sorted register map needed to materialize Tier-R state.
    pub live_registers: Vec<S1RegisterMapping>,
    /// Exhaustive sorted set of bailout causes possible at this PC.
    pub possible_reasons: Vec<S1DeoptReason>,
}

/// Structural recognition of a canonical `SumToExclusiveU64` loop pattern
/// (`acc += idx; idx += 1; idx < limit`) eligible for the pinned
/// `franken_native_capsule` fixed probe (`FixedRegionOperation::SumToExclusiveU64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1FixedProbeMatch {
    /// IR3 register holding the integer accumulator (`s`).
    pub accumulator_reg: Reg,
    /// IR3 register holding the induction variable (`i`).
    pub index_reg: Reg,
    /// IR3 register holding the exclusive upper bound (`n`).
    pub limit_reg: Reg,
    /// Compile-time constant upper bound when proven in the preheader/function.
    pub known_constant_limit: Option<u64>,
    /// Number of IR3 instructions executed per loop iteration (for exact
    /// instruction-accounting parity with Tier-R).
    pub ir3_ops_per_iteration: u64,
}

/// Machine-code-free, canonical Tier-B S1 Native Region Plan owned by
/// FrankenEngine per ADR-0010.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1NativeRegionPlan {
    /// Plan schema version (`TIER_B_S1_PLAN_SCHEMA_V1`).
    pub schema_version: String,
    /// Semantics identity digest (`ContentHash::compute(TIER_B_S1_SEMANTICS_V1)`).
    pub semantics_hash: ContentHash,
    /// Lowering identity digest (`ContentHash::compute(TIER_B_S1_LOWERING_V1)`).
    pub lowering_hash: ContentHash,
    /// Content hash of the originating `Ir3Module`.
    pub ir3_content_hash: ContentHash,
    /// Loop vs leaf-function classification.
    pub region_kind: S1RegionKind,
    /// Optional originating function index in `Ir3Module::function_table`.
    pub function_index: Option<u32>,
    /// Originating function name, if known.
    pub function_name: Option<String>,
    /// Frame width (registers `0..frame_size`).
    pub frame_size: u32,
    /// Entry IR3 instruction index.
    pub entry_ir3_ip: InstrIndex,
    /// Sorted exit IR3 instruction indices reachable from the region.
    pub exit_ir3_ips: Vec<InstrIndex>,
    /// Compact S1 instruction stream (`pc = 0..ops.len()`).
    pub ops: Vec<S1Instruction>,
    /// Exact OSR entry map and live-in / live-out register descriptors.
    pub osr_entry: S1OsrEntryMap,
    /// Exact deoptimization safepoints keyed by local S1 PC.
    pub deopt_safepoints: BTreeMap<u32, S1DeoptSafepoint>,
    /// Optional structural match for the pinned Cranelift `SumToExclusiveU64`
    /// native-capsule fixed probe.
    pub fixed_probe_match: Option<S1FixedProbeMatch>,
    /// Canonical SHA-256 digest binding every normative field above.
    pub plan_hash: ContentHash,
}

/// Refused candidate recorded during S1 region discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1RejectedCandidate {
    pub region_kind: S1RegionKind,
    pub entry_ir3_ip: InstrIndex,
    pub function_index: Option<u32>,
    pub reason: S1RefusalReason,
}

/// Aggregate result of running Tier-B S1 discovery & lowering over an `Ir3Module`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1LoweringReport {
    /// Hash of the analyzed `Ir3Module`.
    pub ir3_content_hash: ContentHash,
    /// Whether `--safe-mode` forced deterministic fallback.
    pub safe_mode_active: bool,
    /// Module-level refusal when admission failed before per-region scanning.
    pub module_refusal: Option<S1RefusalReason>,
    /// Admitted, integrity-sealed S1 region plans in deterministic order.
    pub plans: Vec<S1NativeRegionPlan>,
    /// Rejected candidate loops/functions with exact fail-closed reasons.
    pub rejected: Vec<S1RejectedCandidate>,
}

/// Materialized register snapshot produced on clean region exit or deopt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1MaterializedState {
    /// Exact IR3 IP at which Tier-R resumes (or exited to).
    pub resume_ir3_ip: InstrIndex,
    /// Exact number of S1/IR3 instructions completed before exit/deopt.
    pub instructions_executed: u64,
    /// Materialized IR3 register values (`ir3_reg -> Value`), sorted.
    pub registers: BTreeMap<Reg, Value>,
}

/// Terminal outcome of executing an `S1NativeRegionPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum S1ExecutionOutcome {
    /// Region executed a `Return` / `ReturnUndefined` instruction.
    Returned {
        value: Value,
        instructions_executed: u64,
        registers: BTreeMap<Reg, Value>,
    },
    /// Region executed `Halt`.
    Halted {
        completion_value: Value,
        instructions_executed: u64,
        registers: BTreeMap<Reg, Value>,
    },
    /// Region exited cleanly along a declared exit branch to Tier-R.
    ExitedToIr3 { state: S1MaterializedState },
    /// Region bailed out at an exact `S1DeoptSafepoint` for Tier-R resumption.
    Deopted {
        s1_pc: u32,
        reason: S1DeoptReason,
        state: S1MaterializedState,
    },
}

/// Integrity verification error for an `S1NativeRegionPlan`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum S1PlanVerificationError {
    #[error("unsupported S1 plan schema version: {0}")]
    UnsupportedSchema(String),
    #[error("S1 plan semantics hash mismatch")]
    SemanticsHashMismatch,
    #[error("S1 plan lowering hash mismatch")]
    LoweringHashMismatch,
    #[error("S1 plan has no operations")]
    EmptyPlan,
    #[error("S1 plan canonical hash mismatch: expected {expected}, actual {actual}")]
    PlanHashMismatch {
        expected: ContentHash,
        actual: ContentHash,
    },
    #[error("S1 plan local branch target out of range at pc {pc}: target {target} >= {len}")]
    InvalidLocalBranch { pc: u32, target: u32, len: usize },
    #[error("S1 plan register {reg} exceeds frame_size {frame_size} at pc {pc}")]
    RegisterOutOfRange { pc: u32, reg: u16, frame_size: u32 },
    #[error("S1 plan missing required deopt safepoint at pc {pc}")]
    MissingDeoptSafepoint { pc: u32 },
    #[error("S1 plan deopt safepoint at pc {pc} has mismatched resume_ir3_ip")]
    DeoptSafepointMismatch { pc: u32 },
}

fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_branch_target(hasher: &mut Sha256, target: S1BranchTarget) {
    match target {
        S1BranchTarget::LocalPc(pc) => {
            hasher.update([0u8]);
            hasher.update(pc.to_le_bytes());
        }
        S1BranchTarget::ExitIr3Ip(ip) => {
            hasher.update([1u8]);
            hasher.update(ip.to_le_bytes());
        }
    }
}

fn hash_s1_op(hasher: &mut Sha256, op: S1Op) {
    match op {
        S1Op::LoadInt { dst, value } => {
            hasher.update([1u8]);
            hasher.update(dst.to_le_bytes());
            hasher.update(value.to_le_bytes());
        }
        S1Op::LoadBool { dst, value } => {
            hasher.update([2u8]);
            hasher.update(dst.to_le_bytes());
            hasher.update([u8::from(value)]);
        }
        S1Op::LoadNull { dst } => {
            hasher.update([3u8]);
            hasher.update(dst.to_le_bytes());
        }
        S1Op::LoadUndefined { dst } => {
            hasher.update([4u8]);
            hasher.update(dst.to_le_bytes());
        }
        S1Op::Move { dst, src } => {
            hasher.update([5u8]);
            hasher.update(dst.to_le_bytes());
            hasher.update(src.to_le_bytes());
        }
        S1Op::Add { dst, lhs, rhs } => hash_ternary(hasher, 6, dst, lhs, rhs),
        S1Op::Sub { dst, lhs, rhs } => hash_ternary(hasher, 7, dst, lhs, rhs),
        S1Op::Mul { dst, lhs, rhs } => hash_ternary(hasher, 8, dst, lhs, rhs),
        S1Op::Div { dst, lhs, rhs } => hash_ternary(hasher, 9, dst, lhs, rhs),
        S1Op::Mod { dst, lhs, rhs } => hash_ternary(hasher, 10, dst, lhs, rhs),
        S1Op::UnaryNeg { dst, src } => hash_binary(hasher, 11, dst, src),
        S1Op::UnaryPlus { dst, src } => hash_binary(hasher, 12, dst, src),
        S1Op::Inc { dst, src } => hash_binary(hasher, 13, dst, src),
        S1Op::Dec { dst, src } => hash_binary(hasher, 14, dst, src),
        S1Op::LogicalNot { dst, src } => hash_binary(hasher, 15, dst, src),
        S1Op::BitNot { dst, src } => hash_binary(hasher, 16, dst, src),
        S1Op::Void { dst, src } => hash_binary(hasher, 17, dst, src),
        S1Op::Lt { dst, lhs, rhs } => hash_ternary(hasher, 18, dst, lhs, rhs),
        S1Op::Lte { dst, lhs, rhs } => hash_ternary(hasher, 19, dst, lhs, rhs),
        S1Op::Gt { dst, lhs, rhs } => hash_ternary(hasher, 20, dst, lhs, rhs),
        S1Op::Gte { dst, lhs, rhs } => hash_ternary(hasher, 21, dst, lhs, rhs),
        S1Op::Eq { dst, lhs, rhs } => hash_ternary(hasher, 22, dst, lhs, rhs),
        S1Op::StrictEq { dst, lhs, rhs } => hash_ternary(hasher, 23, dst, lhs, rhs),
        S1Op::NotEq { dst, lhs, rhs } => hash_ternary(hasher, 24, dst, lhs, rhs),
        S1Op::StrictNotEq { dst, lhs, rhs } => hash_ternary(hasher, 25, dst, lhs, rhs),
        S1Op::BitAnd { dst, lhs, rhs } => hash_ternary(hasher, 26, dst, lhs, rhs),
        S1Op::BitOr { dst, lhs, rhs } => hash_ternary(hasher, 27, dst, lhs, rhs),
        S1Op::BitXor { dst, lhs, rhs } => hash_ternary(hasher, 28, dst, lhs, rhs),
        S1Op::Shl { dst, lhs, rhs } => hash_ternary(hasher, 29, dst, lhs, rhs),
        S1Op::Shr { dst, lhs, rhs } => hash_ternary(hasher, 30, dst, lhs, rhs),
        S1Op::Ushr { dst, lhs, rhs } => hash_ternary(hasher, 31, dst, lhs, rhs),
        S1Op::Jump { target } => {
            hasher.update([32u8]);
            hash_branch_target(hasher, target);
        }
        S1Op::JumpIf { cond, target } => {
            hasher.update([33u8]);
            hasher.update(cond.to_le_bytes());
            hash_branch_target(hasher, target);
        }
        S1Op::JumpIfNot { cond, target } => {
            hasher.update([34u8]);
            hasher.update(cond.to_le_bytes());
            hash_branch_target(hasher, target);
        }
        S1Op::JumpIfNullish { cond, target } => {
            hasher.update([35u8]);
            hasher.update(cond.to_le_bytes());
            hash_branch_target(hasher, target);
        }
        S1Op::Return { value } => {
            hasher.update([36u8]);
            hasher.update(value.to_le_bytes());
        }
        S1Op::ReturnUndefined => {
            hasher.update([37u8]);
        }
        S1Op::Halt => {
            hasher.update([38u8]);
        }
    }
}

fn hash_binary(hasher: &mut Sha256, tag: u8, dst: u16, src: u16) {
    hasher.update([tag]);
    hasher.update(dst.to_le_bytes());
    hasher.update(src.to_le_bytes());
}

fn hash_ternary(hasher: &mut Sha256, tag: u8, dst: u16, lhs: u16, rhs: u16) {
    hasher.update([tag]);
    hasher.update(dst.to_le_bytes());
    hasher.update(lhs.to_le_bytes());
    hasher.update(rhs.to_le_bytes());
}

fn hash_reg_mapping(hasher: &mut Sha256, m: S1RegisterMapping) {
    hasher.update(m.s1_slot.to_le_bytes());
    hasher.update(m.ir3_reg.to_le_bytes());
    let ty = match m.slot_type {
        S1SlotType::PublicScalar => 0u8,
        S1SlotType::PublicSafeInt => 1u8,
    };
    hasher.update([ty]);
}

fn hash_deopt_reason(hasher: &mut Sha256, reason: S1DeoptReason) {
    let tag = match reason {
        S1DeoptReason::NonPublicLabelGuardFailed => 1u8,
        S1DeoptReason::TypeGuardFailed => 2u8,
        S1DeoptReason::IntegerOverflow => 3u8,
        S1DeoptReason::NegativeZeroTransition => 4u8,
        S1DeoptReason::DivisionByZeroOrFractional => 5u8,
        S1DeoptReason::InstructionBudgetExhausted => 6u8,
        S1DeoptReason::InjectedDeopt => 7u8,
    };
    hasher.update([tag]);
}

impl S1NativeRegionPlan {
    /// Compute the deterministic canonical SHA-256 content hash over all
    /// normative plan fields (excluding `plan_hash` itself).
    #[must_use]
    pub fn compute_canonical_hash(&self) -> ContentHash {
        let mut hasher = Sha256::new();
        hash_bytes(&mut hasher, self.schema_version.as_bytes());
        hasher.update(self.semantics_hash.as_bytes());
        hasher.update(self.lowering_hash.as_bytes());
        hasher.update(self.ir3_content_hash.as_bytes());
        let kind_tag = match self.region_kind {
            S1RegionKind::ScalarLoop => 1u8,
            S1RegionKind::ScalarFunction => 2u8,
        };
        hasher.update([kind_tag]);
        match self.function_index {
            Some(idx) => {
                hasher.update([1u8]);
                hasher.update(idx.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        match &self.function_name {
            Some(name) => {
                hasher.update([1u8]);
                hash_bytes(&mut hasher, name.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update(self.frame_size.to_le_bytes());
        hasher.update(self.entry_ir3_ip.to_le_bytes());
        hasher.update((self.exit_ir3_ips.len() as u64).to_le_bytes());
        for &ip in &self.exit_ir3_ips {
            hasher.update(ip.to_le_bytes());
        }
        hasher.update((self.ops.len() as u64).to_le_bytes());
        for instr in &self.ops {
            hasher.update(instr.ir3_ip.to_le_bytes());
            hash_s1_op(&mut hasher, instr.op);
        }
        hasher.update(self.osr_entry.entry_ir3_ip.to_le_bytes());
        hasher.update(self.osr_entry.entry_s1_pc.to_le_bytes());
        hasher.update((self.osr_entry.live_in_registers.len() as u64).to_le_bytes());
        for &m in &self.osr_entry.live_in_registers {
            hash_reg_mapping(&mut hasher, m);
        }
        hasher.update((self.osr_entry.live_out_registers.len() as u64).to_le_bytes());
        for &m in &self.osr_entry.live_out_registers {
            hash_reg_mapping(&mut hasher, m);
        }
        hasher.update((self.deopt_safepoints.len() as u64).to_le_bytes());
        for (&pc, sp) in &self.deopt_safepoints {
            hasher.update(pc.to_le_bytes());
            hasher.update(sp.s1_pc.to_le_bytes());
            hasher.update(sp.resume_ir3_ip.to_le_bytes());
            hasher.update((sp.live_registers.len() as u64).to_le_bytes());
            for &m in &sp.live_registers {
                hash_reg_mapping(&mut hasher, m);
            }
            hasher.update((sp.possible_reasons.len() as u64).to_le_bytes());
            for &reason in &sp.possible_reasons {
                hash_deopt_reason(&mut hasher, reason);
            }
        }
        match self.fixed_probe_match {
            Some(m) => {
                hasher.update([1u8]);
                hasher.update(m.accumulator_reg.to_le_bytes());
                hasher.update(m.index_reg.to_le_bytes());
                hasher.update(m.limit_reg.to_le_bytes());
                match m.known_constant_limit {
                    Some(lim) => {
                        hasher.update([1u8]);
                        hasher.update(lim.to_le_bytes());
                    }
                    None => hasher.update([0u8]),
                }
                hasher.update(m.ir3_ops_per_iteration.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        let digest: [u8; 32] = hasher.finalize().into();
        ContentHash(digest)
    }

    /// Fail-closed structural and hash integrity check over this plan.
    pub fn verify_integrity(&self) -> Result<(), S1PlanVerificationError> {
        if self.schema_version != TIER_B_S1_PLAN_SCHEMA_V1 {
            return Err(S1PlanVerificationError::UnsupportedSchema(
                self.schema_version.clone(),
            ));
        }
        if self.semantics_hash != ContentHash::compute(TIER_B_S1_SEMANTICS_V1.as_bytes()) {
            return Err(S1PlanVerificationError::SemanticsHashMismatch);
        }
        if self.lowering_hash != ContentHash::compute(TIER_B_S1_LOWERING_V1.as_bytes()) {
            return Err(S1PlanVerificationError::LoweringHashMismatch);
        }
        if self.ops.is_empty() {
            return Err(S1PlanVerificationError::EmptyPlan);
        }
        let recomputed = self.compute_canonical_hash();
        if recomputed != self.plan_hash {
            return Err(S1PlanVerificationError::PlanHashMismatch {
                expected: self.plan_hash,
                actual: recomputed,
            });
        }
        let len = self.ops.len();
        if (self.osr_entry.entry_s1_pc as usize) >= len {
            return Err(S1PlanVerificationError::InvalidLocalBranch {
                pc: 0,
                target: self.osr_entry.entry_s1_pc,
                len,
            });
        }
        for mapping in self
            .osr_entry
            .live_in_registers
            .iter()
            .chain(self.osr_entry.live_out_registers.iter())
        {
            if u32::from(mapping.s1_slot) >= self.frame_size || mapping.ir3_reg >= self.frame_size {
                return Err(S1PlanVerificationError::RegisterOutOfRange {
                    pc: self.osr_entry.entry_s1_pc,
                    reg: mapping.s1_slot,
                    frame_size: self.frame_size,
                });
            }
        }
        for (idx, instr) in self.ops.iter().enumerate() {
            let pc = u32::try_from(idx).unwrap_or(u32::MAX);
            for reg in s1_op_all_regs(instr.op) {
                if u32::from(reg) >= self.frame_size {
                    return Err(S1PlanVerificationError::RegisterOutOfRange {
                        pc,
                        reg,
                        frame_size: self.frame_size,
                    });
                }
            }
            if let Some(S1BranchTarget::LocalPc(target)) = s1_op_branch_target(instr.op)
                && (target as usize) >= len
            {
                return Err(S1PlanVerificationError::InvalidLocalBranch { pc, target, len });
            }
            let sp = self
                .deopt_safepoints
                .get(&pc)
                .ok_or(S1PlanVerificationError::MissingDeoptSafepoint { pc })?;
            if sp.s1_pc != pc || sp.resume_ir3_ip != instr.ir3_ip {
                return Err(S1PlanVerificationError::DeoptSafepointMismatch { pc });
            }
            for mapping in &sp.live_registers {
                if u32::from(mapping.s1_slot) >= self.frame_size
                    || mapping.ir3_reg >= self.frame_size
                {
                    return Err(S1PlanVerificationError::RegisterOutOfRange {
                        pc,
                        reg: mapping.s1_slot,
                        frame_size: self.frame_size,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Discover and lower all eligible Tier-B S1 scalar functions and natural
/// loops in `ir3` under `config`.
///
/// Always deterministic and fail-closed:
/// - `config.safe_mode == true` refuses admission with
///   `S1RefusalReason::SafeModeDisabled`.
/// - Non-`Label::Public` `entry_flow_label_ceiling` refuses admission with
///   `S1RefusalReason::NonPublicLabelFlow`.
/// - Non-empty `ir3.required_capabilities` refuses admission when
///   `config.require_zero_capabilities` is set.
#[must_use]
pub fn lower_ir3_to_s1_region_plans(ir3: &Ir3Module, config: &TierBS1Config) -> S1LoweringReport {
    let ir3_content_hash = ir3.content_hash();
    if config.safe_mode {
        return S1LoweringReport {
            ir3_content_hash,
            safe_mode_active: true,
            module_refusal: Some(S1RefusalReason::SafeModeDisabled),
            plans: Vec::new(),
            rejected: Vec::new(),
        };
    }
    if config.entry_flow_label_ceiling != Label::Public {
        return S1LoweringReport {
            ir3_content_hash,
            safe_mode_active: false,
            module_refusal: Some(S1RefusalReason::NonPublicLabelFlow {
                ceiling: config.entry_flow_label_ceiling.clone(),
            }),
            plans: Vec::new(),
            rejected: Vec::new(),
        };
    }
    if config.require_zero_capabilities && !ir3.required_capabilities.is_empty() {
        return S1LoweringReport {
            ir3_content_hash,
            safe_mode_active: false,
            module_refusal: Some(S1RefusalReason::CapabilityEffectPresent {
                capability_count: ir3.required_capabilities.len(),
            }),
            plans: Vec::new(),
            rejected: Vec::new(),
        };
    }

    let mut plans = Vec::new();
    let mut rejected = Vec::new();

    let fn_ranges = compute_function_ranges(ir3);

    // 1. Attempt whole-function S1 lowering for each function descriptor.
    for (fn_idx, desc, start, end) in &fn_ranges {
        if desc.is_generator || desc.rest_param_index.is_some() {
            rejected.push(S1RejectedCandidate {
                region_kind: S1RegionKind::ScalarFunction,
                entry_ir3_ip: desc.entry,
                function_index: Some(*fn_idx),
                reason: S1RefusalReason::UnsupportedFunctionKind {
                    function_index: *fn_idx,
                },
            });
            continue;
        }
        match lower_closed_slice(
            ir3,
            &RegionSliceSpec {
                ir3_content_hash,
                region_kind: S1RegionKind::ScalarFunction,
                function_index: Some(*fn_idx),
                function_name: desc.name.clone(),
                frame_size: desc.frame_size,
                start: *start,
                end: *end,
                preheader_start: *start,
                enclosing_fn_end: *end,
            },
            config,
        ) {
            Ok(plan) => plans.push(plan),
            Err(reason) => rejected.push(S1RejectedCandidate {
                region_kind: S1RegionKind::ScalarFunction,
                entry_ir3_ip: desc.entry,
                function_index: Some(*fn_idx),
                reason,
            }),
        }
    }

    // 2. Discover natural scalar loops (backedges `target <= ip`) inside each
    //    function range so hot scalar loops inside larger non-S1 functions
    //    (e.g. scripts that call `console.log` after a loop) still receive
    //    their own canonical OSR-ready `S1NativeRegionPlan`.
    let mut seen_loop_entries: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (fn_idx, desc, fn_start, fn_end) in &fn_ranges {
        for ip in *fn_start..*fn_end {
            let Some(target_u32) = ir3_branch_target(&ir3.instructions[ip]) else {
                continue;
            };
            let target = target_u32 as usize;
            if target < *fn_start || target > ip || target >= *fn_end {
                continue;
            }
            let loop_start = target;
            let loop_end = ip + 1;
            if !seen_loop_entries.insert((loop_start, loop_end)) {
                continue;
            }
            // Avoid duplicating a loop that already spans the entire function
            // admitted above as a ScalarFunction.
            if loop_start == *fn_start && loop_end == *fn_end {
                continue;
            }
            match lower_closed_slice(
                ir3,
                &RegionSliceSpec {
                    ir3_content_hash,
                    region_kind: S1RegionKind::ScalarLoop,
                    function_index: Some(*fn_idx),
                    function_name: desc.name.clone(),
                    frame_size: desc.frame_size,
                    start: loop_start,
                    end: loop_end,
                    preheader_start: *fn_start,
                    enclosing_fn_end: *fn_end,
                },
                config,
            ) {
                Ok(plan) => plans.push(plan),
                Err(reason) => rejected.push(S1RejectedCandidate {
                    region_kind: S1RegionKind::ScalarLoop,
                    entry_ir3_ip: u32::try_from(loop_start).unwrap_or(u32::MAX),
                    function_index: Some(*fn_idx),
                    reason,
                }),
            }
        }
    }

    S1LoweringReport {
        ir3_content_hash,
        safe_mode_active: false,
        module_refusal: None,
        plans,
        rejected,
    }
}

fn compute_function_ranges(ir3: &Ir3Module) -> Vec<(u32, &Ir3FunctionDesc, usize, usize)> {
    let total = ir3.instructions.len();
    if ir3.function_table.is_empty() || total == 0 {
        return Vec::new();
    }
    let mut indexed: Vec<(u32, &Ir3FunctionDesc, usize)> = ir3
        .function_table
        .iter()
        .enumerate()
        .filter_map(|(idx, desc)| {
            let entry = desc.entry as usize;
            if entry < total {
                Some((u32::try_from(idx).unwrap_or(u32::MAX), desc, entry))
            } else {
                None
            }
        })
        .collect();
    indexed.sort_by_key(|&(idx, _, entry)| (entry, idx));

    let mut ranges = Vec::with_capacity(indexed.len());
    for i in 0..indexed.len() {
        let (idx, desc, start) = indexed[i];
        let mut end = total;
        for &(_, _, next_entry) in &indexed[(i + 1)..] {
            if next_entry > start {
                end = next_entry;
                break;
            }
        }
        if start < end {
            ranges.push((idx, desc, start, end));
        }
    }
    ranges.sort_by_key(|&(idx, _, _, _)| idx);
    ranges
}

struct RegionSliceSpec {
    ir3_content_hash: ContentHash,
    region_kind: S1RegionKind,
    function_index: Option<u32>,
    function_name: Option<String>,
    frame_size: u32,
    start: usize,
    end: usize,
    preheader_start: usize,
    enclosing_fn_end: usize,
}

fn lower_closed_slice(
    ir3: &Ir3Module,
    spec: &RegionSliceSpec,
    config: &TierBS1Config,
) -> Result<S1NativeRegionPlan, S1RefusalReason> {
    let RegionSliceSpec {
        ir3_content_hash,
        region_kind,
        function_index,
        ref function_name,
        frame_size,
        start,
        end,
        preheader_start,
        enclosing_fn_end,
    } = *spec;
    let op_count = end.saturating_sub(start);
    if op_count == 0 || op_count > config.max_region_ops {
        return Err(S1RefusalReason::RegionOpBudgetExceeded {
            op_count,
            max_ops: config.max_region_ops,
        });
    }
    if frame_size == 0 || frame_size > config.max_frame_registers {
        return Err(S1RefusalReason::FrameRegisterBudgetExceeded {
            frame_size,
            max_registers: config.max_frame_registers,
        });
    }

    let mut ops = Vec::with_capacity(op_count);
    let mut exit_ips: BTreeSet<InstrIndex> = BTreeSet::new();
    let bounds = SliceBounds {
        region_kind,
        start,
        end,
        max_valid_exit: enclosing_fn_end.min(ir3.instructions.len()),
        frame_size,
    };

    for (offset, instr) in ir3.instructions[start..end].iter().enumerate() {
        let ip = start + offset;
        let ir3_ip = u32::try_from(ip).unwrap_or(u32::MAX);
        let s1_op = lower_ir3_instruction(instr, ir3_ip, bounds, &mut exit_ips)?;
        ops.push(S1Instruction { ir3_ip, op: s1_op });
    }

    // If the final op can fall through (not Jump / Return / ReturnUndefined /
    // Halt), record `end` as an explicit clean exit IP (valid for ScalarLoop).
    if let Some(last) = ops.last()
        && s1_op_falls_through(last.op)
        && end <= ir3.instructions.len()
        && let Ok(end_u32) = u32::try_from(end)
    {
        exit_ips.insert(end_u32);
    }

    // Compute exact live-in, live-out, and per-PC deopt safepoint register maps.
    let (live_in_regs, live_out_regs, per_pc_live_regs) = compute_liveness(&ops);

    let live_in_registers: Vec<S1RegisterMapping> = live_in_regs
        .iter()
        .map(|&r| S1RegisterMapping {
            s1_slot: r,
            ir3_reg: u32::from(r),
            slot_type: S1SlotType::PublicScalar,
        })
        .collect();
    let live_out_registers: Vec<S1RegisterMapping> = live_out_regs
        .iter()
        .map(|&r| S1RegisterMapping {
            s1_slot: r,
            ir3_reg: u32::from(r),
            slot_type: S1SlotType::PublicScalar,
        })
        .collect();

    let mut deopt_safepoints = BTreeMap::new();
    for (idx, instr) in ops.iter().enumerate() {
        let pc = u32::try_from(idx).unwrap_or(u32::MAX);
        let live_registers = per_pc_live_regs[idx]
            .iter()
            .map(|&r| S1RegisterMapping {
                s1_slot: r,
                ir3_reg: u32::from(r),
                slot_type: S1SlotType::PublicScalar,
            })
            .collect();
        deopt_safepoints.insert(
            pc,
            S1DeoptSafepoint {
                s1_pc: pc,
                resume_ir3_ip: instr.ir3_ip,
                live_registers,
                possible_reasons: s1_op_deopt_reasons(instr.op),
            },
        );
    }

    let expected_cond_ir3_ip = ops.iter().enumerate().find_map(|(pc, instr)| {
        if let S1Op::JumpIf {
            target: S1BranchTarget::LocalPc(t),
            ..
        } = instr.op
            && (t as usize) < pc
            && pc >= 1
        {
            Some(ops[pc - 1].ir3_ip)
        } else {
            None
        }
    });
    let preheader_slice = &ir3.instructions[preheader_start..start];
    let preheader_jumped_to_cond = matches!(
        preheader_slice.last(),
        Some(Ir3Instruction::Jump { target }) if expected_cond_ir3_ip == Some(*target)
    );
    let preheader_constants =
        collect_preheader_int_constants(preheader_slice, expected_cond_ir3_ip);
    let fixed_probe_match = detect_sum_to_exclusive_pattern(
        &ops,
        region_kind,
        preheader_jumped_to_cond,
        &preheader_constants,
    );

    let entry_ir3_ip = u32::try_from(start).unwrap_or(u32::MAX);
    let mut plan = S1NativeRegionPlan {
        schema_version: TIER_B_S1_PLAN_SCHEMA_V1.to_string(),
        semantics_hash: ContentHash::compute(TIER_B_S1_SEMANTICS_V1.as_bytes()),
        lowering_hash: ContentHash::compute(TIER_B_S1_LOWERING_V1.as_bytes()),
        ir3_content_hash,
        region_kind,
        function_index,
        function_name: function_name.clone(),
        frame_size,
        entry_ir3_ip,
        exit_ir3_ips: exit_ips.into_iter().collect(),
        ops,
        osr_entry: S1OsrEntryMap {
            entry_ir3_ip,
            entry_s1_pc: 0,
            live_in_registers,
            live_out_registers,
        },
        deopt_safepoints,
        fixed_probe_match,
        plan_hash: ContentHash([0u8; 32]),
    };
    plan.plan_hash = plan.compute_canonical_hash();
    Ok(plan)
}

fn check_reg(reg: Reg, ir3_ip: InstrIndex, frame_size: u32) -> Result<u16, S1RefusalReason> {
    if reg >= frame_size {
        return Err(S1RefusalReason::RegisterOutOfBounds {
            ir3_ip,
            reg,
            frame_size,
        });
    }
    u16::try_from(reg).map_err(|_| S1RefusalReason::RegisterOutOfBounds {
        ir3_ip,
        reg,
        frame_size,
    })
}

#[derive(Clone, Copy)]
struct SliceBounds {
    region_kind: S1RegionKind,
    start: usize,
    end: usize,
    max_valid_exit: usize,
    frame_size: u32,
}

fn resolve_branch_target(
    target: InstrIndex,
    ir3_ip: InstrIndex,
    bounds: SliceBounds,
    exit_ips: &mut BTreeSet<InstrIndex>,
) -> Result<S1BranchTarget, S1RefusalReason> {
    let target_usize = target as usize;
    if target_usize >= bounds.start && target_usize < bounds.end {
        let local_pc = u32::try_from(target_usize - bounds.start)
            .map_err(|_| S1RefusalReason::InvalidBranchTarget { ir3_ip, target })?;
        Ok(S1BranchTarget::LocalPc(local_pc))
    } else if bounds.region_kind == S1RegionKind::ScalarLoop
        && target_usize >= bounds.end
        && target_usize <= bounds.max_valid_exit
    {
        // Forward exit out of a natural loop within the enclosing function is
        // an explicit Tier-R resume edge.
        exit_ips.insert(target);
        Ok(S1BranchTarget::ExitIr3Ip(target))
    } else {
        // Backward jumps before entry, cross-function jumps, and out-of-bounds
        // targets cannot be closed inside this plan.
        Err(S1RefusalReason::InvalidBranchTarget { ir3_ip, target })
    }
}

fn lower_ir3_instruction(
    instr: &Ir3Instruction,
    ir3_ip: InstrIndex,
    bounds: SliceBounds,
    exit_ips: &mut BTreeSet<InstrIndex>,
) -> Result<S1Op, S1RefusalReason> {
    let r = |reg: Reg| check_reg(reg, ir3_ip, bounds.frame_size);
    match *instr {
        Ir3Instruction::LoadInt { dst, value } => Ok(S1Op::LoadInt {
            dst: r(dst)?,
            value,
        }),
        Ir3Instruction::LoadBool { dst, value } => Ok(S1Op::LoadBool {
            dst: r(dst)?,
            value,
        }),
        Ir3Instruction::LoadNull { dst } => Ok(S1Op::LoadNull { dst: r(dst)? }),
        Ir3Instruction::LoadUndefined { dst } => Ok(S1Op::LoadUndefined { dst: r(dst)? }),
        Ir3Instruction::Move { dst, src } => Ok(S1Op::Move {
            dst: r(dst)?,
            src: r(src)?,
        }),
        Ir3Instruction::Add { dst, lhs, rhs } => Ok(S1Op::Add {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Sub { dst, lhs, rhs } => Ok(S1Op::Sub {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Mul { dst, lhs, rhs } => Ok(S1Op::Mul {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Div { dst, lhs, rhs } => Ok(S1Op::Div {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Mod { dst, lhs, rhs } => Ok(S1Op::Mod {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::UnaryNeg { dst, src } => Ok(S1Op::UnaryNeg {
            dst: r(dst)?,
            src: r(src)?,
        }),
        Ir3Instruction::UnaryPlus { dst, src } => Ok(S1Op::UnaryPlus {
            dst: r(dst)?,
            src: r(src)?,
        }),
        Ir3Instruction::Inc { dst, src } => Ok(S1Op::Inc {
            dst: r(dst)?,
            src: r(src)?,
        }),
        Ir3Instruction::Dec { dst, src } => Ok(S1Op::Dec {
            dst: r(dst)?,
            src: r(src)?,
        }),
        Ir3Instruction::LogicalNot { dst, src } => Ok(S1Op::LogicalNot {
            dst: r(dst)?,
            src: r(src)?,
        }),
        Ir3Instruction::BitNot { dst, src } => Ok(S1Op::BitNot {
            dst: r(dst)?,
            src: r(src)?,
        }),
        Ir3Instruction::Void { dst, src } => Ok(S1Op::Void {
            dst: r(dst)?,
            src: r(src)?,
        }),
        Ir3Instruction::Lt { dst, lhs, rhs } => Ok(S1Op::Lt {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Lte { dst, lhs, rhs } => Ok(S1Op::Lte {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Gt { dst, lhs, rhs } => Ok(S1Op::Gt {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Gte { dst, lhs, rhs } => Ok(S1Op::Gte {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Eq { dst, lhs, rhs } => Ok(S1Op::Eq {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::StrictEq { dst, lhs, rhs } => Ok(S1Op::StrictEq {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::NotEq { dst, lhs, rhs } => Ok(S1Op::NotEq {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::StrictNotEq { dst, lhs, rhs } => Ok(S1Op::StrictNotEq {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::BitAnd { dst, lhs, rhs } => Ok(S1Op::BitAnd {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::BitOr { dst, lhs, rhs } => Ok(S1Op::BitOr {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::BitXor { dst, lhs, rhs } => Ok(S1Op::BitXor {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Shl { dst, lhs, rhs } => Ok(S1Op::Shl {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Shr { dst, lhs, rhs } => Ok(S1Op::Shr {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Ushr { dst, lhs, rhs } => Ok(S1Op::Ushr {
            dst: r(dst)?,
            lhs: r(lhs)?,
            rhs: r(rhs)?,
        }),
        Ir3Instruction::Jump { target } => Ok(S1Op::Jump {
            target: resolve_branch_target(target, ir3_ip, bounds, exit_ips)?,
        }),
        Ir3Instruction::JumpIf { cond, target } => Ok(S1Op::JumpIf {
            cond: r(cond)?,
            target: resolve_branch_target(target, ir3_ip, bounds, exit_ips)?,
        }),
        Ir3Instruction::JumpIfNot { cond, target } => Ok(S1Op::JumpIfNot {
            cond: r(cond)?,
            target: resolve_branch_target(target, ir3_ip, bounds, exit_ips)?,
        }),
        Ir3Instruction::JumpIfNullish { cond, target } => Ok(S1Op::JumpIfNullish {
            cond: r(cond)?,
            target: resolve_branch_target(target, ir3_ip, bounds, exit_ips)?,
        }),
        Ir3Instruction::Return { value } => Ok(S1Op::Return { value: r(value)? }),
        Ir3Instruction::ReturnUndefined => Ok(S1Op::ReturnUndefined),
        Ir3Instruction::Halt => Ok(S1Op::Halt),
        ref other => Err(S1RefusalReason::UnsupportedOpcode {
            ir3_ip,
            mnemonic: ir3_mnemonic(other).to_string(),
        }),
    }
}

fn ir3_branch_target(instr: &Ir3Instruction) -> Option<InstrIndex> {
    match *instr {
        Ir3Instruction::Jump { target }
        | Ir3Instruction::JumpIf { target, .. }
        | Ir3Instruction::JumpIfNot { target, .. }
        | Ir3Instruction::JumpIfNullish { target, .. } => Some(target),
        _ => None,
    }
}

fn ir3_mnemonic(instr: &Ir3Instruction) -> &'static str {
    match instr {
        Ir3Instruction::LoadBigInt { .. } => "LoadBigInt",
        Ir3Instruction::LoadFloat { .. } => "LoadFloat",
        Ir3Instruction::LoadStr { .. } => "LoadStr",
        Ir3Instruction::Exp { .. } => "Exp",
        Ir3Instruction::TypeOf { .. } => "TypeOf",
        Ir3Instruction::InstanceOf { .. } => "InstanceOf",
        Ir3Instruction::InOp { .. } => "InOp",
        Ir3Instruction::Construct { .. } => "Construct",
        Ir3Instruction::ConstructWithNewTarget { .. } => "ConstructWithNewTarget",
        Ir3Instruction::ConstructSuper { .. } => "ConstructSuper",
        Ir3Instruction::RegisterDerivedConstructor { .. } => "RegisterDerivedConstructor",
        Ir3Instruction::ForInInit { .. } => "ForInInit",
        Ir3Instruction::ForInNext { .. } => "ForInNext",
        Ir3Instruction::ForOfInit { .. } => "ForOfInit",
        Ir3Instruction::ForOfNext { .. } => "ForOfNext",
        Ir3Instruction::IteratorClose { .. } => "IteratorClose",
        Ir3Instruction::Call { .. } => "Call",
        Ir3Instruction::CallMethod { .. } => "CallMethod",
        Ir3Instruction::HostCall { .. } => "HostCall",
        Ir3Instruction::GetProperty { .. } => "GetProperty",
        Ir3Instruction::GetPropertyStatic { .. } => "GetPropertyStatic",
        Ir3Instruction::SetProperty { .. } => "SetProperty",
        Ir3Instruction::SetPropertyStatic { .. } => "SetPropertyStatic",
        Ir3Instruction::SetPropertySloppy { .. } => "SetPropertySloppy",
        Ir3Instruction::SetPropertySloppyStatic { .. } => "SetPropertySloppyStatic",
        Ir3Instruction::CreateDataProperty { .. } => "CreateDataProperty",
        Ir3Instruction::DefineAccessor { .. } => "DefineAccessor",
        Ir3Instruction::DefineMethod { .. } => "DefineMethod",
        Ir3Instruction::DeleteProperty { .. } => "DeleteProperty",
        Ir3Instruction::NewObject { .. } => "NewObject",
        Ir3Instruction::NewArray { .. } => "NewArray",
        Ir3Instruction::ArrayPush { .. } => "ArrayPush",
        Ir3Instruction::ArraySlice { .. } => "ArraySlice",
        Ir3Instruction::SpreadIntoArray { .. } => "SpreadIntoArray",
        Ir3Instruction::SpreadIntoObject { .. } => "SpreadIntoObject",
        Ir3Instruction::TemplateLiteral { .. } => "TemplateLiteral",
        Ir3Instruction::LoadThis { .. } => "LoadThis",
        Ir3Instruction::LoadNewTarget { .. } => "LoadNewTarget",
        Ir3Instruction::LoadSuper { .. } => "LoadSuper",
        Ir3Instruction::BeginTry { .. } => "BeginTry",
        Ir3Instruction::EndTry => "EndTry",
        Ir3Instruction::Throw { .. } => "Throw",
        Ir3Instruction::EnterCatch { .. } => "EnterCatch",
        Ir3Instruction::EnterFinally => "EnterFinally",
        Ir3Instruction::EndFinally => "EndFinally",
        Ir3Instruction::DiscardAbruptCompletion => "DiscardAbruptCompletion",
        Ir3Instruction::CreateClosure { .. } => "CreateClosure",
        Ir3Instruction::CreateArrowClosure { .. } => "CreateArrowClosure",
        Ir3Instruction::PushCapture { .. } => "PushCapture",
        Ir3Instruction::PushScope => "PushScope",
        Ir3Instruction::PopScope => "PopScope",
        Ir3Instruction::DeclareBinding { .. } => "DeclareBinding",
        Ir3Instruction::LoadScoped { .. } => "LoadScoped",
        Ir3Instruction::LoadName { .. } => "LoadName",
        Ir3Instruction::ResolveNameStatus { .. } => "ResolveNameStatus",
        Ir3Instruction::DeleteName { .. } => "DeleteName",
        Ir3Instruction::StoreScoped { .. } => "StoreScoped",
        Ir3Instruction::PutName { .. } => "PutName",
        Ir3Instruction::PutNameWithStatus { .. } => "PutNameWithStatus",
        Ir3Instruction::InitBinding { .. } => "InitBinding",
        Ir3Instruction::CreatePerIterationBinding { .. } => "CreatePerIterationBinding",
        Ir3Instruction::ImportModule { .. } => "ImportModule",
        Ir3Instruction::ExportBinding { .. } => "ExportBinding",
        Ir3Instruction::CreateGenerator { .. } => "CreateGenerator",
        Ir3Instruction::Yield { .. } => "Yield",
        Ir3Instruction::CreateAsyncFunction { .. } => "CreateAsyncFunction",
        Ir3Instruction::CreateAsyncArrowClosure { .. } => "CreateAsyncArrowClosure",
        Ir3Instruction::AwaitValue { .. } => "AwaitValue",
        Ir3Instruction::AsyncReturn { .. } => "AsyncReturn",
        Ir3Instruction::AsyncThrow { .. } => "AsyncThrow",
        Ir3Instruction::CreateAsyncGenerator { .. } => "CreateAsyncGenerator",
        Ir3Instruction::ModuleAwaitValue { .. } => "ModuleAwaitValue",
        _ => "S1Eligible",
    }
}

fn s1_op_branch_target(op: S1Op) -> Option<S1BranchTarget> {
    match op {
        S1Op::Jump { target }
        | S1Op::JumpIf { target, .. }
        | S1Op::JumpIfNot { target, .. }
        | S1Op::JumpIfNullish { target, .. } => Some(target),
        _ => None,
    }
}

fn s1_op_falls_through(op: S1Op) -> bool {
    !matches!(
        op,
        S1Op::Jump { .. } | S1Op::Return { .. } | S1Op::ReturnUndefined | S1Op::Halt
    )
}

fn s1_op_reads_and_def(op: S1Op) -> (Vec<u16>, Option<u16>) {
    match op {
        S1Op::LoadInt { dst, .. }
        | S1Op::LoadBool { dst, .. }
        | S1Op::LoadNull { dst }
        | S1Op::LoadUndefined { dst } => (Vec::new(), Some(dst)),
        S1Op::Move { dst, src }
        | S1Op::UnaryNeg { dst, src }
        | S1Op::UnaryPlus { dst, src }
        | S1Op::Inc { dst, src }
        | S1Op::Dec { dst, src }
        | S1Op::LogicalNot { dst, src }
        | S1Op::BitNot { dst, src }
        | S1Op::Void { dst, src } => (vec![src], Some(dst)),
        S1Op::Add { dst, lhs, rhs }
        | S1Op::Sub { dst, lhs, rhs }
        | S1Op::Mul { dst, lhs, rhs }
        | S1Op::Div { dst, lhs, rhs }
        | S1Op::Mod { dst, lhs, rhs }
        | S1Op::Lt { dst, lhs, rhs }
        | S1Op::Lte { dst, lhs, rhs }
        | S1Op::Gt { dst, lhs, rhs }
        | S1Op::Gte { dst, lhs, rhs }
        | S1Op::Eq { dst, lhs, rhs }
        | S1Op::StrictEq { dst, lhs, rhs }
        | S1Op::NotEq { dst, lhs, rhs }
        | S1Op::StrictNotEq { dst, lhs, rhs }
        | S1Op::BitAnd { dst, lhs, rhs }
        | S1Op::BitOr { dst, lhs, rhs }
        | S1Op::BitXor { dst, lhs, rhs }
        | S1Op::Shl { dst, lhs, rhs }
        | S1Op::Shr { dst, lhs, rhs }
        | S1Op::Ushr { dst, lhs, rhs } => (vec![lhs, rhs], Some(dst)),
        S1Op::JumpIf { cond, .. }
        | S1Op::JumpIfNot { cond, .. }
        | S1Op::JumpIfNullish { cond, .. } => (vec![cond], None),
        S1Op::Return { value } => (vec![value], None),
        // `Halt` yields the script completion value in `r0`; tracking `0` as an
        // implicit read keeps `r0` in `live_in_registers` and enforces IFC
        // non-interference when `r0` carries a pre-existing non-Public label.
        S1Op::Halt => (vec![0], None),
        S1Op::Jump { .. } | S1Op::ReturnUndefined => (Vec::new(), None),
    }
}

fn s1_op_all_regs(op: S1Op) -> Vec<u16> {
    let (mut regs, def) = s1_op_reads_and_def(op);
    if let Some(d) = def {
        regs.push(d);
    }
    regs
}

fn s1_op_deopt_reasons(op: S1Op) -> Vec<S1DeoptReason> {
    let mut reasons = BTreeSet::new();
    reasons.insert(S1DeoptReason::NonPublicLabelGuardFailed);
    reasons.insert(S1DeoptReason::InstructionBudgetExhausted);
    reasons.insert(S1DeoptReason::InjectedDeopt);
    match op {
        S1Op::Add { .. } | S1Op::Sub { .. } | S1Op::Inc { .. } | S1Op::Dec { .. } => {
            reasons.insert(S1DeoptReason::TypeGuardFailed);
            reasons.insert(S1DeoptReason::IntegerOverflow);
        }
        S1Op::Mul { .. } => {
            reasons.insert(S1DeoptReason::TypeGuardFailed);
            reasons.insert(S1DeoptReason::IntegerOverflow);
            reasons.insert(S1DeoptReason::NegativeZeroTransition);
        }
        S1Op::Div { .. } | S1Op::Mod { .. } => {
            reasons.insert(S1DeoptReason::TypeGuardFailed);
            reasons.insert(S1DeoptReason::IntegerOverflow);
            reasons.insert(S1DeoptReason::NegativeZeroTransition);
            reasons.insert(S1DeoptReason::DivisionByZeroOrFractional);
        }
        S1Op::UnaryNeg { .. } => {
            reasons.insert(S1DeoptReason::TypeGuardFailed);
            reasons.insert(S1DeoptReason::IntegerOverflow);
            reasons.insert(S1DeoptReason::NegativeZeroTransition);
        }
        S1Op::UnaryPlus { .. }
        | S1Op::LogicalNot { .. }
        | S1Op::BitNot { .. }
        | S1Op::Lt { .. }
        | S1Op::Lte { .. }
        | S1Op::Gt { .. }
        | S1Op::Gte { .. }
        | S1Op::Eq { .. }
        | S1Op::StrictEq { .. }
        | S1Op::NotEq { .. }
        | S1Op::StrictNotEq { .. }
        | S1Op::BitAnd { .. }
        | S1Op::BitOr { .. }
        | S1Op::BitXor { .. }
        | S1Op::Shl { .. }
        | S1Op::Shr { .. }
        | S1Op::Ushr { .. }
        | S1Op::JumpIf { .. }
        | S1Op::JumpIfNot { .. }
        | S1Op::JumpIfNullish { .. } => {
            reasons.insert(S1DeoptReason::TypeGuardFailed);
        }
        S1Op::LoadInt { .. }
        | S1Op::LoadBool { .. }
        | S1Op::LoadNull { .. }
        | S1Op::LoadUndefined { .. }
        | S1Op::Move { .. }
        | S1Op::Void { .. }
        | S1Op::Jump { .. }
        | S1Op::Return { .. }
        | S1Op::ReturnUndefined
        | S1Op::Halt => {}
    }
    reasons.into_iter().collect()
}

/// Exact backward dataflow liveness over the S1 region.
///
/// Any register written inside the region is treated as potentially live-out
/// on region exit so Tier-R resumption always sees every updated register.
fn compute_liveness(ops: &[S1Instruction]) -> (BTreeSet<u16>, BTreeSet<u16>, Vec<BTreeSet<u16>>) {
    let n = ops.len();
    let mut all_written: BTreeSet<u16> = BTreeSet::new();
    let mut all_touched: BTreeSet<u16> = BTreeSet::new();
    for instr in ops {
        let (reads, def) = s1_op_reads_and_def(instr.op);
        for r in reads {
            all_touched.insert(r);
        }
        if let Some(d) = def {
            all_written.insert(d);
            all_touched.insert(d);
        }
    }

    let mut live_in: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let mut live_out: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];

    let mut changed = true;
    while changed {
        changed = false;
        for pc in (0..n).rev() {
            let mut out_set = BTreeSet::new();
            let op = ops[pc].op;
            let mut exits_region = false;
            if let Some(target) = s1_op_branch_target(op) {
                match target {
                    S1BranchTarget::LocalPc(t) => {
                        if let Some(target_in) = live_in.get(t as usize) {
                            out_set.extend(target_in.iter().copied());
                        }
                    }
                    S1BranchTarget::ExitIr3Ip(_) => {
                        exits_region = true;
                    }
                }
            }
            if s1_op_falls_through(op) {
                if pc + 1 < n {
                    out_set.extend(live_in[pc + 1].iter().copied());
                } else {
                    exits_region = true;
                }
            }
            if exits_region {
                // On any exit to Tier-R, preserve all registers written in this region.
                out_set.extend(all_written.iter().copied());
            }

            let (reads, def) = s1_op_reads_and_def(op);
            let mut in_set = out_set.clone();
            if let Some(d) = def {
                in_set.remove(&d);
            }
            for r in reads {
                in_set.insert(r);
            }

            if out_set != live_out[pc] || in_set != live_in[pc] {
                live_out[pc] = out_set;
                live_in[pc] = in_set;
                changed = true;
            }
        }
    }

    let entry_live_in = live_in.first().cloned().unwrap_or_default();
    // For deopt materialization at any PC, include both live_in[pc] and any
    // register written anywhere in the region (conservative sound superset so
    // Tier-R never observes a stale register after a mid-region deopt).
    let per_pc_deopt: Vec<BTreeSet<u16>> = (0..n)
        .map(|pc| {
            let mut set = live_in[pc].clone();
            set.extend(all_touched.iter().copied());
            set
        })
        .collect();

    (entry_live_in, all_written, per_pc_deopt)
}

fn collect_preheader_int_constants(
    prefix: &[Ir3Instruction],
    expected_cond_ir3_ip: Option<InstrIndex>,
) -> BTreeMap<u16, i64> {
    let mut consts = BTreeMap::new();
    let last_idx = prefix.len().saturating_sub(1);
    for (idx, instr) in prefix.iter().enumerate() {
        match *instr {
            Ir3Instruction::LoadInt { dst, value } => {
                if let Ok(slot) = u16::try_from(dst) {
                    consts.insert(slot, value);
                }
            }
            Ir3Instruction::Move { dst, src } => {
                if let (Ok(d), Ok(s)) = (u16::try_from(dst), u16::try_from(src)) {
                    if let Some(&v) = consts.get(&s) {
                        consts.insert(d, v);
                    } else {
                        consts.remove(&d);
                    }
                }
            }
            Ir3Instruction::Jump { target }
                if idx == last_idx && expected_cond_ir3_ip == Some(target) =>
            {
                // Standard bottom-tested loop entry jump to the exact loop
                // condition IP; straight-line preheader constants remain valid.
            }
            Ir3Instruction::Jump { .. }
            | Ir3Instruction::JumpIf { .. }
            | Ir3Instruction::JumpIfNot { .. }
            | Ir3Instruction::JumpIfNullish { .. } => {
                // Any non-trivial control flow in the preheader invalidates
                // straight-line constant assumptions conservatively.
                consts.clear();
            }
            _ => {
                if let Some(dst) = ir3_def_reg(instr)
                    && let Ok(slot) = u16::try_from(dst)
                {
                    consts.remove(&slot);
                }
            }
        }
    }
    consts
}

fn ir3_def_reg(instr: &Ir3Instruction) -> Option<Reg> {
    match *instr {
        Ir3Instruction::LoadInt { dst, .. }
        | Ir3Instruction::LoadBigInt { dst, .. }
        | Ir3Instruction::LoadFloat { dst, .. }
        | Ir3Instruction::LoadStr { dst, .. }
        | Ir3Instruction::LoadBool { dst, .. }
        | Ir3Instruction::LoadNull { dst }
        | Ir3Instruction::LoadUndefined { dst }
        | Ir3Instruction::Move { dst, .. }
        | Ir3Instruction::Add { dst, .. }
        | Ir3Instruction::Sub { dst, .. }
        | Ir3Instruction::Mul { dst, .. }
        | Ir3Instruction::Div { dst, .. }
        | Ir3Instruction::Mod { dst, .. }
        | Ir3Instruction::Exp { dst, .. }
        | Ir3Instruction::UnaryNeg { dst, .. }
        | Ir3Instruction::UnaryPlus { dst, .. }
        | Ir3Instruction::Inc { dst, .. }
        | Ir3Instruction::Dec { dst, .. }
        | Ir3Instruction::LogicalNot { dst, .. }
        | Ir3Instruction::BitNot { dst, .. }
        | Ir3Instruction::Void { dst, .. }
        | Ir3Instruction::Lt { dst, .. }
        | Ir3Instruction::Lte { dst, .. }
        | Ir3Instruction::Gt { dst, .. }
        | Ir3Instruction::Gte { dst, .. }
        | Ir3Instruction::Eq { dst, .. }
        | Ir3Instruction::StrictEq { dst, .. }
        | Ir3Instruction::NotEq { dst, .. }
        | Ir3Instruction::StrictNotEq { dst, .. }
        | Ir3Instruction::BitAnd { dst, .. }
        | Ir3Instruction::BitOr { dst, .. }
        | Ir3Instruction::BitXor { dst, .. }
        | Ir3Instruction::Shl { dst, .. }
        | Ir3Instruction::Shr { dst, .. }
        | Ir3Instruction::Ushr { dst, .. }
        | Ir3Instruction::Call { dst, .. }
        | Ir3Instruction::CallMethod { dst, .. }
        | Ir3Instruction::HostCall { dst, .. }
        | Ir3Instruction::GetProperty { dst, .. }
        | Ir3Instruction::GetPropertyStatic { dst, .. }
        | Ir3Instruction::NewObject { dst }
        | Ir3Instruction::NewArray { dst }
        | Ir3Instruction::LoadScoped { dst, .. }
        | Ir3Instruction::LoadName { dst, .. } => Some(dst),
        _ => None,
    }
}

/// Structurally recognize a canonical `SumToExclusiveU64` loop:
///
///   body:
///     acc = acc + idx          (directly or via temp + Move)
///     idx = idx + 1            (via `Inc` or `Add` with constant 1)
///   cond:
///     c = idx < limit
///     JumpIf(c, body)          (or bottom-tested / top-tested equivalent)
///
/// Fails closed (returns `None`) if any unexpected side effect, extra mutation,
/// or non-unit step is present.
fn detect_sum_to_exclusive_pattern(
    ops: &[S1Instruction],
    region_kind: S1RegionKind,
    preheader_jumped_to_cond: bool,
    preheader_consts: &BTreeMap<u16, i64>,
) -> Option<S1FixedProbeMatch> {
    // Collect in-region constants before the first backedge target.
    let mut backedge_range: Option<(usize, usize)> = None;
    for (pc, instr) in ops.iter().enumerate() {
        if let S1Op::JumpIf {
            target: S1BranchTarget::LocalPc(t),
            ..
        } = instr.op
            && (t as usize) < pc
        {
            backedge_range = Some((t as usize, pc));
            break;
        }
    }
    let (body_start, latch_pc) = backedge_range?;

    // Require an entry guard jump to the loop condition (`latch_pc - 1`) so
    // unguarded `do { ... } while (i < n)` loops (which run once even when
    // `n == 0`) never falsely match `SumToExclusiveU64`.
    let cond_pc = u32::try_from(latch_pc.saturating_sub(1)).ok()?;
    let has_entry_guard_jump = match region_kind {
        S1RegionKind::ScalarFunction => {
            body_start >= 1
                && matches!(
                    ops[body_start - 1].op,
                    S1Op::Jump {
                        target: S1BranchTarget::LocalPc(t)
                    } if t == cond_pc
                )
        }
        S1RegionKind::ScalarLoop => preheader_jumped_to_cond,
    };
    if !has_entry_guard_jump {
        return None;
    }

    // Track constants defined before `body_start` (plus preheader constants).
    // Any non-trivial branch inside `0..body_start` (other than the final
    // bottom-test jump `Jump { target: LocalPc(latch_pc - 1) }`) clears
    // constants conservatively so non-straight-line initialization cannot
    // falsely claim `acc == 0 && idx == 0`.
    let mut consts = preheader_consts.clone();
    for (pc, instr) in ops[..body_start].iter().enumerate() {
        match instr.op {
            S1Op::LoadInt { dst, value } => {
                consts.insert(dst, value);
            }
            S1Op::Move { dst, src } => {
                if let Some(&v) = consts.get(&src) {
                    consts.insert(dst, v);
                } else {
                    consts.remove(&dst);
                }
            }
            S1Op::Jump {
                target: S1BranchTarget::LocalPc(t),
            } if pc + 1 == body_start && t == cond_pc => {}
            S1Op::Jump { .. }
            | S1Op::JumpIf { .. }
            | S1Op::JumpIfNot { .. }
            | S1Op::JumpIfNullish { .. } => {
                consts.clear();
            }
            other => {
                if let (_, Some(d)) = s1_op_reads_and_def(other) {
                    consts.remove(&d);
                }
            }
        }
    }

    // Must have `Lt { dst: cond_reg, lhs: idx, rhs: limit }` immediately before
    // `JumpIf { cond: cond_reg, target: LocalPc(body_start) }`.
    if latch_pc < body_start + 2 {
        return None;
    }
    let S1Op::JumpIf {
        cond: jump_cond, ..
    } = ops[latch_pc].op
    else {
        return None;
    };
    let S1Op::Lt {
        dst: cmp_dst,
        lhs: idx_reg,
        rhs: limit_reg,
    } = ops[latch_pc - 1].op
    else {
        return None;
    };
    if cmp_dst != jump_cond || idx_reg == limit_reg {
        return None;
    }

    // Scan loop body `[body_start .. latch_pc - 1]` for exact accumulator update
    // `acc = acc + idx` (strictly BEFORE `idx` is incremented) and unit step
    // `idx = idx + 1`, with zero other writes to `idx_reg`, `limit_reg`, or
    // any constant step register. A dead completion-value `Move { dst: comp_reg, src: acc }`
    // (emitted for JS top-level script expression statements) is permitted when
    // `comp_reg` is never read inside `[body_start..latch_pc]`.
    let body = &ops[body_start..(latch_pc - 1)];
    let mut loop_reads: BTreeSet<u16> = BTreeSet::new();
    let mut body_writes: BTreeSet<u16> = BTreeSet::new();
    for instr in &ops[body_start..=latch_pc] {
        let (reads, _) = s1_op_reads_and_def(instr.op);
        loop_reads.extend(reads);
    }
    for instr in body {
        if let (_, Some(d)) = s1_op_reads_and_def(instr.op) {
            body_writes.insert(d);
        }
    }

    let mut acc_reg: Option<u16> = None;
    let mut saw_idx_inc = false;
    let mut step_one_reg: Option<u16> = None;
    let mut acc_writes = 0usize;
    let mut idx_writes = 0usize;
    let mut pending_acc_temp: Option<(u16, u16)> = None; // (temp_reg, source_acc_reg)

    for instr in body {
        match instr.op {
            S1Op::Add { dst, lhs, rhs } => {
                let step_reg = if lhs == idx_reg && consts.get(&rhs) == Some(&1) {
                    Some(rhs)
                } else if rhs == idx_reg && consts.get(&lhs) == Some(&1) {
                    Some(lhs)
                } else {
                    None
                };
                if let Some(sr) = step_reg
                    && dst == idx_reg
                {
                    saw_idx_inc = true;
                    step_one_reg = Some(sr);
                    idx_writes += 1;
                } else if !saw_idx_inc
                    && acc_writes == 0
                    && pending_acc_temp.is_none()
                    && lhs == idx_reg
                    && rhs != idx_reg
                    && rhs != limit_reg
                {
                    if dst == rhs {
                        acc_reg = Some(rhs);
                        acc_writes += 1;
                    } else if dst != idx_reg && dst != limit_reg {
                        pending_acc_temp = Some((dst, rhs));
                    } else {
                        return None;
                    }
                } else if !saw_idx_inc
                    && acc_writes == 0
                    && pending_acc_temp.is_none()
                    && rhs == idx_reg
                    && lhs != idx_reg
                    && lhs != limit_reg
                {
                    if dst == lhs {
                        acc_reg = Some(lhs);
                        acc_writes += 1;
                    } else if dst != idx_reg && dst != limit_reg {
                        pending_acc_temp = Some((dst, lhs));
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            }
            S1Op::Inc { dst, src } if dst == idx_reg && src == idx_reg => {
                saw_idx_inc = true;
                idx_writes += 1;
            }
            S1Op::Move { dst, src } => {
                if let Some((tmp, base_acc)) = pending_acc_temp
                    && src == tmp
                    && dst == base_acc
                {
                    acc_reg = Some(base_acc);
                    acc_writes += 1;
                    pending_acc_temp = None;
                } else if acc_reg.is_some_and(|acc| src == acc)
                    && dst != idx_reg
                    && dst != limit_reg
                    && !loop_reads.contains(&dst)
                {
                    // Completion-value copy (e.g. `r0 = s`) not read inside the loop.
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }

    if !saw_idx_inc || idx_writes != 1 || acc_writes != 1 || pending_acc_temp.is_some() {
        return None;
    }
    if step_one_reg.is_some_and(|sr| body_writes.contains(&sr)) {
        return None;
    }
    let acc = acc_reg?;
    if acc == idx_reg || acc == limit_reg {
        return None;
    }
    // `SumToExclusiveU64(n)` computes sum_{i=0}^{n-1} i; require proven initial
    // `acc == 0` and `idx == 0` before the loop so non-zero seeds/starts never
    // match falsely.
    if consts.get(&acc) != Some(&0) || consts.get(&idx_reg) != Some(&0) {
        return None;
    }
    // For a whole-function plan (`ScalarFunction`), verify the post-loop tail
    // returns or halts with `acc` unmodified (no extra post-loop arithmetic,
    // second loop, or unrelated return value).
    if region_kind == S1RegionKind::ScalarFunction
        && !post_latch_tail_returns_acc_unmodified(&ops[(latch_pc + 1)..], acc)
    {
        return None;
    }

    let known_constant_limit = consts
        .get(&limit_reg)
        .copied()
        .and_then(|v| u64::try_from(v).ok())
        .filter(|&v| v <= MAX_SAFE_SUM_TO_EXCLUSIVE_INPUT);

    let ir3_ops_per_iteration = u64::try_from(latch_pc - body_start + 1).ok()?;
    Some(S1FixedProbeMatch {
        accumulator_reg: u32::from(acc),
        index_reg: u32::from(idx_reg),
        limit_reg: u32::from(limit_reg),
        known_constant_limit,
        ir3_ops_per_iteration,
    })
}

fn post_latch_tail_returns_acc_unmodified(tail: &[S1Instruction], acc: u16) -> bool {
    let mut holds_acc = BTreeSet::new();
    holds_acc.insert(acc);
    for instr in tail {
        match instr.op {
            S1Op::Move { dst, src } => {
                if holds_acc.contains(&src) {
                    holds_acc.insert(dst);
                } else {
                    holds_acc.remove(&dst);
                }
            }
            S1Op::Return { value } => return holds_acc.contains(&value),
            S1Op::Halt => return holds_acc.contains(&0),
            _ => return false,
        }
    }
    false
}

/// Execute an integrity-checked `S1NativeRegionPlan` over initial IR3 register
/// values and IFC labels, enforcing exact safe-integer arithmetic, budget
/// limits, `Label::Public` IFC guards, and exact OSR/deopt materialization.
///
/// When `inject_deopt_after_steps` is `Some(k)`, execution deterministically
/// bails out at the exact `S1DeoptSafepoint` after `k` completed instructions
/// so callers can verify seamless Tier-R resumption.
pub fn execute_s1_plan(
    plan: &S1NativeRegionPlan,
    initial_registers: &BTreeMap<Reg, Value>,
    initial_labels: &BTreeMap<Reg, Label>,
    instruction_budget: u64,
    inject_deopt_after_steps: Option<u64>,
) -> Result<S1ExecutionOutcome, S1PlanVerificationError> {
    execute_s1_plan_from_pc(
        plan,
        plan.osr_entry.entry_s1_pc,
        initial_registers,
        initial_labels,
        instruction_budget,
        inject_deopt_after_steps,
    )
}

/// Resume or enter an integrity-checked `S1NativeRegionPlan` at an explicit
/// local `start_s1_pc` (for example, re-entering after a deopt safepoint or
/// verifying mid-loop OSR continuity).
pub fn execute_s1_plan_from_pc(
    plan: &S1NativeRegionPlan,
    start_s1_pc: u32,
    initial_registers: &BTreeMap<Reg, Value>,
    initial_labels: &BTreeMap<Reg, Label>,
    instruction_budget: u64,
    inject_deopt_after_steps: Option<u64>,
) -> Result<S1ExecutionOutcome, S1PlanVerificationError> {
    plan.verify_integrity()?;
    if (start_s1_pc as usize) >= plan.ops.len() {
        return Err(S1PlanVerificationError::InvalidLocalBranch {
            pc: start_s1_pc,
            target: start_s1_pc,
            len: plan.ops.len(),
        });
    }

    let frame_len = plan.frame_size as usize;
    let mut regs = vec![Value::Undefined; frame_len];
    for (&reg, val) in initial_registers {
        if let Some(slot) = regs.get_mut(reg as usize) {
            *slot = val.clone();
        }
    }

    // Entry/resume IFC non-interference guard: every live register at
    // `start_s1_pc` MUST carry `Label::Public`.
    let required_live_regs: &[S1RegisterMapping] = if start_s1_pc == plan.osr_entry.entry_s1_pc {
        &plan.osr_entry.live_in_registers
    } else if let Some(sp) = plan.deopt_safepoints.get(&start_s1_pc) {
        &sp.live_registers
    } else {
        &plan.osr_entry.live_in_registers
    };
    for mapping in required_live_regs {
        let label = initial_labels
            .get(&mapping.ir3_reg)
            .unwrap_or(&Label::Public);
        if *label != Label::Public {
            let resume_ip = plan.ops[start_s1_pc as usize].ir3_ip;
            return Ok(S1ExecutionOutcome::Deopted {
                s1_pc: start_s1_pc,
                reason: S1DeoptReason::NonPublicLabelGuardFailed,
                state: materialize_state(plan, start_s1_pc, resume_ip, 0, &regs),
            });
        }
    }

    let mut pc: usize = start_s1_pc as usize;
    let mut executed: u64 = 0;

    while pc < plan.ops.len() {
        let pc_u32 = u32::try_from(pc).unwrap_or(u32::MAX);
        let instr = plan.ops[pc];

        if let Some(limit) = inject_deopt_after_steps
            && executed >= limit
        {
            return Ok(S1ExecutionOutcome::Deopted {
                s1_pc: pc_u32,
                reason: S1DeoptReason::InjectedDeopt,
                state: materialize_state(plan, pc_u32, instr.ir3_ip, executed, &regs),
            });
        }
        if executed >= instruction_budget {
            return Ok(S1ExecutionOutcome::Deopted {
                s1_pc: pc_u32,
                reason: S1DeoptReason::InstructionBudgetExhausted,
                state: materialize_state(plan, pc_u32, instr.ir3_ip, executed, &regs),
            });
        }

        match instr.op {
            S1Op::LoadInt { dst, value } => {
                regs[dst as usize] = Value::Int(value);
                executed += 1;
                pc += 1;
            }
            S1Op::LoadBool { dst, value } => {
                regs[dst as usize] = Value::Bool(value);
                executed += 1;
                pc += 1;
            }
            S1Op::LoadNull { dst } => {
                regs[dst as usize] = Value::Null;
                executed += 1;
                pc += 1;
            }
            S1Op::LoadUndefined { dst } => {
                regs[dst as usize] = Value::Undefined;
                executed += 1;
                pc += 1;
            }
            S1Op::Move { dst, src } => {
                regs[dst as usize] = regs[src as usize].clone();
                executed += 1;
                pc += 1;
            }
            S1Op::Add { dst, lhs, rhs } => {
                let (x, y) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => (*x, *y),
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                match x.checked_add(y) {
                    Some(sum) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&sum) => {
                        regs[dst as usize] = Value::Int(sum);
                        executed += 1;
                        pc += 1;
                    }
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::IntegerOverflow,
                            &regs,
                        ));
                    }
                }
            }
            S1Op::Sub { dst, lhs, rhs } => {
                let (x, y) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => (*x, *y),
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                match x.checked_sub(y) {
                    Some(diff) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&diff) => {
                        regs[dst as usize] = Value::Int(diff);
                        executed += 1;
                        pc += 1;
                    }
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::IntegerOverflow,
                            &regs,
                        ));
                    }
                }
            }
            S1Op::Mul { dst, lhs, rhs } => {
                let (x, y) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => (*x, *y),
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                if (x == 0 && y < 0) || (y == 0 && x < 0) {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::NegativeZeroTransition,
                        &regs,
                    ));
                }
                match x.checked_mul(y) {
                    Some(prod) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&prod) => {
                        regs[dst as usize] = Value::Int(prod);
                        executed += 1;
                        pc += 1;
                    }
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::IntegerOverflow,
                            &regs,
                        ));
                    }
                }
            }
            S1Op::Div { dst, lhs, rhs } => {
                let (x, y) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => (*x, *y),
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                if y == 0 {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::DivisionByZeroOrFractional,
                        &regs,
                    ));
                }
                if x == 0 && y < 0 {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::NegativeZeroTransition,
                        &regs,
                    ));
                }
                let Some(rem) = x.checked_rem(y) else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::IntegerOverflow,
                        &regs,
                    ));
                };
                if rem != 0 {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::DivisionByZeroOrFractional,
                        &regs,
                    ));
                }
                match x.checked_div(y) {
                    Some(q) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&q) => {
                        regs[dst as usize] = Value::Int(q);
                        executed += 1;
                        pc += 1;
                    }
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::IntegerOverflow,
                            &regs,
                        ));
                    }
                }
            }
            S1Op::Mod { dst, lhs, rhs } => {
                let (x, y) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => (*x, *y),
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                if y == 0 {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::DivisionByZeroOrFractional,
                        &regs,
                    ));
                }
                let Some(rem) = x.checked_rem(y) else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::IntegerOverflow,
                        &regs,
                    ));
                };
                if rem == 0 && x < 0 {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::NegativeZeroTransition,
                        &regs,
                    ));
                }
                regs[dst as usize] = Value::Int(rem);
                executed += 1;
                pc += 1;
            }
            S1Op::UnaryNeg { dst, src } => {
                let Value::Int(v) = regs[src as usize] else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::TypeGuardFailed,
                        &regs,
                    ));
                };
                if v == 0 {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::NegativeZeroTransition,
                        &regs,
                    ));
                }
                match v.checked_neg() {
                    Some(neg) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&neg) => {
                        regs[dst as usize] = Value::Int(neg);
                        executed += 1;
                        pc += 1;
                    }
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::IntegerOverflow,
                            &regs,
                        ));
                    }
                }
            }
            S1Op::UnaryPlus { dst, src } => {
                let Value::Int(v) = regs[src as usize] else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::TypeGuardFailed,
                        &regs,
                    ));
                };
                regs[dst as usize] = Value::Int(v);
                executed += 1;
                pc += 1;
            }
            S1Op::Inc { dst, src } => {
                let Value::Int(v) = regs[src as usize] else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::TypeGuardFailed,
                        &regs,
                    ));
                };
                match v.checked_add(1) {
                    Some(next) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&next) => {
                        regs[dst as usize] = Value::Int(next);
                        executed += 1;
                        pc += 1;
                    }
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::IntegerOverflow,
                            &regs,
                        ));
                    }
                }
            }
            S1Op::Dec { dst, src } => {
                let Value::Int(v) = regs[src as usize] else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::TypeGuardFailed,
                        &regs,
                    ));
                };
                match v.checked_sub(1) {
                    Some(prev) if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&prev) => {
                        regs[dst as usize] = Value::Int(prev);
                        executed += 1;
                        pc += 1;
                    }
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::IntegerOverflow,
                            &regs,
                        ));
                    }
                }
            }
            S1Op::LogicalNot { dst, src } => {
                let Some(truthy) = s1_truthy(&regs[src as usize]) else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::TypeGuardFailed,
                        &regs,
                    ));
                };
                regs[dst as usize] = Value::Bool(!truthy);
                executed += 1;
                pc += 1;
            }
            S1Op::BitNot { dst, src } => {
                let Value::Int(v) = regs[src as usize] else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::TypeGuardFailed,
                        &regs,
                    ));
                };
                regs[dst as usize] = Value::Int(i64::from(!(v as i32)));
                executed += 1;
                pc += 1;
            }
            S1Op::Void { dst, src: _ } => {
                regs[dst as usize] = Value::Undefined;
                executed += 1;
                pc += 1;
            }
            S1Op::Lt { dst, lhs, rhs }
            | S1Op::Lte { dst, lhs, rhs }
            | S1Op::Gt { dst, lhs, rhs }
            | S1Op::Gte { dst, lhs, rhs } => {
                let (x, y) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => (*x, *y),
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                let res = match instr.op {
                    S1Op::Lt { .. } => x < y,
                    S1Op::Lte { .. } => x <= y,
                    S1Op::Gt { .. } => x > y,
                    S1Op::Gte { .. } => x >= y,
                    _ => unreachable!(),
                };
                regs[dst as usize] = Value::Bool(res);
                executed += 1;
                pc += 1;
            }
            S1Op::Eq { dst, lhs, rhs } | S1Op::NotEq { dst, lhs, rhs } => {
                let eq = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => x == y,
                    (Value::Bool(x), Value::Bool(y)) => x == y,
                    (Value::Null | Value::Undefined, Value::Null | Value::Undefined) => true,
                    (Value::Int(_) | Value::Bool(_), Value::Null | Value::Undefined)
                    | (Value::Null | Value::Undefined, Value::Int(_) | Value::Bool(_)) => false,
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                let res = if matches!(instr.op, S1Op::Eq { .. }) {
                    eq
                } else {
                    !eq
                };
                regs[dst as usize] = Value::Bool(res);
                executed += 1;
                pc += 1;
            }
            S1Op::StrictEq { dst, lhs, rhs } | S1Op::StrictNotEq { dst, lhs, rhs } => {
                let eq = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => x == y,
                    (Value::Bool(x), Value::Bool(y)) => x == y,
                    (Value::Null, Value::Null) | (Value::Undefined, Value::Undefined) => true,
                    (
                        Value::Int(_) | Value::Bool(_) | Value::Null | Value::Undefined,
                        Value::Int(_) | Value::Bool(_) | Value::Null | Value::Undefined,
                    ) => false,
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                let res = if matches!(instr.op, S1Op::StrictEq { .. }) {
                    eq
                } else {
                    !eq
                };
                regs[dst as usize] = Value::Bool(res);
                executed += 1;
                pc += 1;
            }
            S1Op::BitAnd { dst, lhs, rhs }
            | S1Op::BitOr { dst, lhs, rhs }
            | S1Op::BitXor { dst, lhs, rhs }
            | S1Op::Shl { dst, lhs, rhs }
            | S1Op::Shr { dst, lhs, rhs }
            | S1Op::Ushr { dst, lhs, rhs } => {
                let (x, y) = match (&regs[lhs as usize], &regs[rhs as usize]) {
                    (Value::Int(x), Value::Int(y)) => (*x, *y),
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                let shift = (y as u32) & 0x1f;
                let res = match instr.op {
                    S1Op::BitAnd { .. } => i64::from((x as i32) & (y as i32)),
                    S1Op::BitOr { .. } => i64::from((x as i32) | (y as i32)),
                    S1Op::BitXor { .. } => i64::from((x as i32) ^ (y as i32)),
                    S1Op::Shl { .. } => i64::from((x as i32).wrapping_shl(shift)),
                    S1Op::Shr { .. } => i64::from((x as i32).wrapping_shr(shift)),
                    S1Op::Ushr { .. } => i64::from((x as u32).wrapping_shr(shift)),
                    _ => unreachable!(),
                };
                regs[dst as usize] = Value::Int(res);
                executed += 1;
                pc += 1;
            }
            S1Op::Jump { target } => {
                executed += 1;
                match target {
                    S1BranchTarget::LocalPc(next) => pc = next as usize,
                    S1BranchTarget::ExitIr3Ip(exit_ip) => {
                        return Ok(S1ExecutionOutcome::ExitedToIr3 {
                            state: materialize_exit(plan, exit_ip, executed, &regs),
                        });
                    }
                }
            }
            S1Op::JumpIf { cond, target } => {
                let Some(truthy) = s1_truthy(&regs[cond as usize]) else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::TypeGuardFailed,
                        &regs,
                    ));
                };
                executed += 1;
                if truthy {
                    match target {
                        S1BranchTarget::LocalPc(next) => pc = next as usize,
                        S1BranchTarget::ExitIr3Ip(exit_ip) => {
                            return Ok(S1ExecutionOutcome::ExitedToIr3 {
                                state: materialize_exit(plan, exit_ip, executed, &regs),
                            });
                        }
                    }
                } else {
                    pc += 1;
                }
            }
            S1Op::JumpIfNot { cond, target } => {
                let Some(truthy) = s1_truthy(&regs[cond as usize]) else {
                    return Ok(deopt(
                        plan,
                        pc_u32,
                        instr.ir3_ip,
                        executed,
                        S1DeoptReason::TypeGuardFailed,
                        &regs,
                    ));
                };
                executed += 1;
                if !truthy {
                    match target {
                        S1BranchTarget::LocalPc(next) => pc = next as usize,
                        S1BranchTarget::ExitIr3Ip(exit_ip) => {
                            return Ok(S1ExecutionOutcome::ExitedToIr3 {
                                state: materialize_exit(plan, exit_ip, executed, &regs),
                            });
                        }
                    }
                } else {
                    pc += 1;
                }
            }
            S1Op::JumpIfNullish { cond, target } => {
                let is_nullish = match &regs[cond as usize] {
                    Value::Null | Value::Undefined => true,
                    Value::Int(_) | Value::Bool(_) => false,
                    _ => {
                        return Ok(deopt(
                            plan,
                            pc_u32,
                            instr.ir3_ip,
                            executed,
                            S1DeoptReason::TypeGuardFailed,
                            &regs,
                        ));
                    }
                };
                executed += 1;
                if is_nullish {
                    match target {
                        S1BranchTarget::LocalPc(next) => pc = next as usize,
                        S1BranchTarget::ExitIr3Ip(exit_ip) => {
                            return Ok(S1ExecutionOutcome::ExitedToIr3 {
                                state: materialize_exit(plan, exit_ip, executed, &regs),
                            });
                        }
                    }
                } else {
                    pc += 1;
                }
            }
            S1Op::Return { value } => {
                executed += 1;
                let ret = regs[value as usize].clone();
                let materialized = materialize_exit(plan, instr.ir3_ip, executed, &regs).registers;
                return Ok(S1ExecutionOutcome::Returned {
                    value: ret,
                    instructions_executed: executed,
                    registers: materialized,
                });
            }
            S1Op::ReturnUndefined => {
                executed += 1;
                let materialized = materialize_exit(plan, instr.ir3_ip, executed, &regs).registers;
                return Ok(S1ExecutionOutcome::Returned {
                    value: Value::Undefined,
                    instructions_executed: executed,
                    registers: materialized,
                });
            }
            S1Op::Halt => {
                executed += 1;
                let materialized = materialize_exit(plan, instr.ir3_ip, executed, &regs).registers;
                let completion_value = materialized
                    .get(&0)
                    .cloned()
                    .unwrap_or_else(|| regs.first().cloned().unwrap_or(Value::Undefined));
                return Ok(S1ExecutionOutcome::Halted {
                    completion_value,
                    instructions_executed: executed,
                    registers: materialized,
                });
            }
        }
    }

    let fallthrough_ip = plan
        .ops
        .last()
        .map_or(plan.entry_ir3_ip, |last| last.ir3_ip.saturating_add(1));
    Ok(S1ExecutionOutcome::ExitedToIr3 {
        state: materialize_exit(plan, fallthrough_ip, executed, &regs),
    })
}

fn s1_truthy(val: &Value) -> Option<bool> {
    match val {
        Value::Int(v) => Some(*v != 0),
        Value::Bool(b) => Some(*b),
        Value::Null | Value::Undefined => Some(false),
        _ => None,
    }
}

fn materialize_state(
    plan: &S1NativeRegionPlan,
    s1_pc: u32,
    resume_ir3_ip: InstrIndex,
    instructions_executed: u64,
    regs: &[Value],
) -> S1MaterializedState {
    let mut materialized = BTreeMap::new();
    if let Some(sp) = plan.deopt_safepoints.get(&s1_pc) {
        for mapping in &sp.live_registers {
            if let Some(val) = regs.get(mapping.s1_slot as usize) {
                materialized.insert(mapping.ir3_reg, val.clone());
            }
        }
    }
    S1MaterializedState {
        resume_ir3_ip,
        instructions_executed,
        registers: materialized,
    }
}

fn materialize_exit(
    plan: &S1NativeRegionPlan,
    resume_ir3_ip: InstrIndex,
    instructions_executed: u64,
    regs: &[Value],
) -> S1MaterializedState {
    let mut materialized = BTreeMap::new();
    for mapping in &plan.osr_entry.live_out_registers {
        if let Some(val) = regs.get(mapping.s1_slot as usize) {
            materialized.insert(mapping.ir3_reg, val.clone());
        }
    }
    S1MaterializedState {
        resume_ir3_ip,
        instructions_executed,
        registers: materialized,
    }
}

fn deopt(
    plan: &S1NativeRegionPlan,
    s1_pc: u32,
    resume_ir3_ip: InstrIndex,
    instructions_executed: u64,
    reason: S1DeoptReason,
    regs: &[Value],
) -> S1ExecutionOutcome {
    S1ExecutionOutcome::Deopted {
        s1_pc,
        reason,
        state: materialize_state(plan, s1_pc, resume_ir3_ip, instructions_executed, regs),
    }
}

/// Optional live Cranelift native-capsule bridge for structurally recognized
/// `SumToExclusiveU64` S1 plans (`feature = "native-capsule-fixed-probe"`).
#[cfg(feature = "native-capsule-fixed-probe")]
pub mod capsule_bridge {
    use frankenengine_native_capsule_api::{
        ActivationAuthorizationV1, CompileAuthorizationV1, FixedNativeRegionPlanV0,
        RetirementReceiptV1,
    };
    use thiserror::Error;

    use super::{
        MAX_SAFE_SUM_TO_EXCLUSIVE_INPUT, S1NativeRegionPlan, S1PlanVerificationError, TierBS1Config,
    };
    use crate::baseline_interpreter::{MAX_SAFE_INTEGER, Value};
    use crate::ifc_artifacts::Label;
    use crate::native_capsule_fixed_probe::{
        NativeCapsuleProbeError, NativeCapsuleProbeRuntime, PreparedNativeCapsuleProbe,
        fixed_probe_plan,
    };

    /// Result of compiling, activating, executing, and retiring a structurally
    /// verified `SumToExclusiveU64` S1 region inside `franken_native_capsule`.
    #[derive(Debug)]
    pub struct S1CapsuleExecutionReceipt {
        pub s1_plan_hash: crate::hash_tiers::ContentHash,
        pub capsule_plan: FixedNativeRegionPlanV0,
        pub input: u64,
        pub result: Value,
        pub retirement_receipt: RetirementReceiptV1,
    }

    /// Fail-closed error returned by the S1 -> `franken_native_capsule` bridge.
    #[derive(Debug, Error)]
    pub enum S1CapsuleBridgeError {
        #[error("deterministic --safe-mode disabled native capsule execution")]
        SafeModeDisabled,
        #[error("native capsule execution requires Label::Public ceiling, got {ceiling:?}")]
        NonPublicLabelFlow { ceiling: Label },
        #[error("S1 plan failed integrity verification: {0}")]
        PlanInvalid(#[from] S1PlanVerificationError),
        #[error("S1 plan does not structurally match SumToExclusiveU64 fixed probe")]
        NoFixedProbeMatch,
        #[error(
            "input {input} exceeds JS safe-integer sum ceiling {MAX_SAFE_SUM_TO_EXCLUSIVE_INPUT}"
        )]
        SafeIntegerLimitExceeded { input: u64 },
        #[error("native capsule probe failed: {0}")]
        Capsule(#[from] NativeCapsuleProbeError),
    }

    /// Derive the exact `FixedNativeRegionPlanV0` for an integrity-verified
    /// `SumToExclusiveU64` S1 plan.
    pub fn build_fixed_probe_plan_from_s1(
        plan: &S1NativeRegionPlan,
        config: &TierBS1Config,
        maximum_input: u64,
    ) -> Result<FixedNativeRegionPlanV0, S1CapsuleBridgeError> {
        if config.safe_mode {
            return Err(S1CapsuleBridgeError::SafeModeDisabled);
        }
        if config.entry_flow_label_ceiling != Label::Public {
            return Err(S1CapsuleBridgeError::NonPublicLabelFlow {
                ceiling: config.entry_flow_label_ceiling.clone(),
            });
        }
        plan.verify_integrity()?;
        if plan.fixed_probe_match.is_none() {
            return Err(S1CapsuleBridgeError::NoFixedProbeMatch);
        }
        if maximum_input > MAX_SAFE_SUM_TO_EXCLUSIVE_INPUT {
            return Err(S1CapsuleBridgeError::SafeIntegerLimitExceeded {
                input: maximum_input,
            });
        }
        let capsule_plan =
            fixed_probe_plan(maximum_input).map_err(NativeCapsuleProbeError::Contract)?;
        Ok(capsule_plan)
    }

    /// Request parameters for executing a structurally matched
    /// `SumToExclusiveU64` S1 plan inside `franken_native_capsule`.
    #[derive(Debug, Clone)]
    pub struct S1CapsuleExecutionRequest<'a> {
        pub config: &'a TierBS1Config,
        pub maximum_input: u64,
        pub input: u64,
        pub compile_authorization: &'a CompileAuthorizationV1,
        pub now_unix_ns: u64,
        pub retirement_epoch: u64,
    }

    /// Execute a structurally verified `SumToExclusiveU64` S1 plan end-to-end
    /// through Cranelift compilation, two-phase authorization, live x86_64
    /// native execution, and retirement.
    pub fn execute_s1_sum_to_exclusive_in_capsule(
        plan: &S1NativeRegionPlan,
        request: &S1CapsuleExecutionRequest<'_>,
        activation_authorization_fn: impl FnOnce(
            &PreparedNativeCapsuleProbe,
        ) -> Result<
            ActivationAuthorizationV1,
            NativeCapsuleProbeError,
        >,
        runtime: &mut NativeCapsuleProbeRuntime,
    ) -> Result<S1CapsuleExecutionReceipt, S1CapsuleBridgeError> {
        let capsule_plan =
            build_fixed_probe_plan_from_s1(plan, request.config, request.maximum_input)?;
        if request.input > MAX_SAFE_SUM_TO_EXCLUSIVE_INPUT {
            return Err(S1CapsuleBridgeError::SafeIntegerLimitExceeded {
                input: request.input,
            });
        }
        let prepared = PreparedNativeCapsuleProbe::prepare(
            request.maximum_input,
            request.compile_authorization,
            request.now_unix_ns,
        )?;
        let activation_auth = activation_authorization_fn(&prepared)?;
        let active = runtime.activate(&prepared, &activation_auth, request.now_unix_ns)?;
        let raw_sum = active.execute(request.input)?;
        let retirement_receipt = active.retire(request.retirement_epoch)?;
        let safe_i64 = i64::try_from(raw_sum)
            .ok()
            .filter(|&v| v <= MAX_SAFE_INTEGER)
            .ok_or(S1CapsuleBridgeError::SafeIntegerLimitExceeded {
                input: request.input,
            })?;
        Ok(S1CapsuleExecutionReceipt {
            s1_plan_hash: plan.plan_hash,
            capsule_plan,
            input: request.input,
            result: Value::Int(safe_i64),
            retirement_receipt,
        })
    }
}

/// Schema version for ADR-0010 owner Ed25519 authorization verification
/// (`bd-9vouw.11` / `bd-rc-2026-12-14-bridge-kbhh6.15`).
pub const ADR_0010_AUTHORIZATION_SCHEMA_V1: &str = "franken-engine.adr-0010-owner-authorization.v1";

/// Cryptographically verified ADR-0010 owner authorization evidence bundle
/// gating live Tier-B S1 native capsule execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adr0010OwnerApprovalBundle {
    /// Raw UTF-8 JSON of `docs/adr/native_code_capsule_decision_v1.json`.
    pub decision_json: String,
    /// Raw UTF-8 JSON of `docs/adr/native_code_capsule_owner_trust_root_v1.json`.
    pub trust_root_json: String,
    /// Canonical preimage bytes signed by the owner's Ed25519 private key.
    pub canonical_preimage: Vec<u8>,
    /// 64-byte raw Ed25519 detached signature over `canonical_preimage`.
    pub ed25519_signature: Vec<u8>,
    /// 32-byte raw Ed25519 public key claiming to have signed `canonical_preimage`.
    pub signer_public_key: Vec<u8>,
}

/// Verified ADR-0010 authorization receipt returned ONLY when `--safe-mode` is
/// inactive AND strict RFC-8032 Ed25519 signature verification passes against
/// an externally anchored owner trust root with `status == "accepted"` and
/// `implementation_authorized == true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adr0010AuthorizationReceipt {
    pub schema_version: String,
    pub decision_id: String,
    pub contract_marker: String,
    pub preimage_sha256: ContentHash,
    pub signer_public_key_sha256: ContentHash,
}

/// Fail-closed runtime gate for Tier-B S1 native capsule execution per ADR-0010.
///
/// Refuses execution unless ALL of the following hold:
/// 1. `config.safe_mode == false` (deterministic `--safe-mode` kill switch),
/// 2. `decision_json` parses cleanly with `decision_id == "ADR-0010"`,
///    `status == "accepted"`, and `implementation_authorized == true`,
/// 3. `trust_root_json` parses cleanly with `status == "configured"`,
/// 4. `trusted_owner_keys` is non-empty and contains `signer_public_key` (32 bytes),
/// 5. `ed25519_signature` (64 bytes) passes strict RFC-8032 `verify_strict`
///    via [`crate::crypto_ed25519::ed25519_verify`] over `canonical_preimage`.
pub fn authorize_tier_b_s1_native_execution(
    config: &TierBS1Config,
    bundle: &Adr0010OwnerApprovalBundle,
    trusted_owner_keys: &[[u8; 32]],
) -> Result<Adr0010AuthorizationReceipt, S1RefusalReason> {
    if config.safe_mode {
        return Err(S1RefusalReason::SafeModeDisabled);
    }

    let decision: serde_json::Value =
        serde_json::from_str(&bundle.decision_json).map_err(|err| {
            S1RefusalReason::Adr0010Unapproved {
                reason: format!("malformed ADR-0010 decision JSON: {err}"),
            }
        })?;
    let decision_id = decision
        .get("decision_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if decision_id != "ADR-0010" {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: format!("unexpected decision_id `{decision_id}` (expected ADR-0010)"),
        });
    }
    let status = decision
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if status != "accepted" {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: format!(
                "ADR-0010 status is `{status}` (must be `accepted` with signed owner approval)"
            ),
        });
    }
    let authorized_flag = decision
        .get("implementation_authorized")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !authorized_flag {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: "ADR-0010 `implementation_authorized` is false".to_string(),
        });
    }

    let trust_root: serde_json::Value =
        serde_json::from_str(&bundle.trust_root_json).map_err(|err| {
            S1RefusalReason::Adr0010Unapproved {
                reason: format!("malformed ADR-0010 owner trust root JSON: {err}"),
            }
        })?;
    let trust_status = trust_root
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if trust_status != "configured" {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: format!(
                "ADR-0010 owner trust root status is `{trust_status}` (must be `configured`)"
            ),
        });
    }

    if trusted_owner_keys.is_empty() {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: "external trusted owner key anchor set is empty".to_string(),
        });
    }

    let signer_pk: [u8; 32] = bundle
        .signer_public_key
        .as_slice()
        .try_into()
        .map_err(|_| S1RefusalReason::Adr0010Unapproved {
            reason: format!(
                "signer public key must be 32 raw Ed25519 bytes, got {}",
                bundle.signer_public_key.len()
            ),
        })?;
    if !trusted_owner_keys.iter().any(|k| k == &signer_pk) {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: "signer public key is not anchored in trusted_owner_keys".to_string(),
        });
    }
    if bundle.ed25519_signature.len() != 64 {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: format!(
                "Ed25519 signature must be 64 bytes, got {}",
                bundle.ed25519_signature.len()
            ),
        });
    }
    if bundle.canonical_preimage.is_empty() {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: "canonical preimage is empty".to_string(),
        });
    }
    if !crate::crypto_ed25519::ed25519_verify(
        &signer_pk,
        &bundle.canonical_preimage,
        &bundle.ed25519_signature,
    ) {
        return Err(S1RefusalReason::Adr0010Unapproved {
            reason: "strict RFC-8032 Ed25519 signature verification failed".to_string(),
        });
    }

    let contract_marker = decision
        .get("contract_marker")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("NCC-ADR-0010-V1")
        .to_string();

    Ok(Adr0010AuthorizationReceipt {
        schema_version: ADR_0010_AUTHORIZATION_SCHEMA_V1.to_string(),
        decision_id: decision_id.to_string(),
        contract_marker,
        preimage_sha256: ContentHash::compute(&bundle.canonical_preimage),
        signer_public_key_sha256: ContentHash::compute(&signer_pk),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::ParseGoal;
    use crate::ir_contract::Ir0Module;
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, Es2020Parser};

    fn lower_js_to_ir3(source: &str) -> Ir3Module {
        let parser = CanonicalEs2020Parser;
        let tree = parser
            .parse(source, ParseGoal::Script)
            .expect("parse JS for S1 lowering test");
        let ir0 = Ir0Module::from_syntax_tree(tree, "tier_b_s1_unit.js");
        let ctx = LoweringContext::new("trace-s1-unit", "dec-s1-unit", "policy-s1-unit");
        let out = lower_ir0_to_ir3(&ir0, &ctx).expect("lower IR0->IR3");
        out.ir3
    }

    #[test]
    fn safe_mode_refuses_all_s1_admissions_deterministically() {
        let ir3 = lower_js_to_ir3("let s = 0; for (let i = 0; i < 10; i++) { s = s + i; } s;");
        let cfg = TierBS1Config {
            safe_mode: true,
            ..TierBS1Config::default()
        };
        let report = lower_ir3_to_s1_region_plans(&ir3, &cfg);
        assert!(report.safe_mode_active);
        assert_eq!(
            report.module_refusal,
            Some(S1RefusalReason::SafeModeDisabled)
        );
        assert!(report.plans.is_empty());
    }

    #[test]
    fn non_public_ifc_ceiling_fails_closed() {
        let ir3 = lower_js_to_ir3("let s = 0; for (let i = 0; i < 10; i++) { s = s + i; } s;");
        let cfg = TierBS1Config {
            entry_flow_label_ceiling: Label::Secret,
            ..TierBS1Config::default()
        };
        let report = lower_ir3_to_s1_region_plans(&ir3, &cfg);
        assert_eq!(
            report.module_refusal,
            Some(S1RefusalReason::NonPublicLabelFlow {
                ceiling: Label::Secret
            })
        );
        assert!(report.plans.is_empty());
    }

    #[test]
    fn scalar_sum_loop_lowers_recognizes_fixed_probe_and_executes_exactly() {
        let ir3 = lower_js_to_ir3("let s = 0; for (let i = 0; i < 100; i++) { s = s + i; } s;");
        let report = lower_ir3_to_s1_region_plans(&ir3, &TierBS1Config::default());
        assert!(report.module_refusal.is_none());
        let fn_plan = report
            .plans
            .iter()
            .find(|p| p.region_kind == S1RegionKind::ScalarFunction)
            .expect("expected admitted ScalarFunction plan");
        fn_plan.verify_integrity().expect("integrity check");
        let probe = fn_plan
            .fixed_probe_match
            .expect("expected SumToExclusiveU64 pattern match");
        assert_eq!(probe.known_constant_limit, Some(100));

        let outcome = execute_s1_plan(fn_plan, &BTreeMap::new(), &BTreeMap::new(), 10_000, None)
            .expect("execute S1 plan");
        match outcome {
            S1ExecutionOutcome::Returned { value, .. } => {
                assert_eq!(value, Value::Int(4950));
            }
            other => panic!("expected Returned(4950), got {other:?}"),
        }
    }

    #[test]
    fn tampered_plan_fails_integrity_verification() {
        let ir3 = lower_js_to_ir3("let s = 0; for (let i = 0; i < 10; i++) { s = s + i; } s;");
        let report = lower_ir3_to_s1_region_plans(&ir3, &TierBS1Config::default());
        let mut plan = report.plans[0].clone();
        plan.ops[0].op = S1Op::LoadInt { dst: 0, value: 999 };
        assert!(matches!(
            plan.verify_integrity(),
            Err(S1PlanVerificationError::PlanHashMismatch { .. })
        ));
    }

    #[test]
    fn negative_zero_and_overflow_deopt_precisely() {
        let ir3 = lower_js_to_ir3("let x = 0; let y = -1; let z = x * y; z;");
        let report = lower_ir3_to_s1_region_plans(&ir3, &TierBS1Config::default());
        let plan = report
            .plans
            .iter()
            .find(|p| p.region_kind == S1RegionKind::ScalarFunction)
            .expect("expected scalar function plan");
        let outcome = execute_s1_plan(plan, &BTreeMap::new(), &BTreeMap::new(), 1_000, None)
            .expect("execute S1 plan");
        assert!(
            matches!(
                outcome,
                S1ExecutionOutcome::Deopted {
                    reason: S1DeoptReason::NegativeZeroTransition,
                    ..
                }
            ),
            "0 * -1 must deopt on NegativeZeroTransition, got {outcome:?}"
        );
    }

    #[test]
    fn sum_probe_rejects_increment_before_add_and_post_loop_mutation_and_do_while() {
        // 1. Increment before add computes sum(1..=n), NOT sum(0..n).
        let inc_before_add =
            lower_js_to_ir3("let s = 0; for (let i = 0; i < 10; ) { i++; s = s + i; } s;");
        let rep1 = lower_ir3_to_s1_region_plans(&inc_before_add, &TierBS1Config::default());
        assert!(
            rep1.plans.iter().all(|p| p.fixed_probe_match.is_none()),
            "increment-before-add must never match SumToExclusiveU64"
        );

        // 2. Post-loop arithmetic disqualifies whole-function SumToExclusiveU64,
        // while still allowing the inner ScalarLoop to match.
        let post_mul =
            lower_js_to_ir3("let s = 0; for (let i = 0; i < 10; i++) { s = s + i; } s * 2;");
        let rep2 = lower_ir3_to_s1_region_plans(&post_mul, &TierBS1Config::default());
        let fn_plan = rep2
            .plans
            .iter()
            .find(|p| p.region_kind == S1RegionKind::ScalarFunction)
            .expect("expected admitted ScalarFunction");
        assert!(
            fn_plan.fixed_probe_match.is_none(),
            "whole function with post-loop `s * 2` must not match SumToExclusiveU64"
        );
        let outcome = execute_s1_plan(fn_plan, &BTreeMap::new(), &BTreeMap::new(), 10_000, None)
            .expect("execute post-mul function");
        match outcome {
            S1ExecutionOutcome::Returned { value, .. }
            | S1ExecutionOutcome::Halted {
                completion_value: value,
                ..
            } => assert_eq!(value, Value::Int(90)),
            other => panic!("expected 90, got {other:?}"),
        }

        // 3. Unguarded do..while runs once when limit == 0, so it must not match.
        let do_while =
            lower_js_to_ir3("let s = 0; let i = 0; do { s = s + i; i++; } while (i < 10); s;");
        let rep3 = lower_ir3_to_s1_region_plans(&do_while, &TierBS1Config::default());
        assert!(
            rep3.plans.iter().all(|p| p.fixed_probe_match.is_none()),
            "do..while must never match SumToExclusiveU64"
        );
    }

    #[test]
    fn halt_tracks_completion_register_r0_for_ifc_and_rejects_cross_function_jumps() {
        let mut ir3 = lower_js_to_ir3("let x = 1; x;");
        // Replace function 0 with a minimal region that Halts directly without
        // writing r0, verifying r0 is live-in and IFC-checked on entry.
        ir3.instructions = vec![Ir3Instruction::Halt];
        ir3.function_table = vec![Ir3FunctionDesc {
            entry: 0,
            arity: 0,
            frame_size: 2,
            name: Some("halt_only".to_string()),
            is_generator: false,
            rest_param_index: None,
        }];
        let report = lower_ir3_to_s1_region_plans(&ir3, &TierBS1Config::default());
        let plan = report
            .plans
            .iter()
            .find(|p| p.region_kind == S1RegionKind::ScalarFunction)
            .expect("halt_only plan");
        assert!(
            plan.osr_entry
                .live_in_registers
                .iter()
                .any(|m| m.ir3_reg == 0),
            "Halt must mark r0 as live-in"
        );
        let mut init_regs = BTreeMap::new();
        init_regs.insert(0, Value::Int(77));
        let mut secret_labels = BTreeMap::new();
        secret_labels.insert(0, Label::Secret);
        let outcome = execute_s1_plan(plan, &init_regs, &secret_labels, 100, None)
            .expect("execute halt_only with secret r0");
        assert!(
            matches!(
                outcome,
                S1ExecutionOutcome::Deopted {
                    reason: S1DeoptReason::NonPublicLabelGuardFailed,
                    ..
                }
            ),
            "pre-existing Secret r0 must fail closed on Halt, got {outcome:?}"
        );

        // Cross-function / out-of-bounds Jump in a ScalarFunction must be rejected.
        ir3.instructions = vec![
            Ir3Instruction::Jump { target: 2 },
            Ir3Instruction::Halt,
            Ir3Instruction::Halt,
        ];
        ir3.function_table = vec![
            Ir3FunctionDesc {
                entry: 0,
                arity: 0,
                frame_size: 2,
                name: Some("fn_a".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
            Ir3FunctionDesc {
                entry: 2,
                arity: 0,
                frame_size: 2,
                name: Some("fn_b".to_string()),
                is_generator: false,
                rest_param_index: None,
            },
        ];
        let oob_report = lower_ir3_to_s1_region_plans(&ir3, &TierBS1Config::default());
        assert!(
            oob_report.rejected.iter().any(|r| {
                r.function_index == Some(0)
                    && matches!(
                        r.reason,
                        S1RefusalReason::InvalidBranchTarget { target: 2, .. }
                    )
            }),
            "cross-function jump from fn_a into fn_b must be rejected: {:?}",
            oob_report.rejected
        );
    }
}
