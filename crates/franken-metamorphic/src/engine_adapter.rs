//! Real-engine evaluation adapter for the metamorphic oracle.
//!
//! # Why this exists (bd-x9t1n.1, under epic bd-x9t1n; surfaced by bd-q90jg)
//!
//! Historically every relation in [`crate::relations::catalog_backed`] ran a
//! self-contained *toy* parser/lowering/interpreter that never touched
//! `frankenengine-engine`. That made the H7.3/H2.5 "0 / N divergence" results a
//! FALSE GREEN: any allocator/IR/interpreter regression in the real engine was
//! invisible to the suite (see bd-q90jg).
//!
//! [`EngineEvalAdapter`] is the foundation that fixes this: it drives JS source
//! through the *real* engine —
//!   * parse  → [`CanonicalEs2020Parser`] (`ParseGoal::Script`),
//!   * lower  → [`Ir0Module::from_syntax_tree`] + [`lower_ir0_to_ir3`] (the real pipeline),
//!   * execute → [`HybridRouter::eval`],
//!
//! It returns a *normalized, comparison-stable* [`EngineEval`] triple
//! `(parse_outcome, ir_digest, exec_value)`.
//!
//! Downstream beads route the oracles through this adapter (bd-x9t1n.2 parser,
//! bd-x9t1n.3 IR, bd-x9t1n.4 execution), replacing the toy paths. This bead only
//! adds the dependency + adapter + its own tests; it does not yet rewire the
//! relations.
//!
//! ## Normalization contract
//! Relations compare *verdicts*, not the engine's internal AST/IR types (which
//! are intentionally opaque and large). So the adapter collapses results to:
//!   * [`ParseOutcome`] — accepted vs rejected,
//!   * `ir_digest` — a `sha256:` fingerprint of the lowered IR3 (`None` if
//!     parse/lower failed); equal iff the lowered programs are byte-equal,
//!   * `exec_value` — the engine's evaluation value string (`None` if eval
//!     errored).
//!
//! Every engine error is mapped to a `Rejected`/`None` verdict — the adapter
//! never panics, so relations fail closed rather than crashing the suite.

use std::collections::BTreeSet;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};
use frankenengine_engine::{
    HybridRouter, JsEngine, QuickJsInspiredNativeEngine, V8InspiredNativeEngine,
};
use sha2::{Digest, Sha256};

/// Execution profile for configured real-engine metamorphic evaluations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvalProfile {
    #[default]
    QuickJs,
    V8,
}

/// Real-engine execution knobs mapped onto `InterpreterConfig` and
/// `InterpreterCore` controls (`bd-x9t1n.5` / `g2vrp.11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RealExecOptions {
    pub profile: EvalProfile,
    /// When `Some(n)`, triggers real garbage collection every `n` safe points.
    pub gc_stress_interval: Option<u64>,
    /// Optional per-run `InterpreterConfig::max_call_depth` override.
    pub max_call_depth: Option<usize>,
}

/// Normalized result of evaluating one source under explicit real-engine knobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredEngineEval {
    pub parse_outcome: ParseOutcome,
    pub ir_digest: Option<String>,
    pub exec_value: Option<String>,
    pub console_output: Vec<String>,
    pub gc_collections: u64,
}

/// Normalized parse verdict: did the canonical ES2020 parser accept the source?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseOutcome {
    /// Source parsed to a syntax tree.
    Parsed,
    /// Source was rejected (syntax error / early error / empty input error).
    Rejected,
}

/// Normalized result of evaluating one source through the real engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineEval {
    /// Whether [`CanonicalEs2020Parser`] accepted the source.
    pub parse_outcome: ParseOutcome,
    /// `sha256:` digest of the lowered IR3 module, or `None` if parsing or
    /// lowering failed. Two sources that lower to byte-identical IR3 share a
    /// digest; any lowering change (what the `ir_*` relations guard) changes it.
    pub ir_digest: Option<String>,
    /// Sorted capability tags emitted on lowered `Ir3Module::required_capabilities`.
    pub required_capabilities: Vec<String>,
    /// Normalized [`HybridRouter::eval`] value, or `None` if evaluation errored.
    pub exec_value: Option<String>,
}

/// Stateless adapter over the real engine. Each [`evaluate`](Self::evaluate)
/// builds a fresh [`HybridRouter`] so evaluations stay independent and
/// deterministic (no carried interpreter state between metamorphic pairs).
#[derive(Debug, Default, Clone, Copy)]
pub struct EngineEvalAdapter;

impl EngineEvalAdapter {
    /// Construct a new adapter.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Validate ES2020 script syntax via the real [`CanonicalEs2020Parser`].
    #[must_use]
    pub fn validate_syntax(source: &str) -> bool {
        let parser = CanonicalEs2020Parser;
        let options = ParserOptions::default();
        parser
            .parse_with_options(source, ParseGoal::Script, &options)
            .is_ok()
    }

    /// Parse, lower, and execute `source` through the real engine and return the
    /// normalized verdict triple. Never panics: engine errors map to
    /// `Rejected` / `None`.
    #[must_use]
    pub fn evaluate(&self, source: &str) -> EngineEval {
        let (parse_outcome, ir_digest, required_capabilities) = parse_and_lower(source);
        let exec_value = execute(source);
        EngineEval {
            parse_outcome,
            ir_digest,
            required_capabilities,
            exec_value,
        }
    }

    /// Parse, lower, and execute `source` directly on `InterpreterCore` with
    /// explicit real-engine GC stress and call-depth controls.
    #[must_use]
    pub fn evaluate_with_options(
        &self,
        source: &str,
        options: RealExecOptions,
    ) -> ConfiguredEngineEval {
        let parser = CanonicalEs2020Parser;
        let parser_options = ParserOptions::default();
        let tree = match parser.parse_with_options(source, ParseGoal::Script, &parser_options) {
            Ok(tree) => tree,
            Err(_) => {
                return ConfiguredEngineEval {
                    parse_outcome: ParseOutcome::Rejected,
                    ir_digest: None,
                    exec_value: None,
                    console_output: Vec::new(),
                    gc_collections: 0,
                };
            }
        };

        let ir0 =
            Ir0Module::from_syntax_tree_with_source(tree, "metamorphic-engine-adapter", source);
        let context = LoweringContext::new(
            "metamorphic-adapter",
            "metamorphic-adapter",
            "metamorphic-adapter",
        );
        let mut ir3 = match lower_ir0_to_ir3(&ir0, &context) {
            Ok(output) => output.ir3,
            Err(_) => {
                return ConfiguredEngineEval {
                    parse_outcome: ParseOutcome::Parsed,
                    ir_digest: None,
                    exec_value: None,
                    console_output: Vec::new(),
                    gc_collections: 0,
                };
            }
        };
        let ir_digest = Some(digest_ir3(&ir3));
        patch_eval_completion_value(&mut ir3);

        let mut config = match options.profile {
            EvalProfile::QuickJs => InterpreterConfig::quickjs_defaults(),
            EvalProfile::V8 => InterpreterConfig::v8_defaults(),
        };
        config.granted_capabilities = BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]);
        if let Some(max_call_depth) = options.max_call_depth {
            config.max_call_depth = max_call_depth;
        }

        let mut core = InterpreterCore::new(config, "metamorphic-adapter");
        core.set_gc_stress_interval(options.gc_stress_interval);
        match core.execute(&ir3) {
            Ok(result) => ConfiguredEngineEval {
                parse_outcome: ParseOutcome::Parsed,
                ir_digest,
                exec_value: Some(normalize_value(&result.value.to_string())),
                console_output: result
                    .console_output
                    .into_iter()
                    .map(|entry| entry.message)
                    .collect(),
                gc_collections: core.gc_stats().collections,
            },
            Err(_) => ConfiguredEngineEval {
                parse_outcome: ParseOutcome::Parsed,
                ir_digest,
                exec_value: None,
                console_output: Vec::new(),
                gc_collections: core.gc_stats().collections,
            },
        }
    }

    /// Evaluate `source` through an explicit production engine lane
    /// (`QuickJsInspiredNativeEngine` or `V8InspiredNativeEngine`), capturing
    /// both the completion value and drained console/microtask side-effect trace.
    #[must_use]
    pub fn evaluate_lane(&self, source: &str, profile: EvalProfile) -> ConfiguredEngineEval {
        let (parse_outcome, ir_digest, _) = parse_and_lower(source);
        if parse_outcome == ParseOutcome::Rejected {
            return ConfiguredEngineEval {
                parse_outcome,
                ir_digest: None,
                exec_value: None,
                console_output: Vec::new(),
                gc_collections: 0,
            };
        }
        let outcome = match profile {
            EvalProfile::QuickJs => QuickJsInspiredNativeEngine.eval(source),
            EvalProfile::V8 => V8InspiredNativeEngine.eval(source),
        };
        match outcome {
            Ok(result) => ConfiguredEngineEval {
                parse_outcome,
                ir_digest,
                exec_value: Some(normalize_value(&result.value)),
                console_output: result
                    .console_output
                    .into_iter()
                    .map(|entry| entry.message)
                    .collect(),
                gc_collections: 0,
            },
            Err(_) => ConfiguredEngineEval {
                parse_outcome,
                ir_digest,
                exec_value: None,
                console_output: Vec::new(),
                gc_collections: 0,
            },
        }
    }
}

fn patch_eval_completion_value(ir3: &mut Ir3Module) {
    let Some(main) = ir3.function_table.first() else {
        return;
    };
    let Ok(main_start) = usize::try_from(main.entry) else {
        return;
    };
    if main_start >= ir3.instructions.len() {
        return;
    }
    let main_end = ir3
        .function_table
        .iter()
        .skip(1)
        .filter_map(|function| usize::try_from(function.entry).ok())
        .filter(|entry| *entry > main_start)
        .min()
        .unwrap_or(ir3.instructions.len())
        .min(ir3.instructions.len());
    let instructions = &mut ir3.instructions[main_start..main_end];

    let mut completion_reg = None;
    for instr in instructions.iter().rev() {
        match instr {
            Ir3Instruction::Move { dst, src } if dst == src => continue,
            Ir3Instruction::Halt | Ir3Instruction::Throw { .. } => continue,
            Ir3Instruction::Return { .. } | Ir3Instruction::ReturnUndefined => continue,
            _ => {
                completion_reg = ir3_destination_register(instr);
                break;
            }
        }
    }

    if let Some(src) = completion_reg
        && src != 0
    {
        for instr in instructions.iter_mut() {
            if let Ir3Instruction::Return { value } = instr {
                *value = src;
            }
        }
    }
}

fn ir3_destination_register(instr: &Ir3Instruction) -> Option<u32> {
    match instr {
        Ir3Instruction::LoadInt { dst, .. }
        | Ir3Instruction::LoadBigInt { dst, .. }
        | Ir3Instruction::LoadStr { dst, .. }
        | Ir3Instruction::LoadBool { dst, .. }
        | Ir3Instruction::LoadFloat { dst, .. }
        | Ir3Instruction::LoadUndefined { dst }
        | Ir3Instruction::LoadNull { dst }
        | Ir3Instruction::LoadName { dst, .. }
        | Ir3Instruction::Add { dst, .. }
        | Ir3Instruction::Sub { dst, .. }
        | Ir3Instruction::Mul { dst, .. }
        | Ir3Instruction::Div { dst, .. }
        | Ir3Instruction::ForInInit { dst, .. }
        | Ir3Instruction::ForInNext { value_dst: dst, .. }
        | Ir3Instruction::ForOfInit { dst, .. }
        | Ir3Instruction::ForOfNext { value_dst: dst, .. }
        | Ir3Instruction::Mod { dst, .. }
        | Ir3Instruction::Exp { dst, .. }
        | Ir3Instruction::UnaryNeg { dst, .. }
        | Ir3Instruction::UnaryPlus { dst, .. }
        | Ir3Instruction::Inc { dst, .. }
        | Ir3Instruction::Dec { dst, .. }
        | Ir3Instruction::LogicalNot { dst, .. }
        | Ir3Instruction::BitNot { dst, .. }
        | Ir3Instruction::TypeOf { dst, .. }
        | Ir3Instruction::Void { dst, .. }
        | Ir3Instruction::Move { dst, .. }
        | Ir3Instruction::GetProperty { dst, .. }
        | Ir3Instruction::GetPropertyStatic { dst, .. }
        | Ir3Instruction::DeleteProperty { dst, .. }
        | Ir3Instruction::ImportModule { dst, .. }
        | Ir3Instruction::NewObject { dst }
        | Ir3Instruction::NewArray { dst }
        | Ir3Instruction::LoadNewTarget { dst }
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
        | Ir3Instruction::InstanceOf { dst, .. }
        | Ir3Instruction::InOp { dst, .. }
        | Ir3Instruction::Construct { dst, .. }
        | Ir3Instruction::ConstructWithNewTarget { dst, .. }
        | Ir3Instruction::ConstructSuper { dst, .. }
        | Ir3Instruction::TemplateLiteral { dst, .. }
        | Ir3Instruction::Call { dst, .. }
        | Ir3Instruction::CallMethod { dst, .. }
        | Ir3Instruction::HostCall { dst, .. }
        | Ir3Instruction::EnterCatch { dst }
        | Ir3Instruction::PutName { src: dst, .. }
        | Ir3Instruction::PutNameWithStatus { src: dst, .. } => Some(*dst),
        _ => None,
    }
}

/// Parse via the canonical parser and, on success, lower through the real
/// pipeline, returning the parse verdict and (if lowering succeeded) an IR3
/// digest and sorted required capabilities.
fn parse_and_lower(source: &str) -> (ParseOutcome, Option<String>, Vec<String>) {
    let parser = CanonicalEs2020Parser;
    let options = ParserOptions::default();
    let tree = match parser.parse_with_options(source, ParseGoal::Script, &options) {
        Ok(tree) => tree,
        Err(_) => return (ParseOutcome::Rejected, None, Vec::new()),
    };

    let ir0 = Ir0Module::from_syntax_tree(tree, "metamorphic-engine-adapter");
    let context = LoweringContext::new(
        "metamorphic-adapter",
        "metamorphic-adapter",
        "metamorphic-adapter",
    );
    match lower_ir0_to_ir3(&ir0, &context) {
        Ok(output) => {
            let mut caps: Vec<String> = output
                .ir3
                .required_capabilities
                .iter()
                .map(|cap| cap.0.clone())
                .collect();
            caps.sort();
            caps.dedup();
            (ParseOutcome::Parsed, Some(digest_ir3(&output.ir3)), caps)
        }
        Err(_) => (ParseOutcome::Parsed, None, Vec::new()),
    }
}

/// Execute via the hybrid router, returning the normalized value (or `None` on
/// engine error).
fn execute(source: &str) -> Option<String> {
    let mut router = HybridRouter::default();
    match router.eval(source) {
        Ok(outcome) => Some(normalize_value(&outcome.value)),
        Err(_) => None,
    }
}

/// Deterministic, comparison-stable fingerprint of a lowered IR3 module.
/// `serde_json` is deterministic for the (deterministic) IR, so the digest is
/// stable across runs and compact for relation comparisons.
fn digest_ir3(ir3: &Ir3Module) -> String {
    let bytes = serde_json::to_vec(ir3).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    format!("sha256:{}", hex::encode(digest))
}

/// Normalize an execution value so cosmetic formatting differences do not show
/// up as spurious metamorphic divergences.
fn normalize_value(value: &str) -> String {
    value.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_parses_lowers_and_executes_valid_source() {
        let adapter = EngineEvalAdapter::new();
        let result = adapter.evaluate("1 + 2");
        assert_eq!(
            result.parse_outcome,
            ParseOutcome::Parsed,
            "valid source must parse through the real engine"
        );
        assert!(
            result.ir_digest.is_some(),
            "valid source must lower through the real pipeline to an IR3 digest"
        );
        assert!(
            result.exec_value.is_some(),
            "valid source must execute through HybridRouter, got {result:?}"
        );
    }

    #[test]
    fn adapter_rejects_syntactically_invalid_source() {
        let adapter = EngineEvalAdapter::new();
        let result = adapter.evaluate("const = = ;");
        assert_eq!(
            result.parse_outcome,
            ParseOutcome::Rejected,
            "the real parser must reject malformed source"
        );
        assert!(
            result.ir_digest.is_none(),
            "rejected source must not produce an IR digest"
        );
    }

    #[test]
    fn adapter_is_deterministic() {
        // The same source evaluated twice must yield identical verdicts — a
        // precondition for using the adapter as a metamorphic oracle.
        let adapter = EngineEvalAdapter::new();
        let a = adapter.evaluate("1 + 2 * 3");
        let b = adapter.evaluate("1 + 2 * 3");
        assert_eq!(a, b, "real-engine evaluation must be deterministic");
    }

    #[test]
    fn adapter_exec_value_is_whitespace_invariant() {
        // Demonstrates the adapter exercises the real engine in a way usable by
        // metamorphic relations: a whitespace-only variant must compute the same
        // value (this is exactly what `parser_whitespace_invariance` will assert
        // once routed through the adapter in bd-x9t1n.2/.4). We compare the
        // execution value (definitionally whitespace-invariant) rather than the
        // IR digest, which may legitimately encode source spans.
        let adapter = EngineEvalAdapter::new();
        let tight = adapter.evaluate("1+2");
        let spaced = adapter.evaluate("1  +  2");
        assert_eq!(tight.parse_outcome, ParseOutcome::Parsed);
        assert_eq!(spaced.parse_outcome, ParseOutcome::Parsed);
        assert_eq!(
            tight.exec_value, spaced.exec_value,
            "whitespace must not change the engine's computed value"
        );
    }

    #[test]
    fn gc_stress_schedule_collects_without_changing_value() {
        let adapter = EngineEvalAdapter::new();
        let source = "let total = 0; for (let i = 0; i < 20; i++) { let dead = { a: i, b: [i, i + 1] }; let live = { v: i + 3 }; total += live.v; } total;";
        let normal = adapter.evaluate_with_options(source, RealExecOptions::default());
        let stress = adapter.evaluate_with_options(
            source,
            RealExecOptions {
                gc_stress_interval: Some(8),
                ..RealExecOptions::default()
            },
        );
        assert_eq!(normal.parse_outcome, ParseOutcome::Parsed);
        assert_eq!(normal.exec_value.as_deref(), Some("250"));
        assert_eq!(stress.exec_value, normal.exec_value);
        assert!(
            stress.gc_collections > normal.gc_collections,
            "stress GC must execute more real collections than default schedule: stress={} normal={}",
            stress.gc_collections,
            normal.gc_collections
        );
    }

    #[test]
    fn stack_depth_limit_allows_bounded_recursion_and_rejects_overflow() {
        let adapter = EngineEvalAdapter::new();
        let source = "function sumRec(n) { return n <= 0 ? 0 : n + sumRec(n - 1); } sumRec(18);";
        let tight_ok = adapter.evaluate_with_options(
            source,
            RealExecOptions {
                max_call_depth: Some(32),
                ..RealExecOptions::default()
            },
        );
        let spacious_ok = adapter.evaluate_with_options(
            source,
            RealExecOptions {
                max_call_depth: Some(256),
                ..RealExecOptions::default()
            },
        );
        let overflow = adapter.evaluate_with_options(
            source,
            RealExecOptions {
                max_call_depth: Some(4),
                ..RealExecOptions::default()
            },
        );
        assert_eq!(tight_ok.exec_value.as_deref(), Some("171"));
        assert_eq!(spacious_ok.exec_value, tight_ok.exec_value);
        assert!(
            overflow.exec_value.is_none(),
            "max_call_depth=4 must reject 18-deep recursion on the real interpreter"
        );
    }

    #[test]
    fn promise_microtask_trace_matches_across_quickjs_and_v8_lanes() {
        let adapter = EngineEvalAdapter::new();
        let source = "const trace = []; Promise.resolve(3).then(v => { trace.push(v); return v + 4; }).then(v => { trace.push(v); console.log(trace.join(',')); });";
        let qjs = adapter.evaluate_lane(source, EvalProfile::QuickJs);
        let v8 = adapter.evaluate_lane(source, EvalProfile::V8);
        assert_eq!(qjs.parse_outcome, ParseOutcome::Parsed);
        assert!(qjs.exec_value.is_some());
        assert_eq!(qjs.console_output, vec!["3,7".to_string()]);
        assert_eq!(v8.exec_value, qjs.exec_value);
        assert_eq!(v8.console_output, qjs.console_output);
    }
}
