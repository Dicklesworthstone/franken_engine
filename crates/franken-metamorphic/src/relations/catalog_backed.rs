use std::collections::BTreeMap;
use std::collections::BTreeSet;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::engine_adapter::{
    ConfiguredEngineEval, EngineEval, EngineEvalAdapter, EvalProfile, ParseOutcome, RealExecOptions,
};
use crate::relation::{
    ChoiceStream, Equivalence, GeneratedCase, GeneratedPair, GenerationChoice, MetamorphicRelation,
    PropertyContract, RelationSpec, default_generator_id,
};

const IDENTIFIERS: [&str; 12] = [
    "alpha", "beta", "gamma", "delta", "theta", "sigma", "omega", "kappa", "lambda", "net", "fs",
    "clock",
];

#[derive(Debug, Clone)]
pub struct CatalogBackedRelation {
    spec: RelationSpec,
}

impl CatalogBackedRelation {
    pub fn new(spec: RelationSpec) -> Self {
        Self { spec }
    }

    fn relation_id(&self) -> &str {
        self.spec.id.as_str()
    }

    #[allow(dead_code)]
    fn parse_or_diverge(source: &str, side: &str) -> Result<Program, Equivalence> {
        parse_program(source).map_err(|error| Equivalence::Diverged {
            detail: format!("{side} parse failure: {error}"),
        })
    }

    // Superseded by the real-engine `ir_oracle` (bd-x9t1n.3); retained for the
    // historical toy-IR lowering reference until the toy model is fully retired.
    #[allow(dead_code)]
    fn lower_or_diverge(source: &str, side: &str) -> Result<IrLowering, Equivalence> {
        lower_program(source).map_err(|error| Equivalence::Diverged {
            detail: format!("{side} lowering failure: {error}"),
        })
    }

    #[allow(dead_code)]
    fn execution_or_diverge(
        source: &str,
        side: &str,
        options: ExecOptions,
    ) -> Result<ExecutionResult, Equivalence> {
        let program = Self::parse_or_diverge(source, side)?;
        execute_program(&program, options).map_err(|error| Equivalence::Diverged {
            detail: format!("{side} execution failure: {error}"),
        })
    }

    fn real_execution_or_diverge(
        adapter: &EngineEvalAdapter,
        source: &str,
        side: &str,
    ) -> Result<EngineEval, Equivalence> {
        let result = adapter.evaluate(source);
        if result.parse_outcome == ParseOutcome::Rejected {
            return Err(Equivalence::Diverged {
                detail: format!(
                    "{side} real-engine parse rejected execution relation source; corpus must be engine-valid (bd-x9t1n.7)"
                ),
            });
        }
        if result.ir_digest.is_none() {
            return Err(Equivalence::Diverged {
                detail: format!(
                    "{side} real lowering pipeline failed for execution relation source"
                ),
            });
        }
        if result.exec_value.is_none() {
            return Err(Equivalence::Diverged {
                detail: format!(
                    "{side} real HybridRouter::eval failed for execution relation source"
                ),
            });
        }
        Ok(result)
    }

    fn real_configured_execution_or_diverge(
        result: ConfiguredEngineEval,
        side: &str,
    ) -> Result<ConfiguredEngineEval, Equivalence> {
        if result.parse_outcome == ParseOutcome::Rejected {
            return Err(Equivalence::Diverged {
                detail: format!(
                    "{side} real-engine parse rejected execution relation source; corpus must be engine-valid (bd-x9t1n.7)"
                ),
            });
        }
        if result.ir_digest.is_none() {
            return Err(Equivalence::Diverged {
                detail: format!(
                    "{side} real lowering pipeline failed for execution relation source"
                ),
            });
        }
        if result.exec_value.is_none() {
            return Err(Equivalence::Diverged {
                detail: format!(
                    "{side} real-engine execution failed for execution relation source"
                ),
            });
        }
        Ok(result)
    }

    fn parser_oracle(&self, pair: &GeneratedPair) -> Equivalence {
        // bd-x9t1n.2 / bd-q90jg: drive the REAL engine (CanonicalEs2020Parser +
        // HybridRouter), not the toy parser. Every Parser-subsystem relation is a
        // positive, semantics-preserving source transform (whitespace, comments,
        // parenthesization, ASI, unicode escapes, source repositioning), so the
        // observable verdict must be invariant: both sides must reach the same
        // parse outcome, and — when accepted — compute the same execution value.
        // We compare `exec_value` (definitionally invariant under these transforms)
        // rather than `ir_digest`, which legitimately encodes source spans that
        // `parser_source_position_independence` deliberately perturbs.
        let adapter = EngineEvalAdapter::new();
        let input = adapter.evaluate(&pair.input_source);
        let variant = adapter.evaluate(&pair.variant_source);

        if input.parse_outcome != variant.parse_outcome {
            return Equivalence::Diverged {
                detail: format!(
                    "real-engine parse acceptance differs: input={:?} variant={:?}",
                    input.parse_outcome, variant.parse_outcome
                ),
            };
        }

        // A positive parser relation must produce source the real parser accepts;
        // a rejected base means the generated corpus is not engine-valid (a
        // generator regression, not a real metamorphic equivalence), so surface it.
        if input.parse_outcome == ParseOutcome::Rejected {
            return Equivalence::Diverged {
                detail: "real engine rejected both sources; parser relation corpus must be engine-valid (bd-x9t1n.7)".to_string(),
            };
        }

        if input.exec_value != variant.exec_value {
            return Equivalence::Diverged {
                detail: format!(
                    "real-engine execution value differs under a semantics-preserving transform: input={:?} variant={:?}",
                    input.exec_value, variant.exec_value
                ),
            };
        }

        Equivalence::Equivalent
    }

    fn ir_oracle(&self, pair: &GeneratedPair) -> Equivalence {
        // bd-x9t1n.3: route the IR-subsystem relations through the REAL lowering
        // pipeline (EngineEvalAdapter: CanonicalEs2020Parser ->
        // Ir0Module::from_syntax_tree -> lower_ir0_to_ir3 -> HybridRouter),
        // replacing the self-contained toy ir0..ir4 / optimizer / capability model
        // that produced the bd-q90jg false assurance. Each IR relation here is a
        // positive, value-preserving lowering transform (whitespace,
        // parenthesization, constant folding, dead-code insertion, capability-free
        // arithmetic), so the engine-observable invariant is: both sides must
        // (a) reach the same parse outcome, (b) lower successfully under the real
        // pipeline, and (c) execute to the same value.
        //
        // We compare `exec_value` rather than `ir_digest` because the real
        // `ir_digest` legitimately encodes source spans (see `parser_oracle`) — the
        // determinism relation perturbs whitespace and the folding/dead-code
        // relations deliberately change IR structure while preserving the value, so
        // a raw-digest comparison would false-DIVERGE. A span-stripped *structural*
        // IR digest (to give the determinism relation a genuine IR-level check) is a
        // follow-up refinement noted on bd-x9t1n.3/.6. A parse/lower failure on
        // either side means the corpus is not engine-valid (a generator regression,
        // bd-x9t1n.7) and is surfaced rather than masked.
        let adapter = EngineEvalAdapter::new();
        let input = adapter.evaluate(&pair.input_source);
        let variant = adapter.evaluate(&pair.variant_source);

        if input.parse_outcome != variant.parse_outcome {
            return Equivalence::Diverged {
                detail: format!(
                    "real-engine parse acceptance differs: input={:?} variant={:?}",
                    input.parse_outcome, variant.parse_outcome
                ),
            };
        }
        if input.parse_outcome == ParseOutcome::Rejected {
            return Equivalence::Diverged {
                detail:
                    "real engine rejected both sources; IR relation corpus must be engine-valid (bd-x9t1n.7)"
                        .to_string(),
            };
        }
        // Route through the real lowering pipeline: both sides must lower to an
        // Ir3Module. A `None` digest means `lower_ir0_to_ir3` failed.
        if input.ir_digest.is_none() || variant.ir_digest.is_none() {
            return Equivalence::Diverged {
                detail: format!(
                    "real lowering pipeline failed under a value-preserving transform ({}): input_lowered={} variant_lowered={}",
                    self.relation_id(),
                    input.ir_digest.is_some(),
                    variant.ir_digest.is_some(),
                ),
            };
        }
        if self.relation_id() == "ir_capability_preservation"
            && input.required_capabilities != variant.required_capabilities
        {
            return Equivalence::Diverged {
                detail: format!(
                    "lowered IR3 required_capabilities drifted under capability-preserving transform: input={:?} variant={:?}",
                    input.required_capabilities, variant.required_capabilities,
                ),
            };
        }
        if input.exec_value != variant.exec_value {
            return Equivalence::Diverged {
                detail: format!(
                    "real-engine execution value differs under a value-preserving lowering transform ({}): input={:?} variant={:?}",
                    self.relation_id(),
                    input.exec_value,
                    variant.exec_value
                ),
            };
        }
        Equivalence::Equivalent
    }

    fn execution_oracle(&self, pair: &GeneratedPair) -> Equivalence {
        let adapter = EngineEvalAdapter::new();
        match self.relation_id() {
            "execution_gc_timing_independence" => {
                let normal_opts = RealExecOptions::default();
                let stress_opts = RealExecOptions {
                    gc_stress_interval: Some(8),
                    ..RealExecOptions::default()
                };
                let input_normal = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.input_source, normal_opts),
                    "input_normal_gc",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let input_stress = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.input_source, stress_opts),
                    "input_stress_gc",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let input_replay = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.input_source, stress_opts),
                    "input_stress_gc_replay",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let variant_normal = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.variant_source, normal_opts),
                    "variant_normal_gc",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let variant_stress = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.variant_source, stress_opts),
                    "variant_stress_gc",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };

                if input_stress != input_replay {
                    return Equivalence::Diverged {
                        detail: format!(
                            "real-engine GC stress replay is nondeterministic: first={input_stress:?} replay={input_replay:?}"
                        ),
                    };
                }
                if input_stress.gc_collections <= input_normal.gc_collections
                    || variant_stress.gc_collections <= variant_normal.gc_collections
                {
                    return Equivalence::Diverged {
                        detail: format!(
                            "GC stress schedule did not trigger additional real collections: input(stress={}, normal={}) variant(stress={}, normal={})",
                            input_stress.gc_collections,
                            input_normal.gc_collections,
                            variant_stress.gc_collections,
                            variant_normal.gc_collections,
                        ),
                    };
                }
                if input_normal.exec_value != input_stress.exec_value
                    || input_normal.exec_value != variant_normal.exec_value
                    || input_normal.exec_value != variant_stress.exec_value
                {
                    return Equivalence::Diverged {
                        detail: format!(
                            "real-engine GC schedule or dead-object churn changed observable value: input_normal={:?} input_stress={:?} variant_normal={:?} variant_stress={:?}",
                            input_normal.exec_value,
                            input_stress.exec_value,
                            variant_normal.exec_value,
                            variant_stress.exec_value,
                        ),
                    };
                }
                Equivalence::Equivalent
            }
            "execution_stack_depth_independence" => {
                let tight_opts = RealExecOptions {
                    max_call_depth: Some(32),
                    ..RealExecOptions::default()
                };
                let spacious_opts = RealExecOptions {
                    max_call_depth: Some(256),
                    ..RealExecOptions::default()
                };
                let input_tight = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.input_source, tight_opts),
                    "input_tight_stack",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let input_spacious = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.input_source, spacious_opts),
                    "input_spacious_stack",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let input_replay = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.input_source, tight_opts),
                    "input_tight_stack_replay",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let variant_tight = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.variant_source, tight_opts),
                    "variant_tight_stack",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let variant_spacious = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_with_options(&pair.variant_source, spacious_opts),
                    "variant_spacious_stack",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };

                if input_tight != input_replay {
                    return Equivalence::Diverged {
                        detail: format!(
                            "real-engine stack-depth replay is nondeterministic: first={input_tight:?} replay={input_replay:?}"
                        ),
                    };
                }
                if input_tight.exec_value != input_spacious.exec_value
                    || input_tight.exec_value != variant_tight.exec_value
                    || input_tight.exec_value != variant_spacious.exec_value
                {
                    return Equivalence::Diverged {
                        detail: format!(
                            "real-engine call-depth limit or recursive/iterative form changed observable value: input_tight={:?} input_spacious={:?} variant_tight={:?} variant_spacious={:?}",
                            input_tight.exec_value,
                            input_spacious.exec_value,
                            variant_tight.exec_value,
                            variant_spacious.exec_value,
                        ),
                    };
                }
                Equivalence::Equivalent
            }
            "execution_promise_resolution_order_stability" => {
                let input_qjs = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_lane(&pair.input_source, EvalProfile::QuickJs),
                    "input_quickjs_promise",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let input_v8 = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_lane(&pair.input_source, EvalProfile::V8),
                    "input_v8_promise",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let input_replay = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_lane(&pair.input_source, EvalProfile::QuickJs),
                    "input_quickjs_promise_replay",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let variant_qjs = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_lane(&pair.variant_source, EvalProfile::QuickJs),
                    "variant_quickjs_promise",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let variant_v8 = match Self::real_configured_execution_or_diverge(
                    adapter.evaluate_lane(&pair.variant_source, EvalProfile::V8),
                    "variant_v8_promise",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };

                if input_qjs != input_replay {
                    return Equivalence::Diverged {
                        detail: format!(
                            "real-engine promise microtask replay is nondeterministic: first={input_qjs:?} replay={input_replay:?}"
                        ),
                    };
                }
                if input_qjs.console_output.is_empty() {
                    return Equivalence::Diverged {
                        detail: "promise resolution stability relation produced an empty microtask side-effect trace".to_string(),
                    };
                }
                let expected = (&input_qjs.exec_value, &input_qjs.console_output);
                if (&input_v8.exec_value, &input_v8.console_output) != expected
                    || (&variant_qjs.exec_value, &variant_qjs.console_output) != expected
                    || (&variant_v8.exec_value, &variant_v8.console_output) != expected
                {
                    return Equivalence::Diverged {
                        detail: format!(
                            "real-engine promise resolution trace diverged across lanes or compositions: input_qjs={:?} input_v8={:?} variant_qjs={:?} variant_v8={:?}",
                            (&input_qjs.exec_value, &input_qjs.console_output),
                            (&input_v8.exec_value, &input_v8.console_output),
                            (&variant_qjs.exec_value, &variant_qjs.console_output),
                            (&variant_v8.exec_value, &variant_v8.console_output),
                        ),
                    };
                }
                Equivalence::Equivalent
            }
            "execution_evaluation_order_determinism" | "execution_prototype_chain_equivalence" => {
                // bd-x9t1n.4/.5: execution relations exercise the REAL engine,
                // not the historical toy execute_program/eval_binary stack. The
                // adapter runs CanonicalEs2020Parser -> real lowering ->
                // HybridRouter::eval and returns normalized values. We require
                // input replay determinism, real parse/lower/exec success on both
                // sides, and equal observable execution values for the generated
                // value-preserving pair.
                let input =
                    match Self::real_execution_or_diverge(&adapter, &pair.input_source, "input") {
                        Ok(result) => result,
                        Err(error) => return error,
                    };
                let replay = match Self::real_execution_or_diverge(
                    &adapter,
                    &pair.input_source,
                    "input_replay",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };
                let variant = match Self::real_execution_or_diverge(
                    &adapter,
                    &pair.variant_source,
                    "variant",
                ) {
                    Ok(result) => result,
                    Err(error) => return error,
                };

                if input != replay {
                    return Equivalence::Diverged {
                        detail: format!(
                            "real-engine execution replay is nondeterministic ({}): first={:?} replay={:?}",
                            self.relation_id(),
                            input,
                            replay,
                        ),
                    };
                }
                if input.exec_value != variant.exec_value {
                    return Equivalence::Diverged {
                        detail: format!(
                            "real-engine execution value differs under relation ({}): input={:?} variant={:?}",
                            self.relation_id(),
                            input.exec_value,
                            variant.exec_value,
                        ),
                    };
                }
                Equivalence::Equivalent
            }
            other => Equivalence::Diverged {
                detail: format!("unknown execution relation id: {other}"),
            },
        }
    }
}

impl MetamorphicRelation for CatalogBackedRelation {
    fn spec(&self) -> &RelationSpec {
        &self.spec
    }

    fn generate_pair(&self, seed: u64) -> GeneratedPair {
        generate_case_for_relation(self.relation_id(), seed).pair
    }

    fn generate_case(&self, seed: u64) -> GeneratedCase {
        generate_case_for_relation(self.relation_id(), seed)
    }

    fn replay_case(&self, choice_stream: &ChoiceStream) -> Option<GeneratedCase> {
        replay_case_for_relation(choice_stream)
    }

    fn shrink_strategy(&self) -> &'static str {
        "recorded_choice_stream_then_ddmin"
    }

    fn oracle(&self, pair: &GeneratedPair) -> Equivalence {
        match self.spec.subsystem {
            crate::relation::Subsystem::Parser => self.parser_oracle(pair),
            crate::relation::Subsystem::Ir => self.ir_oracle(pair),
            crate::relation::Subsystem::Execution => self.execution_oracle(pair),
        }
    }

    fn validate_program(&self, source: &str) -> bool {
        EngineEvalAdapter::validate_syntax(source)
    }
}

fn generate_case_for_relation(relation_id: &str, seed: u64) -> GeneratedCase {
    let mut machine = GeneratorMachine::record(relation_id, seed);
    let pair = generate_pair_for_relation(relation_id, &mut machine).unwrap_or(GeneratedPair {
        // Engine-valid ES2020 (bd-x9t1n.7): a `let`-bound expression statement
        // (parses in BOTH the toy parser and the real engine), not a top-level
        // `return` (rejected by the real engine as ReturnOutsideFunction).
        input_source: "let r = 0; r;".to_string(),
        variant_source: "let r = 0; r;".to_string(),
    });
    let generator_id = machine.generator_id().to_string();
    let choice_stream = machine.finish_recording();
    let property_contract = property_contract_for_pair(relation_id, &generator_id, &pair);

    GeneratedCase {
        relation_id: relation_id.to_string(),
        generator_id,
        seed,
        pair,
        choice_stream,
        property_contract,
    }
}

fn replay_case_for_relation(choice_stream: &ChoiceStream) -> Option<GeneratedCase> {
    if choice_stream.generator_id != default_generator_id(&choice_stream.relation_id) {
        return None;
    }

    let mut machine = GeneratorMachine::replay(choice_stream);
    let pair = generate_pair_for_relation(choice_stream.relation_id.as_str(), &mut machine)?;
    if !machine.replay_finished() {
        return None;
    }

    let property_contract = property_contract_for_pair(
        &choice_stream.relation_id,
        &choice_stream.generator_id,
        &pair,
    );

    Some(GeneratedCase {
        relation_id: choice_stream.relation_id.clone(),
        generator_id: choice_stream.generator_id.clone(),
        seed: choice_stream.seed,
        pair,
        choice_stream: choice_stream.clone(),
        property_contract,
    })
}

fn property_contract_for_pair(
    relation_id: &str,
    generator_id: &str,
    pair: &GeneratedPair,
) -> PropertyContract {
    PropertyContract {
        schema_version: "franken-engine.metamorphic.property-contract.v1".to_string(),
        relation_id: relation_id.to_string(),
        generator_id: generator_id.to_string(),
        expected_equivalence: "equivalent".to_string(),
        validates_input: EngineEvalAdapter::validate_syntax(&pair.input_source),
        validates_variant: EngineEvalAdapter::validate_syntax(&pair.variant_source),
        replay_supported: true,
        shrink_strategy: "recorded_choice_stream_then_ddmin".to_string(),
    }
}

fn generate_pair_for_relation(
    relation_id: &str,
    machine: &mut GeneratorMachine<'_>,
) -> Option<GeneratedPair> {
    match relation_id {
        "parser_whitespace_invariance" => {
            let base = generate_arithmetic_program(machine, "parser_whitespace_invariance.base")?;
            let variant = inject_whitespace(&base, machine, "parser_whitespace_invariance")?;
            Some(GeneratedPair {
                input_source: base,
                variant_source: variant,
            })
        }
        "parser_comment_invariance" => {
            let base = generate_arithmetic_program(machine, "parser_comment_invariance.base")?;
            let variant = inject_comments(&base, machine, "parser_comment_invariance")?;
            Some(GeneratedPair {
                input_source: base,
                variant_source: variant,
            })
        }
        "parser_parenthesization_invariance" => {
            let name = pick_identifier(machine, "parser_parenthesization_invariance.name")?;
            let a = machine.int_inclusive("parser_parenthesization_invariance.a", 2, 8)?;
            let b = machine.int_inclusive("parser_parenthesization_invariance.b", 3, 9)?;
            Some(GeneratedPair {
                // Engine-valid ES2020 (bd-x9t1n.7): no top-level `return` (the real
                // engine rejects it as ReturnOutsideFunction); end with an expression
                // statement. Both sides drop it identically, so the parenthesization
                // invariance is preserved and the source still parses in the toy.
                input_source: format!("let {name} = {a} + {b}; {name};"),
                variant_source: format!("let {name} = (({a})) + (({b})); ({name});"),
            })
        }
        "parser_asi_equivalence" => {
            let name = pick_identifier(machine, "parser_asi_equivalence.name")?;
            let value = machine.int_inclusive("parser_asi_equivalence.value", 1, 9)?;
            Some(GeneratedPair {
                // Engine-valid ES2020 (bd-x9t1n.7): the ASI contrast is between
                // newline-terminated and semicolon-terminated statements; drop the
                // toy-only `emit(...)` and top-level `return` (rejected by the real
                // engine), ending each statement with a bare expression.
                input_source: format!("let {name} = {value} + 1\n{name}\n"),
                variant_source: format!("let {name} = {value} + 1; {name};"),
            })
        }
        "parser_unicode_escape_equivalence" => {
            let plain = pick_identifier(machine, "parser_unicode_escape_equivalence.plain")?;
            let escaped = escape_identifier(plain);
            Some(GeneratedPair {
                // Engine-valid ES2020 (bd-x9t1n.7): no top-level `return`; the
                // unicode-escape-vs-plain identifier contrast is unaffected.
                input_source: format!("let {plain} = 4 + 5; {plain};"),
                variant_source: format!("let {escaped} = 4 + 5; {escaped};"),
            })
        }
        "parser_source_position_independence" => {
            let base =
                generate_arithmetic_program(machine, "parser_source_position_independence.base")?;
            let variant = format!("\n\n\n    {base}");
            Some(GeneratedPair {
                input_source: base,
                variant_source: variant,
            })
        }
        "ir_lowering_determinism" => {
            let base = generate_arithmetic_program(machine, "ir_lowering_determinism.base")?;
            let variant = inject_whitespace(&base, machine, "ir_lowering_determinism")?;
            Some(GeneratedPair {
                input_source: base.clone(),
                variant_source: variant,
            })
        }
        "ir_optimization_idempotence" => {
            let name = pick_identifier(machine, "ir_optimization_idempotence.name")?;
            Some(GeneratedPair {
                // Engine-valid ES2020 (bd-x9t1n.8): no top-level `return` (rejected
                // by the real engine as ReturnOutsideFunction); end with an
                // expression statement. Both sides drop it identically, so the
                // optimization-idempotence relation is preserved and the source
                // still parses in the toy.
                input_source: format!("let {name} = 1 + 2 + 0; {name};"),
                variant_source: format!("let {name} = ((1 + 2)) + 0; ({name});"),
            })
        }
        "ir_capability_preservation" => {
            let name = pick_identifier(machine, "ir_capability_preservation.name")?;
            let second_pick = pick_identifier(machine, "ir_capability_preservation.second")?;
            let second = if second_pick == name {
                let pos = IDENTIFIERS.iter().position(|&id| id == name).unwrap_or(0);
                IDENTIFIERS[(pos + 1) % IDENTIFIERS.len()]
            } else {
                second_pick
            };
            Some(GeneratedPair {
                input_source: format!(
                    "let {name} = 2 + 3; let {second} = Math.max({name}, 1) * 2; {second};"
                ),
                variant_source: format!(
                    "let {name} = 2 + 3;\nlet {second} = Math.max(({name}), (1)) * 2;\n{second};"
                ),
            })
        }
        "ir_dead_code_insertion_invariance" => {
            let base =
                generate_arithmetic_program(machine, "ir_dead_code_insertion_invariance.base")?;
            Some(GeneratedPair {
                // bd-x9t1n.7: the dead-code branch is a never-taken `if (false) { … }`.
                // The `emit(...)` inside it parses in BOTH the toy parser and the real
                // engine (a call to an unbound identifier is valid ES2020 syntax) and
                // never executes, so it raises no runtime error and the invariance vs
                // the unmodified base is preserved. The base itself carries no
                // top-level `return` (the real static blocker).
                input_source: base.clone(),
                variant_source: format!("if(false){{emit(999);}} {base}"),
            })
        }
        "ir_constant_folding_equivalence" => {
            let name = pick_identifier(machine, "ir_constant_folding_equivalence.name")?;
            Some(GeneratedPair {
                // Engine-valid ES2020 (bd-x9t1n.8): no top-level `return`; the
                // constant-folding equivalence (`2 + 3 * 4` vs the folded `14`) is
                // unaffected.
                input_source: format!("let {name} = 2 + 3 * 4; {name};"),
                variant_source: format!("let {name} = 14; {name};"),
            })
        }
        "execution_evaluation_order_determinism" => Some(GeneratedPair {
            // Engine-valid ES2020 (bd-x9t1n.7/.4): ordered independent `let`
            // evaluations ending in an expression statement (no toy `emit(...)`,
            // which top-level would be a real runtime ReferenceError, and no
            // top-level `return`). The variant swaps independent declaration order
            // but preserves the computed value, so the real-engine oracle compares a
            // non-identical pair rather than a same-source replay.
            input_source: "let first = 1; let second = 2; first + second;".to_string(),
            variant_source: "let second = 2; let first = 1; first + second;".to_string(),
        }),
        "execution_gc_timing_independence" => {
            let iterations =
                machine.int_inclusive("execution_gc_timing_independence.iterations", 12, 24)?;
            let offset = machine.int_inclusive("execution_gc_timing_independence.offset", 1, 9)?;
            Some(GeneratedPair {
                input_source: format!(
                    "let total = 0; for (let i = 0; i < {iterations}; i++) {{ let live = {{ v: i + {offset} }}; total += live.v; }} total;"
                ),
                variant_source: format!(
                    "let total = 0; for (let i = 0; i < {iterations}; i++) {{ let dead = {{ a: i, b: [i, i + 1] }}; let live = {{ v: i + {offset} }}; total += live.v; }} total;"
                ),
            })
        }
        "execution_stack_depth_independence" => {
            let depth = machine.int_inclusive("execution_stack_depth_independence.depth", 6, 18)?;
            Some(GeneratedPair {
                input_source: format!(
                    "function sumRec(n) {{ return n <= 0 ? 0 : n + sumRec(n - 1); }} sumRec({depth});"
                ),
                variant_source: format!(
                    "let acc = 0; for (let i = 1; i <= {depth}; i++) {{ acc += i; }} acc;"
                ),
            })
        }
        "execution_prototype_chain_equivalence" => {
            let base =
                machine.int_inclusive("execution_prototype_chain_equivalence.base", 10, 29)?;
            let derived =
                machine.int_inclusive("execution_prototype_chain_equivalence.derived", 50, 69)?;
            Some(GeneratedPair {
                input_source: format!(
                    "const proto = {{ val: {base}, extra: {derived} }}; const child = Object.create(proto); child.val + child.extra;"
                ),
                variant_source: format!(
                    "const proto = {{ val: {base} }}; const mid = Object.create(proto); mid.extra = {derived}; const leaf = Object.create(mid); leaf.val + leaf.extra;"
                ),
            })
        }
        "execution_promise_resolution_order_stability" => {
            let first = machine.int_inclusive(
                "execution_promise_resolution_order_stability.first",
                1,
                9,
            )?;
            let delta = machine.int_inclusive(
                "execution_promise_resolution_order_stability.delta",
                2,
                11,
            )?;
            Some(GeneratedPair {
                input_source: format!(
                    "const trace = []; Promise.resolve({first}).then(v => {{ trace.push(v); return v + {delta}; }}).then(v => {{ trace.push(v); console.log(trace.join(',')); }}); 'settled';"
                ),
                variant_source: format!(
                    "Promise.all([Promise.resolve({first}), Promise.resolve({first} + {delta})]).then(xs => {{ console.log(xs.join(',')); }}); 'settled';"
                ),
            })
        }
        // Default fallback: engine-valid ES2020 (bd-x9t1n.8) — a bare expression
        // statement rather than a top-level `return` (rejected by the real engine).
        _ => Some(GeneratedPair {
            input_source: "0;".to_string(),
            variant_source: "0;".to_string(),
        }),
    }
}

fn generate_arithmetic_program(machine: &mut GeneratorMachine<'_>, prefix: &str) -> Option<String> {
    let left = pick_identifier(machine, &format!("{prefix}.left"))?;
    let right_pick = pick_identifier(machine, &format!("{prefix}.right"))?;
    // The two `let` bindings MUST use distinct names: a duplicate lexical
    // declaration (`let alpha = …; let alpha = …;`) parses in the toy parser but
    // is a real-engine static error (duplicate `let`) that fails lowering, which
    // the IR/execution oracles now exercise (bd-x9t1n.3). When the choice stream
    // happens to pick the same identifier for both, disambiguate the second to the
    // next name in the pool — deterministically, and WITHOUT consuming an extra
    // choice (so replay stays stable).
    let right = if right_pick == left {
        let pos = IDENTIFIERS.iter().position(|&id| id == left).unwrap_or(0);
        IDENTIFIERS[(pos + 1) % IDENTIFIERS.len()]
    } else {
        right_pick
    };
    let first = machine.int_inclusive(&format!("{prefix}.first"), 1, 11)?;
    let second = machine.int_inclusive(&format!("{prefix}.second"), 1, 11)?;
    let multiplier = machine.int_inclusive(&format!("{prefix}.multiplier"), 2, 6)?;

    // Engine-valid ES2020 (bd-x9t1n.7): the shared arithmetic base must parse under
    // the real engine for the parser/IR relations that consume it, so it drops the
    // toy-only `emit(...)` and the top-level `return` (rejected as
    // ReturnOutsideFunction) and ends with a bare expression statement. Consumers
    // compare parse signatures / lowered IR / (gc_timing) identical-base output, so
    // dropping these identically on every consumer leaves every relation's verdict
    // unchanged while making the corpus engine-acceptable.
    Some(format!(
        "let {left} = {first} + {second}; let {right} = {left} * {multiplier}; {right};"
    ))
}

fn inject_whitespace(
    source: &str,
    machine: &mut GeneratorMachine<'_>,
    prefix: &str,
) -> Option<String> {
    let mut out = String::new();
    let mut punctuation_index = 0usize;
    for ch in source.chars() {
        match ch {
            ';' | ',' | '=' | '+' | '*' | '(' | ')' | '{' | '}' => {
                let left_spaces = machine.usize_inclusive(
                    &format!("{prefix}.punctuation.{punctuation_index}.left_spaces"),
                    1,
                    3,
                    "spacing_width",
                )?;
                let right_spaces = machine.usize_inclusive(
                    &format!("{prefix}.punctuation.{punctuation_index}.right_spaces"),
                    1,
                    3,
                    "spacing_width",
                )?;
                out.push_str(&" ".repeat(left_spaces));
                out.push(ch);
                out.push_str(&" ".repeat(right_spaces));
                punctuation_index = punctuation_index.saturating_add(1);
            }
            _ => out.push(ch),
        }
    }

    Some(format!("  {}  ", out))
}

fn inject_comments(
    source: &str,
    machine: &mut GeneratorMachine<'_>,
    prefix: &str,
) -> Option<String> {
    let marker = machine.usize_inclusive(&format!("{prefix}.comment_marker"), 0, 999, "marker")?;
    Some(
        source
            .split(';')
            .filter(|segment| !segment.trim().is_empty())
            .map(|segment| format!("/*meta-{marker}*/ {} // meta-{marker}\n", segment.trim()))
            .collect::<Vec<_>>()
            .join("; ")
            + ";",
    )
}

fn escape_identifier(identifier: &str) -> String {
    let mut chars = identifier.chars();
    let Some(first) = chars.next() else {
        return identifier.to_string();
    };

    format!("\\u{:04x}{}", first as u32, chars.collect::<String>())
}

fn pick_identifier(machine: &mut GeneratorMachine<'_>, label: &str) -> Option<&'static str> {
    let idx = machine.usize_inclusive(label, 0, IDENTIFIERS.len() - 1, "identifier_index")?;
    Some(IDENTIFIERS[idx])
}

#[derive(Debug, Clone)]
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    fn new(seed: u64) -> Self {
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }
}

#[derive(Debug, Clone)]
enum GeneratorMode<'a> {
    Record {
        rng: DeterministicRng,
    },
    Replay {
        choices: &'a [GenerationChoice],
        cursor: usize,
    },
}

#[derive(Debug, Clone)]
struct GeneratorMachine<'a> {
    relation_id: &'a str,
    generator_id: String,
    seed: u64,
    mode: GeneratorMode<'a>,
    recorded_choices: Vec<GenerationChoice>,
}

impl<'a> GeneratorMachine<'a> {
    fn record(relation_id: &'a str, seed: u64) -> Self {
        Self {
            relation_id,
            generator_id: default_generator_id(relation_id),
            seed,
            mode: GeneratorMode::Record {
                rng: DeterministicRng::new(seed),
            },
            recorded_choices: Vec::new(),
        }
    }

    fn replay(choice_stream: &'a ChoiceStream) -> Self {
        Self {
            relation_id: choice_stream.relation_id.as_str(),
            generator_id: choice_stream.generator_id.clone(),
            seed: choice_stream.seed,
            mode: GeneratorMode::Replay {
                choices: &choice_stream.choices,
                cursor: 0,
            },
            recorded_choices: Vec::new(),
        }
    }

    fn generator_id(&self) -> &str {
        self.generator_id.as_str()
    }

    fn finish_recording(self) -> ChoiceStream {
        ChoiceStream {
            schema_version: "franken-engine.metamorphic.choice-stream.v1".to_string(),
            relation_id: self.relation_id.to_string(),
            generator_id: self.generator_id,
            seed: self.seed,
            choices: self.recorded_choices,
        }
    }

    fn replay_finished(&self) -> bool {
        match &self.mode {
            GeneratorMode::Record { .. } => true,
            GeneratorMode::Replay { choices, cursor } => *cursor == choices.len(),
        }
    }

    fn int_inclusive(&mut self, label: &str, min: i64, max: i64) -> Option<i64> {
        let value = self.choose(label, "integer_range", min as u64, max as u64)?;
        Some(value as i64)
    }

    fn usize_inclusive(
        &mut self,
        label: &str,
        min: usize,
        max: usize,
        strategy: &str,
    ) -> Option<usize> {
        let value = self.choose(label, strategy, min as u64, max as u64)?;
        Some(value as usize)
    }

    fn choose(
        &mut self,
        label: &str,
        strategy: &str,
        min_value: u64,
        max_value: u64,
    ) -> Option<u64> {
        if min_value > max_value {
            return None;
        }

        match &mut self.mode {
            GeneratorMode::Record { rng } => {
                let span = max_value.saturating_sub(min_value).saturating_add(1);
                let raw = rng.next_u64();
                let value = min_value.saturating_add(raw % span);
                self.recorded_choices.push(GenerationChoice {
                    index: self.recorded_choices.len() as u32,
                    label: label.to_string(),
                    strategy: strategy.to_string(),
                    min_value,
                    max_value,
                    value,
                });
                Some(value)
            }
            GeneratorMode::Replay { choices, cursor } => {
                let choice = choices.get(*cursor)?;
                if choice.label != label
                    || choice.strategy != strategy
                    || choice.min_value != min_value
                    || choice.max_value != max_value
                    || choice.value < min_value
                    || choice.value > max_value
                {
                    return None;
                }
                *cursor += 1;
                Some(choice.value)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Program {
    statements: Vec<Statement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Statement {
    Let {
        name: String,
        expr: Expression,
    },
    Emit {
        expr: Expression,
    },
    Return {
        expr: Expression,
    },
    IfFalse {
        body: Vec<Statement>,
    },
    Capability {
        capability: String,
    },
    Recurse {
        depth: u32,
    },
    Proto {
        base: i64,
        derived: i64,
        key: String,
    },
    Promise {
        labels: Vec<String>,
    },
    Expr {
        expr: Expression,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Expression {
    Int {
        value: i64,
    },
    Str {
        value: String,
    },
    Ident {
        name: String,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<Expression>,
        rhs: Box<Expression>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum BinaryOp {
    Add,
    Sub,
    Mul,
}

fn parse_program(source: &str) -> Result<Program, String> {
    let tokens = tokenize(source)?;
    let mut parser = Parser::new(tokens);
    parser.parse_program()
}

fn tokenize(source: &str) -> Result<Vec<String>, String> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0usize;

    while index < chars.len() {
        let ch = chars[index];
        if ch.is_whitespace() {
            index += 1;
            continue;
        }

        if ch == '/' && index + 1 < chars.len() {
            let next = chars[index + 1];
            if next == '/' {
                index += 2;
                while index < chars.len() && chars[index] != '\n' {
                    index += 1;
                }
                continue;
            }

            if next == '*' {
                index += 2;
                let mut terminated = false;
                while index + 1 < chars.len() {
                    if chars[index] == '*' && chars[index + 1] == '/' {
                        terminated = true;
                        index += 2;
                        break;
                    }
                    index += 1;
                }
                if !terminated {
                    return Err("unterminated block comment".to_string());
                }
                continue;
            }
        }

        if ch == '\'' || ch == '"' {
            let quote = ch;
            index += 1;
            let mut literal = String::new();
            while index < chars.len() {
                let current = chars[index];
                if current == '\\' {
                    if index + 1 >= chars.len() {
                        return Err("unterminated escape sequence in string literal".to_string());
                    }
                    literal.push(chars[index + 1]);
                    index += 2;
                    continue;
                }

                if current == quote {
                    index += 1;
                    break;
                }

                literal.push(current);
                index += 1;
            }

            tokens.push(format!("str:{literal}"));
            continue;
        }

        if ch.is_ascii_digit() {
            let start = index;
            index += 1;
            while index < chars.len() && chars[index].is_ascii_digit() {
                index += 1;
            }
            tokens.push(chars[start..index].iter().collect::<String>());
            continue;
        }

        if is_identifier_start(ch)
            || (ch == '\\' && index + 1 < chars.len() && chars[index + 1] == 'u')
        {
            let mut ident = String::new();

            while index < chars.len() {
                if is_identifier_continue(chars[index]) {
                    ident.push(chars[index]);
                    index += 1;
                    continue;
                }

                if chars[index] == '\\' && index + 1 < chars.len() && chars[index + 1] == 'u' {
                    let (decoded, consumed) = decode_unicode_escape(&chars, index)?;
                    ident.push(decoded);
                    index += consumed;
                    continue;
                }

                break;
            }

            if ident.is_empty() {
                return Err("identifier tokenization produced empty identifier".to_string());
            }

            tokens.push(ident);
            continue;
        }

        if matches!(
            ch,
            ';' | '(' | ')' | '{' | '}' | '=' | ',' | '+' | '-' | '*'
        ) {
            tokens.push(ch.to_string());
            index += 1;
            continue;
        }

        return Err(format!("unexpected token character: {ch:?}"));
    }

    Ok(tokens)
}

fn decode_unicode_escape(chars: &[char], start: usize) -> Result<(char, usize), String> {
    if start + 5 >= chars.len() {
        return Err("incomplete unicode escape".to_string());
    }

    if chars[start] != '\\' || chars[start + 1] != 'u' {
        return Err("unicode escape must start with \\u".to_string());
    }

    let hex: String = chars[start + 2..start + 6].iter().collect();
    let value = u32::from_str_radix(&hex, 16)
        .map_err(|_| format!("invalid unicode escape digits: {hex}"))?;
    let decoded = char::from_u32(value).ok_or_else(|| format!("invalid unicode scalar: {hex}"))?;

    Ok((decoded, 6))
}

fn is_identifier_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || ch == '$'
}

fn is_identifier_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}

#[derive(Debug)]
struct Parser {
    tokens: Vec<String>,
    cursor: usize,
}

impl Parser {
    fn new(tokens: Vec<String>) -> Self {
        Self { tokens, cursor: 0 }
    }

    fn parse_program(&mut self) -> Result<Program, String> {
        let mut statements = Vec::new();

        while self.peek().is_some() {
            if self.consume_if(";") {
                continue;
            }
            statements.push(self.parse_statement()?);
            let _ = self.consume_if(";");
        }

        if statements.is_empty() {
            return Err("program contains no statements".to_string());
        }

        Ok(Program { statements })
    }

    fn parse_statement(&mut self) -> Result<Statement, String> {
        let Some(token) = self.peek() else {
            return Err("unexpected end of input".to_string());
        };

        match token {
            "let" => self.parse_let_statement(),
            "emit" => self.parse_emit_statement(),
            "return" => self.parse_return_statement(),
            "if" => self.parse_if_false_statement(),
            "cap" => self.parse_capability_statement(),
            "recurse" => self.parse_recurse_statement(),
            "proto" => self.parse_proto_statement(),
            "promise" => self.parse_promise_statement(),
            _ => {
                let expr = self.parse_expression()?;
                Ok(Statement::Expr { expr })
            }
        }
    }

    fn parse_let_statement(&mut self) -> Result<Statement, String> {
        self.expect("let")?;
        let name = self.expect_identifier()?;
        self.expect("=")?;
        let expr = self.parse_expression()?;
        Ok(Statement::Let { name, expr })
    }

    fn parse_emit_statement(&mut self) -> Result<Statement, String> {
        self.expect("emit")?;
        self.expect("(")?;
        let expr = self.parse_expression()?;
        self.expect(")")?;
        Ok(Statement::Emit { expr })
    }

    fn parse_return_statement(&mut self) -> Result<Statement, String> {
        self.expect("return")?;
        let expr = self.parse_expression()?;
        Ok(Statement::Return { expr })
    }

    fn parse_if_false_statement(&mut self) -> Result<Statement, String> {
        self.expect("if")?;
        self.expect("(")?;
        self.expect("false")?;
        self.expect(")")?;
        self.expect("{")?;

        let mut body = Vec::new();
        while !self.consume_if("}") {
            if self.peek().is_none() {
                return Err("unterminated if(false) block".to_string());
            }
            if self.consume_if(";") {
                continue;
            }
            body.push(self.parse_statement()?);
            let _ = self.consume_if(";");
        }

        Ok(Statement::IfFalse { body })
    }

    fn parse_capability_statement(&mut self) -> Result<Statement, String> {
        self.expect("cap")?;
        self.expect("(")?;
        let capability = self.expect_identifier()?;
        self.expect(")")?;
        Ok(Statement::Capability { capability })
    }

    fn parse_recurse_statement(&mut self) -> Result<Statement, String> {
        self.expect("recurse")?;
        self.expect("(")?;
        let depth = self.expect_u32()?;
        self.expect(")")?;
        Ok(Statement::Recurse { depth })
    }

    fn parse_proto_statement(&mut self) -> Result<Statement, String> {
        self.expect("proto")?;
        self.expect("(")?;

        let mut base = None::<i64>;
        let mut derived = None::<i64>;
        let mut key = None::<String>;

        loop {
            if self.consume_if(")") {
                break;
            }

            let field = self.expect_identifier()?;
            self.expect("=")?;

            match field.as_str() {
                "base" => {
                    base = Some(self.expect_i64()?);
                }
                "derived" => {
                    derived = Some(self.expect_i64()?);
                }
                "key" => {
                    key = Some(self.expect_identifier()?);
                }
                _ => {
                    let _ = self.expect_identifier_or_literal()?;
                }
            }

            if self.consume_if(",") {
                continue;
            }

            self.expect(")")?;
            break;
        }

        Ok(Statement::Proto {
            base: base.ok_or_else(|| "proto statement missing base field".to_string())?,
            derived: derived.ok_or_else(|| "proto statement missing derived field".to_string())?,
            key: key.ok_or_else(|| "proto statement missing key field".to_string())?,
        })
    }

    fn parse_promise_statement(&mut self) -> Result<Statement, String> {
        self.expect("promise")?;
        self.expect("(")?;
        let mut labels = Vec::new();

        loop {
            if self.consume_if(")") {
                break;
            }

            labels.push(self.expect_identifier()?);

            if self.consume_if(",") {
                continue;
            }

            self.expect(")")?;
            break;
        }

        if labels.is_empty() {
            return Err("promise statement requires at least one label".to_string());
        }

        Ok(Statement::Promise { labels })
    }

    fn parse_expression(&mut self) -> Result<Expression, String> {
        self.parse_additive_expression()
    }

    fn parse_additive_expression(&mut self) -> Result<Expression, String> {
        let mut lhs = self.parse_multiplicative_expression()?;

        while let Some(token) = self.peek() {
            let op = match token {
                "+" => BinaryOp::Add,
                "-" => BinaryOp::Sub,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_multiplicative_expression()?;
            lhs = Expression::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }

        Ok(lhs)
    }

    fn parse_multiplicative_expression(&mut self) -> Result<Expression, String> {
        let mut lhs = self.parse_primary_expression()?;

        while let Some(token) = self.peek() {
            let op = match token {
                "*" => BinaryOp::Mul,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_primary_expression()?;
            lhs = Expression::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }

        Ok(lhs)
    }

    fn parse_primary_expression(&mut self) -> Result<Expression, String> {
        let Some(token) = self.peek().map(ToOwned::to_owned) else {
            return Err("unexpected end of expression".to_string());
        };

        if token == "(" {
            self.bump();
            let expr = self.parse_expression()?;
            self.expect(")")?;
            return Ok(expr);
        }

        if let Ok(value) = token.parse::<i64>() {
            self.bump();
            return Ok(Expression::Int { value });
        }

        if let Some(string) = token.strip_prefix("str:") {
            self.bump();
            return Ok(Expression::Str {
                value: string.to_string(),
            });
        }

        if is_keyword(&token) {
            return Err(format!("unexpected keyword in expression: {token}"));
        }

        let ident = self.expect_identifier()?;
        Ok(Expression::Ident { name: ident })
    }

    fn expect(&mut self, expected: &str) -> Result<(), String> {
        match self.bump() {
            Some(token) if token == expected => Ok(()),
            Some(token) => Err(format!("expected token {expected}, found {token}")),
            None => Err(format!("expected token {expected}, found end of input")),
        }
    }

    fn expect_identifier(&mut self) -> Result<String, String> {
        let Some(token) = self.bump() else {
            return Err("expected identifier, found end of input".to_string());
        };

        if token.starts_with("str:") {
            return Err(format!("expected identifier, found string literal {token}"));
        }

        if token.parse::<i64>().is_ok() {
            return Err(format!(
                "expected identifier, found numeric literal {token}"
            ));
        }

        if matches!(
            token.as_str(),
            ";" | "(" | ")" | "{" | "}" | "=" | "," | "+" | "-" | "*"
        ) {
            return Err(format!("expected identifier, found symbol {token}"));
        }

        Ok(token)
    }

    fn expect_identifier_or_literal(&mut self) -> Result<String, String> {
        let Some(token) = self.bump() else {
            return Err("expected identifier or literal, found end of input".to_string());
        };

        if token == "(" {
            let expr = self.parse_expression()?;
            self.expect(")")?;
            return Ok(serialize_expression(&expr));
        }

        Ok(token)
    }

    fn expect_u32(&mut self) -> Result<u32, String> {
        let token = self
            .bump()
            .ok_or_else(|| "expected u32 literal, found end of input".to_string())?;
        token
            .parse::<u32>()
            .map_err(|_| format!("expected u32 literal, found {token}"))
    }

    fn expect_i64(&mut self) -> Result<i64, String> {
        let token = self
            .bump()
            .ok_or_else(|| "expected i64 literal, found end of input".to_string())?;
        token
            .parse::<i64>()
            .map_err(|_| format!("expected i64 literal, found {token}"))
    }

    fn consume_if(&mut self, token: &str) -> bool {
        if self.peek().is_some_and(|candidate| candidate == token) {
            self.cursor += 1;
            true
        } else {
            false
        }
    }

    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.cursor).map(String::as_str)
    }

    fn bump(&mut self) -> Option<String> {
        let token = self.tokens.get(self.cursor).cloned();
        if token.is_some() {
            self.cursor += 1;
        }
        token
    }
}

fn is_keyword(token: &str) -> bool {
    matches!(
        token,
        "let" | "emit" | "return" | "if" | "false" | "cap" | "recurse" | "proto" | "promise"
    )
}

fn serialize_expression(expr: &Expression) -> String {
    serde_json::to_string(expr).expect("expression should serialize for relation comparison")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Int(i64),
    Str(String),
}

impl Value {
    fn into_string(self) -> String {
        match self {
            Self::Int(value) => value.to_string(),
            Self::Str(value) => value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ExecutionResult {
    return_value: String,
    side_effect_trace: Vec<String>,
    /// Number of simulated GC collections performed during execution.
    ///
    /// This is INTERNAL metadata for the historical toy executor only. It is
    /// intentionally not a real-engine signal: `EngineEvalAdapter`/`HybridRouter`
    /// do not expose a per-run GC schedule, so the production metamorphic catalog
    /// disables `execution_gc_timing_independence` until that knob is mapped or the
    /// relation is retired (bd-x9t1n.5). The toy executor remains only as a
    /// reference model for legacy unit tests.
    #[serde(skip)]
    gc_events: u64,
}

impl ExecutionResult {
    /// The observable program output (return value + side-effect trace).
    ///
    /// Deliberately excludes internal execution metadata such as
    /// [`ExecutionResult::gc_events`] (`#[serde(skip)]`): GC cadence is not an
    /// observable property of the program, so it must not appear here.
    fn observable_signature(&self) -> String {
        serde_json::to_string(self).expect("execution result should serialize for observability")
    }
}

#[derive(Debug, Clone, Copy)]
struct ExecOptions {
    gc_schedule: u32,
    stack_limit: usize,
    promise_batch: usize,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            gc_schedule: 0,
            stack_limit: 10_000,
            promise_batch: 1,
        }
    }
}

fn execute_program(program: &Program, options: ExecOptions) -> Result<ExecutionResult, String> {
    let mut env = BTreeMap::<String, Value>::new();
    let mut side_effect_trace = Vec::<String>::new();
    let mut return_value = Value::Int(0);

    // Simulated garbage collector retained for the historical toy executor.
    // Production execution oracles no longer consult this path; they route
    // through `EngineEvalAdapter` and therefore cannot honestly claim that the
    // toy `gc_schedule` knob maps to real engine behavior (bd-x9t1n.5).
    let mut scratch_live: u64 = 0;
    let mut gc_events: u64 = 0;
    let mut since_last_gc: u32 = 0;

    for statement in &program.statements {
        execute_statement(
            statement,
            &mut env,
            &mut side_effect_trace,
            &mut return_value,
            options,
        )?;

        scratch_live += 1;
        if options.gc_schedule > 0 {
            since_last_gc += 1;
            if since_last_gc >= options.gc_schedule {
                scratch_live = 0; // reclaim — observation-neutral
                gc_events += 1;
                since_last_gc = 0;
            }
        }
    }

    // Final sweep of any scratch cells outstanding at program end.
    if options.gc_schedule > 0 && scratch_live > 0 {
        gc_events += 1;
    }

    Ok(ExecutionResult {
        return_value: return_value.into_string(),
        side_effect_trace,
        gc_events,
    })
}

fn execute_statement(
    statement: &Statement,
    env: &mut BTreeMap<String, Value>,
    side_effect_trace: &mut Vec<String>,
    return_value: &mut Value,
    options: ExecOptions,
) -> Result<(), String> {
    match statement {
        Statement::Let { name, expr } => {
            let value = eval_expression(expr, env)?;
            env.insert(name.clone(), value);
            Ok(())
        }
        Statement::Emit { expr } => {
            let value = eval_expression(expr, env)?;
            side_effect_trace.push(format!("emit:{}", value.into_string()));
            Ok(())
        }
        Statement::Return { expr } => {
            *return_value = eval_expression(expr, env)?;
            Ok(())
        }
        Statement::IfFalse { .. } => Ok(()),
        Statement::Capability { capability } => {
            side_effect_trace.push(format!("cap:{capability}"));
            Ok(())
        }
        Statement::Recurse { depth } => {
            let depth_usize = *depth as usize;
            if depth_usize > options.stack_limit {
                return Err(format!(
                    "stack limit exceeded for recurse depth {depth_usize} > {}",
                    options.stack_limit
                ));
            }
            env.insert(
                "__last_recurse_depth".to_string(),
                Value::Int(*depth as i64),
            );
            Ok(())
        }
        Statement::Proto { base, derived, key } => {
            let resolved = match key.as_str() {
                "base" => *base,
                _ => *derived,
            };
            side_effect_trace.push(format!("proto:{resolved}"));
            env.insert("__proto_result".to_string(), Value::Int(resolved));
            Ok(())
        }
        Statement::Promise { labels } => {
            let batch = options.promise_batch.max(1);
            for chunk in labels.chunks(batch) {
                for label in chunk {
                    side_effect_trace.push(format!("promise:{label}"));
                }
            }
            Ok(())
        }
        Statement::Expr { expr } => {
            let _ = eval_expression(expr, env)?;
            Ok(())
        }
    }
}

fn eval_expression(expr: &Expression, env: &BTreeMap<String, Value>) -> Result<Value, String> {
    match expr {
        Expression::Int { value } => Ok(Value::Int(*value)),
        Expression::Str { value } => Ok(Value::Str(value.clone())),
        Expression::Ident { name } => env
            .get(name)
            .cloned()
            .ok_or_else(|| format!("unknown identifier: {name}")),
        Expression::Binary { op, lhs, rhs } => {
            let left = eval_expression(lhs, env)?;
            let right = eval_expression(rhs, env)?;
            eval_binary(*op, left, right)
        }
    }
}

fn eval_binary(op: BinaryOp, left: Value, right: Value) -> Result<Value, String> {
    match (op, left, right) {
        (BinaryOp::Add, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a + b)),
        (BinaryOp::Sub, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a - b)),
        (BinaryOp::Mul, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a * b)),
        (BinaryOp::Add, Value::Str(a), Value::Str(b)) => Ok(Value::Str(format!("{a}{b}"))),
        (operation, lhs, rhs) => Err(format!(
            "unsupported binary operation {operation:?} for operands {lhs:?} and {rhs:?}"
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[allow(dead_code)]
struct IrLowering {
    ir0: String,
    ir1: String,
    ir2: String,
    ir3: String,
    ir4: String,
    optimized_once: String,
    optimized_twice: String,
    capabilities_ir2: BTreeSet<String>,
    capabilities_ir3: BTreeSet<String>,
    capabilities_ir4: BTreeSet<String>,
    observable_signature: String,
}

#[allow(dead_code)]
fn lower_program(source: &str) -> Result<IrLowering, String> {
    let parsed = parse_program(source)?;
    let ir0 = canonical_program_signature(&parsed);

    let optimized_program = optimize_program(&parsed);
    let optimized_program_twice = optimize_program(&optimized_program);
    let optimized_once = canonical_program_signature(&optimized_program);
    let optimized_twice = canonical_program_signature(&optimized_program_twice);

    let execution = execute_program(&optimized_program, ExecOptions::default())?;
    let observable_signature = execution.observable_signature();

    let capabilities_ir2 = derive_capabilities(&parsed);
    let mut capabilities_ir3 = capabilities_ir2.clone();
    capabilities_ir3.insert("runtime_core".to_string());

    let mut capabilities_ir4 = capabilities_ir3.clone();
    capabilities_ir4.insert("scheduler".to_string());

    let ir1 = stable_hash(&optimized_once);
    let ir2 = stable_hash(&format!("{ir1}|{:?}", capabilities_ir2));
    let ir3 = stable_hash(&format!("{ir2}|{:?}", capabilities_ir3));
    let ir4 = stable_hash(&format!(
        "{ir3}|{observable_signature}|{:?}",
        capabilities_ir4
    ));

    Ok(IrLowering {
        ir0,
        ir1,
        ir2,
        ir3,
        ir4,
        optimized_once,
        optimized_twice,
        capabilities_ir2,
        capabilities_ir3,
        capabilities_ir4,
        observable_signature,
    })
}

fn optimize_program(program: &Program) -> Program {
    let mut statements = Vec::new();

    for statement in &program.statements {
        match statement {
            Statement::IfFalse { .. } => {
                continue;
            }
            Statement::Let { name, expr } => statements.push(Statement::Let {
                name: name.clone(),
                expr: fold_expression(expr),
            }),
            Statement::Emit { expr } => statements.push(Statement::Emit {
                expr: fold_expression(expr),
            }),
            Statement::Return { expr } => statements.push(Statement::Return {
                expr: fold_expression(expr),
            }),
            Statement::Expr { expr } => statements.push(Statement::Expr {
                expr: fold_expression(expr),
            }),
            _ => statements.push(statement.clone()),
        }
    }

    Program { statements }
}

fn fold_expression(expr: &Expression) -> Expression {
    match expr {
        Expression::Binary { op, lhs, rhs } => {
            let lhs_folded = fold_expression(lhs);
            let rhs_folded = fold_expression(rhs);

            if let (Expression::Int { value: left }, Expression::Int { value: right }) =
                (&lhs_folded, &rhs_folded)
            {
                return match op {
                    BinaryOp::Add => Expression::Int {
                        value: left + right,
                    },
                    BinaryOp::Sub => Expression::Int {
                        value: left - right,
                    },
                    BinaryOp::Mul => Expression::Int {
                        value: left * right,
                    },
                };
            }

            if *op == BinaryOp::Add {
                if rhs_folded == (Expression::Int { value: 0 }) {
                    return lhs_folded;
                }
                if lhs_folded == (Expression::Int { value: 0 }) {
                    return rhs_folded;
                }
            }

            Expression::Binary {
                op: *op,
                lhs: Box::new(lhs_folded),
                rhs: Box::new(rhs_folded),
            }
        }
        _ => expr.clone(),
    }
}

fn derive_capabilities(program: &Program) -> BTreeSet<String> {
    let mut capabilities = BTreeSet::new();

    for statement in &program.statements {
        if let Statement::Capability { capability } = statement {
            capabilities.insert(capability.clone());
        }
    }

    capabilities
}

fn canonical_program_signature(program: &Program) -> String {
    serde_json::to_string(program).expect("program should serialize for canonical signatures")
}

fn stable_hash(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    format!("sha256:{}", hex::encode(digest))
}

#[allow(dead_code)]
fn is_subset(left: &BTreeSet<String>, right: &BTreeSet<String>) -> bool {
    left.iter().all(|item| right.contains(item))
}

#[cfg(test)]
mod tests {
    use crate::relation::{Equivalence, MetamorphicRelation, OracleKind, RelationSpec, Subsystem};

    use super::{CatalogBackedRelation, ExecOptions, execute_program, parse_program, stable_hash};

    fn relation(id: &str, subsystem: Subsystem, oracle: OracleKind) -> CatalogBackedRelation {
        CatalogBackedRelation::new(RelationSpec {
            id: id.to_string(),
            subsystem,
            description: "test relation".to_string(),
            oracle,
            budget_pairs: 100,
            enabled: true,
        })
    }

    #[test]
    fn tokenizer_decodes_unicode_identifier_escapes() {
        let parsed = parse_program("let \\u0061lpha = 1 + 2; return \\u0061lpha;")
            .expect("unicode identifier program should parse");
        let serialized =
            serde_json::to_string(&parsed).expect("parsed program should serialize to JSON");
        assert!(serialized.contains("alpha"));
    }

    /// bd-x9t1n.7: every GeneratedPair source must be ENGINE-VALID ES2020 (the
    /// real CanonicalEs2020Parser accepts it), so routing the oracles through the
    /// real engine (bd-x9t1n.2/.3/.4) does not produce false parse-REJECTED
    /// divergences. Covers the relations whose generators emit plain JS; the
    /// `parser_asi_equivalence` (ASI) and `parser_unicode_escape_equivalence`
    /// (escaped identifiers, blocked on the bd-dbosg parser gap) relations exercise
    /// distinct parser FEATURES rather than generator validity and are out of scope.
    #[test]
    fn generated_sources_are_engine_valid_es2020_bd_x9t1n_7() {
        use frankenengine_engine::ast::ParseGoal;
        use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};

        let ids = [
            "parser_whitespace_invariance",
            "parser_comment_invariance",
            "parser_parenthesization_invariance",
            "parser_unicode_escape_equivalence",
            "parser_source_position_independence",
            "ir_lowering_determinism",
            "ir_optimization_idempotence",
            "ir_capability_preservation",
            "ir_dead_code_insertion_invariance",
            "ir_constant_folding_equivalence",
            "execution_evaluation_order_determinism",
            "execution_gc_timing_independence",
            "execution_stack_depth_independence",
            "execution_prototype_chain_equivalence",
            "execution_promise_resolution_order_stability",
        ];
        let parser = CanonicalEs2020Parser;
        let opts = ParserOptions::default();
        for id in ids {
            let rel = relation(id, Subsystem::Parser, OracleKind::AstEquality);
            for seed in 0u64..16 {
                let pair = rel.generate_pair(seed);
                for (label, src) in [
                    ("input", &pair.input_source),
                    ("variant", &pair.variant_source),
                ] {
                    let (res, _ev) =
                        parser.parse_with_event_ir(src.as_str(), ParseGoal::Script, &opts);
                    assert!(
                        res.is_ok(),
                        "relation `{id}` {label} (seed {seed}) must be engine-valid ES2020, \
                         but the real parser rejected it: source={src:?} error={:?}",
                        res.err()
                    );
                }
            }
        }
    }

    /// bd-x9t1n.3: the IR oracle, now routed through the REAL lowering pipeline
    /// (EngineEvalAdapter), must report Equivalent for every IR-relation pair — the
    /// transforms are value-preserving, so a Diverged verdict here would be a false
    /// RED (the bd-q90jg failure the epic exists to prevent), either from a
    /// generator regression (bd-x9t1n.7) or a real-engine lower/exec defect.
    #[test]
    fn ir_oracle_equivalent_through_real_engine_bd_x9t1n_3() {
        let ids = [
            "ir_lowering_determinism",
            "ir_optimization_idempotence",
            "ir_capability_preservation",
            "ir_dead_code_insertion_invariance",
            "ir_constant_folding_equivalence",
        ];
        for id in ids {
            let rel = relation(id, Subsystem::Ir, OracleKind::IrEquality);
            for seed in 0u64..16 {
                let pair = rel.generate_pair(seed);
                let verdict = rel.oracle(&pair);
                assert!(
                    verdict.is_equivalent(),
                    "IR relation `{id}` (seed {seed}) must be Equivalent through the real engine, \
                     got {verdict:?} for pair={pair:?}",
                );
            }
        }
    }

    /// bd-x9t1n.4: execution relations must now route through the REAL engine
    /// (EngineEvalAdapter -> HybridRouter::eval), not the historical toy
    /// execute_program/eval_binary stack. Every generated execution relation pair is
    /// intended to preserve the final value, so any Diverged verdict here is either
    /// a generator regression or a real engine parse/lower/exec defect.
    #[test]
    fn execution_oracle_equivalent_through_real_engine_bd_x9t1n_4() {
        let ids = [
            "execution_evaluation_order_determinism",
            "execution_gc_timing_independence",
            "execution_stack_depth_independence",
            "execution_prototype_chain_equivalence",
            "execution_promise_resolution_order_stability",
        ];
        for id in ids {
            let rel = relation(
                id,
                Subsystem::Execution,
                OracleKind::SideEffectTraceEquality,
            );
            for seed in 0u64..16 {
                let pair = rel.generate_pair(seed);
                let verdict = rel.oracle(&pair);
                assert!(
                    verdict.is_equivalent(),
                    "execution relation `{id}` (seed {seed}) must be Equivalent through the real engine, \
                     got {verdict:?} for pair={pair:?}",
                );
            }
        }
    }

    #[test]
    fn execution_generators_do_not_collapse_to_same_source_bd_x9t1n_4() {
        let ids = [
            "execution_evaluation_order_determinism",
            "execution_gc_timing_independence",
            "execution_stack_depth_independence",
            "execution_prototype_chain_equivalence",
            "execution_promise_resolution_order_stability",
        ];
        for id in ids {
            let rel = relation(
                id,
                Subsystem::Execution,
                OracleKind::SideEffectTraceEquality,
            );
            let pair = rel.generate_pair(0);
            assert_ne!(
                pair.input_source, pair.variant_source,
                "execution relation `{id}` should compare a non-identical value-preserving pair"
            );
        }
    }

    #[test]
    fn execution_oracle_fails_closed_on_real_engine_rejection_bd_x9t1n_4() {
        let rel = relation(
            "execution_gc_timing_independence",
            Subsystem::Execution,
            OracleKind::CanonicalOutputEquality,
        );
        let verdict = rel.oracle(&crate::relation::GeneratedPair {
            input_source: "const = = ;".to_string(),
            variant_source: "const = = ;".to_string(),
        });
        assert!(
            matches!(verdict, Equivalence::Diverged { .. }),
            "real-engine parse rejection must not be reported as Equivalent"
        );
    }

    #[test]
    fn parser_relation_is_deterministic_for_seed() {
        let relation = relation(
            "parser_whitespace_invariance",
            Subsystem::Parser,
            OracleKind::AstEquality,
        );

        let left = relation.generate_pair(42);
        let right = relation.generate_pair(42);
        assert_eq!(left, right);
    }

    #[test]
    fn parser_relation_accepts_equivalent_pair() {
        let relation = relation(
            "parser_comment_invariance",
            Subsystem::Parser,
            OracleKind::AstEquality,
        );

        let pair = relation.generate_pair(9);
        assert!(relation.oracle(&pair).is_equivalent());
    }

    #[test]
    fn ir_constant_folding_relation_accepts_equivalence() {
        let relation = relation(
            "ir_constant_folding_equivalence",
            Subsystem::Ir,
            OracleKind::CanonicalOutputEquality,
        );
        let pair = relation.generate_pair(1);
        assert!(relation.oracle(&pair).is_equivalent());
    }

    #[test]
    fn execution_promise_relation_verifies_real_microtask_order_and_catches_trace_drift() {
        let relation = relation(
            "execution_promise_resolution_order_stability",
            Subsystem::Execution,
            OracleKind::SideEffectTraceEquality,
        );
        let pair = relation.generate_pair(0);
        assert!(
            pair.input_source.contains("Promise.resolve"),
            "promise relation must exercise real Promises: {pair:?}"
        );
        assert!(
            relation.oracle(&pair).is_equivalent(),
            "generated promise pair must be equivalent across QuickJS/V8 lanes"
        );
        let divergent = relation.oracle(&crate::relation::GeneratedPair {
            input_source: "Promise.resolve(1).then(v => console.log(v));".to_string(),
            variant_source: "Promise.resolve(2).then(v => console.log(v));".to_string(),
        });
        assert!(
            matches!(divergent, Equivalence::Diverged { .. }),
            "divergent promise side-effect traces must fail closed as Diverged: {divergent:?}"
        );
        let empty_trace = relation.oracle(&crate::relation::GeneratedPair {
            input_source: "1 + 2;".to_string(),
            variant_source: "3;".to_string(),
        });
        assert!(
            matches!(empty_trace, Equivalence::Diverged { .. }),
            "promise relation must reject silent empty microtask traces: {empty_trace:?}"
        );
    }

    #[test]
    fn divergent_programs_are_reported() {
        let relation = relation(
            "parser_whitespace_invariance",
            Subsystem::Parser,
            OracleKind::AstEquality,
        );

        let outcome = relation.oracle(&crate::relation::GeneratedPair {
            input_source: "let alpha = 1 + 2; alpha;".to_string(),
            variant_source: "let alpha = 1 + 3; alpha;".to_string(),
        });

        assert!(matches!(outcome, Equivalence::Diverged { .. }));
    }

    #[test]
    fn stable_hash_is_deterministic() {
        assert_eq!(stable_hash("abc"), stable_hash("abc"));
    }

    // ---- bd-q90jg.1 / bd-x9t1n.5: toy ExecOptions are not real-engine knobs ----

    /// A multi-statement program so the GC cadence has several statements to act
    /// over (one scratch allocation per statement). This exercises only the
    /// historical toy executor; the real execution oracle deliberately does not
    /// use it for production verdicts.
    fn multi_statement_program() -> super::Program {
        parse_program("emit(1); emit(2); emit(3); emit(4); emit(5); return 6;")
            .expect("sample program should parse")
    }

    #[test]
    fn toy_gc_schedule_remains_live_but_not_catalog_evidence() {
        let program = multi_statement_program();

        let fast = execute_program(
            &program,
            ExecOptions {
                gc_schedule: 1,
                ..ExecOptions::default()
            },
        )
        .expect("fast gc run should execute");
        let slow = execute_program(
            &program,
            ExecOptions {
                gc_schedule: 17,
                ..ExecOptions::default()
            },
        )
        .expect("slow gc run should execute");

        assert!(
            fast.gc_events > slow.gc_events,
            "toy gc_schedule=1 must collect more often than toy gc_schedule=17 \
             (fast={}, slow={})",
            fast.gc_events,
            slow.gc_events
        );
        assert_eq!(
            fast.observable_signature(),
            slow.observable_signature(),
            "toy GC cadence must not change observable output"
        );
    }

    #[test]
    fn toy_gc_disabled_performs_no_collections() {
        let program = multi_statement_program();
        let result = execute_program(&program, ExecOptions::default())
            .expect("default (gc_schedule=0) run should execute");
        assert_eq!(
            result.gc_events, 0,
            "toy gc_schedule=0 disables GC, so no collections occur"
        );
    }

    #[test]
    fn observable_signature_is_sensitive_to_real_divergence() {
        // Guard against a future regression where observable_signature collapses
        // to a constant: differing observable output MUST produce differing
        // signatures (so the gc relation can actually diverge if GC ever leaks).
        let emit_one = execute_program(
            &parse_program("emit(1); return 0;").expect("parse"),
            ExecOptions::default(),
        )
        .expect("run");
        let emit_two = execute_program(
            &parse_program("emit(2); return 0;").expect("parse"),
            ExecOptions::default(),
        )
        .expect("run");
        assert_ne!(
            emit_one.observable_signature(),
            emit_two.observable_signature(),
            "distinct observable output must yield distinct signatures"
        );
    }

    #[test]
    fn gc_and_stack_depth_relations_verify_real_engine_knobs_and_detect_divergence() {
        let gc_rel = relation(
            "execution_gc_timing_independence",
            Subsystem::Execution,
            OracleKind::CanonicalOutputEquality,
        );
        let gc_pair = gc_rel.generate_pair(0);
        assert!(gc_rel.oracle(&gc_pair).is_equivalent());
        let gc_diverged = gc_rel.oracle(&crate::relation::GeneratedPair {
            input_source: gc_pair.input_source.clone(),
            variant_source: gc_pair.variant_source.replace("total;", "total + 1;"),
        });
        assert!(
            matches!(&gc_diverged, Equivalence::Diverged { detail } if detail.contains("changed observable value")),
            "GC relation must detect real value divergence: {gc_diverged:?}"
        );

        let stack_rel = relation(
            "execution_stack_depth_independence",
            Subsystem::Execution,
            OracleKind::CanonicalOutputEquality,
        );
        let stack_pair = stack_rel.generate_pair(0);
        assert!(stack_pair.input_source.contains("function sumRec"));
        assert!(stack_rel.oracle(&stack_pair).is_equivalent());
        let stack_overflow = stack_rel.oracle(&crate::relation::GeneratedPair {
            input_source:
                "function sumRec(n) { return n <= 0 ? 0 : n + sumRec(n - 1); } sumRec(50);"
                    .to_string(),
            variant_source: "let acc = 0; for (let i = 1; i <= 50; i++) { acc += i; } acc;"
                .to_string(),
        });
        assert!(
            matches!(stack_overflow, Equivalence::Diverged { .. }),
            "recursion exceeding tight max_call_depth=32 must fail closed: {stack_overflow:?}"
        );
    }

    #[test]
    fn unicode_escape_prototype_chain_and_capability_relations_hold_on_real_engine() {
        let unicode_rel = relation(
            "parser_unicode_escape_equivalence",
            Subsystem::Parser,
            OracleKind::AstEquality,
        );
        for seed in 0u64..8 {
            let pair = unicode_rel.generate_pair(seed);
            assert!(
                pair.variant_source.contains("\\u"),
                "variant must contain unicode escapes: {pair:?}"
            );
            assert!(unicode_rel.validate_program(&pair.input_source));
            assert!(unicode_rel.validate_program(&pair.variant_source));
            assert!(unicode_rel.oracle(&pair).is_equivalent());
        }

        let proto_rel = relation(
            "execution_prototype_chain_equivalence",
            Subsystem::Execution,
            OracleKind::SideEffectTraceEquality,
        );
        let proto_pair = proto_rel.generate_pair(3);
        assert!(proto_pair.input_source.contains("Object.create"));
        assert!(proto_rel.oracle(&proto_pair).is_equivalent());

        let cap_rel = relation(
            "ir_capability_preservation",
            Subsystem::Ir,
            OracleKind::IrEquality,
        );
        let cap_pair = cap_rel.generate_pair(3);
        assert!(cap_pair.input_source.contains("Math.max"));
        assert!(cap_rel.oracle(&cap_pair).is_equivalent());
    }
}
