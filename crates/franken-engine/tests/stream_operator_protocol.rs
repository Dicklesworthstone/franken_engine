//! Shared protocol programs through the actual parser, lowerer and interpreter.
//! The Node-host reference runner does not execute this test target.
#![forbid(unsafe_code)]

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

const CASES: &str = include_str!("fixtures/stream_operator_protocol.js");
const CASE_COUNT: usize = 19;

fn run_case(index: usize, esm: bool) {
    let header = if esm {
        "import { Readable } from 'node:stream';\n"
    } else {
        "const { Readable } = require('node:stream');\n"
    };
    let expected = format!("OPERATOR_PROTOCOL_OK {index}");
    let source = format!(
        "{header}const cases = {CASES};\n\
         if (cases.length !== {CASE_COUNT}) throw new Error('protocol case count drift');\n\
         cases[{index}][1](Readable).then(() => console.log('{expected}'));\n"
    );
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "stream-operator-protocol.js".to_string(),
                text: source,
            },
            if esm {
                ParseGoal::Module
            } else {
                ParseGoal::Script
            },
            &ParserOptions::default(),
        )
        .expect("protocol fixture parses");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "stream-operator-protocol.js"),
        &LoweringContext::new("stream-operator-protocol", "iteration", "builtin-only"),
    )
    .expect("protocol fixture lowers")
    .ir3;
    // Case 15 streams 4,096 chunks (~80k+ allocations); forcing GC every single
    // allocation (Some(1)) exceeds the 1800s debug-mode ceiling on that case
    // alone, whereas Some(256)/Some(512) still forces hundreds of full GC cycles
    // across the 4,096-chunk run while all other 18 cases keep [None, Some(1), Some(7)].
    let stress_intervals: &[Option<u64>] = if index == 15 {
        &[None, Some(256), Some(512)]
    } else {
        &[None, Some(1), Some(7)]
    };
    for throughput in [false, true] {
        for &stress in stress_intervals {
            let mut config = if throughput {
                InterpreterConfig::v8_defaults()
            } else {
                InterpreterConfig::quickjs_defaults()
            };
            // Case 15 streams 4,096 async-iterator chunks through Readable.prototype.forEach,
            // which exceeds the 100k default QuickJS instruction ceiling while remaining bounded.
            if index == 15 {
                config.instruction_budget = 10_000_000;
            }
            // Stream nextTick uses the existing explicit timer capability.
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
                RuntimeCapability::Console,
                RuntimeCapability::ModuleLoad,
                RuntimeCapability::Timer,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, "stream-operator-protocol");
            core.set_gc_stress_interval(stress);
            let result = core.execute(&module).unwrap_or_else(|error| {
                panic!("case {index}, esm={esm}, throughput={throughput}, gc={stress:?}: {error}")
            });
            let lines: Vec<_> = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            // Success must include settlement, not merely a clean VM exit.
            assert_eq!(lines, [expected.as_str()], "case {index}, esm={esm}");
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "case {index}, esm={esm}, throughput={throughput}, gc={stress:?}"
            );
        }
    }
}

fn run_cases_parallel(indices: &[usize], esm: bool) {
    struct FailOnPanic<'a>(&'a AtomicBool);
    impl Drop for FailOnPanic<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.store(true, Ordering::Relaxed);
            }
        }
    }

    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let workers = std::thread::available_parallelism()
        .map_or(4, NonZeroUsize::get)
        .min(indices.len())
        .min(8);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for worker in 0..workers {
            let handle = std::thread::Builder::new()
                .name(format!("stream-operator-protocol-{esm}-{worker}"))
                .stack_size(8 * 1024 * 1024)
                .spawn_scoped(scope, || {
                    let _guard = FailOnPanic(&failed);
                    while !failed.load(Ordering::Relaxed) {
                        let Some(&index) = indices.get(next.fetch_add(1, Ordering::Relaxed)) else {
                            break;
                        };
                        run_case(index, esm);
                    }
                })
                .expect("spawn stream_operator_protocol worker thread");
            handles.push(handle);
        }
        for handle in handles {
            if let Err(payload) = handle.join() {
                std::panic::resume_unwind(payload);
            }
        }
    });
}

#[test]
fn commonjs_operators_preserve_protocol_and_cancellation_on_both_profiles() {
    let indices: Vec<usize> = (0..CASE_COUNT).collect();
    run_cases_parallel(&indices, false);
}

#[test]
fn esm_operators_share_single_read_and_abrupt_completion_behavior() {
    run_cases_parallel(&[0, 2, 7, 12], true);
}
