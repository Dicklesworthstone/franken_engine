//! Execute the shared consumer programs through the native parser and runtime.
//! Host-factory test results are not evidence that this target has passed.
#![forbid(unsafe_code)]

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_engine::runtime_config::NodeBuiltinTarget;

const PROGRAM: &str = include_str!("fixtures/stream_consumer_fragmentation.js");

fn run_case(index: usize, esm: bool) {
    let header = if esm {
        "import * as consumer from 'node:stream/consumers';"
    } else {
        "const consumer = require('node:stream/consumers');"
    };
    let expected = format!("CONSUMER_FRAGMENTATION_OK {index}");
    let source = format!(
        "{header}\nconst program = {PROGRAM};\n\
         program(consumer, {index}).then(() => console.log('{expected}'));"
    );
    assert_execution(source, esm, NodeBuiltinTarget::default(), Ok(&expected));
}

fn assert_execution(
    source: String,
    esm: bool,
    target: NodeBuiltinTarget,
    expected: Result<&str, &str>,
) {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "consumer-fragmentation.js".to_string(),
                text: source,
            },
            if esm {
                ParseGoal::Module
            } else {
                ParseGoal::Script
            },
            &ParserOptions::default(),
        )
        .expect("consumer program parses");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "consumer-fragmentation.js"),
        &LoweringContext::new("consumer-fragmentation", "text", "builtin-only"),
    )
    .expect("consumer program lowers")
    .ir3;
    for throughput in [false, true] {
        for stress in [None, Some(1), Some(7)] {
            let mut config = if throughput {
                InterpreterConfig::v8_defaults()
            } else {
                InterpreterConfig::quickjs_defaults()
            };
            config.node_builtins = target;
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
                RuntimeCapability::Console,
                RuntimeCapability::ModuleLoad,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, "consumer-fragmentation");
            core.set_gc_stress_interval(stress);
            let result = core.execute(&module);
            let context = format!(
                "{expected:?}, {target:?}, esm={esm}, throughput={throughput}, gc={stress:?}"
            );
            match expected {
                Ok(line) => {
                    let output = result
                        .map_err(|e| format!("{context}: {e}"))
                        .expect("consumer execution");
                    let lines: Vec<_> = output
                        .console_output
                        .iter()
                        .map(|entry| entry.message.as_str())
                        .collect();
                    assert_eq!(lines, [line], "{context}");
                }
                Err(reason) => {
                    let error = result
                        .expect_err("the unavailable export must fail during linking")
                        .to_string();
                    assert!(
                        error.contains("SyntaxError") && error.contains(reason),
                        "{context}: {error}"
                    );
                }
            }
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "{context}"
            );
        }
    }
}

#[test]
fn node22_does_not_link_the_modern_consumer_export() {
    assert_execution(
        "import {bytes} from 'node:stream/consumers'; throw Error('body ran');".into(),
        true,
        NodeBuiltinTarget::Node22,
        Err("does not provide an export named 'bytes'"),
    );
}

#[test]
fn an_export_that_only_newer_releases_have_is_linked_by_release() {
    for (program, name) in [
        (
            "import {text, bytes} from 'stream/consumers'; console.log(typeof text, typeof bytes);",
            "bytes",
        ),
        (
            "import {isDate, isFloat16Array} from 'util/types'; \
             console.log(typeof isDate, typeof isFloat16Array);",
            "isFloat16Array",
        ),
        (
            "export {isFloat16Array as x} from 'util/types'; console.log('function function');",
            "isFloat16Array",
        ),
    ] {
        assert_execution(
            program.into(),
            true,
            NodeBuiltinTarget::Node22,
            Err(&format!("does not provide an export named '{name}'")),
        );
        for release in [NodeBuiltinTarget::Node24, NodeBuiltinTarget::Node26] {
            assert_execution(program.into(), true, release, Ok("function function"));
        }
    }
}

#[test]
fn consumer_bytes_selects_the_recorded_surface_and_keeps_view_bounds() {
    for (esm, header) in [
        (
            false,
            "const consumer=require('stream/consumers');const api=require('node:stream/consumers');",
        ),
        (
            true,
            "import consumer from 'stream/consumers';import * as api from 'node:stream/consumers';",
        ),
    ] {
        assert_execution(
            format!(
                "{header}console.log(typeof consumer.bytes,'bytes' in api,Object.keys(consumer).join(','));"
            ),
            esm,
            NodeBuiltinTarget::Node22,
            Ok("undefined false arrayBuffer,blob,buffer,text,json"),
        );
        let binding = if esm {
            "import {bytes} from 'stream/consumers';"
        } else {
            "const bytes=api.bytes;"
        };
        for target in [NodeBuiltinTarget::Node24, NodeBuiltinTarget::Node26] {
            let body = r#"
                const __franken_node_major=()=>22;
                const view=new Uint8Array([9,65,66,8]);
                bytes([view.subarray(1,3),'é',new DataView(view.buffer,2,1)]).then(out=>{
                  view[1]=0;
                  console.log(api.bytes===bytes,consumer.bytes===bytes,
                    out instanceof Uint8Array,Buffer.isBuffer(out),
                    out.byteOffset,out.buffer.byteLength,out.join(','));
                });
            "#;
            assert_execution(
                format!("{header}{binding}{body}"),
                esm,
                target,
                Ok("true true true false 0 5 65,66,195,169,66"),
            );
        }
    }
}

#[test]
fn commonjs_consumers_preserve_fragmented_text_and_failures() {
    for index in 0..6 {
        run_case(index, false);
    }
}

#[test]
fn esm_consumers_preserve_fragmented_text_and_failures() {
    for index in 0..6 {
        run_case(index, true);
    }
}

#[test]
fn commonjs_consumers_isolate_private_storage_without_hiding_caller_protocols() {
    for index in 6..10 {
        run_case(index, false);
    }
}

#[test]
fn esm_consumers_isolate_private_storage_without_hiding_caller_protocols() {
    for index in 6..10 {
        run_case(index, true);
    }
}
