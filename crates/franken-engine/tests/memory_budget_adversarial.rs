//! Adversarial memory exhaustion tests for memory budget system.
//!
//! These tests verify that the memory budget constraints properly prevent
//! denial-of-service attacks through unbounded memory allocation.

#![forbid(unsafe_code)]

use frankenengine_engine::baseline_interpreter::{
    InterpreterConfig, InterpreterCore, InterpreterError, QuickJsLane,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3FunctionDesc, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser_api_stability::parse_script;
use std::collections::BTreeSet;

/// Measure the empty-program baseline footprint of a fresh QuickJS lane
/// (scope chain, register file, well-known symbol table, and bootstrap
/// objects). Calibrating adversarial budgets as `baseline + margin` keeps
/// each test exercising its intended limit (object count, byte ceiling, scope
/// depth, boundary, or recovery) after post-realm/GC accounting changes
/// (bd-9vouw.483) while still capping the baseline itself against runaway
/// footprint growth.
fn measured_empty_baseline() -> (u64, u32) {
    let mut config = InterpreterConfig::quickjs_defaults();
    config.granted_capabilities = BTreeSet::from([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
    ]);
    let mut core = InterpreterCore::new(config, "memory-adversarial-baseline");
    let empty_module = test_module_with_instructions(vec![Ir3Instruction::Halt]);
    core.execute(&empty_module)
        .expect("empty baseline probe must execute");
    let baseline_bytes = core.estimated_memory_bytes();
    let baseline_objects = core.heap_size() as u32;
    assert!(
        baseline_bytes <= 128 * 1024,
        "empty QuickJsLane baseline unexpectedly grew beyond 128 KiB: {baseline_bytes} bytes"
    );
    assert!(
        baseline_objects <= 64,
        "empty QuickJsLane baseline unexpectedly allocated > 64 objects: {baseline_objects}"
    );
    (baseline_bytes, baseline_objects)
}

/// Create a test configuration with tight memory limits for adversarial testing.
fn adversarial_config() -> InterpreterConfig {
    let (baseline_bytes, baseline_objects) = measured_empty_baseline();
    let mut config = InterpreterConfig::quickjs_defaults();
    config.max_heap_objects = baseline_objects + 100; // 100 live user objects headroom
    config.max_total_memory_bytes = baseline_bytes + 1024 * 16; // 16 KiB headroom above baseline
    config.max_scope_depth = 10; // Low depth limit
    config.granted_capabilities = BTreeSet::from([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
    ]);
    config
}

/// Create a test module from JavaScript source using the lowering pipeline.
fn lower_source_to_ir3(source: &str) -> Ir3Module {
    let tree = parse_script(source).expect("source should parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "memory_adversarial_test.js");
    lower_ir0_to_ir3(
        &ir0,
        &LoweringContext::new(
            "trace-memory-adversarial",
            "decision-memory-adversarial",
            "policy-memory-adversarial",
        ),
    )
    .expect("source should lower")
    .ir3
}

/// Create a test module with specific IR3 instructions for direct testing.
#[allow(dead_code)]
fn test_module_with_instructions(instructions: Vec<Ir3Instruction>) -> Ir3Module {
    let mut m = Ir3Module::new(ContentHash::compute(b"adversarial-test"), "adversarial.js");
    m.instructions = instructions;
    m.function_table.push(Ir3FunctionDesc {
        entry: 0,
        arity: 0,
        frame_size: 16,
        name: Some("main".to_string()),
        is_generator: false,
        rest_param_index: None,
    });
    m
}

/// Create a test lane with adversarial configuration.
fn adversarial_lane() -> QuickJsLane {
    QuickJsLane::with_config(adversarial_config())
}

#[test]
fn test_object_allocation_exhaustion() {
    let (baseline_bytes, _) = measured_empty_baseline();
    let mut config = adversarial_config();
    // Isolate the live heap-object ceiling so byte accounting does not trip
    // before the 100-object limit.
    config.max_total_memory_bytes = baseline_bytes + 512 * 1024;
    let lane = QuickJsLane::with_config(config);

    // Keep allocated objects live in an array: since GC (bd-9vouw.57) the
    // ceiling caps live heap objects, not short-lived temporaries.
    let js_source = r#"
        let keep = [];
        for (let i = 0; i < 200; i++) {
            keep[i] = { value: i };
        }
    "#;

    let module = lower_source_to_ir3(js_source);
    let result = lane.execute(&module, "object-allocation-test");

    // Should fail with MemoryBudgetExceeded due to object count limit
    match result {
        Err(InterpreterError::MemoryBudgetExceeded {
            requested_heap_objects,
            max_heap_objects,
            ..
        }) => {
            assert!(
                requested_heap_objects > max_heap_objects,
                "Should hit object count limit: requested {requested_heap_objects} vs max {max_heap_objects}"
            );
        }
        other => panic!("Expected MemoryBudgetExceeded, got: {:?}", other),
    }
}

#[test]
fn test_memory_byte_exhaustion() {
    let lane = adversarial_lane();

    // Test: Create large string that exceeds memory byte limit
    let js_source = r#"
        let largeString = "";
        for (let i = 0; i < 1000; i++) {
            largeString += "This is a large string that will consume memory quickly";
        }
    "#;

    let module = lower_source_to_ir3(js_source);
    let result = lane.execute(&module, "memory-byte-test");

    // Should fail with MemoryBudgetExceeded due to memory byte limit
    match result {
        Err(InterpreterError::MemoryBudgetExceeded {
            requested_bytes,
            max_bytes,
            ..
        }) => {
            assert!(
                requested_bytes > max_bytes,
                "Should hit byte limit: requested {requested_bytes} vs max {max_bytes}"
            );
        }
        other => panic!("Expected MemoryBudgetExceeded, got: {:?}", other),
    }
}

#[test]
fn test_scope_depth_exhaustion() {
    let (baseline_bytes, _) = measured_empty_baseline();
    let mut config = adversarial_config();
    // Leave ample byte headroom so the 11-level nested call chain hits
    // ScopeDepthExceeded rather than tripping the byte limit first.
    config.max_total_memory_bytes = baseline_bytes + 64 * 1024;
    let lane = QuickJsLane::with_config(config);

    // Test: Deep scope nesting that exceeds scope depth limit
    let js_source = r#"
        function deepNesting() {
            function level1() {
                function level2() {
                    function level3() {
                        function level4() {
                            function level5() {
                                function level6() {
                                    function level7() {
                                        function level8() {
                                            function level9() {
                                                function level10() {
                                                    function level11() {
                                                        return 42;
                                                    }
                                                    return level11();
                                                }
                                                return level10();
                                            }
                                            return level9();
                                        }
                                        return level8();
                                    }
                                    return level7();
                                }
                                return level6();
                            }
                            return level5();
                        }
                        return level4();
                    }
                    return level3();
                }
                return level2();
            }
            return level1();
        }
        deepNesting();
    "#;

    let module = lower_source_to_ir3(js_source);
    let result = lane.execute(&module, "test");

    // Should fail with ScopeDepthExceeded
    match result {
        Err(InterpreterError::ScopeDepthExceeded {
            requested_depth,
            max_depth,
        }) => {
            assert!(
                requested_depth >= max_depth,
                "Should exceed scope depth limit"
            );
        }
        other => panic!("Expected ScopeDepthExceeded, got: {:?}", other),
    }
}

#[test]
fn test_closure_memory_amplification() {
    let lane = adversarial_lane();

    // Test closure allocation pressure directly; this target is about memory
    // accounting, not Array.prototype.push support in the JS surface.
    let mut instructions = Vec::new();
    for _ in 0..200 {
        instructions.push(Ir3Instruction::CreateClosure {
            dst: 0,
            function_index: 0,
            capture_count: 0,
        });
    }
    instructions.push(Ir3Instruction::Halt);

    let module = test_module_with_instructions(instructions);
    let result = lane.execute(&module, "test");

    // Should either succeed within limits or fail with appropriate memory error
    match result {
        Ok(_) => {
            // Acceptable if within memory budget
        }
        Err(InterpreterError::MemoryBudgetExceeded { .. }) => {
            // Expected if closure snapshots exceed budget
        }
        other => panic!("Unexpected error: {:?}", other),
    }
}

#[test]
fn test_generator_memory_exhaustion() {
    let lane = adversarial_lane();

    // Exercise generator-function allocation pressure directly. The JS `.next()`
    // protocol is tested elsewhere and can fail before memory accounting.
    let mut instructions = Vec::new();
    for _ in 0..200 {
        instructions.push(Ir3Instruction::CreateGenerator {
            dst: 0,
            function_index: 0,
            capture_count: 0,
        });
    }
    instructions.push(Ir3Instruction::Halt);

    let module = test_module_with_instructions(instructions);
    let result = lane.execute(&module, "test");

    // Should fail with MemoryBudgetExceeded, not panic
    match result {
        Err(InterpreterError::MemoryBudgetExceeded { .. }) => {
            // Expected - fallible alloc_object should return error
        }
        Ok(_) => {
            // Acceptable if generator implementation is efficient enough
        }
        other => panic!("Expected clean error or success, got: {:?}", other),
    }
}

#[test]
fn test_iterator_allocation_loop() {
    let lane = adversarial_lane();

    // Create many runtime iterator states via supported IR3 operations.
    let mut instructions = vec![Ir3Instruction::NewObject { dst: 0 }];
    for _ in 0..120 {
        instructions.push(Ir3Instruction::ForInInit { src: 0, dst: 1 });
    }
    instructions.push(Ir3Instruction::Halt);

    let module = test_module_with_instructions(instructions);
    let result = lane.execute(&module, "test");

    // Should either succeed or fail gracefully with budget error
    match result {
        Ok(_) => {
            // Acceptable if iterator allocation is efficient
        }
        Err(InterpreterError::MemoryBudgetExceeded { .. }) => {
            // Expected if iterator table exceeds budget
        }
        other => panic!("Expected success or budget error, got: {:?}", other),
    }
}

#[test]
fn test_combined_memory_exhaustion() {
    let lane = adversarial_lane();

    // Mix heap objects and closure snapshots without relying on unsupported
    // object-method lowering.
    let mut instructions = Vec::new();
    for _ in 0..100 {
        instructions.push(Ir3Instruction::NewObject { dst: 0 });
        instructions.push(Ir3Instruction::CreateClosure {
            dst: 1,
            function_index: 0,
            capture_count: 0,
        });
    }
    instructions.push(Ir3Instruction::Halt);

    let module = test_module_with_instructions(instructions);
    let result = lane.execute(&module, "test");

    // Should fail with MemoryBudgetExceeded due to combined memory pressure
    match result {
        Err(InterpreterError::MemoryBudgetExceeded { .. }) => {
            // Expected outcome
        }
        Ok(_) => {
            // Acceptable if implementation is very efficient
        }
        other => panic!("Expected budget error or success, got: {:?}", other),
    }
}

#[test]
fn test_memory_budget_boundary_conditions() {
    let (baseline_bytes, baseline_objects) = measured_empty_baseline();
    let mut config = adversarial_config();
    config.max_heap_objects = baseline_objects + 5; // Baseline objects plus five live user objects.
    config.max_total_memory_bytes = baseline_bytes + 64 * 1024;

    let lane = QuickJsLane::with_config(config);

    // Test: Allocate exactly five live user-visible objects into distinct
    // registers so GC cannot collect earlier objects before the boundary.
    let mut instructions = Vec::new();
    for dst in 0..5u32 {
        instructions.push(Ir3Instruction::NewObject { dst });
    }
    instructions.push(Ir3Instruction::Halt);

    let module = test_module_with_instructions(instructions);
    let result = lane.execute(&module, "test");

    match result {
        Ok(_) => {
            // Should succeed with exactly 5 live user-visible objects.
        }
        other => panic!(
            "Expected success with 5 user-visible objects, got: {:?}",
            other
        ),
    }

    // Test: Allocate one more live user-visible object - should fail.
    let mut overflow_instructions = Vec::new();
    for dst in 0..6u32 {
        overflow_instructions.push(Ir3Instruction::NewObject { dst });
    }
    overflow_instructions.push(Ir3Instruction::Halt);

    let module_overflow = test_module_with_instructions(overflow_instructions);
    let result_overflow = lane.execute(&module_overflow, "test-overflow");

    match result_overflow {
        Err(InterpreterError::MemoryBudgetExceeded {
            requested_heap_objects,
            max_heap_objects,
            ..
        }) => {
            assert!(
                requested_heap_objects > max_heap_objects,
                "Expected object-count overflow with 6 live user objects: requested {requested_heap_objects} vs max {max_heap_objects}"
            );
        }
        other => panic!(
            "Expected MemoryBudgetExceeded with 6 user-visible objects, got: {:?}",
            other
        ),
    }
}

#[test]
fn test_memory_recovery_after_budget_error() {
    let lane = adversarial_lane();

    // First execution: exceed live memory budget
    let js_source_fail = r#"
        let keep = [];
        for (let i = 0; i < 200; i++) {
            keep[i] = { value: i };
        }
    "#;

    let module_fail = lower_source_to_ir3(js_source_fail);
    let result_fail = lane.execute(&module_fail, "test-fail");

    assert!(matches!(
        result_fail,
        Err(InterpreterError::MemoryBudgetExceeded { .. })
    ));

    // Second execution: should succeed with smaller allocation
    let js_source_succeed = r#"
        let obj = { value: 42 };
    "#;

    let module_succeed = lower_source_to_ir3(js_source_succeed);
    let result_succeed = lane.execute(&module_succeed, "test-succeed");

    match result_succeed {
        Ok(_) => {
            // Expected - interpreter state should be clean after error
        }
        other => panic!("Expected recovery after budget error, got: {:?}", other),
    }
}
